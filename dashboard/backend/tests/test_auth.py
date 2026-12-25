"""Sign in, sessions, sign out, password change: the contract the dashboard's Frontend/src/api/auth.js expects."""
from datetime import timedelta

from sqlalchemy import select, text, update

from app import security
from app.models import AuthSession, User
from conftest import PASSWORD, bearer, login
from test_api_system import assert_error


# --- login -----------------------------------------------------------------------------------
def test_login_returns_token_and_user_as_dashboard_expects(client, users):
    r = login(client, "tier2")
    assert r.status_code == 200
    body = r.json()
    assert len(body["token"]) >= 40
    user = body["user"]
    assert {"username": "tier2", "name": "User tier2", "tier": 2}.items() <= user.items()
    assert "packets.view" in user["permissions"] and "captures.delete" not in user["permissions"]
    assert "password_hash" not in user
    assert body["idle_timeout_s"] == 8 * 3600


def test_username_is_case_insensitive(client, users):
    assert login(client, "  TIER2 ").status_code == 200


def test_wrong_password_and_unknown_user_look_the_same(client, users):
    wrong = assert_error(login(client, "tier1", "wrong-password"), 401, "unauthorized")
    unknown = assert_error(login(client, "nobody", "wrong-password"), 401, "unauthorized")
    assert wrong["message"] == unknown["message"]


def test_disabled_user_cannot_sign_in(client, users, db):
    db.execute(update(User).where(User.username == "tier1").values(disabled=True))
    db.commit()
    assert_error(login(client, "tier1"), 401, "unauthorized")


def test_lockout_after_five_wrong_passwords(client, users):
    for _ in range(5):
        assert login(client, "tier1", "wrong-password").status_code == 401
    err = assert_error(login(client, "tier1"), 429, "too_many_attempts")   # even the right password
    assert err["details"]["retry_after_s"] > 0
    assert login(client, "tier2").status_code == 200                       # other users unaffected


def test_success_resets_failure_count(client, users):
    for _ in range(4):
        login(client, "tier1", "wrong-password")
    assert login(client, "tier1").status_code == 200
    for _ in range(4):
        login(client, "tier1", "wrong-password")
    assert login(client, "tier1").status_code == 200


def test_missing_fields_are_validation_errors(client):
    assert_error(client.post("/api/auth/login", json={"username": "x"}), 422, "validation_error")


# --- what is stored ------------------------------------------------------------------------------
def test_password_and_token_are_not_stored_in_clear(client, users, db):
    token = login(client, "tier1").json()["token"]
    stored_hash = db.scalar(select(User.password_hash).where(User.username == "tier1"))
    assert PASSWORD not in stored_hash and stored_hash.startswith("scrypt$")
    rows = db.execute(text("SELECT token_hash FROM auth_sessions")).scalars().all()
    assert token not in rows and security.hash_token(token) in rows


def test_verify_password_rejects_garbage_hash():
    assert security.verify_password("x", "not-a-hash") is False
    assert security.verify_password("x", "md5$1$1$1$AA==$AA==") is False


def shift_sessions(db, **changes):
    """Moves every session's times back, as if hours had passed. changes: column=timedelta to subtract."""
    for session in db.scalars(select(AuthSession)):
        for column, delta in changes.items():
            setattr(session, column, getattr(session, column) - delta)
    db.commit()


# --- me / sessions -------------------------------------------------------------------------------
def test_me_with_and_without_token(client, users):
    assert client.get("/api/auth/me", headers=users["tier3"]).json()["user"]["username"] == "tier3"
    r = client.get("/api/auth/me")
    assert_error(r, 401, "unauthorized")
    assert r.headers["www-authenticate"] == "Bearer"
    assert_error(client.get("/api/auth/me", headers=bearer("made-up")), 401, "unauthorized")
    assert_error(client.get("/api/auth/me", headers={"Authorization": "Basic abc"}), 401, "unauthorized")


def test_idle_session_ends_after_8_hours(client, users, db):
    shift_sessions(db, last_seen_at=timedelta(hours=8, minutes=1))
    err = assert_error(client.get("/api/auth/me", headers=users["tier1"]), 401, "unauthorized")
    assert "Sign in again" in err["message"]


def test_session_ends_after_12_hours_even_if_active(client, users, db):
    shift_sessions(db, expires_at=timedelta(hours=12, seconds=1))
    assert_error(client.get("/api/auth/me", headers=users["tier1"]), 401, "unauthorized")


def test_activity_keeps_session_alive(client, users, db):
    shift_sessions(db, last_seen_at=timedelta(hours=7))
    assert client.get("/api/auth/me", headers=users["tier1"]).status_code == 200   # 7 h idle: still fine, touched
    db.expire_all()
    shift_sessions(db, last_seen_at=timedelta(hours=2))
    assert client.get("/api/auth/me", headers=users["tier1"]).status_code == 200   # only 2 h since the touch


def test_logout_ends_only_that_session(client, users):
    second = bearer(login(client, "tier1").json()["token"])
    assert client.post("/api/auth/logout", headers=users["tier1"]).status_code == 204
    assert_error(client.get("/api/auth/me", headers=users["tier1"]), 401, "unauthorized")
    assert client.get("/api/auth/me", headers=second).status_code == 200


def test_disabling_user_ends_their_sessions(client, users, db):
    db.execute(update(User).where(User.username == "tier2").values(disabled=True))
    db.commit()
    assert_error(client.get("/api/auth/me", headers=users["tier2"]), 401, "unauthorized")


# --- password change ---------------------------------------------------------------------------
def test_change_own_password(client, users):
    other = bearer(login(client, "tier1").json()["token"])
    r = client.post("/api/auth/password", headers=users["tier1"],
                    json={"current_password": PASSWORD, "new_password": "a-brand-new-pass"})
    assert r.status_code == 204
    assert client.get("/api/auth/me", headers=users["tier1"]).status_code == 200       # this browser stays
    assert_error(client.get("/api/auth/me", headers=other), 401, "unauthorized")   # others signed out
    assert login(client, "tier1", "a-brand-new-pass").status_code == 200
    assert login(client, "tier1").status_code == 401


def test_change_password_needs_current_password(client, users):
    r = client.post("/api/auth/password", headers=users["tier1"],
                    json={"current_password": "nope-nope-nope", "new_password": "a-brand-new-pass"})
    assert_error(r, 400, "wrong_password")


def test_password_policy(client, users):
    for bad in ("short", "tier1", "x" * 129):
        r = client.post("/api/auth/password", headers=users["tier1"],
                        json={"current_password": PASSWORD, "new_password": bad})
        assert_error(r, 422, "weak_password")
