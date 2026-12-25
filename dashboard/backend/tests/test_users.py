"""User management (administrators) and the command line."""
import io
import sys

import pytest

from app.models import User
from conftest import PASSWORD, login
from test_api_system import assert_error

NEW = {"username": "Sara.K", "name": "Sara K", "password": "a-long-password", "tier": 2}


def _id(client, admin, username):
    return next(u["id"] for u in client.get("/api/users", headers=admin).json()["items"] if u["username"] == username)


def test_admin_creates_user_who_can_sign_in(client, users):
    r = client.post("/api/users", headers=users["admin"], json=NEW)
    assert r.status_code == 201
    assert r.json()["username"] == "sara.k" and r.json()["tier"] == 2
    assert login(client, "sara.k", "a-long-password").json()["user"]["tier"] == 2


def test_create_user_validation(client, users):
    a = users["admin"]
    assert_error(client.post("/api/users", headers=a, json={**NEW, "username": "tier1"}), 409, "username_taken")
    assert_error(client.post("/api/users", headers=a, json={**NEW, "username": "bad name!"}), 422, "validation_error")
    assert_error(client.post("/api/users", headers=a, json={**NEW, "password": "short"}), 422, "weak_password")
    assert_error(client.post("/api/users", headers=a, json={**NEW, "tier": 4}), 422, "validation_error")
    assert_error(client.post("/api/users", headers=a, json={**NEW, "role": "x"}), 422, "validation_error")


def test_non_admins_cannot_manage_users_even_tier_3(client, users):
    for who in ("tier1", "tier2", "tier3"):
        err = assert_error(client.get("/api/users", headers=users[who]), 403, "forbidden")
        assert "administrator" in err["message"]
        assert_error(client.post("/api/users", headers=users[who], json=NEW), 403, "forbidden")


def test_tier_change_applies_immediately(client, users):
    t1 = _id(client, users["admin"], "tier1")
    assert_error(client.put("/api/settings", headers=users["tier1"], json={"refresh_interval_s": 60}), 403, "forbidden")
    assert client.patch(f"/api/users/{t1}", headers=users["admin"], json={"tier": 3}).json()["tier"] == 3
    # same token, new rights: no need to sign in again
    assert client.put("/api/settings", headers=users["tier1"], json={"refresh_interval_s": 60}).status_code == 200


def test_disable_signs_user_out(client, users):
    t2 = _id(client, users["admin"], "tier2")
    client.patch(f"/api/users/{t2}", headers=users["admin"], json={"disabled": True})
    assert_error(client.get("/api/auth/me", headers=users["tier2"]), 401, "unauthorized")
    assert_error(login(client, "tier2"), 401, "unauthorized")


def test_reset_password(client, users):
    t1 = _id(client, users["admin"], "tier1")
    r = client.post(f"/api/users/{t1}/password", headers=users["admin"], json={"password": "reset-by-admin-1"})
    assert r.status_code == 204
    assert_error(client.get("/api/auth/me", headers=users["tier1"]), 401, "unauthorized")
    assert login(client, "tier1", "reset-by-admin-1").status_code == 200


def test_last_admin_is_protected(client, users):
    a = users["admin"]
    admin_id = _id(client, a, "admin")
    assert_error(client.patch(f"/api/users/{admin_id}", headers=a, json={"is_admin": False}), 409, "last_admin")
    assert_error(client.patch(f"/api/users/{admin_id}", headers=a, json={"disabled": True}), 409, "last_admin")
    assert_error(client.delete(f"/api/users/{admin_id}", headers=a), 409, "conflict")   # own account
    # with a second admin, the first may step down
    t3 = _id(client, a, "tier3")
    client.patch(f"/api/users/{t3}", headers=a, json={"is_admin": True})
    assert client.patch(f"/api/users/{admin_id}", headers=a, json={"is_admin": False}).status_code == 200


def test_delete_user(client, users, db):
    t1 = _id(client, users["admin"], "tier1")
    assert client.delete(f"/api/users/{t1}", headers=users["admin"]).status_code == 204
    assert db.get(User, t1) is None
    assert_error(client.get("/api/auth/me", headers=users["tier1"]), 401, "unauthorized")
    assert_error(client.get(f"/api/users/{t1}", headers=users["admin"]), 404, "not_found")


# --- command line ------------------------------------------------------------------------------
@pytest.fixture
def cli_env(monkeypatch, settings):
    """Points the CLI's get_settings() at the test folders."""
    from app import __main__ as cli
    monkeypatch.setattr(cli, "get_settings", lambda: settings)
    return cli


def _run(cli, monkeypatch, args, stdin):
    monkeypatch.setattr(sys, "stdin", io.StringIO(stdin))
    return cli.main(args)


def test_cli_creates_first_admin_then_api_works(cli_env, monkeypatch, capsys, settings):
    assert _run(cli_env, monkeypatch, ["list-users"], "") == 0
    assert "No users yet" in capsys.readouterr().out
    code = _run(cli_env, monkeypatch, ["create-user", "Lobna", "--name", "Lobna A", "--tier", "3", "--admin",
                                       "--password-stdin"], "first-admin-pass\n")
    assert code == 0 and "Created lobna (Tier 3, administrator)" in capsys.readouterr().out

    from fastapi.testclient import TestClient
    from app.main import create_app
    with TestClient(create_app(settings)) as c:
        user = login(c, "lobna", "first-admin-pass").json()["user"]
    assert user["tier"] == 3 and user["is_admin"] is True and "users.manage" in user["permissions"]


def test_cli_rejects_weak_password_and_duplicates(cli_env, monkeypatch, capsys):
    assert _run(cli_env, monkeypatch, ["create-user", "bob", "--password-stdin"], "short\n") == 1
    assert "at least 10" in capsys.readouterr().err
    assert _run(cli_env, monkeypatch, ["create-user", "bob", "--password-stdin"], "long-enough-pw\n") == 0
    assert _run(cli_env, monkeypatch, ["create-user", "bob", "--password-stdin"], "long-enough-pw\n") == 1


def test_cli_reset_password(cli_env, monkeypatch, capsys):
    _run(cli_env, monkeypatch, ["create-user", "bob", "--password-stdin"], "long-enough-pw\n")
    assert _run(cli_env, monkeypatch, ["reset-password", "BOB", "--password-stdin"], "another-long-pw\n") == 0
    assert "Password of bob changed" in capsys.readouterr().out
    with pytest.raises(SystemExit):
        _run(cli_env, monkeypatch, ["reset-password", "ghost", "--password-stdin"], "another-long-pw\n")
