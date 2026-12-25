"""Users and sign-in sessions. Used by the API and by the command line (python -m app create-user)."""
from __future__ import annotations

import logging
import re
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from ..config import Settings
from ..errors import ApiError
from ..models import AuthSession, User, utcnow
from ..permissions import permissions_for
from ..security import burn_password_check, hash_password, hash_token, new_token, verify_password

log = logging.getLogger(__name__)

USERNAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{2,31}$")
PASSWORD_MIN, PASSWORD_MAX = 10, 128
_TOUCH_EVERY = timedelta(seconds=60)    # write last_seen_at at most once a minute


# --- validation ----------------------------------------------------------------------------
def normalize_username(username: str) -> str:
    value = (username or "").strip().lower()
    if not USERNAME_RE.match(value):
        raise ApiError(422, "validation_error", "Username must be 3–32 characters: letters, digits, '.', '_' or '-', "
                       "starting with a letter or digit.", [{"field": "username", "problem": "invalid format"}])
    return value


def check_password_policy(password: str, username: str) -> None:
    problem = None
    if not isinstance(password, str) or len(password) < PASSWORD_MIN:
        problem = f"Password must be at least {PASSWORD_MIN} characters."
    elif len(password) > PASSWORD_MAX:
        problem = f"Password must be at most {PASSWORD_MAX} characters."
    elif password.strip().lower() == username.lower():
        problem = "Password must not be the username."
    if problem:
        raise ApiError(422, "weak_password", problem, [{"field": "password", "problem": problem}])


def user_json(user: User) -> dict:
    """The user as the dashboard expects it (Frontend/src/api/auth.js): username, name, tier, plus what they may do."""
    return {"id": user.id, "username": user.username, "name": user.name, "tier": user.tier,
            "is_admin": user.is_admin, "disabled": user.disabled,
            "permissions": permissions_for(user.tier, user.is_admin),
            "created_at": user.created_at, "last_login_at": user.last_login_at}


# --- users ---------------------------------------------------------------------------------
def create_user(db: Session, username: str, password: str, name: str | None = None, tier: int = 1,
                is_admin: bool = False) -> User:
    username = normalize_username(username)
    check_password_policy(password, username)
    if tier not in (1, 2, 3):
        raise ApiError(422, "validation_error", "Tier must be 1, 2 or 3.", [{"field": "tier", "problem": "not 1-3"}])
    if db.scalar(select(User).where(User.username == username)):
        raise ApiError(409, "username_taken", f"The username '{username}' is already used.")
    user = User(username=username, name=(name or username).strip()[:100] or username,
                password_hash=hash_password(password), tier=tier, is_admin=is_admin)
    db.add(user)
    db.flush()
    log.info("User %s created (tier %s, admin=%s)", username, tier, is_admin)
    return user


def active_admin_count(db: Session, excluding: int | None = None) -> int:
    query = select(func.count()).select_from(User).where(User.is_admin.is_(True), User.disabled.is_(False))
    if excluding is not None:
        query = query.where(User.id != excluding)
    return db.scalar(query)


def set_password(db: Session, user: User, password: str, keep_session_id: int | None = None) -> None:
    """Changes the password and signs the user out everywhere (except, optionally, the current session)."""
    check_password_policy(password, user.username)
    user.password_hash = hash_password(password)
    user.password_changed_at = utcnow()
    revoke_user_sessions(db, user.id, except_session_id=keep_session_id)


def revoke_user_sessions(db: Session, user_id: int, except_session_id: int | None = None) -> None:
    query = update(AuthSession).where(AuthSession.user_id == user_id, AuthSession.revoked_at.is_(None))
    if except_session_id is not None:
        query = query.where(AuthSession.id != except_session_id)
    db.execute(query.values(revoked_at=utcnow()))


# --- sign-in throttle ----------------------------------------------------------------------
class LoginThrottle:
    """After N wrong passwords for one username, refuse that username for M minutes (kept in memory)."""

    def __init__(self, max_failures: int, lock_seconds: float):
        self.max_failures, self.lock_seconds = max_failures, lock_seconds
        self._failures: dict[str, list[float]] = {}
        self._lock = threading.Lock()

    def seconds_locked(self, username: str) -> int:
        with self._lock:
            recent = self._recent(username)
            if len(recent) < self.max_failures:
                return 0
            return max(1, int(recent[-1] + self.lock_seconds - time.monotonic()))

    def failed(self, username: str) -> None:
        with self._lock:
            self._failures[username] = self._recent(username) + [time.monotonic()]

    def succeeded(self, username: str) -> None:
        with self._lock:
            self._failures.pop(username, None)

    def _recent(self, username: str) -> list[float]:
        cutoff = time.monotonic() - self.lock_seconds
        return [t for t in self._failures.get(username, []) if t > cutoff]


# --- sessions ------------------------------------------------------------------------------
@dataclass
class Signed:
    user: User
    session: AuthSession


WRONG = "That username or password isn’t right."


def login(db: Session, settings: Settings, throttle: LoginThrottle, username: str, password: str,
          client_ip: str | None) -> tuple[str, Signed]:
    key = (username or "").strip().lower()
    wait = throttle.seconds_locked(key)
    if wait:
        raise ApiError(429, "too_many_attempts",
                       f"Too many wrong passwords. Try again in {wait // 60 + 1} minute(s).", {"retry_after_s": wait})
    user = db.scalar(select(User).where(User.username == key))
    ok = verify_password(password or "", user.password_hash) if user else (burn_password_check(password or "") or False)
    if not ok or user.disabled:
        throttle.failed(key)
        log.warning("Failed sign-in for %r from %s", key, client_ip)
        raise ApiError(401, "unauthorized", WRONG)   # same answer for unknown user, wrong password, disabled
    throttle.succeeded(key)
    now = utcnow()
    token = new_token()
    session = AuthSession(token_hash=hash_token(token), user_id=user.id, created_at=now, last_seen_at=now,
                          expires_at=now + timedelta(hours=settings.session_max_hours), client_ip=client_ip)
    db.add(session)
    user.last_login_at = now
    db.flush()
    log.info("User %s signed in from %s", user.username, client_ip)
    return token, Signed(user, session)


def resolve(db: Session, settings: Settings, token: str) -> Signed | None:
    """The session behind a bearer token, or None if it is unknown, revoked, idle too long or expired."""
    session = db.scalar(select(AuthSession).where(AuthSession.token_hash == hash_token(token)))
    if session is None or session.revoked_at is not None:
        return None
    now = utcnow()
    if now >= session.expires_at or now - session.last_seen_at >= timedelta(hours=settings.session_idle_hours):
        return None
    user = session.user
    if user.disabled:
        return None
    if now - session.last_seen_at >= _TOUCH_EVERY:
        session.last_seen_at = now
    return Signed(user, session)


def session_still_valid(db: Session, settings: Settings, session_id: int) -> bool:
    """Like resolve(), but without counting as activity: an open live-update stream must not keep a session
    alive past its idle limit."""
    session = db.get(AuthSession, session_id, populate_existing=True)
    if session is None or session.revoked_at is not None or session.user.disabled:
        return False
    now = utcnow()
    return now < session.expires_at and now - session.last_seen_at < timedelta(hours=settings.session_idle_hours)


def logout(db: Session, session: AuthSession) -> None:
    session.revoked_at = utcnow()


def purge_old_sessions(db: Session, settings: Settings) -> int:
    """Deletes sessions that can no longer be used (run at startup)."""
    cutoff: datetime = utcnow() - timedelta(hours=settings.session_max_hours)
    result = db.execute(AuthSession.__table__.delete().where(
        (AuthSession.expires_at < utcnow()) | (AuthSession.revoked_at.is_not(None)) | (AuthSession.created_at < cutoff)))
    return result.rowcount or 0
