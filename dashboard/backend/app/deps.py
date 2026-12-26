"""FastAPI dependencies: settings, a database session per request, the signed-in user, and tier checks.

    @router.get("/x")
    def x(me: Signed = Depends(require(Permission.VIEW))): ...
"""
from __future__ import annotations

from collections.abc import Callable, Iterator

from fastapi import Depends, Request
from fastapi.security import HTTPBearer
from sqlalchemy.orm import Session

from .config import Settings
from .db import session_scope
from .errors import ApiError
from .permissions import Permission, allowed, needed_text
from .services.accounts import Signed, resolve


def get_settings_dep(request: Request) -> Settings:
    return request.app.state.settings


def get_db(request: Request) -> Iterator[Session]:
    yield from session_scope(request.app.state.session_factory)


def _unauthorized(message: str) -> ApiError:
    return ApiError(401, "unauthorized", message, headers={"WWW-Authenticate": "Bearer"})


def bearer_token(request: Request) -> str | None:
    header = request.headers.get("authorization", "")
    scheme, _, token = header.partition(" ")
    if scheme.lower() == "bearer" and token.strip():
        return token.strip()
    return None


# Declares the token in the API docs, so /docs gets an "Authorize" button that sends it with every request.
# auto_error=False: the checks below still give the usual error messages.
bearer_scheme = HTTPBearer(auto_error=False, scheme_name="token",
                           description="Paste the `token` from POST /api/auth/login (without \"Bearer\").")


def current_user(request: Request, db: Session = Depends(get_db),
                 settings: Settings = Depends(get_settings_dep), _docs=Depends(bearer_scheme)) -> Signed:
    token = bearer_token(request)
    if token is None:
        raise _unauthorized("Sign in first.")
    signed = resolve(db, settings, token)
    if signed is None:
        raise _unauthorized("Your session has ended. Sign in again.")
    # Commit the "last seen" touch now: SQLite has one writer, and a long request (an upload)
    # must not hold the write lock for its whole duration.
    db.commit()
    return signed


def require(permission: Permission) -> Callable[..., Signed]:
    def check(me: Signed = Depends(current_user)) -> Signed:
        if not allowed(me.user.tier, me.user.is_admin, permission):
            raise ApiError(403, "forbidden", f"This needs {needed_text(permission)}. "
                           f"Your account is Tier {me.user.tier}.", {"permission": permission.value})
        return me
    return check
