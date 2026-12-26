"""User management, administrators only.

    GET    /api/users                  list
    POST   /api/users                  create   {"username", "name", "password", "tier", "is_admin"}
    GET    /api/users/{id}
    PATCH  /api/users/{id}             change   {"name", "tier", "is_admin", "disabled"}  (any subset)
    POST   /api/users/{id}/password    reset    {"password"}   signs that user out everywhere
    DELETE /api/users/{id}

There is always at least one active administrator: the last one cannot be disabled, demoted or deleted.
"""
from __future__ import annotations

import logging

from fastapi import APIRouter, Depends, Response
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..deps import get_db, require
from ..errors import ApiError, not_found
from ..models import User
from ..permissions import Permission
from ..services import accounts
from ..services.accounts import Signed

log = logging.getLogger(__name__)
router = APIRouter(prefix="/api/users", tags=["users"])
admin_only = require(Permission.USERS_MANAGE)


class UserCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: str = Field(max_length=100)
    password: str = Field(max_length=200)
    name: str | None = Field(None, max_length=100)
    tier: int = Field(1, ge=1, le=3)
    is_admin: bool = False


class UserUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str | None = Field(None, min_length=1, max_length=100)
    tier: int | None = Field(None, ge=1, le=3)
    is_admin: bool | None = None
    disabled: bool | None = None


class PasswordReset(BaseModel):
    password: str = Field(max_length=200)


def _get(db: Session, user_id: int) -> User:
    user = db.get(User, user_id)
    if user is None:
        raise not_found(f"User {user_id}")
    return user


def _last_admin(message: str) -> ApiError:
    return ApiError(409, "last_admin", message)


@router.get("")
def list_users(db: Session = Depends(get_db), _me: Signed = Depends(admin_only)):
    return {"items": [accounts.user_json(u) for u in db.scalars(select(User).order_by(User.username))]}


@router.post("", status_code=201)
def create_user(body: UserCreate, db: Session = Depends(get_db), me: Signed = Depends(admin_only)):
    user = accounts.create_user(db, body.username, body.password, body.name, body.tier, body.is_admin)
    log.info("Admin %s created user %s", me.user.username, user.username)
    return accounts.user_json(user)


@router.get("/{user_id}")
def get_user(user_id: int, db: Session = Depends(get_db), _me: Signed = Depends(admin_only)):
    return accounts.user_json(_get(db, user_id))


@router.patch("/{user_id}")
def update_user(user_id: int, body: UserUpdate, db: Session = Depends(get_db), me: Signed = Depends(admin_only)):
    user = _get(db, user_id)
    change = body.model_dump(exclude_unset=True, exclude_none=True)
    loses_admin = user.is_admin and not user.disabled and (
        change.get("is_admin") is False or change.get("disabled") is True)
    if loses_admin and accounts.active_admin_count(db, excluding=user.id) == 0:
        raise _last_admin("This is the last active administrator. Make another user an administrator first.")
    for key, value in change.items():
        setattr(user, key, value.strip() if key == "name" else value)
    if change.get("disabled") is True:
        accounts.revoke_user_sessions(db, user.id)    # a disabled user is signed out at once
    db.flush()
    log.info("Admin %s changed user %s: %s", me.user.username, user.username, change)
    return accounts.user_json(user)


@router.post("/{user_id}/password", status_code=204)
def reset_password(user_id: int, body: PasswordReset, db: Session = Depends(get_db),
                   me: Signed = Depends(admin_only)):
    user = _get(db, user_id)
    accounts.set_password(db, user, body.password)
    log.info("Admin %s reset the password of %s", me.user.username, user.username)
    return Response(status_code=204)


@router.delete("/{user_id}", status_code=204)
def delete_user(user_id: int, db: Session = Depends(get_db), me: Signed = Depends(admin_only)):
    user = _get(db, user_id)
    if user.id == me.user.id:
        raise ApiError(409, "conflict", "You can’t delete your own account.")
    if user.is_admin and not user.disabled and accounts.active_admin_count(db, excluding=user.id) == 0:
        raise _last_admin("This is the last active administrator.")
    db.delete(user)
    log.info("Admin %s deleted user %s", me.user.username, user.username)
    return Response(status_code=204)
