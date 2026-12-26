"""Sign in / out, matching what the dashboard already calls (Frontend/src/api/auth.js):

    POST /api/auth/login     {"username", "password"} -> 200 {"token", "user": {...}}   401 wrong   429 locked
    POST /api/auth/logout    Bearer                   -> 204
    GET  /api/auth/me        Bearer                   -> 200 {"user": {...}}            401 no valid session
    POST /api/auth/password  Bearer {"current_password", "new_password"} -> 204
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from ..config import Settings
from ..deps import current_user, get_db, get_settings_dep
from ..errors import ApiError
from ..security import verify_password
from ..services import accounts
from ..services.accounts import Signed

router = APIRouter(prefix="/api/auth", tags=["auth"])


class LoginIn(BaseModel):
    username: str = Field(max_length=100)
    password: str = Field(max_length=200)


class PasswordChangeIn(BaseModel):
    current_password: str = Field(max_length=200)
    new_password: str = Field(max_length=200)


@router.post("/login")
def login(body: LoginIn, request: Request, db: Session = Depends(get_db),
          settings: Settings = Depends(get_settings_dep)):
    client_ip = request.client.host if request.client else None
    token, signed = accounts.login(db, settings, request.app.state.login_throttle, body.username, body.password,
                                   client_ip)
    return {"token": token, "user": accounts.user_json(signed.user), "expires_at": signed.session.expires_at,
            "idle_timeout_s": int(settings.session_idle_hours * 3600)}


@router.post("/logout", status_code=204)
def logout(me: Signed = Depends(current_user), db: Session = Depends(get_db)):
    accounts.logout(db, me.session)
    return Response(status_code=204)


@router.get("/me")
def me(me: Signed = Depends(current_user)):
    return {"user": accounts.user_json(me.user), "expires_at": me.session.expires_at}


@router.post("/password", status_code=204)
def change_password(body: PasswordChangeIn, me: Signed = Depends(current_user), db: Session = Depends(get_db)):
    if not verify_password(body.current_password, me.user.password_hash):
        raise ApiError(400, "wrong_password", "The current password isn’t right.",
                       [{"field": "current_password", "problem": "wrong"}])
    # This browser stays signed in; every other session of this user ends.
    accounts.set_password(db, me.user, body.new_password, keep_session_id=me.session.id)
    return Response(status_code=204)
