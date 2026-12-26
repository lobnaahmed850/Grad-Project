"""GET / PUT /api/settings: dashboard preferences stored in the settings table.

Only known keys are accepted; each has a type and a default. PUT is a partial update.
Every signed-in user may read them; only Tier 3 may change them.
"""
from __future__ import annotations

import json

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..deps import get_db, require
from ..models import Setting
from ..permissions import Permission
from ..services.accounts import Signed

router = APIRouter(prefix="/api/settings", tags=["system"])


class SettingsOut(BaseModel):
    # Name shown on alert notes and status changes when nobody is signed in.
    analyst_name: str = Field("Analyst", min_length=1, max_length=100)
    # How often the dashboard re-reads lists, in seconds (SSE pushes job events anyway).
    refresh_interval_s: int = Field(30, ge=5, le=3600)
    # Start analysing a capture as soon as it is uploaded.
    auto_analyze: bool = True
    # Rows per page in list endpoints when the request gives no limit.
    default_page_size: int = Field(100, ge=10, le=1000)


class SettingsUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")   # unknown keys are rejected, not ignored

    analyst_name: str | None = Field(None, min_length=1, max_length=100)
    refresh_interval_s: int | None = Field(None, ge=5, le=3600)
    auto_analyze: bool | None = None
    default_page_size: int | None = Field(None, ge=10, le=1000)


def read_settings(db: Session) -> SettingsOut:
    stored = {row.key: json.loads(row.value) for row in db.scalars(select(Setting))}
    known = {k: v for k, v in stored.items() if k in SettingsOut.model_fields}
    return SettingsOut(**known)


@router.get("", response_model=SettingsOut)
def get_settings(db: Session = Depends(get_db), _me: Signed = Depends(require(Permission.VIEW))):
    return read_settings(db)


@router.put("", response_model=SettingsOut)
def put_settings(update: SettingsUpdate, request: Request, db: Session = Depends(get_db),
                 _me: Signed = Depends(require(Permission.SETTINGS_WRITE))):
    for key, value in update.model_dump(exclude_unset=True, exclude_none=True).items():
        row = db.get(Setting, key)
        if row is None:
            db.add(Setting(key=key, value=json.dumps(value)))
        else:
            row.value = json.dumps(value)
    db.flush()
    current = read_settings(db)
    request.app.state.bus.publish("settings", current, db)
    return current
