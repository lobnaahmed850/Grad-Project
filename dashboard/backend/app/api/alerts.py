"""Alerts page.

    GET   /api/alerts              ?status=open,acknowledged&label=&src_ip=&dst_ip=&ip=&assignee=&capture_id=&run_id=
                                   &from_ms=&to_ms=&q=&sort=&limit=&offset=                              Tier 1+
    GET   /api/alerts/{id}         one alert, its timeline (status changes, notes) and the captures it came from
    PATCH /api/alerts/{id}         {"status": "acknowledged"}                                            Tier 1+
                                   {"status": "open" | "closed"}, {"assignee": "name" | null}            Tier 2+
    POST  /api/alerts/{id}/notes   {"text": "..."}                                                       Tier 1+

The alert's flows: GET /api/flows?alert_id=ALR-xxxxxx
"""
from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, Depends, Query, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session

from ..deps import get_db, require
from ..errors import ApiError, not_found
from ..models import ALERT_STATUSES, Alert
from ..permissions import Permission, allowed, needed_text
from ..services import flows as svc
from ..services.accounts import Signed
from ..services.alerts import add_event
from .common import Page, order_by, page_json, page_params, paginate_rows, split_list

router = APIRouter(prefix="/api/alerts", tags=["alerts"])


def _sorts(totals) -> dict:
    return {"last_seen": Alert.last_seen, "first_seen": Alert.first_seen, "flow_count": Alert.flow_count,
            "packets": totals.c.packets, "bytes": totals.c.bytes, "id": Alert.id, "label": Alert.label,
            "status": Alert.status, "updated_at": Alert.updated_at}


def alert_filters(status: str | None = Query(None, description="open, acknowledged, closed (comma-separated); default all"),
                  label: str | None = Query(None, max_length=100, description="exact label"),
                  src_ip: str | None = Query(None, max_length=45), dst_ip: str | None = Query(None, max_length=45),
                  ip: str | None = Query(None, max_length=45, description="source or destination contains"),
                  assignee: str | None = Query(None, max_length=100, description="exact name; empty = unassigned"),
                  capture_id: int | None = None, run_id: int | None = None,
                  from_ms: float | None = Query(None, description="seen at or after (epoch ms)"),
                  to_ms: float | None = Query(None, description="seen at or before (epoch ms)"),
                  q: str | None = Query(None, max_length=200, description="id, label or IP contains")) -> svc.AlertFilters:
    return svc.AlertFilters(statuses=split_list(status, ALERT_STATUSES, "status"), label=label or None,
                            src_ip=src_ip or None, dst_ip=dst_ip or None, ip=ip or None, assignee=assignee,
                            capture_id=capture_id, run_id=run_id, from_ms=from_ms, to_ms=to_ms, q=q or None)


@router.get("")
def list_alerts(filters: svc.AlertFilters = Depends(alert_filters),
                sort: str | None = Query(None, description="last_seen (default, newest first), first_seen, flow_count, "
                                                           "packets, bytes, id, label, status, updated_at; - = descending"),
                page: Page = Depends(page_params), db: Session = Depends(get_db),
                _me: Signed = Depends(require(Permission.VIEW))):
    totals = svc.alert_totals()
    query = filters.apply(svc.alert_query(totals)).order_by(order_by(sort, _sorts(totals), "-last_seen"), Alert.id)
    rows, total = paginate_rows(db, query, page)
    return page_json([svc.alert_json(*row) for row in rows], total, page)


def _alert(db: Session, alert_id: str) -> Alert:
    alert = db.get(Alert, alert_id)
    if alert is None:
        raise not_found(f"Alert {alert_id}")
    return alert


@router.get("/{alert_id}")
def get_alert(alert_id: str, db: Session = Depends(get_db), _me: Signed = Depends(require(Permission.VIEW))):
    return svc.alert_detail(db, _alert(db, alert_id))


class AlertChange(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: Literal["open", "acknowledged", "closed"] | None = None
    assignee: str | None = Field(None, max_length=100)


def _needs(me: Signed, permission: Permission, what: str) -> None:
    if not allowed(me.user.tier, me.user.is_admin, permission):
        raise ApiError(403, "forbidden", f"{what} needs {needed_text(permission)}. Your account is Tier {me.user.tier}.",
                       {"permission": permission.value})


def _publish(request: Request, db: Session, data: dict, change: str) -> None:
    bus = getattr(request.app.state, "bus", None)
    if bus is not None:
        bus.publish("alert", {**data, "change": change}, db)


@router.patch("/{alert_id}")
def change_alert(alert_id: str, body: AlertChange, request: Request, db: Session = Depends(get_db),
                 me: Signed = Depends(require(Permission.ALERTS_TRIAGE))):
    alert = _alert(db, alert_id)
    fields = body.model_fields_set
    if not fields:
        raise ApiError(422, "validation_error", "Nothing to change. Send status and/or assignee.")
    if "status" in fields and body.status is None:
        raise ApiError(422, "validation_error", "status can't be empty.",
                       [{"field": "status", "problem": "use open, acknowledged or closed"}])
    # Check every permission first, so a refused request changes nothing.
    status_change = "status" in fields and body.status != alert.status
    if status_change and not (alert.status == "open" and body.status == "acknowledged"):
        _needs(me, Permission.ALERTS_MANAGE, "Closing, reopening or un-acknowledging an alert")
    assignee = ((body.assignee or "").strip() or None) if "assignee" in fields else alert.assignee
    if assignee != alert.assignee:
        _needs(me, Permission.ALERTS_MANAGE, "Assigning an alert")

    author = me.user.username
    assign_change = assignee != alert.assignee
    if status_change:
        add_event(db, alert, "status", alert.status, body.status, None, author)
        alert.status = body.status
    if assign_change:
        add_event(db, alert, "assign", alert.assignee, assignee, None, author)
        alert.assignee = assignee
    db.flush()
    data = svc.alert_detail(db, alert)
    change = "+".join(name for name, changed in (("status", status_change), ("assign", assign_change)) if changed)
    if change:                                   # nothing changed: nothing to announce
        _publish(request, db, {k: v for k, v in data.items() if k not in ("events", "captures")}, change)
    db.commit()
    return data


class NoteIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    text: str = Field(min_length=1, max_length=5000)


@router.post("/{alert_id}/notes", status_code=201)
def add_note(alert_id: str, body: NoteIn, request: Request, db: Session = Depends(get_db),
             me: Signed = Depends(require(Permission.ALERTS_TRIAGE))):
    alert = _alert(db, alert_id)
    text = body.text.strip()
    if not text:
        raise ApiError(422, "validation_error", "The note is empty.", [{"field": "text", "problem": "write something"}])
    event = add_event(db, alert, "note", None, None, text, me.user.username)
    db.flush()
    data = svc.event_json(event)
    _publish(request, db, {**svc.one_alert_json(db, alert), "note": data}, "note")
    db.commit()
    return data
