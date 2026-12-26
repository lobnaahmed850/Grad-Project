"""Alerts: grouping malicious flows, keeping the counts right, and analyst actions.

Grouping is the dashboard's own rule (Frontend/src/utils/alerts.js): same label, same source IP, same destination IP
= one alert, with the same "ALR-xxxxxx" id the dashboard computes, so an alert keeps its id in both.
"""
from __future__ import annotations

import json
from collections.abc import Iterable

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import Alert, AlertEvent, AlertFlow, Flow, utcnow

NO_LABEL_TEXT = "Unclassified"


def label_text(label: str | None) -> str:
    """labelText() in Frontend/src/utils/labels.js."""
    return NO_LABEL_TEXT if label is None or str(label).strip() == "" else str(label)


def alert_key(label: str | None, src_ip: str, dst_ip: str) -> str:
    """alertKey() in Frontend/src/utils/alerts.js."""
    return f"{label_text(label)}|{src_ip}|{dst_ip}"


def short_hash(text: str) -> str:
    """shortHash() in Frontend/src/utils/alerts.js: djb2 over UTF-16 code units, unsigned 32-bit, base 36,
    upper case, padded to 6 and the last 6 characters kept."""
    value = 5381
    data = text.encode("utf-16-le")
    for i in range(0, len(data), 2):
        value = (value * 33 + (data[i] | data[i + 1] << 8)) & 0xFFFFFFFF
    digits = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    out = ""
    while True:
        value, rest = divmod(value, 36)
        out = digits[rest] + out
        if value == 0:
            break
    return out.rjust(6, "0")[-6:]


def alert_id_from_key(key: str) -> str:
    return f"ALR-{short_hash(key)}"


def new_alert_id(db: Session, key: str) -> str:
    """The dashboard's id; in the (very unlikely) case another key already has it, -2, -3, ... is added."""
    base = alert_id_from_key(key)
    candidate, n = base, 1
    while db.get(Alert, candidate) is not None:
        n += 1
        candidate = f"{base}-{n}"
    return candidate


def refresh_alerts(db: Session, alert_ids: Iterable[str]) -> dict[str, int]:
    """Recomputes flow count, first/last seen and ports from the flows still linked to each alert.
    An alert with no flows left is deleted (decision: alerts left with no flows are removed)."""
    deleted = updated = 0
    for alert_id in set(alert_ids):
        alert = db.get(Alert, alert_id)
        if alert is None:
            continue
        rows = db.execute(select(Flow.ts, Flow.dst_port).join(AlertFlow, AlertFlow.flow_id == Flow.id)
                          .where(AlertFlow.alert_id == alert_id)).all()
        if not rows:
            db.delete(alert)
            deleted += 1
            continue
        times = [r.ts for r in rows if r.ts is not None]
        alert.flow_count = len(rows)
        alert.first_seen = min(times) if times else None
        alert.last_seen = max(times) if times else None
        alert.ports = json.dumps(sorted({r.dst_port for r in rows if r.dst_port is not None}))
        updated += 1
    db.flush()
    return {"deleted": deleted, "updated": updated}


def add_event(db: Session, alert: Alert, kind: str, old: str | None = None, new: str | None = None,
              text: str | None = None, author: str | None = None) -> AlertEvent:
    event = AlertEvent(alert_id=alert.id, kind=kind, old_value=old, new_value=new, text=text, author=author,
                       created_at=utcnow())
    db.add(event)
    alert.updated_at = utcnow()
    return event
