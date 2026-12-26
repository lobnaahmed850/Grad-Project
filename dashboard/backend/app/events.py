"""Live updates: events are rows in the `events` table, written in the same transaction as the change.

    bus.publish("job", job_json(job), db)     inside a transaction: stored with it, announced on commit
    bus.publish("job", data)                  on its own (own short transaction)

Why a table and not only memory:
  * a rolled-back change is never announced (the event row is rolled back with it);
  * order is guaranteed: SQLite has one writer, so event ids follow commit order;
  * a browser that reconnects resumes from its last event id (Last-Event-ID) and misses nothing;
  * other processes (python -m app import-results) write events too; the stream finds them by polling.

In-process waiters (the SSE stream) are woken at commit through `version`; subscribe() queues are kept for
tests and in-process listeners.

Event kinds (data is JSON):
    job       a job was created or changed state / progress        job JSON (as GET /api/jobs/{id})
    capture   {"action": "added", "capture": {...}} or {"action": "deleted", "id": N}
    results   classified flows were stored for a capture             the import summary (run, counts, alerts)
    alert     an alert's status / assignee changed or a note was added   alert JSON + "change"
    settings  shared settings changed                                 the settings
"""
from __future__ import annotations

import json
import logging
import queue
import threading
from datetime import timedelta
from typing import Any

from fastapi.encoders import jsonable_encoder
from sqlalchemy import delete, event as sa_event, func, select
from sqlalchemy.orm import Session, sessionmaker

from .models import Event, utcnow

log = logging.getLogger(__name__)
MAX_QUEUED = 1000          # an in-process subscriber that stops reading loses its oldest events
KEEP_HOURS = 24            # events kept for reconnecting browsers
KEEP_ROWS = 50_000
PRUNE_EVERY = 500          # publishes between two clean-ups
_PENDING = "ng_pending_events"


def event_row(kind: str, data: Any) -> Event:
    return Event(kind=kind, data=json.dumps(jsonable_encoder(data), separators=(",", ":")), created_at=utcnow())


def record(db: Session, kind: str, data: Any, bus: EventBus | None = None) -> Event:
    """Adds an event to the session's transaction. Usable without a bus (e.g. from the command line)."""
    row = event_row(kind, data)
    db.add(row)
    db.info.setdefault(_PENDING, []).append((bus, row))
    return row


@sa_event.listens_for(Session, "after_commit")
def _announce(session: Session) -> None:
    for bus, row in session.info.pop(_PENDING, []):
        if bus is not None:
            bus._committed(row)


@sa_event.listens_for(Session, "after_rollback")
def _forget(session: Session) -> None:
    session.info.pop(_PENDING, None)


class EventBus:
    def __init__(self, session_factory: sessionmaker[Session] | None = None):
        self.session_factory = session_factory
        self.version = 0                         # bumped on every committed event; the stream watches it
        self._subscribers: list[queue.Queue] = []
        self._lock = threading.Lock()
        self._since_prune = 0

    def publish(self, kind: str, data: Any, db: Session | None = None) -> None:
        if db is not None:
            record(db, kind, data, self)
            return
        if self.session_factory is None:          # no database (unit tests of in-process listeners)
            self._deliver(kind, jsonable_encoder(data), None)
            return
        with self.session_factory() as own:
            record(own, kind, data, self)
            own.commit()

    def _committed(self, row: Event) -> None:
        self._deliver(row.kind, json.loads(row.data), row.id)
        self._since_prune += 1
        if self._since_prune >= PRUNE_EVERY and self.session_factory is not None:
            self._since_prune = 0
            try:
                with self.session_factory() as db:
                    prune(db)
                    db.commit()
            except Exception:                    # never let clean-up break the change that was just committed
                log.exception("Could not prune old events")

    def _deliver(self, kind: str, data: Any, event_id: int | None) -> None:
        with self._lock:
            self.version += 1
            subscribers = list(self._subscribers)
        for q in subscribers:
            try:
                q.put_nowait((kind, data))
            except queue.Full:
                try:
                    q.get_nowait()
                    q.put_nowait((kind, data))
                except (queue.Empty, queue.Full):
                    pass

    def subscribe(self) -> queue.Queue:
        q: queue.Queue = queue.Queue(maxsize=MAX_QUEUED)
        with self._lock:
            self._subscribers.append(q)
        return q

    def unsubscribe(self, q: queue.Queue) -> None:
        with self._lock:
            if q in self._subscribers:
                self._subscribers.remove(q)


def prune(db: Session) -> int:
    """Drops events older than a day, and all but the newest KEEP_ROWS."""
    removed = db.execute(delete(Event).where(Event.created_at < utcnow() - timedelta(hours=KEEP_HOURS))).rowcount or 0
    newest = db.scalar(select(func.max(Event.id)))
    if newest is not None:
        removed += db.execute(delete(Event).where(Event.id <= newest - KEEP_ROWS)).rowcount or 0
    return removed


def last_event_id(db: Session) -> int:
    """The newest event id ever given (from sqlite_sequence, so it stays right after pruning)."""
    from sqlalchemy import text
    seq = db.execute(text("SELECT seq FROM sqlite_sequence WHERE name = 'events'")).scalar()
    return int(seq or 0)


def events_after(db: Session, after: int, limit: int = 500) -> list[Event]:
    return list(db.scalars(select(Event).where(Event.id > after).order_by(Event.id).limit(limit)))


def oldest_event_id(db: Session) -> int | None:
    return db.scalar(select(func.min(Event.id)))
