"""Live updates (Server-Sent Events).

    POST /api/stream/ticket          {"ticket": "...", "expires_in_s": 60}             Tier 1+
    GET  /api/stream?ticket=...      text/event-stream

A browser's EventSource can't send an Authorization header, so it first asks for a ticket (with its token)
and opens the stream with it. A ticket works once, within 60 s. Tools that can send headers (curl, fetch)
may use "Authorization: Bearer <token>" on GET /api/stream instead.

What the stream sends:
    retry: 3000                      reconnect after 3 s if the connection drops
    event: ready                     first; id = the newest event id, so a reconnect resumes from here
    event: job | capture | results | alert | settings     see app/events.py; id = the event id
    event: reset                     the events since the browser's last id were already deleted (kept 24 h):
                                     reload everything, then carry on
    event: signed_out                the session ended (signed out, expired, idle, account disabled); the stream closes
    : keep-alive                     a comment every 15 s, so proxies don't close a quiet connection

Resuming: the browser sends Last-Event-ID by itself when it reconnects; ?last_event_id=N does the same.
Events come in commit order, each exactly once per connection.
"""
from __future__ import annotations

import asyncio
import json
import secrets
import threading
import time
from dataclasses import dataclass

from fastapi import APIRouter, Depends, Query, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import StreamingResponse
from sqlalchemy.orm import Session

from ..deps import bearer_token, get_db, require
from ..errors import ApiError
from ..events import events_after, last_event_id, oldest_event_id
from ..permissions import Permission
from ..security import hash_token
from ..services.accounts import Signed, resolve, session_still_valid

router = APIRouter(prefix="/api/stream", tags=["live"])

TICKET_TTL_S = 60
POLL_S = 1.0             # look in the database at least this often (events from other processes)
WAKE_CHECK_S = 0.2       # how often the loop notices in-process events
PING_S = 15.0
AUTH_CHECK_S = 30.0
BATCH = 500


@dataclass
class _Ticket:
    session_id: int
    expires: float


class TicketStore:
    """One-time tickets, kept in memory only (they live a minute; a restart simply asks for a new one)."""

    def __init__(self):
        self._tickets: dict[str, _Ticket] = {}
        self._lock = threading.Lock()

    def issue(self, session_id: int) -> str:
        ticket = secrets.token_urlsafe(24)
        now = time.monotonic()
        with self._lock:
            self._tickets = {k: v for k, v in self._tickets.items() if v.expires > now}
            self._tickets[hash_token(ticket)] = _Ticket(session_id, now + TICKET_TTL_S)
        return ticket

    def redeem(self, ticket: str) -> int | None:
        with self._lock:
            found = self._tickets.pop(hash_token(ticket), None)
        if found is None or found.expires <= time.monotonic():
            return None
        return found.session_id


def tickets(request: Request) -> TicketStore:
    store = getattr(request.app.state, "stream_tickets", None)
    if store is None:
        store = request.app.state.stream_tickets = TicketStore()
    return store


@router.post("/ticket")
def new_ticket(request: Request, me: Signed = Depends(require(Permission.VIEW))):
    return {"ticket": tickets(request).issue(me.session.id), "expires_in_s": TICKET_TTL_S}


def _unauthorized(message: str) -> ApiError:
    return ApiError(401, "unauthorized", message, headers={"WWW-Authenticate": "Bearer"})


def _session_for(request: Request, db: Session, ticket: str | None) -> int:
    if ticket:
        session_id = tickets(request).redeem(ticket)
        if session_id is None:
            raise _unauthorized("This stream ticket is unknown, used or expired. Ask for a new one.")
        if not session_still_valid(db, request.app.state.settings, session_id):
            raise _unauthorized("Your session has ended. Sign in again.")
        return session_id
    token = bearer_token(request)
    if token is None:
        raise _unauthorized("Open the stream with ?ticket= (POST /api/stream/ticket) or an Authorization header.")
    signed = resolve(db, request.app.state.settings, token)
    if signed is None:
        raise _unauthorized("Your session has ended. Sign in again.")
    db.commit()
    return signed.session.id


def _start(db: Session, after: int | None) -> tuple[int, bool]:
    """Where to start, and whether the browser must reload (its events were already deleted)."""
    newest = last_event_id(db)
    if after is None:
        return newest, False
    if after > newest:                       # an id from another database (e.g. it was reset)
        return newest, True
    oldest = oldest_event_id(db)
    missed = after < newest and (oldest is None or oldest > after + 1)
    return (newest, True) if missed else (after, False)


def _message(kind: str, data: str, event_id: int | None = None) -> str:
    head = f"id: {event_id}\n" if event_id is not None else ""
    return f"{head}event: {kind}\ndata: {data}\n\n"


@router.get("", response_class=StreamingResponse,
            responses={200: {"content": {"text/event-stream": {}}, "description": "the event stream"}})
def open_stream(request: Request, ticket: str | None = Query(None, max_length=100),
                last_event_id: int | None = Query(None, ge=0, description="resume after this event"),
                db: Session = Depends(get_db)):
    session_id = _session_for(request, db, ticket)
    header = request.headers.get("last-event-id")
    after = last_event_id
    if after is None and header and header.strip().isdigit():
        after = int(header.strip())
    start, reset = _start(db, after)
    db.commit()       # end the read transaction now: the stream may stay open for hours
    return StreamingResponse(_events(request, session_id, start, reset), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


async def _events(request: Request, session_id: int, last: int, reset: bool):
    app = request.app
    bus, factory, settings = app.state.bus, app.state.session_factory, app.state.settings

    def fetch(after: int) -> list[tuple[int, str, str]]:
        with factory() as db:
            return [(e.id, e.kind, e.data) for e in events_after(db, after, BATCH)]

    def still_signed_in() -> bool:
        with factory() as db:
            return session_still_valid(db, settings, session_id)

    yield "retry: 3000\n\n"
    if reset:
        yield _message("reset", json.dumps({"reason": "The events since your last update are no longer kept. "
                                                      "Reload the data.", "last_event_id": last}), last)
    yield _message("ready", json.dumps({"last_event_id": last}), last)

    seen_version = -1
    now = time.monotonic()
    next_poll, next_ping, next_auth = now, now + PING_S, now + AUTH_CHECK_S
    while True:
        if await request.is_disconnected():
            return
        now = time.monotonic()
        if bus.version != seen_version or now >= next_poll:
            seen_version = bus.version
            rows = await run_in_threadpool(fetch, last)
            for event_id, kind, data in rows:
                yield _message(kind, data, event_id)
                last = event_id
            next_poll = now + POLL_S
            if rows:
                next_ping = now + PING_S
            if len(rows) == BATCH:
                continue                         # more waiting: send them before sleeping
        if now >= next_auth:
            next_auth = now + AUTH_CHECK_S
            if not await run_in_threadpool(still_signed_in):
                yield _message("signed_out", json.dumps({"reason": "Your session has ended. Sign in again."}))
                return
        if now >= next_ping:
            next_ping = now + PING_S
            yield ": keep-alive\n\n"
        await asyncio.sleep(WAKE_CHECK_S)
