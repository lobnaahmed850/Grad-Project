"""Phase 8: live updates over Server-Sent Events, against a real server on a free port.

Events must arrive in commit order, once, from this process and from others (the import command); a
reconnect resumes where it stopped; nothing is announced for a change that was rolled back; the stream ends
when the session does; the server still stops quickly with streams open.
"""
import json
import queue
import threading
import time
from datetime import timedelta

import httpx2 as httpx
import pytest
import uvicorn
from sqlalchemy import select

from app.api import stream as stream_mod
from app.events import prune, record
from app.main import create_app
from app.models import AnalysisJob, Event, utcnow
from app.services import accounts
from conftest import ACCOUNTS, PASSWORD
from pcap_samples import make_pcap, protocol_zoo
from results_samples import START, lab_flows, write_results


class LiveServer:
    def __init__(self, settings, shutdown_wait=2):
        self.app = create_app(settings)
        config = uvicorn.Config(self.app, host="127.0.0.1", port=0, log_config=None, lifespan="on",
                                timeout_graceful_shutdown=shutdown_wait)
        self.server = uvicorn.Server(config)
        self.thread = threading.Thread(target=self.server.run, daemon=True)

    def start(self):
        self.thread.start()
        deadline = time.monotonic() + 20
        while not self.server.started:
            assert time.monotonic() < deadline, "server did not start"
            time.sleep(0.02)
        port = self.server.servers[0].sockets[0].getsockname()[1]
        self.url = f"http://127.0.0.1:{port}"
        return self

    def stop(self) -> float:
        t = time.monotonic()
        self.server.should_exit = True
        self.thread.join(15)
        assert not self.thread.is_alive(), "server did not stop"
        return time.monotonic() - t


@pytest.fixture
def fast(monkeypatch):
    monkeypatch.setattr(stream_mod, "PING_S", 0.4)
    monkeypatch.setattr(stream_mod, "AUTH_CHECK_S", 0.3)


@pytest.fixture
def live(settings, fast):
    server = LiveServer(settings).start()
    with server.app.state.session_factory() as db:
        for name, kw in ACCOUNTS.items():
            accounts.create_user(db, name, PASSWORD, name=f"User {name}", **kw)
        db.commit()
    http = httpx.Client(base_url=server.url, timeout=10)
    server.http = http
    server.headers = {n: {"Authorization": "Bearer " + http.post("/api/auth/login", json={"username": n, "password": PASSWORD}).json()["token"]}
                      for n in ACCOUNTS}
    yield server
    http.close()
    server.stop()


class Reader:
    """Reads one stream in a thread; events (and keep-alive comments) land in a queue."""

    def __init__(self, live, who="tier1", last_event_id=None, use_header=False):
        self.events: queue.Queue = queue.Queue()
        self.status = None
        self.closed = threading.Event()
        headers, params = {}, {}
        if use_header:
            headers.update(live.headers[who])
        else:
            params["ticket"] = live.http.post("/api/stream/ticket", headers=live.headers[who]).json()["ticket"]
        if last_event_id is not None:
            headers["Last-Event-ID"] = str(last_event_id)
        self._client = httpx.Client(base_url=live.url, timeout=httpx.Timeout(10, read=30))
        self._thread = threading.Thread(target=self._run, args=(headers, params), daemon=True)
        self._thread.start()

    def _run(self, headers, params):
        try:
            with self._client.stream("GET", "/api/stream", headers=headers, params=params) as r:
                self.status = r.status_code
                current = {}
                for line in r.iter_lines():
                    if line.startswith(":"):
                        self.events.put({"comment": line[1:].strip()})
                    elif line.startswith("retry:"):
                        self.events.put({"retry": int(line[6:])})
                    elif line == "":
                        if current:
                            self.events.put(current)
                            current = {}
                    else:
                        field, _, value = line.partition(": ")
                        current[field] = json.loads(value) if field == "data" else (int(value) if field == "id" else value)
        except (httpx.HTTPError, RuntimeError):
            pass
        finally:
            self.closed.set()

    def next(self, timeout=10, comments=False) -> dict:
        deadline = time.monotonic() + timeout
        while True:
            item = self.events.get(timeout=max(0.01, deadline - time.monotonic()))
            if comments or ("comment" not in item and "retry" not in item):
                return item

    def take(self, n, timeout=10) -> list[dict]:
        return [self.next(timeout) for _ in range(n)]

    def until(self, predicate, timeout=10) -> list[dict]:
        got = []
        while True:
            got.append(self.next(timeout))
            if predicate(got[-1]):
                return got

    def close(self):
        self._client.close()


def upload(live, data=None, name="zoo.pcap"):
    data = data or make_pcap(frame_list=protocol_zoo(), start=START)
    r = live.http.post("/api/captures/upload", headers=live.headers["tier2"], files={"file": (name, data, "application/octet-stream")})
    assert r.status_code == 201, r.text
    return r.json()


# --- access --------------------------------------------------------------------------------------------
def test_tickets(live):
    assert live.http.get("/api/stream").status_code == 401
    assert live.http.get("/api/stream", params={"ticket": "made-up"}).status_code == 401
    assert live.http.post("/api/stream/ticket").status_code == 401
    ticket = live.http.post("/api/stream/ticket", headers=live.headers["tier1"]).json()
    assert ticket["expires_in_s"] == 60
    with live.http.stream("GET", "/api/stream", params={"ticket": ticket["ticket"]}) as r:
        assert r.status_code == 200 and r.headers["content-type"].startswith("text/event-stream")
    second = live.http.get("/api/stream", params={"ticket": ticket["ticket"]})          # one use only
    assert second.status_code == 401 and "used or expired" in second.json()["error"]["message"]


def test_expired_ticket(live, monkeypatch):
    monkeypatch.setattr(stream_mod, "TICKET_TTL_S", 0.1)
    ticket = live.http.post("/api/stream/ticket", headers=live.headers["tier1"]).json()["ticket"]
    time.sleep(0.3)
    assert live.http.get("/api/stream", params={"ticket": ticket}).status_code == 401


def test_header_works_too_and_every_tier_may_listen(live):
    for who in ACCOUNTS:
        r = Reader(live, who, use_header=who == "tier3")
        assert r.next()["event"] == "ready" and r.status == 200
        r.close()


# --- what arrives --------------------------------------------------------------------------------------
def test_ready_retry_and_keep_alive(live):
    r = Reader(live)
    assert r.next(comments=True) == {"retry": 3000}
    ready = r.next()
    assert ready["event"] == "ready" and ready["id"] == ready["data"]["last_event_id"] == 0
    assert r.next(timeout=3, comments=True) == {"comment": "keep-alive"}
    r.close()


def test_job_lifecycle_in_order(live):
    r = Reader(live)
    r.next()                                                       # ready
    body = upload(live)
    cap_id, job_id = body["capture"]["id"], body["job"]["id"]
    added, queued = r.take(2)
    assert (added["event"], added["data"]["action"], added["data"]["capture"]["id"]) == ("capture", "added", cap_id)
    assert (queued["event"], queued["data"]["id"], queued["data"]["state"]) == ("job", job_id, "queued")
    assert queued["data"]["capture_file_name"] == "zoo.pcap"
    live.app.state.runner.run_once()
    got = [queued] + r.until(lambda e: e["event"] == "job" and e["data"]["state"] == "done")
    states = [e["data"]["state"] for e in got]
    assert states[0] == "queued" and states[-1] == "done" and "indexing" in states
    progress = [e["data"]["progress"] for e in got if e["data"]["state"] == "indexing"]
    assert progress == sorted(progress)
    steps = [(e["data"]["state"], e["data"]["progress"]) for e in got]
    assert all(a != b for a, b in zip(steps, steps[1:])), steps    # nothing announced that didn't change
    ids = [added["id"]] + [e["id"] for e in got]
    assert ids == sorted(ids) and len(set(ids)) == len(ids)           # commit order, no repeats


def test_alert_settings_results_and_delete_events(live, tmp_path):
    body = upload(live)
    live.app.state.runner.run_once()
    r = Reader(live)
    r.next()
    # results stored (as the import command does, in its own process: no bus)
    paths = write_results(tmp_path, lab_flows())
    from app.results.reader import read_results
    from app.results.store import store_results
    with live.app.state.session_factory() as db:
        store_results(db, db.get(AnalysisJob, body["job"]["id"]), read_results(paths["flows"], paths["predictions"]))
        db.commit()
    results = r.next(timeout=5)                                    # found by polling, within ~1 s
    assert results["event"] == "results" and results["data"]["flows"] == 6 and results["data"]["alert_count"] == 2
    alert_id = results["data"]["alert_ids"][0]

    live.http.patch(f"/api/alerts/{alert_id}", headers=live.headers["tier1"], json={"status": "acknowledged"})
    e = r.next()
    assert (e["event"], e["data"]["id"], e["data"]["status"], e["data"]["change"]) == ("alert", alert_id, "acknowledged", "status")
    live.http.patch(f"/api/alerts/{alert_id}", headers=live.headers["tier1"], json={"status": "acknowledged"})   # no change
    live.http.post(f"/api/alerts/{alert_id}/notes", headers=live.headers["tier1"], json={"text": "seen"})
    e = r.next()
    assert (e["event"], e["data"]["change"], e["data"]["note"]["text"], e["data"]["note"]["author"]) == ("alert", "note", "seen", "tier1")
    live.http.patch(f"/api/alerts/{alert_id}", headers=live.headers["tier2"], json={"status": "closed", "assignee": "sara"})
    assert r.next()["data"]["change"] == "status+assign"

    live.http.put("/api/settings", headers=live.headers["tier3"], json={"refresh_interval_s": 60})
    e = r.next()
    assert e["event"] == "settings" and e["data"]["refresh_interval_s"] == 60

    assert live.http.delete(f"/api/captures/{body['capture']['id']}", headers=live.headers["tier3"]).status_code == 204
    e = r.next()
    assert e["event"] == "capture" and e["data"] == {**e["data"], "action": "deleted", "id": body["capture"]["id"], "alerts_deleted": 2}
    r.close()


def test_refused_or_rolled_back_changes_announce_nothing(live):
    body = upload(live)
    r = Reader(live)
    r.next()
    # refused requests
    assert live.http.put("/api/settings", headers=live.headers["tier1"], json={"refresh_interval_s": 60}).status_code == 403
    dup = live.http.post("/api/captures/upload", headers=live.headers["tier2"],
                         files={"file": ("again.pcap", make_pcap(frame_list=protocol_zoo(), start=START), "application/octet-stream")})
    assert dup.status_code == 409
    # an event recorded in a transaction that is rolled back
    with live.app.state.session_factory() as db:
        record(db, "settings", {"x": 1}, live.app.state.bus)
        db.flush()
        db.rollback()
        assert db.scalar(select(Event).where(Event.kind == "settings")) is None
    # then one real change: it must be the very next event
    live.http.post(f"/api/jobs/{body['job']['id']}/cancel", headers=live.headers["tier2"])
    e = r.next(timeout=5)
    assert (e["event"], e["data"]["state"]) == ("job", "cancelled")
    with pytest.raises(queue.Empty):
        r.next(timeout=1.5)
    r.close()


# --- reconnecting --------------------------------------------------------------------------------------
def test_resume_after_reconnect(live):
    first = Reader(live)
    ready = first.next()
    first.close()
    upload(live)                                               # 2 events while nobody listens
    upload(live, make_pcap(frame_list=protocol_zoo()[:3], start=START + 50), "b.pcap")
    again = Reader(live, last_event_id=ready["id"])
    assert again.next()["event"] == "ready"
    missed = again.take(4)
    assert [e["event"] for e in missed] == ["capture", "job", "capture", "job"]
    assert [e["id"] for e in missed] == list(range(ready["id"] + 1, ready["id"] + 5))
    again.close()
    fresh = Reader(live)                                       # no Last-Event-ID: only new events
    assert fresh.next()["id"] == missed[-1]["id"]
    with pytest.raises(queue.Empty):
        fresh.next(timeout=1.5)
    fresh.close()


def test_reset_when_missed_events_were_deleted(live):
    upload(live)
    upload(live, make_pcap(frame_list=protocol_zoo()[:3], start=START + 50), "b.pcap")
    with live.app.state.session_factory() as db:
        db.execute(Event.__table__.update().values(created_at=utcnow() - timedelta(days=2)))   # pretend: days ago
        db.commit()
    with live.app.state.session_factory() as db:
        assert prune(db) == 4
        db.commit()
    r = Reader(live, last_event_id=1)
    reset = r.next()
    assert reset["event"] == "reset" and reset["id"] == 4 == reset["data"]["last_event_id"]
    assert r.next()["event"] == "ready"
    r.close()
    r = Reader(live, last_event_id=999)                         # an id this database never gave
    assert r.next()["event"] == "reset"
    r.close()


# --- ending --------------------------------------------------------------------------------------------
def test_stream_ends_when_the_session_does(live):
    r = Reader(live, "tier1")
    r.next()
    live.http.post("/api/auth/logout", headers=live.headers["tier1"])
    e = r.next(timeout=5)
    assert e["event"] == "signed_out"
    assert r.closed.wait(5)


def test_server_stops_quickly_with_streams_open(settings, fast):
    server = LiveServer(settings, shutdown_wait=1).start()
    with server.app.state.session_factory() as db:
        accounts.create_user(db, "tier1", PASSWORD, name="T1", tier=1)
        db.commit()
    server.http = httpx.Client(base_url=server.url, timeout=10)
    server.headers = {"tier1": {"Authorization": "Bearer " + server.http.post("/api/auth/login", json={"username": "tier1", "password": PASSWORD}).json()["token"]}}
    readers = [Reader(server) for _ in range(3)]
    for r in readers:
        assert r.next()["event"] == "ready"
    assert server.stop() < 6
    for r in readers:
        assert r.closed.wait(5)
    server.http.close()
