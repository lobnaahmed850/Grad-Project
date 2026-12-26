"""The job runner and /api/jobs: states in order, failure, retry, cancel, restart, shutdown, no partial data."""
import threading
import time

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from app.jobs.stages import JobError, Stage
from app.main import create_app
from app.models import AnalysisJob, Capture, PacketIndex
from pcap_samples import make_pcap
from test_api_system import assert_error
from test_captures import upload


@pytest.fixture
def runner(client):
    return client.app.state.runner


def _upload(client, users, seed=0, name="sess.pcap"):
    body = upload(client, users["tier2"], make_pcap(seed=seed, packets=5 + seed), name).json()
    return body["capture"]["id"], body["job"]["id"]


def job(client, users, job_id):
    return client.get(f"/api/jobs/{job_id}", headers=users["tier1"]).json()


def fake_index_rows(ctx, n=3):
    """Pretend to index: write packet_index rows, as the real indexer will (to prove they get cleaned up)."""
    with ctx.session_factory() as db:
        db.add_all(PacketIndex(capture_id=ctx.capture.id, packet_no=i + 1, byte_offset=24, ts=1.0, captured_len=60,
                               original_len=60) for i in range(n))
        db.commit()


def packet_rows(db) -> int:
    db.expire_all()
    return db.scalar(select(func.count()).select_from(PacketIndex))


def run_in_thread(runner):
    thread = threading.Thread(target=runner.run_once)
    thread.start()
    return thread


def wait_for(predicate, timeout=10.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if predicate():
            return True
        time.sleep(0.02)
    raise AssertionError("condition not reached in time")


# --- the normal path -----------------------------------------------------------------------------
def test_job_runs_queued_indexing_done(client, users, runner):
    events = client.app.state.bus.subscribe()
    _cap, job_id = _upload(client, users)
    assert job(client, users, job_id)["state"] == "queued"
    assert runner.run_once() is True
    j = job(client, users, job_id)
    assert (j["state"], j["progress"], j["error"], j["attempt"]) == ("done", 100, None, 1)
    assert j["started_at"] and j["finished_at"] and j["finished_at"] >= j["started_at"]
    assert any("File verified" in line for line in j["log_tail"])
    # every change was announced, in order, with progress never going back
    seen = []
    first_kind, added = events.get_nowait()                  # the upload announces the capture first
    assert first_kind == "capture" and added["action"] == "added"
    while not events.empty():
        kind, data = events.get_nowait()
        assert kind == "job" and data["id"] == job_id and data["capture_file_name"]
        seen.append((data["state"], data["progress"]))
    states = [s for i, (s, _) in enumerate(seen) if i == 0 or s != seen[i - 1][0]]
    assert states == ["queued", "indexing", "done"]
    progress = [p for _, p in seen]
    assert progress == sorted(progress) and progress[-1] == 100


def test_nothing_to_do(runner):
    assert runner.run_once() is False


def test_jobs_run_oldest_first(client, users, runner):
    ids = [_upload(client, users, seed=i)[1] for i in range(3)]
    order = []
    runner.stages = [Stage("indexing", 0, 100, lambda ctx: order.append(ctx.job_id))]
    while runner.run_once():
        pass
    assert order == ids


def test_stages_run_in_order_with_their_progress_ranges(client, users, runner):
    _cap, job_id = _upload(client, users)
    seen = []

    def stage(name):
        def run(ctx):
            seen.append((name, job(client, users, job_id)["state"]))
            ctx.progress(1.0)
        return run

    runner.stages = [Stage("indexing", 0, 20, stage("a")), Stage("extracting", 20, 60, stage("b")),
                     Stage("classifying", 60, 90, stage("c")), Stage("storing", 90, 100, stage("d"))]
    runner.run_once()
    assert seen == [("a", "indexing"), ("b", "extracting"), ("c", "classifying"), ("d", "storing")]
    assert job(client, users, job_id)["state"] == "done"


# --- failures --------------------------------------------------------------------------------------
def test_job_error_message_is_saved_and_partial_data_removed(client, users, runner, db):
    _cap, job_id = _upload(client, users)

    def fails(ctx):
        fake_index_rows(ctx)
        raise JobError("The capture ends in the middle of packet 812.")

    runner.stages = [Stage("indexing", 0, 100, fails)]
    runner.run_once()
    j = job(client, users, job_id)
    assert (j["state"], j["error"]) == ("failed", "The capture ends in the middle of packet 812.")
    assert j["finished_at"] is not None
    assert packet_rows(db) == 0                                  # nothing partial is left


def test_crash_is_reported_with_traceback_in_log(client, users, runner, db):
    _cap, job_id = _upload(client, users)

    def crashes(ctx):
        fake_index_rows(ctx)
        {}["missing-key"]

    runner.stages = [Stage("indexing", 0, 100, crashes)]
    runner.run_once()
    j = job(client, users, job_id)
    assert j["state"] == "failed"
    assert j["error"].startswith("Unexpected error during indexing: KeyError")
    assert any("Traceback" in line for line in j["log_tail"])
    assert packet_rows(db) == 0


def test_one_failed_job_does_not_stop_the_next(client, users, runner):
    first = _upload(client, users, seed=1)[1]
    second = _upload(client, users, seed=2)[1]

    def fail_first(ctx):
        if ctx.job_id == first:
            raise JobError("bad")

    runner.stages = [Stage("indexing", 0, 100, fail_first)]
    runner.run_once()
    runner.run_once()
    assert job(client, users, first)["state"] == "failed"
    assert job(client, users, second)["state"] == "done"


def test_missing_capture_file_fails_clearly(client, users, runner, db, settings):
    cap_id, job_id = _upload(client, users)
    (settings.capture_path / db.get(Capture, cap_id).path).unlink()
    runner.run_once()
    j = job(client, users, job_id)
    assert j["state"] == "failed" and "missing" in j["error"]


@pytest.mark.parametrize("change, words", [("append", "size"), ("flip", "SHA-256 differs")])
def test_changed_capture_file_fails_clearly(client, users, runner, db, settings, change, words):
    cap_id, job_id = _upload(client, users)
    path = settings.capture_path / db.get(Capture, cap_id).path
    data = bytearray(path.read_bytes())
    if change == "append":
        data += b"extra"
    else:
        data[-1] ^= 0xFF
    path.write_bytes(bytes(data))
    runner.run_once()
    j = job(client, users, job_id)
    assert j["state"] == "failed" and words in j["error"]


# --- retry -------------------------------------------------------------------------------------
def test_retry_failed_job(client, users, runner):
    _cap, job_id = _upload(client, users)
    runner.stages = [Stage("indexing", 0, 100, lambda ctx: (_ for _ in ()).throw(JobError("first try fails")))]
    runner.run_once()
    r = client.post(f"/api/jobs/{job_id}/retry", headers=users["tier2"])
    assert r.status_code == 202
    assert (r.json()["state"], r.json()["attempt"], r.json()["error"], r.json()["progress"]) == ("queued", 2, None, 0)
    runner.stages = [Stage("indexing", 0, 100, lambda ctx: None)]
    runner.run_once()
    j = job(client, users, job_id)
    assert (j["state"], j["attempt"]) == ("done", 2)
    assert any("Attempt 1" in line for line in j["log_tail"]) and any("Attempt 2" in line for line in j["log_tail"])


def test_retry_done_job_replaces_results(client, users, runner, db):
    """Re-analysis: the old results are removed before the job runs again."""
    _cap, job_id = _upload(client, users)
    runner.stages = [Stage("indexing", 0, 100, lambda ctx: fake_index_rows(ctx, 5))]
    runner.run_once()
    assert packet_rows(db) == 5
    assert client.post(f"/api/jobs/{job_id}/retry", headers=users["tier2"]).status_code == 202
    runner.stages = [Stage("indexing", 0, 100, lambda ctx: fake_index_rows(ctx, 2))]
    runner.run_once()
    assert packet_rows(db) == 2                                  # replaced, not added to


def test_retry_refused_while_queued(client, users):
    _cap, job_id = _upload(client, users)
    err = assert_error(client.post(f"/api/jobs/{job_id}/retry", headers=users["tier2"]), 409, "job_busy")
    assert err["details"] == {"state": "queued"}


# --- cancel ------------------------------------------------------------------------------------
def test_cancel_queued_job(client, users, runner):
    _cap, job_id = _upload(client, users)
    r = client.post(f"/api/jobs/{job_id}/cancel", headers=users["tier2"])
    assert r.status_code == 202 and r.json()["state"] == "cancelled"
    assert runner.run_once() is False                            # never starts
    assert_error(client.post(f"/api/jobs/{job_id}/cancel", headers=users["tier2"]), 409, "job_finished")
    assert client.post(f"/api/jobs/{job_id}/retry", headers=users["tier2"]).json()["state"] == "queued"


def slow_stage(ctx):
    fake_index_rows(ctx)
    for i in range(1000):
        ctx.progress(i / 1000)
        ctx.check_cancel()
        time.sleep(0.01)


def test_cancel_running_job(client, users, runner, db):
    _cap, job_id = _upload(client, users)
    runner.stages = [Stage("indexing", 0, 100, slow_stage)]
    thread = run_in_thread(runner)
    wait_for(lambda: packet_rows(db) == 3)                       # the job is running and has written rows
    r = client.post(f"/api/jobs/{job_id}/cancel", headers=users["tier2"])
    assert r.status_code == 202 and r.json()["state"] == "indexing" and r.json()["cancel_requested"] is True
    thread.join(10)
    assert not thread.is_alive()
    j = job(client, users, job_id)
    assert (j["state"], j["cancel_requested"]) == ("cancelled", False)
    assert packet_rows(db) == 0


def test_delete_refused_while_running_allowed_after_cancel(client, users, runner, db):
    cap_id, job_id = _upload(client, users)
    runner.stages = [Stage("indexing", 0, 100, slow_stage)]
    thread = run_in_thread(runner)
    wait_for(lambda: job(client, users, job_id)["state"] == "indexing")
    assert_error(client.delete(f"/api/captures/{cap_id}", headers=users["tier3"]), 409, "capture_busy")
    client.post(f"/api/jobs/{job_id}/cancel", headers=users["tier2"])
    thread.join(10)
    assert client.delete(f"/api/captures/{cap_id}", headers=users["tier3"]).status_code == 204


def test_deleting_capture_with_queued_job(client, users, runner):
    cap_id, _job = _upload(client, users)
    assert client.delete(f"/api/captures/{cap_id}", headers=users["tier3"]).status_code == 204
    assert runner.run_once() is False


# --- shutdown and restart --------------------------------------------------------------------------
def test_shutdown_mid_job_requeues_it(client, users, runner, db):
    _cap, job_id = _upload(client, users)
    runner.stages = [Stage("indexing", 0, 100, slow_stage)]
    thread = run_in_thread(runner)
    wait_for(lambda: packet_rows(db) == 3)
    runner._stop.set()                                           # what stop() does when the server shuts down
    thread.join(10)
    j = job(client, users, job_id)
    assert (j["state"], j["progress"], j["attempt"]) == ("queued", 0, 1)
    assert packet_rows(db) == 0


@pytest.mark.parametrize("cancel_requested, expected", [(False, "queued"), (True, "cancelled")])
def test_restart_recovers_interrupted_jobs(settings, users, client, db, cancel_requested, expected):
    """The server died mid-job (power cut): on the next start the job is queued again, partial rows removed."""
    cap_id, job_id = _upload(client, users)
    row = db.get(AnalysisJob, job_id)
    row.state, row.progress, row.cancel_requested = "indexing", 40, cancel_requested
    db.add(PacketIndex(capture_id=cap_id, packet_no=1, byte_offset=24, ts=1.0, captured_len=60, original_len=60))
    db.commit()
    with TestClient(create_app(settings)) as again:
        s = again.app.state.session_factory()
        assert s.get(AnalysisJob, job_id).state == expected
        assert s.scalar(select(func.count()).select_from(PacketIndex)) == 0
        s.close()


@pytest.mark.worker
def test_background_worker_runs_uploads(client, users):
    """The real thread: upload, then the job finishes by itself."""
    _cap, job_id = _upload(client, users)
    wait_for(lambda: job(client, users, job_id)["state"] == "done")
    assert job(client, users, job_id)["progress"] == 100


# --- analyze / list / get / permissions ------------------------------------------------------
def test_analyze_when_auto_analyze_is_off(client, users, runner):
    client.put("/api/settings", headers=users["tier3"], json={"auto_analyze": False})
    cap_id = upload(client, users["tier2"], make_pcap()).json()["capture"]["id"]
    assert runner.run_once() is False
    r = client.post(f"/api/captures/{cap_id}/analyze", headers=users["tier2"])
    assert r.status_code == 201 and r.json()["state"] == "queued"
    err = assert_error(client.post(f"/api/captures/{cap_id}/analyze", headers=users["tier2"]), 409, "job_exists")
    assert err["details"]["job_id"] == r.json()["id"]
    assert runner.run_once() is True
    assert_error(client.post("/api/captures/999/analyze", headers=users["tier2"]), 404, "not_found")


def test_list_and_filter_jobs(client, users, runner):
    ids = [_upload(client, users, seed=i, name=f"s{i}.pcap")[1] for i in range(3)]
    runner.run_once()                                            # first one done
    h = users["tier1"]
    body = client.get("/api/jobs", headers=h).json()
    assert body["total"] == 3 and [j["id"] for j in body["items"]] == ids[::-1]
    assert body["items"][-1]["capture_file_name"] == "s0.pcap"
    assert [j["id"] for j in client.get("/api/jobs?state=done", headers=h).json()["items"]] == [ids[0]]
    assert client.get("/api/jobs?state=queued,done", headers=h).json()["total"] == 3
    cap0 = job(client, users, ids[0])["capture_id"]
    assert [j["id"] for j in client.get(f"/api/jobs?capture_id={cap0}", headers=h).json()["items"]] == [ids[0]]
    assert [j["id"] for j in client.get("/api/jobs?sort=id&limit=1&offset=1", headers=h).json()["items"]] == [ids[1]]
    assert_error(client.get("/api/jobs?state=sleeping", headers=h), 422, "validation_error")


def test_get_job_detail(client, users, runner):
    cap_id, job_id = _upload(client, users, name="sess_b01.pcap")
    j = job(client, users, job_id)
    assert j["capture"]["id"] == cap_id and j["capture_file_name"] == "sess_b01.pcap" and j["log_tail"] == []
    assert_error(client.get("/api/jobs/999", headers=users["tier1"]), 404, "not_found")


def test_job_permissions(client, users):
    _cap, job_id = _upload(client, users)
    assert client.get("/api/jobs", headers=users["tier1"]).status_code == 200
    assert_error(client.get("/api/jobs"), 401, "unauthorized")
    for path in (f"/api/jobs/{job_id}/cancel", f"/api/jobs/{job_id}/retry"):
        assert_error(client.post(path, headers=users["tier1"]), 403, "forbidden")
    assert_error(client.post("/api/jobs/999/cancel", headers=users["tier2"]), 404, "not_found")
