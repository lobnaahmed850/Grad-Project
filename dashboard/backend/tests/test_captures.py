"""Data Sources: upload, list, get, delete. After every failure: no file left on disk, no row in the database."""
import hashlib
import json

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from app.main import create_app
from app.models import Alert, AlertFlow, AnalysisJob, Capture, Flow, PipelineRun
from conftest import ACCOUNTS, PASSWORD, bearer, login
from pcap_samples import make_pcap, make_pcapng
from test_api_system import assert_error


def upload(client, headers, data: bytes, name="sess_test.pcap"):
    return client.post("/api/captures/upload", headers=headers, files={"file": (name, data, "application/octet-stream")})


def stored_files(settings) -> list[str]:
    """Everything in the capture folder, including half-received uploads."""
    return sorted(p.relative_to(settings.capture_path).as_posix() for p in settings.capture_path.rglob("*") if p.is_file())


def count(db, model) -> int:
    db.expire_all()
    return db.scalar(select(func.count()).select_from(model))


def assert_nothing_stored(db, settings):
    assert stored_files(settings) == []
    assert count(db, Capture) == 0 and count(db, AnalysisJob) == 0


# --- upload: success ---------------------------------------------------------------------------
def test_upload_pcap(client, users, db, settings):
    data = make_pcap(packets=5)
    r = upload(client, users["tier2"], data, "sess_b01.pcap")
    assert r.status_code == 201, r.text
    cap, job = r.json()["capture"], r.json()["job"]
    sha = hashlib.sha256(data).hexdigest()
    assert cap["file_name"] == "sess_b01.pcap"
    assert (cap["sha256"], cap["size_bytes"], cap["format"], cap["uploaded_by"]) == (sha, len(data), "pcap", "tier2")
    assert cap["packet_count"] is None                     # filled by the indexer (phase 5)
    assert job["state"] == "queued" and job["progress"] == 0 and job["capture_id"] == cap["id"]
    assert cap["latest_job"]["id"] == job["id"]
    # the file is stored under its hash, byte for byte
    assert stored_files(settings) == [f"{sha}.pcap"]
    assert (settings.capture_path / f"{sha}.pcap").read_bytes() == data


@pytest.mark.parametrize("data, fmt", [
    (make_pcapng(packets=4), "pcapng"),
    (make_pcap(endian=">"), "pcap"),
    (make_pcap(nanos=True), "pcap"),
])
def test_upload_other_variants(client, users, data, fmt):
    r = upload(client, users["tier2"], data, "x.bin")       # the bytes decide, not the extension
    assert r.status_code == 201, r.text
    assert r.json()["capture"]["format"] == fmt


def test_upload_larger_than_sniff_window(client, users, settings):
    data = make_pcap(packets=2000)                          # ~150 KB: checked mid-stream, not at the end
    assert len(data) > 64 * 1024
    r = upload(client, users["tier3"], data)
    assert r.status_code == 201
    assert r.json()["capture"]["sha256"] == hashlib.sha256(data).hexdigest()


def test_file_name_is_sanitised(client, users, settings):
    r = upload(client, users["tier2"], make_pcap(), "..\\..\\Windows\\evil.pcap")
    assert r.json()["capture"]["file_name"] == "evil.pcap"
    assert stored_files(settings) == [f"{r.json()['capture']['sha256']}.pcap"]   # stored under its hash only


@pytest.mark.parametrize("raw, clean", [("../../etc/passwd", "passwd"), ("C:\\x\\a.pcap", "a.pcap"),
                                        ("ev\x07il\n.pcap", "evil.pcap"), ("..", "capture"), ("", "capture"),
                                        ("a" * 300 + ".pcap", "a" * 255)])
def test_safe_file_name(raw, clean):
    from app.services.captures import safe_file_name
    assert safe_file_name(raw) == clean


def test_auto_analyze_off_creates_no_job(client, users, db):
    client.put("/api/settings", headers=users["tier3"], json={"auto_analyze": False})
    r = upload(client, users["tier2"], make_pcap())
    assert r.status_code == 201
    assert r.json()["job"] is None and r.json()["capture"]["latest_job"] is None
    assert count(db, AnalysisJob) == 0


# --- upload: rejected ----------------------------------------------------------------------------
@pytest.mark.parametrize("data, status, code", [
    (b"", 400, "empty_file"),
    (b"Name,Value\n1,2\n" * 10, 415, "not_a_capture"),
    (b"\x89PNG\r\n\x1a\n" + b"\x00" * 200_000, 415, "not_a_capture"),   # big wrong file: stopped at once
    (make_pcap()[:20], 400, "corrupt_capture"),
    (make_pcap(link_type=113), 422, "unsupported_link_type"),
    (make_pcapng(with_interface=False), 400, "corrupt_capture"),
])
def test_bad_files_leave_nothing(client, users, db, settings, data, status, code):
    assert_error(upload(client, users["tier2"], data), status, code)
    assert_nothing_stored(db, settings)


def test_duplicate_upload(client, users, db, settings):
    data = make_pcap(seed=7)
    first = upload(client, users["tier2"], data, "first.pcap").json()["capture"]
    err = assert_error(upload(client, users["tier3"], data, "renamed.pcap"), 409, "duplicate_capture")
    assert err["details"] == {"capture_id": first["id"], "file_name": "first.pcap"}
    assert "first.pcap" in err["message"]
    assert count(db, Capture) == 1 and count(db, AnalysisJob) == 1
    assert len(stored_files(settings)) == 1                 # no leftover .part


@pytest.fixture
def small_limit_client(settings):
    """A server with a 1 MB upload limit, and a Tier 2 user on it."""
    settings = settings.model_copy(update={"max_upload_mb": 1})
    with TestClient(create_app(settings)) as c:
        s = c.app.state.session_factory()
        from app.services import accounts
        accounts.create_user(s, "tier2", PASSWORD, tier=2)
        s.commit()
        s.close()
        yield c, bearer(login(c, "tier2").json()["token"]), settings


@pytest.mark.parametrize("packets", [12_000, 40_000])    # ~1.5 MB (stopped while streaming), ~5 MB (stopped by length)
def test_too_large(small_limit_client, packets):
    c, headers, settings = small_limit_client
    data = make_pcap(packets=packets)
    assert len(data) > 1024 * 1024
    err = assert_error(upload(c, headers, data), 413, "too_large")
    assert "1 MB" in err["message"]
    assert stored_files(settings) == []


def test_upload_needs_multipart_with_file_field(client, users, db, settings):
    h = users["tier2"]
    assert_error(client.post("/api/captures/upload", headers=h, content=make_pcap()), 415, "unsupported_media_type")
    r = client.post("/api/captures/upload", headers=h, data={"note": "no file"}, files={"other": ("a.pcap", make_pcap())})
    assert_error(r, 400, "no_file")
    assert_nothing_stored(db, settings)


def test_upload_permissions(client, users, db, settings):
    assert_error(upload(client, {}, make_pcap()), 401, "unauthorized")
    assert_error(upload(client, users["tier1"], make_pcap()), 403, "forbidden")
    assert_error(upload(client, users["admin"], make_pcap()), 403, "forbidden")   # admin is Tier 1
    assert_nothing_stored(db, settings)


def test_stale_partial_uploads_removed_at_startup(settings):
    incoming = settings.capture_path / ".incoming"
    incoming.mkdir(parents=True)
    (incoming / "abc.part").write_bytes(b"half an upload")
    with TestClient(create_app(settings)):
        assert list(incoming.iterdir()) == []


# --- list / get --------------------------------------------------------------------------------
def _upload_many(client, headers, names):
    return [upload(client, headers, make_pcap(seed=i, packets=i + 1), name).json()["capture"]["id"]
            for i, name in enumerate(names)]


def test_list_newest_first_with_paging(client, users):
    ids = _upload_many(client, users["tier2"], ["a.pcap", "b.pcap", "c.pcap"])
    body = client.get("/api/captures?limit=2", headers=users["tier1"]).json()
    assert body["total"] == 3 and body["limit"] == 2 and body["offset"] == 0
    assert [c["id"] for c in body["items"]] == [ids[2], ids[1]]
    assert body["items"][0]["latest_job"]["state"] == "queued"
    body = client.get("/api/captures?limit=2&offset=2", headers=users["tier1"]).json()
    assert [c["id"] for c in body["items"]] == [ids[0]]


def test_list_search_and_sort(client, users):
    _upload_many(client, users["tier2"], ["sess_d01_ddos.pcap", "sess_b01.pcap", "sess_d02_ddos.pcap"])
    h = users["tier1"]
    names = [c["file_name"] for c in client.get("/api/captures?q=DDOS&sort=file_name", headers=h).json()["items"]]
    assert names == ["sess_d01_ddos.pcap", "sess_d02_ddos.pcap"]
    sizes = [c["size_bytes"] for c in client.get("/api/captures?sort=-size", headers=h).json()["items"]]
    assert sizes == sorted(sizes, reverse=True)
    assert client.get("/api/captures?q=%25", headers=h).json()["total"] == 0     # % is literal, not a wildcard


def test_list_bad_parameters(client, users):
    h = users["tier1"]
    assert_error(client.get("/api/captures?sort=password", headers=h), 422, "validation_error")
    assert_error(client.get("/api/captures?limit=0", headers=h), 422, "validation_error")
    assert_error(client.get("/api/captures?limit=5000", headers=h), 422, "validation_error")
    assert_error(client.get("/api/captures?offset=-1", headers=h), 422, "validation_error")


def test_get_capture(client, users):
    cap_id = _upload_many(client, users["tier2"], ["a.pcap"])[0]
    body = client.get(f"/api/captures/{cap_id}", headers=users["tier1"]).json()
    assert body["id"] == cap_id and len(body["jobs"]) == 1
    assert_error(client.get("/api/captures/999", headers=users["tier1"]), 404, "not_found")
    assert_error(client.get("/api/captures/abc", headers=users["tier1"]), 422, "validation_error")
    assert_error(client.get(f"/api/captures/{cap_id}"), 401, "unauthorized")



def test_capture_file_download(client, users, settings):
    data = make_pcap(packets=20)
    cap_id = upload(client, users["tier2"], data, "dl.pcap").json()["capture"]["id"]
    r = client.get(f"/api/captures/{cap_id}/file", headers=users["tier2"])
    assert r.status_code == 200 and r.content == data
    assert 'filename="dl.pcap"' in r.headers["content-disposition"]
    assert_error(client.get(f"/api/captures/{cap_id}/file", headers=users["tier1"]), 403, "forbidden")
    assert_error(client.get(f"/api/captures/{cap_id}/file"), 401, "unauthorized")
    assert_error(client.get("/api/captures/999/file", headers=users["tier2"]), 404, "not_found")

# --- delete ------------------------------------------------------------------------------------
def test_delete_removes_file_and_rows(client, users, db, settings):
    cap_id = _upload_many(client, users["tier2"], ["a.pcap"])[0]
    work = settings.work_path / f"job-{db.scalar(select(AnalysisJob.id))}"
    work.mkdir(parents=True)
    (work / "pipeline.log").write_text("x")
    assert_error(client.delete(f"/api/captures/{cap_id}", headers=users["tier2"]), 403, "forbidden")
    assert client.delete(f"/api/captures/{cap_id}", headers=users["tier3"]).status_code == 204
    assert_nothing_stored(db, settings)
    assert not work.exists()
    assert_error(client.delete(f"/api/captures/{cap_id}", headers=users["tier3"]), 404, "not_found")


@pytest.mark.parametrize("state, allowed", [("queued", True), ("indexing", False), ("extracting", False),
                                            ("classifying", False), ("storing", False), ("done", True),
                                            ("failed", True), ("cancelled", True)])
def test_delete_refused_while_job_runs(client, users, db, settings, state, allowed):
    cap_id = _upload_many(client, users["tier2"], ["a.pcap"])[0]
    job = db.scalar(select(AnalysisJob))
    job.state = state
    db.commit()
    r = client.delete(f"/api/captures/{cap_id}", headers=users["tier3"])
    if allowed:
        assert r.status_code == 204
    else:
        err = assert_error(r, 409, "capture_busy")
        assert "Cancel the job first" in err["message"]
        assert count(db, Capture) == 1 and len(stored_files(settings)) == 1


def _flows_for(db, capture_id, n, src="10.10.1.11", dst="10.10.10.10", t0=100.0, port0=80):
    job = db.scalar(select(AnalysisJob).where(AnalysisJob.capture_id == capture_id))
    run = PipelineRun(job_id=job.id, model_name="test")
    db.add(run)
    db.flush()
    rows = [Flow(run_id=run.id, flow_key=f"{capture_id}-{i}", ts=t0 + i, src_ip=src, dst_ip=dst, dst_port=port0 + i,
                 protocol="TCP", label="DoS", status="malicious", conversation_key="k") for i in range(n)]
    db.add_all(rows)
    db.flush()
    return rows


def test_delete_cleans_up_alerts(client, users, db):
    """Alert X has flows only in capture A: deleted. Alert Y has flows in A and B: kept, recounted from B."""
    a, b = _upload_many(client, users["tier2"], ["a.pcap", "b.pcap"])
    for alert_id in ("ALR-XXXXXX", "ALR-YYYYYY"):
        db.add(Alert(id=alert_id, key=alert_id, label="DoS", src_ip="10.10.1.11", dst_ip="10.10.10.10"))
    a_flows = _flows_for(db, a, 3, t0=100)
    b_flows = _flows_for(db, b, 2, t0=500, port0=443)
    db.add_all([AlertFlow(alert_id="ALR-XXXXXX", flow_id=a_flows[0].id)]
               + [AlertFlow(alert_id="ALR-YYYYYY", flow_id=f.id) for f in a_flows[1:] + b_flows])
    db.commit()

    assert client.delete(f"/api/captures/{a}", headers=users["tier3"]).status_code == 204
    db.expire_all()
    assert db.get(Alert, "ALR-XXXXXX") is None
    y = db.get(Alert, "ALR-YYYYYY")
    assert (y.flow_count, y.first_seen, y.last_seen, json.loads(y.ports)) == (2, 500.0, 501.0, [443, 444])
    assert count(db, Flow) == 2


def test_capture_endpoints_tier_table(client, users):
    """Matches the agreed table: view = Tier 1, upload = Tier 2, delete = Tier 3."""
    assert set(ACCOUNTS) == {"tier1", "tier2", "tier3", "admin"}
    assert client.get("/api/captures", headers=users["tier1"]).status_code == 200
    assert client.get("/api/captures", headers=users["admin"]).status_code == 200
