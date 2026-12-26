"""The schema is created by the migration, matches the models, and enforces its rules."""
import pytest
from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from sqlalchemy import inspect, text
from sqlalchemy.exc import IntegrityError

from app.models import AnalysisJob, Base, Capture, PipelineRun, Flow, Alert, AlertFlow

EXPECTED_TABLES = {"captures", "analysis_jobs", "pipeline_runs", "flows", "alerts", "alert_flows",
                   "alert_events", "packet_index", "devices", "segments", "settings", "users", "auth_sessions",
                   "events", "alembic_version"}


@pytest.mark.fresh_db
def test_migration_creates_every_table(client):
    tables = set(inspect(client.app.state.engine).get_table_names())
    assert tables == EXPECTED_TABLES


@pytest.mark.fresh_db
def test_migration_matches_models(client):
    """If this fails, app/models.py changed without a new Alembic migration."""
    with client.app.state.engine.connect() as conn:
        diff = compare_metadata(MigrationContext.configure(conn), Base.metadata)
    assert diff == []


def test_sqlite_pragmas(client):
    with client.app.state.engine.connect() as conn:
        assert conn.execute(text("PRAGMA foreign_keys")).scalar() == 1
        assert conn.execute(text("PRAGMA journal_mode")).scalar() == "wal"


@pytest.mark.fresh_db
def test_startup_twice_is_safe(settings):
    """Restarting the server on an existing database must not fail or lose data."""
    from fastapi.testclient import TestClient
    from app.main import create_app

    from conftest import PASSWORD, bearer, login
    from app.services import accounts

    with TestClient(create_app(settings)) as c1:
        s = c1.app.state.session_factory()
        accounts.create_user(s, "lead", PASSWORD, tier=3)
        s.commit()
        s.close()
        token = login(c1, "lead").json()["token"]
        c1.put("/api/settings", headers=bearer(token), json={"analyst_name": "Lobna"})
    with TestClient(create_app(settings)) as c2:   # same token still valid after a restart
        assert c2.get("/api/settings", headers=bearer(token)).json()["analyst_name"] == "Lobna"


def _capture(**kw):
    base = dict(file_name="a.pcap", path="C:/x/a.pcap", sha256="0" * 64, size_bytes=24, format="pcap")
    return Capture(**{**base, **kw})


def test_duplicate_sha256_rejected(db):
    db.add(_capture())
    db.commit()
    db.add(_capture(path="C:/x/b.pcap"))
    with pytest.raises(IntegrityError):
        db.commit()


@pytest.mark.parametrize("model, bad", [
    (lambda: _capture(format="txt"), "format"),
])
def test_check_constraints(db, model, bad):
    db.add(model())
    with pytest.raises(IntegrityError):
        db.commit()


def test_bad_job_state_rejected(db):
    cap = _capture()
    db.add(cap)
    db.flush()
    db.add(AnalysisJob(capture_id=cap.id, state="sleeping"))
    with pytest.raises(IntegrityError):
        db.commit()


def test_deleting_capture_cascades_everything(db):
    """Deleting a capture removes its jobs, runs, flows and alert links: no orphan rows."""
    cap = _capture()
    db.add(cap)
    db.flush()
    job = AnalysisJob(capture_id=cap.id)
    db.add(job)
    db.flush()
    run = PipelineRun(job_id=job.id, model_name="rf", model_version="1")
    db.add(run)
    db.flush()
    flow = Flow(run_id=run.id, flow_key="f1", src_ip="10.10.1.11", dst_ip="10.10.10.10", protocol="TCP",
                label="PortScan", status="malicious", conversation_key="k")
    alert = Alert(id="ALR-000001", key="PortScan|10.10.1.11|10.10.10.10", label="PortScan",
                  src_ip="10.10.1.11", dst_ip="10.10.10.10")
    db.add_all([flow, alert])
    db.flush()
    db.add(AlertFlow(alert_id=alert.id, flow_id=flow.id))
    db.commit()

    db.delete(cap)
    db.commit()
    counts = {t: db.execute(text(f"SELECT COUNT(*) FROM {t}")).scalar()
              for t in ("captures", "analysis_jobs", "pipeline_runs", "flows", "alert_flows")}
    assert counts == {"captures": 0, "analysis_jobs": 0, "pipeline_runs": 0, "flows": 0, "alert_flows": 0}
    assert db.execute(text("SELECT COUNT(*) FROM alerts")).scalar() == 1   # alert stays; phase 6 decides
