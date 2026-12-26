"""Phase 7: the topology copy, the stats endpoints' access rules and edge cases, and numbers vs direct SQL."""
import json
import shutil
import subprocess

import pytest
from sqlalchemy import func, select, text

from app.config import Settings
from app.main import create_app
from app.models import Device, Flow, Segment
from app.services.topology import TopologyError, load_topology
from test_api_system import assert_error
from test_stats_parity import dataset  # noqa: F401  (fixture)

NODE = shutil.which("node")


# --- topology ------------------------------------------------------------------------------------------
@pytest.mark.skipif(NODE is None, reason="Node.js is not installed")
def test_topology_copy_equals_the_dashboard(settings):
    script = ("import { pathToFileURL } from 'node:url';"
              "const t = await import(pathToFileURL(process.argv[1]).href);"
              "console.log(JSON.stringify({segments: t.SEGMENTS, capture: t.CAPTURE, devices: t.DEVICES, device_type_text: t.DEVICE_TYPE_TEXT}))")
    lab_js = settings.topology_path.parents[2].parent / "Frontend" / "src" / "config" / "labTopology.js"
    out = subprocess.run([NODE, "--input-type=module", "-e", script, str(lab_js)], capture_output=True, text=True,
                         encoding="utf-8", check=True, timeout=60).stdout
    assert load_topology(settings.topology_path).as_json() == json.loads(out)


def test_topology_lookups(settings):
    topo = load_topology(settings.topology_path)
    assert topo.device_info("10.10.10.2")["id"] == "r1"                 # a router by any interface
    assert topo.device_ips(topo.by_ip["10.10.1.2"]) == ["10.10.1.2", "10.10.2.2", "10.10.10.2"]
    unknown = topo.device_info("10.10.10.99")
    assert (unknown["known"], unknown["type"], unknown["segment"]) == (False, "unknown", "servers")
    assert topo.device_info("8.8.8.8")["segment"] is None and topo.device_info("fd00::1")["segment"] is None
    assert topo.segment_name(None) == "Outside the lab" and topo.device_name("10.10.10.53") == "dns"


def test_bad_topology_file_stops_startup(tmp_path, settings):
    bad = tmp_path / "topo.json"
    bad.write_text(json.dumps({"segments": [{"id": "a", "name": "A", "subnet": "10.0.0.0/24"}],
                               "devices": [{"id": "x", "name": "x", "type": "toaster", "segment": "b", "ip": "1.1.1.999"}]}))
    with pytest.raises(TopologyError) as exc:
        load_topology(bad)
    assert "unknown type 'toaster'" in str(exc.value) or "1.1.1.999" in str(exc.value)
    with pytest.raises(TopologyError, match="not found"):
        load_topology(tmp_path / "missing.json")
    s = Settings(_env_file=None, data_dir=tmp_path / "d", log_dir=tmp_path / "l", job_worker=False, topology_file=bad)
    from fastapi.testclient import TestClient
    with pytest.raises(TopologyError):
        with TestClient(create_app(s)):
            pass


def test_topology_endpoint_and_tables(client, db, users):
    body = client.get("/api/topology", headers=users["tier1"]).json()
    assert len(body["devices"]) == 19 and body["capture"]["subnet"] == "10.10.10.0/24"
    assert db.scalar(select(func.count()).select_from(Device)) == 19
    assert db.scalar(select(func.count()).select_from(Segment)) == 5
    r1 = db.get(Device, "r1")
    assert json.loads(r1.interfaces) == {"lan_a": "10.10.1.2", "core": "10.10.2.2", "servers": "10.10.10.2"}


# --- access and edge cases -----------------------------------------------------------------------------
PAGES = ["/api/overview", "/api/devices", "/api/map", "/api/topology", "/api/filters/options", "/api/devices/10.10.10.10"]


def test_access(client, users):
    for url in PAGES:
        assert client.get(url, headers=users["tier1"]).status_code == 200, url
        assert_error(client.get(url), 401, "unauthorized")
    for url in ("/api/analytics", "/api/analytics/compare"):
        assert_error(client.get(url, headers=users["tier1"]), 403, "forbidden")
        assert client.get(url, headers=users["tier2"]).status_code == 200


def test_empty_database(client, users):
    h = users["tier2"]
    o = client.get("/api/overview", headers=h).json()
    assert (o["flows"], o["packets"], o["bytes"], o["malicious_share"], o["newest_ms"]) == (0, None, None, None, None)
    assert o["buckets"] == {"bucket_ms": None, "rows": []} and o["top_sources"] == []
    a = client.get("/api/analytics", headers=h).json()
    assert a["label_count"] == 0 and a["has_durations"] is False and all(d["value"] == 0 for d in a["durations"])
    assert client.get("/api/analytics/compare", headers=h).json() == {"mode": "window", "a": None, "b": None}
    devices = client.get("/api/devices", headers=h).json()["items"]
    assert len(devices) == 19 and all(d["flows"] == 0 and d["last_seen_ms"] is None for d in devices)
    m = client.get("/api/map", headers=h).json()
    assert {d["status"] for d in m["devices"]} == {"Router", "No traffic in the data"} and m["links"] == []
    assert client.get("/api/filters/options", headers=h).json()["runs"] == []


def test_validation(client, users):
    h = users["tier2"]
    assert_error(client.get("/api/overview", headers=h, params={"range": "2h"}), 422, "validation_error")
    assert_error(client.get("/api/devices/not-an-ip", headers=h), 422, "validation_error")
    assert_error(client.get("/api/analytics/compare", headers=h, params={"mode": "weeks"}), 422, "validation_error")


# --- every number equals a direct SQL count ------------------------------------------------------------
def sql(db, query, **params):
    return db.execute(text(query), params).scalar()


def test_numbers_equal_direct_sql(client, db, dataset):  # noqa: F811
    h = dataset["h"]
    o = client.get("/api/overview", headers=h).json()
    assert o["flows"] == sql(db, "SELECT COUNT(*) FROM flows")
    assert o["malicious"] == sql(db, "SELECT COUNT(*) FROM flows WHERE status = 'malicious'")
    assert o["packets"] == sql(db, "SELECT SUM(packets) FROM flows")
    assert o["bytes"] == sql(db, "SELECT SUM(bytes) FROM flows")
    assert o["sources"] == sql(db, "SELECT COUNT(DISTINCT src_ip) FROM flows")
    assert o["alerts"] == sql(db, "SELECT COUNT(*) FROM alerts")
    assert o["open_alerts"] == sql(db, "SELECT COUNT(*) FROM alerts WHERE status <> 'closed'")
    assert sum(r["total"] for r in o["buckets"]["rows"]) == o["flows"]
    top = o["top_sources"][0]
    assert top["value"] == sql(db, "SELECT COUNT(*) FROM flows WHERE src_ip = :ip", ip=top["key"])
    run = dataset["runs"][1]
    o1 = client.get("/api/overview", headers=h, params={"run_id": run, "label": "DDoS"}).json()
    assert o1["flows"] == sql(db, "SELECT COUNT(*) FROM flows WHERE run_id = :r AND label = 'DDoS'", r=run)
    assert o1["alerts"] == sql(db, "SELECT COUNT(DISTINCT af.alert_id) FROM alert_flows af JOIN flows f ON f.id = af.flow_id "
                                   "WHERE f.run_id = :r AND f.label = 'DDoS'", r=run)
    a = client.get("/api/analytics", headers=h).json()
    assert {r["label"]: r["flows"] for r in a["labels"]} == dict(db.execute(text("SELECT label, COUNT(*) FROM flows GROUP BY label")).all())
    server = next(d for d in client.get("/api/devices", headers=h).json()["items"] if d["id"] == "server-a")
    assert server["flows"] == sql(db, "SELECT SUM((src_ip = '10.10.10.10') + (dst_ip = '10.10.10.10')) FROM flows")
    r1 = next(d for d in client.get("/api/devices", headers=h).json()["items"] if d["id"] == "r1")
    ips = "('10.10.1.2','10.10.2.2','10.10.10.2')"
    assert r1["flows"] == sql(db, f"SELECT SUM((src_ip IN {ips}) + (dst_ip IN {ips})) FROM flows")
    opts = client.get("/api/filters/options", headers=h).json()
    assert [r["flows"] for r in opts["runs"]] == [sql(db, "SELECT COUNT(*) FROM flows WHERE run_id = :r", r=r) for r in dataset["runs"]]
    assert opts["labels"][0] == "BENIGN" and set(opts["labels"]) == set(db.scalars(select(Flow.label).distinct()))
    assert opts["protocols"] == ["ICMP", "TCP", "UDP"]
