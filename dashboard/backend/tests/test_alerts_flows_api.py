"""Phase 6 endpoints: /api/alerts, /api/flows, /api/runs, with the tier rules."""
import pytest
from sqlalchemy import select

from app.models import AnalysisJob
from app.results.reader import read_results
from app.results.store import store_results
from app.services.alerts import alert_id_from_key
from pcap_samples import make_pcap, protocol_zoo
from results_samples import START, flow, lab_flows, write_results
from test_api_system import assert_error
from test_captures import upload

DDOS = alert_id_from_key("DDoS|10.10.1.11|10.10.10.10")
SCAN = alert_id_from_key("PortScan|10.10.1.11|10.10.10.10")


@pytest.fixture
def lab(client, users, db, tmp_path):
    """The protocol zoo, indexed, with lab_flows() stored as its results. Returns {capture, run, users}."""
    cap = upload(client, users["tier2"], make_pcap(frame_list=protocol_zoo(), start=START), "zoo.pcap").json()["capture"]["id"]
    client.app.state.runner.run_once()
    job = db.scalar(select(AnalysisJob).where(AnalysisJob.capture_id == cap))
    paths = write_results(tmp_path / "r", lab_flows(), meta={"model_name": "rf", "model_version": "1"})
    summary = store_results(db, job, read_results(paths["flows"], paths["predictions"], paths["meta"]))
    db.commit()
    return {"capture": cap, "run": summary.run_id, "job": job.id}


def get(client, h, url, **params):
    r = client.get(url, headers=h, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def ids(body):
    return [item["id"] for item in body["items"]]


# --- alerts ------------------------------------------------------------------------------------------------
def test_list_alerts(client, users, lab):
    body = get(client, users["tier1"], "/api/alerts")
    assert body["total"] == 2 and ids(body) == [SCAN, DDOS]          # newest last_seen first
    ddos = body["items"][1]
    assert ddos == {**ddos, "label": "DDoS", "severity": None, "src_ip": "10.10.1.11", "dst_ip": "10.10.10.10",
                    "ports": [80, 443], "first_seen_ms": START * 1000, "last_seen_ms": (START + 1.0) * 1000,
                    "flow_count": 3, "packets": 15, "bytes": 1500, "run_ids": [lab["run"]], "status": "open",
                    "assignee": None, "key": "DDoS|10.10.1.11|10.10.10.10"}


@pytest.mark.parametrize("params, expected", [
    ({"status": "open"}, [SCAN, DDOS]),
    ({"status": "closed,acknowledged"}, []),
    ({"label": "DDoS"}, [DDOS]),
    ({"src_ip": "10.10.1."}, [SCAN, DDOS]),
    ({"dst_ip": "10.10.10.53"}, []),
    ({"ip": "10.10.10.10"}, [SCAN, DDOS]),
    ({"q": "scan"}, [SCAN]),
    ({"q": DDOS[4:].lower()}, [DDOS]),
    ({"from_ms": (START + 2) * 1000}, [SCAN]),                    # DDoS last seen at START+1
    ({"to_ms": (START + 2) * 1000}, [DDOS]),                      # PortScan first seen at START+3.75
    ({"assignee": ""}, [SCAN, DDOS]),
    ({"sort": "flow_count"}, [SCAN, DDOS]),
    ({"sort": "-packets"}, [DDOS, SCAN]),
    ({"capture_id": 999}, []),
])
def test_alert_filters(client, users, lab, params, expected):
    assert ids(get(client, users["tier1"], "/api/alerts", **params)) == expected


def test_alert_filter_by_capture_and_run(client, users, lab):
    assert ids(get(client, users["tier1"], "/api/alerts", capture_id=lab["capture"])) == [SCAN, DDOS]
    assert ids(get(client, users["tier1"], "/api/alerts", run_id=lab["run"])) == [SCAN, DDOS]
    assert_error(client.get("/api/alerts", headers=users["tier1"], params={"status": "new"}), 422, "validation_error")
    assert_error(client.get("/api/alerts", headers=users["tier1"], params={"sort": "severity_rank"}), 422, "validation_error")


def test_alert_detail(client, users, lab):
    body = get(client, users["tier1"], f"/api/alerts/{DDOS}")
    assert body["flow_count"] == 3 and body["events"] == []
    assert body["captures"] == [{"capture_id": lab["capture"], "file_name": "zoo.pcap", "run_id": lab["run"], "flows": 3}]
    assert_error(client.get("/api/alerts/ALR-NOPE00", headers=users["tier1"]), 404, "not_found")
    assert_error(client.get(f"/api/alerts/{DDOS}"), 401, "unauthorized")


def test_tier1_acknowledges_and_adds_notes(client, users, lab):
    r = client.patch(f"/api/alerts/{DDOS}", headers=users["tier1"], json={"status": "acknowledged"})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["status"] == "acknowledged"
    event = body["events"][0]
    assert (event["kind"], event["old_value"], event["new_value"], event["author"]) == ("status", "open", "acknowledged", "tier1")
    note = client.post(f"/api/alerts/{DDOS}/notes", headers=users["tier1"], json={"text": "  Looks like the lab attacker.  "})
    assert note.status_code == 201 and note.json()["text"] == "Looks like the lab attacker." and note.json()["kind"] == "note"
    events = get(client, users["tier1"], f"/api/alerts/{DDOS}")["events"]
    assert [e["kind"] for e in events] == ["status", "note"]
    # Same status again: nothing recorded.
    client.patch(f"/api/alerts/{DDOS}", headers=users["tier1"], json={"status": "acknowledged"})
    assert len(get(client, users["tier1"], f"/api/alerts/{DDOS}")["events"]) == 2


@pytest.mark.parametrize("change", [{"status": "closed"}, {"assignee": "tier1"}, {"status": "acknowledged", "assignee": "x"}])
def test_tier1_cannot_close_or_assign(client, users, lab, change):
    err = assert_error(client.patch(f"/api/alerts/{DDOS}", headers=users["tier1"], json=change), 403, "forbidden")
    assert "Tier 2" in err["message"]
    body = get(client, users["tier1"], f"/api/alerts/{DDOS}")
    assert (body["status"], body["assignee"], body["events"]) == ("open", None, [])    # nothing changed


def test_tier1_cannot_undo_acknowledge(client, users, lab):
    client.patch(f"/api/alerts/{DDOS}", headers=users["tier1"], json={"status": "acknowledged"})
    assert_error(client.patch(f"/api/alerts/{DDOS}", headers=users["tier1"], json={"status": "open"}), 403, "forbidden")


def test_tier2_closes_reopens_and_assigns(client, users, lab):
    h = users["tier2"]
    body = client.patch(f"/api/alerts/{DDOS}", headers=h, json={"status": "closed", "assignee": " Sara K "}).json()
    assert (body["status"], body["assignee"]) == ("closed", "Sara K")
    assert [(e["kind"], e["old_value"], e["new_value"]) for e in body["events"]] == \
           [("status", "open", "closed"), ("assign", None, "Sara K")]
    assert ids(get(client, h, "/api/alerts", status="closed")) == [DDOS]
    assert ids(get(client, h, "/api/alerts", assignee="Sara K")) == [DDOS]
    body = client.patch(f"/api/alerts/{DDOS}", headers=h, json={"status": "open", "assignee": None}).json()
    assert (body["status"], body["assignee"]) == ("open", None)
    assert body["events"][-1]["kind"] == "assign" and body["events"][-1]["new_value"] is None


def test_patch_validation(client, users, lab):
    h = users["tier2"]
    assert_error(client.patch(f"/api/alerts/{DDOS}", headers=h, json={}), 422, "validation_error")
    assert_error(client.patch(f"/api/alerts/{DDOS}", headers=h, json={"status": "resolved"}), 422, "validation_error")
    assert_error(client.patch(f"/api/alerts/{DDOS}", headers=h, json={"status": None}), 422, "validation_error")
    assert_error(client.patch(f"/api/alerts/{DDOS}", headers=h, json={"severity": "high"}), 422, "validation_error")
    assert_error(client.patch("/api/alerts/ALR-NOPE00", headers=h, json={"status": "closed"}), 404, "not_found")
    assert_error(client.post(f"/api/alerts/{DDOS}/notes", headers=h, json={"text": "   "}), 422, "validation_error")
    assert_error(client.post(f"/api/alerts/{DDOS}/notes", headers=h, json={"text": ""}), 422, "validation_error")


def test_changes_are_published(client, users, lab):
    q = client.app.state.bus.subscribe()
    client.patch(f"/api/alerts/{DDOS}", headers=users["tier1"], json={"status": "acknowledged"})
    kind, data = q.get(timeout=1)
    assert kind == "alert" and data["id"] == DDOS and data["status"] == "acknowledged" and "events" not in data


# --- flows -------------------------------------------------------------------------------------------------
def test_list_flows(client, users, lab):
    body = get(client, users["tier1"], "/api/flows")
    assert body["total"] == 6
    assert [f["flow_key"] for f in body["items"]] == ["F2", "F3", "F1", "F5", "F4", "F6"]     # oldest first
    f1 = body["items"][2]
    assert f1 == {**f1, "run_id": lab["run"], "capture_id": lab["capture"], "ts_ms": (START + 1) * 1000,
                  "src_ip": "10.10.1.11", "src_port": 40003, "dst_ip": "10.10.10.10", "dst_port": 443,
                  "protocol": "TCP", "duration_ms": 500.0, "packets": 5, "bytes": 500, "label": "DDoS",
                  "status": "malicious", "confidence": 0.97, "conversation_key": "TCP|10.10.1.11:40003|10.10.10.10:443"}


@pytest.mark.parametrize("params, expected", [
    ({"status": "benign"}, ["F5", "F6"]),
    ({"status": "malicious"}, ["F2", "F3", "F1", "F4"]),
    ({"label": "PortScan"}, ["F4"]),
    ({"proto": "udp"}, ["F5"]),
    ({"src_ip": "10.10.1.20"}, ["F6"]),
    ({"dst_ip": ".53"}, ["F5"]),
    ({"ip": "10.10.1.20"}, ["F6"]),
    ({"port": 443}, ["F2", "F1", "F6"]),
    ({"from_ms": (START + 2) * 1000, "to_ms": (START + 4) * 1000}, ["F5", "F4"]),
    ({"q": "F6"}, ["F6"]),
    ({"alert_id": DDOS}, ["F2", "F3", "F1"]),
    ({"sort": "-bytes", "status": "benign"}, ["F6", "F5"]),
])
def test_flow_filters(client, users, lab, params, expected):
    assert [f["flow_key"] for f in get(client, users["tier1"], "/api/flows", **params)["items"]] == expected


def test_flow_detail_and_runs(client, users, lab):
    first = get(client, users["tier1"], "/api/flows", q="F1")["items"][0]
    body = get(client, users["tier1"], f"/api/flows/{first['id']}")
    assert body["alert_ids"] == [DDOS] and body["packets_available"] is True
    assert body["capture"] == {"id": lab["capture"], "file_name": "zoo.pcap", "packet_count": 32}
    assert (body["run"]["model_name"], body["run"]["job_id"]) == ("rf", lab["job"])
    assert_error(client.get("/api/flows/99999", headers=users["tier1"]), 404, "not_found")
    runs = get(client, users["tier1"], "/api/runs")
    assert runs["total"] == 1
    assert runs["items"][0] == {**runs["items"][0], "id": lab["run"], "capture_id": lab["capture"],
                                "capture_file_name": "zoo.pcap", "flows": 6, "malicious": 4, "model_name": "rf"}
    assert get(client, users["tier1"], "/api/runs", capture_id=999)["total"] == 0


def _flow_id(client, h, key):
    return get(client, h, "/api/flows", q=key)["items"][0]["id"]


def test_flow_packets(client, users, lab, db, tmp_path):
    h = users["tier2"]
    tcp = get(client, h, f"/api/flows/{_flow_id(client, h, 'F1')}/packets")
    assert [p["no"] for p in tcp["items"]] == [5, 6, 7] and tcp["flow"]["flow_key"] == "F1"
    icmp = get(client, h, f"/api/flows/{_flow_id(client, h, 'F4')}/packets")
    assert [p["no"] for p in icmp["items"]] == [16, 17, 18, 19]
    udp = get(client, h, f"/api/flows/{_flow_id(client, h, 'F5')}/packets")
    assert [p["no"] for p in udp["items"]] == [12, 13]
    assert get(client, h, f"/api/flows/{_flow_id(client, h, 'F6')}/packets")["total"] == 0    # not in this capture
    assert_error(client.get(f"/api/flows/{_flow_id(client, h, 'F1')}/packets", headers=users["tier1"]), 403, "forbidden")


def test_time_window_separates_flows_on_one_conversation(client, users, db, lab, tmp_path):
    """Two flows on the same addresses and ports get only their own packets."""
    job = db.get(AnalysisJob, lab["job"])
    two = [flow("A", "10.10.1.11", 40003, "10.10.10.10", 443, start=START + 1.0, duration=0.25, label="DDoS"),
           flow("B", "10.10.1.11", 40003, "10.10.10.10", 443, start=START + 1.5, duration=0.0, label="DDoS")]
    paths = write_results(tmp_path / "two", two)
    store_results(db, job, read_results(paths["flows"], paths["predictions"]))
    db.commit()
    h = users["tier2"]
    assert [p["no"] for p in get(client, h, f"/api/flows/{_flow_id(client, h, 'A')}/packets")["items"]] == [5, 6]
    assert [p["no"] for p in get(client, h, f"/api/flows/{_flow_id(client, h, 'B')}/packets")["items"]] == [7]
