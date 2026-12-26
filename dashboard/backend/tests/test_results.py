"""Phase 6: reading the pipeline's result files, storing them, and grouping malicious flows into alerts."""
import json
import shutil
import subprocess
from pathlib import Path

import pytest
from sqlalchemy import func, select

from app import __main__ as cli
from app.errors import ApiError
from app.models import Alert, AlertEvent, AnalysisJob, Flow, PipelineRun
from app.results.reader import ResultsError, read_results
from app.results.store import check_labels, job_for_import, store_results
from app.services.alerts import alert_id_from_key, alert_key, short_hash
from pcap_samples import make_pcap, protocol_zoo
from results_samples import START, flow, lab_flows, write_csv, write_results
from test_captures import upload

NODE = shutil.which("node")


# --- reading -----------------------------------------------------------------------------------------------
def test_reads_extractor_files_with_predictions(tmp_path):
    paths = write_results(tmp_path, lab_flows(), meta={"model_name": "rf", "model_version": "3", "other": 1})
    r = read_results(paths["flows"], paths["predictions"], paths["meta"])
    assert len(r.flows) == 6 and r.warnings == []
    f1, f4 = r.flows[0], r.flows[3]
    assert (f1.flow_key, f1.src_ip, f1.src_port, f1.dst_ip, f1.dst_port, f1.protocol) == \
           ("F1", "10.10.1.11", 40003, "10.10.10.10", 443, "TCP")
    assert f1.ts == pytest.approx(START + 1.0) and f1.duration == pytest.approx(0.5)
    assert (f1.packets, f1.bytes, f1.label, f1.confidence, f1.benign) == (5, 500, "DDoS", 0.97, False)
    assert f1.conversation_key == "TCP|10.10.1.11:40003|10.10.10.10:443"    # same key the packet index uses
    # ICMP: no ports, so the key has none either (as the packet decoder writes it)
    assert (f4.protocol, f4.conversation_key) == ("ICMP", "ICMP|10.10.1.11:|10.10.10.10:")
    assert r.flows[4].protocol == "UDP" and r.flows[4].benign
    assert r.meta == {"model_name": "rf", "model_version": "3"}               # unknown meta keys are ignored


def test_cicflowmeter_file_with_label_column(tmp_path):
    """CICFlowMeter's names; its Flow ID repeats for one 5-tuple, so rows become the keys; repeated headers skipped."""
    header = ["Flow ID", "Src IP", "Src Port", "Dst IP", "Dst Port", "Protocol", "Timestamp", "Flow Duration",
              "Tot Fwd Pkts", "Tot Bwd Pkts", "TotLen Fwd Pkts", "TotLen Bwd Pkts", "Label"]
    rows = [["a-b-6", "10.0.0.1", "1000", "10.0.0.2", "80", "6", "2026-12-21T10:00:00Z", "2000000", "3", "", "90", "", "BENIGN"],
            header,
            ["a-b-6", "10.0.0.1", "1000", "10.0.0.2", "80", "6", "1797206239.5", "NaN", "1", "1", "10", "20", "DoS Hulk"]]
    r = read_results(write_csv(tmp_path / "x.pcap_Flow.csv", header, rows))
    assert [f.flow_key for f in r.flows] == ["row:2", "row:4"]
    assert r.flows[0].ts == 1797847200.0 and r.flows[0].duration == 2.0
    assert (r.flows[0].packets, r.flows[0].bytes) == (3, 90)               # a missing direction counts as 0
    assert r.flows[1].duration is None and r.flows[1].ts == 1797206239.5
    assert "1 repeated header line was skipped." in r.warnings


def test_predictions_matched_row_by_row_without_ids(tmp_path):
    paths = write_results(tmp_path, lab_flows()[:2])
    preds = write_csv(tmp_path / "p.csv", ["label"], [["DDoS"], ["BENIGN"]])
    r = read_results(paths["flows"], preds)
    assert [f.label for f in r.flows] == ["DDoS", "BENIGN"]
    assert any("row by row" in w for w in r.warnings)
    short = write_csv(tmp_path / "p2.csv", ["label"], [["DDoS"]])
    with pytest.raises(ResultsError, match="2 flows but 1 predictions"):
        read_results(paths["flows"], short)


@pytest.mark.parametrize("predictions, problem", [
    ([["F1", "DDoS"], ["F1", "DDoS"]], "predicted twice"),
    ([["F1", "DDoS"]], "'F2' has no prediction"),
    ([["F1", "DDoS"], ["F2", "x"], ["F9", "x"]], "'F9' is not in the flows file"),
    ([["F1", ""], ["F2", "x"]], "no label"),
    ([["F1", "NeedManualLabel"], ["F2", "x"]], "no label"),
])
def test_prediction_problems(tmp_path, predictions, problem):
    paths = write_results(tmp_path, lab_flows()[:2])
    preds = write_csv(tmp_path / "p.csv", ["flow id", "label"], predictions)
    with pytest.raises(ResultsError) as exc:
        read_results(paths["flows"], preds)
    assert "Nothing was stored" in exc.value.message
    assert any(problem in p for p in exc.value.problems), exc.value.problems


def test_flow_file_problems(tmp_path):
    header = ["flow id", "source ip", "destination ip", "protocol", "flow start us", "label"]
    with pytest.raises(ResultsError, match="missing columns: protocol, flow start us"):
        read_results(write_csv(tmp_path / "a.csv", ["source ip", "destination ip", "label"], [["1.1.1.1", "2.2.2.2", "x"]]))
    with pytest.raises(ResultsError, match=r"missing column: label \(or a predictions file\)"):
        read_results(write_csv(tmp_path / "b.csv", header[:5], [["1", "1.1.1.1", "2.2.2.2", "6", "1"]]))
    bad = write_csv(tmp_path / "c.csv", header + ["confidence"], [
        ["1", "1.1.1.999", "2.2.2.2", "6", "1", "x", ""],                  # row 2: bad IP
        ["2", "1.1.1.1", "2.2.2.2", "", "1", "x", ""],                     # row 3: no protocol
        ["3", "1.1.1.1", "2.2.2.2", "6", "", "x", ""],                     # row 4: no time
        ["4", "1.1.1.1", "2.2.2.2", "6", "1", "x", "1.5"],                 # row 5: confidence > 1
        ["5", "1.1.1.1", "2.2.2.2", "6", "1", "", ""],                     # row 6: no label
    ])
    with pytest.raises(ResultsError) as exc:
        read_results(bad)
    joined = " | ".join(exc.value.problems)
    for text in ("row 2: source or destination IP", "row 3: no protocol", "row 4: the flow start time is empty",
                 "row 5: confidence '1.5'"):
        assert text in joined
    # The label check runs once the rows are readable.
    unlabeled = write_csv(tmp_path / "d.csv", header, [["5", "1.1.1.1", "2.2.2.2", "6", "1", ""]])
    with pytest.raises(ResultsError, match="1 problem found"):
        read_results(unlabeled)


def test_times_without_a_zone_are_refused(tmp_path):
    header = ["source ip", "destination ip", "protocol", "timestamp", "label"]
    for value in ("2026-12-21 10:00:00", "21/12/2026 10:00:00 AM"):
        with pytest.raises(ResultsError) as exc:
            read_results(write_csv(tmp_path / "t.csv", header, [["1.1.1.1", "2.2.2.2", "6", value, "x"]]))
        assert "row 2: the flow start time" in exc.value.problems[0]
    r = read_results(write_csv(tmp_path / "ok.csv", header, [["1.1.1.1", "2.2.2.2", "6", "1797206239500", "x"],
                                                            ["1.1.1.1", "2.2.2.2", "6", "2026-12-21T12:00:00+02:00", "x"]]))
    assert [f.ts for f in r.flows] == [1797206239.5, 1797847200.0]


def test_long_problem_lists_are_cut_but_counted(tmp_path):
    rows = [[str(i), "bad", "2.2.2.2", "6", "1", "x"] for i in range(50)]
    with pytest.raises(ResultsError) as exc:
        read_results(write_csv(tmp_path / "x.csv", ["flow id", "source ip", "destination ip", "protocol",
                                                    "flow start us", "label"], rows))
    assert "50 problems found (first 20 listed)" in exc.value.message and len(exc.value.problems) == 20


def test_other_files(tmp_path):
    paths = write_results(tmp_path, lab_flows()[:1])
    (tmp_path / "meta.json").write_text("{nope", encoding="utf-8")
    with pytest.raises(ResultsError, match="not valid JSON"):
        read_results(paths["flows"], paths["predictions"], tmp_path / "meta.json")
    with pytest.raises(ResultsError, match="file not found"):
        read_results(tmp_path / "missing.csv")
    (tmp_path / "empty.csv").write_text("", encoding="utf-8")
    with pytest.raises(ResultsError, match="empty"):
        read_results(tmp_path / "empty.csv")


def test_known_labels(tmp_path):
    paths = write_results(tmp_path, lab_flows())
    r = read_results(paths["flows"], paths["predictions"])
    check_labels(r, set())                                     # no list: anything goes
    check_labels(r, {"DDoS", "PortScan"})                      # BENIGN is always allowed
    with pytest.raises(ResultsError, match="PortScan"):
        check_labels(r, {"DDoS", "BENIGN"})


# --- alert ids: same as the dashboard ----------------------------------------------------------------------
def test_short_hash_known_values():
    assert alert_key("DDoS", "10.10.1.11", "10.10.10.10") == "DDoS|10.10.1.11|10.10.10.10"
    assert alert_key(None, "a", "b") == "Unclassified|a|b" and alert_key("  ", "a", "b") == "Unclassified|a|b"
    assert short_hash("") == "00045H"                          # 5381 in base 36, padded
    assert alert_id_from_key("x").startswith("ALR-") and len(alert_id_from_key("x")) == 10


@pytest.mark.skipif(NODE is None, reason="Node.js is not installed")
def test_alert_ids_match_dashboard():
    keys = ["DDoS|10.10.1.11|10.10.10.10", "PortScan|10.10.4.11|10.10.10.53", "", "a", "Unclassified|::1|fe80::1",
            "DoS Hulk|10.10.1.11|10.10.10.10", "Ünïcødé ✓ 𝄞|1.1.1.1|2.2.2.2", "x" * 500]
    keys += [f"Label{i}|10.10.{i % 256}.{i // 256}|10.10.10.10" for i in range(500)]
    flows = [{"label": "DDoS", "src_ip": "1.1.1.1", "dst_ip": "2.2.2.2"}, {"label": None, "src_ip": "a", "dst_ip": "b"},
             {"label": "", "src_ip": "a", "dst_ip": "b"}]
    script = Path(__file__).parent / "js" / "dashboard_alert_ids.mjs"
    out = subprocess.run([NODE, str(script)], input=json.dumps({"keys": keys, "flows": flows}), capture_output=True,
                         text=True, encoding="utf-8", check=True, timeout=60).stdout
    js = json.loads(out)
    assert js["ids"] == [alert_id_from_key(k) for k in keys]
    assert js["keys"] == [alert_key(f["label"], f["src_ip"], f["dst_ip"]) for f in flows]


# --- storing -----------------------------------------------------------------------------------------------
@pytest.fixture
def done_job(client, users, db):
    """An uploaded, indexed capture (the protocol zoo). Returns its job."""
    cap_id = upload(client, users["tier2"], make_pcap(frame_list=protocol_zoo(), start=START), "zoo.pcap").json()["capture"]["id"]
    client.app.state.runner.run_once()
    return db.scalar(select(AnalysisJob).where(AnalysisJob.capture_id == cap_id))


def store(db, job, folder: Path, flows: list[dict]):
    paths = write_results(folder, flows, meta={"model_name": "rf", "model_version": "1", "extractor_version": "fx 2"})
    summary = store_results(db, db.get(AnalysisJob, job.id), read_results(paths["flows"], paths["predictions"], paths["meta"]))
    db.commit()
    db.expire_all()
    return summary


def alerts_by_label(db) -> dict[str, Alert]:
    return {a.label: a for a in db.scalars(select(Alert))}


def test_store_groups_alerts_like_the_dashboard(db, done_job, tmp_path):
    s = store(db, done_job, tmp_path, lab_flows())
    assert (s.flows, s.benign, s.malicious, s.alerts_new, s.alerts_updated) == (6, 2, 4, 2, 0)
    assert s.labels == {"DDoS": 3, "PortScan": 1, "BENIGN": 2}
    run = db.get(PipelineRun, s.run_id)
    assert (run.job_id, run.model_name, run.model_version, run.extractor_version) == (done_job.id, "rf", "1", "fx 2")
    assert run.finished_at is not None and run.duration_s >= 0
    assert db.scalar(select(func.count()).select_from(Flow)) == 6
    alerts = alerts_by_label(db)
    ddos = alerts["DDoS"]
    assert ddos.id == alert_id_from_key("DDoS|10.10.1.11|10.10.10.10")
    assert (ddos.src_ip, ddos.dst_ip, ddos.flow_count, json.loads(ddos.ports)) == ("10.10.1.11", "10.10.10.10", 3, [80, 443])
    assert ddos.first_seen == pytest.approx(START) and ddos.last_seen == pytest.approx(START + 1.0)
    assert (ddos.status, ddos.severity) == ("open", None)                      # decision 13: no severity
    assert json.loads(alerts["PortScan"].ports) == []                          # ICMP has no ports
    assert set(alerts) == {"DDoS", "PortScan"}                                 # benign flows make no alert


def test_rerun_replaces_and_keeps_alert_history(db, done_job, tmp_path):
    store(db, done_job, tmp_path / "1", lab_flows())
    ddos = alerts_by_label(db)["DDoS"]
    ddos.status, ddos.assignee = "closed", "sara"
    db.add(AlertEvent(alert_id=ddos.id, kind="note", text="checked, lab traffic", author="tier1"))
    db.commit()
    # Same results again: replaced, the alert keeps id, status, assignee and notes; no new activity -> stays closed.
    s2 = store(db, done_job, tmp_path / "2", lab_flows())
    assert s2.replaced_runs == 1 and s2.alerts_new == 0 and s2.alerts_reopened == 0
    assert db.scalars(select(PipelineRun.id)).all() == [s2.run_id]
    assert db.scalar(select(func.count()).select_from(Flow)) == 6
    ddos = db.get(Alert, ddos.id)
    assert (ddos.status, ddos.assignee, ddos.flow_count) == ("closed", "sara", 3)
    assert db.scalar(select(func.count()).select_from(AlertEvent).where(AlertEvent.alert_id == ddos.id)) == 1


def test_closed_alert_reopens_on_new_activity(db, done_job, tmp_path):
    store(db, done_job, tmp_path / "1", lab_flows())
    ddos = alerts_by_label(db)["DDoS"]
    ddos.status = "closed"
    db.commit()
    more = lab_flows() + [flow("F7", "10.10.1.11", 40010, "10.10.10.10", 8443, start=START + 60, label="DDoS")]
    s = store(db, done_job, tmp_path / "2", more)
    assert s.alerts_reopened == 1
    ddos = db.get(Alert, ddos.id)
    assert (ddos.status, ddos.flow_count, json.loads(ddos.ports)) == ("open", 4, [80, 443, 8443])
    event = db.scalar(select(AlertEvent).where(AlertEvent.alert_id == ddos.id))
    assert (event.kind, event.old_value, event.new_value, event.author) == ("status", "closed", "open", None)
    assert "Reopened" in event.text and "4 flows now, 3 before" in event.text


def test_alerts_without_flows_are_removed(db, done_job, tmp_path):
    store(db, done_job, tmp_path / "1", lab_flows())
    relabelled = [{**f, "label": "BENIGN"} if f["label"] == "PortScan" else f for f in lab_flows()]
    s = store(db, done_job, tmp_path / "2", relabelled)
    assert s.alerts_deleted == 1 and set(alerts_by_label(db)) == {"DDoS"}


def test_alerts_span_captures(client, users, db, done_job, tmp_path):
    """One alert key across two captures: one alert, flows from both runs."""
    store(db, done_job, tmp_path / "1", lab_flows())
    other = upload(client, users["tier2"], make_pcap(frame_list=protocol_zoo()[:5], start=START + 100), "b.pcap").json()
    client.app.state.runner.run_once()
    job2 = db.get(AnalysisJob, other["job"]["id"])
    s = store(db, job2, tmp_path / "2", [flow("G1", "10.10.1.11", 41000, "10.10.10.10", 22, start=START + 100, label="DDoS")])
    assert (s.alerts_new, s.alerts_updated, s.replaced_runs) == (0, 1, 0)
    ddos = alerts_by_label(db)["DDoS"]
    assert ddos.flow_count == 4 and ddos.last_seen == pytest.approx(START + 100)


def test_retry_and_delete_remove_results(client, users, db, done_job, tmp_path):
    store(db, done_job, tmp_path, lab_flows())
    # Re-analysis replaces the earlier run (the AI pipeline will store new results in it later).
    assert client.post(f"/api/jobs/{done_job.id}/retry", headers=users["tier2"]).status_code == 202
    client.app.state.runner.run_once()
    db.expire_all()
    assert db.scalar(select(func.count()).select_from(Flow)) == 0 and db.scalar(select(func.count()).select_from(Alert)) == 0
    store(db, done_job, tmp_path / "again", lab_flows())
    assert client.delete(f"/api/captures/{done_job.capture_id}", headers=users["tier3"]).status_code == 204
    db.expire_all()
    for model in (PipelineRun, Flow, Alert, AlertEvent):
        assert db.scalar(select(func.count()).select_from(model)) == 0


def test_results_need_a_finished_job(client, users, db):
    cap = upload(client, users["tier2"], make_pcap(frame_list=protocol_zoo()), "q.pcap").json()["capture"]["id"]
    with pytest.raises(ApiError) as exc:
        job_for_import(db, cap)                                  # still queued
    assert exc.value.status == 409 and exc.value.code == "job_not_done"
    with pytest.raises(ApiError) as exc:
        job_for_import(db, 999)
    assert exc.value.status == 404
    client.app.state.runner.run_once()
    assert job_for_import(db, cap).state == "done"


# --- command line ------------------------------------------------------------------------------------------
def test_import_results_command(client, users, db, done_job, settings, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(cli, "get_settings", lambda: settings)
    paths = write_results(tmp_path, lab_flows())
    args = ["import-results", str(done_job.capture_id), "--flows", str(paths["flows"]), "--predictions", str(paths["predictions"])]
    assert cli.main(args) == 0
    out = capsys.readouterr().out
    assert "6 flows, 2 benign, 4 malicious" in out and "Alerts: 2 new, 0 updated, 0 reopened, 0 removed." in out
    assert cli.main(args) == 0 and "Replaced 1 earlier run(s)." in capsys.readouterr().out
    # Refused results: the reasons are printed, nothing changes.
    write_csv(paths["predictions"], ["flow id", "label"], [["F1", "DDoS"]])
    assert cli.main(args) == 1
    err = capsys.readouterr().err
    assert "has no prediction" in err and "Nothing was stored" in err
    good = write_results(tmp_path / "good", lab_flows())
    assert cli.main(["import-results", "999", "--flows", str(good["flows"]), "--predictions", str(good["predictions"])]) == 1
    assert "Capture 999 does not exist" in capsys.readouterr().err
    db.expire_all()
    assert db.scalar(select(func.count()).select_from(Flow)) == 6
