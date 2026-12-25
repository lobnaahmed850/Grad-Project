"""Phase 7: Overview, Analytics, Devices, device detail and the network map show the numbers the dashboard
computes itself. tests/js/dashboard_pages.mjs runs the dashboard's own code on the flows the API returns;
every number is compared, under several global filters. Needs Node.js; skipped without it."""
import json
import random
import shutil
import subprocess
from pathlib import Path

import pytest
from sqlalchemy import select

from app.models import Alert, AnalysisJob, Capture
from app.packets.decode import conversation_key
from app.results.reader import ResultFlow, Results
from app.results.store import store_results

NODE = shutil.which("node")
SCRIPT = Path(__file__).parent / "js" / "dashboard_pages.mjs"
pytestmark = pytest.mark.skipif(NODE is None, reason="Node.js is not installed")

T0 = 1_797_000_000.0
IPS = ["10.10.1.11", "10.10.1.20", "10.10.3.11", "10.10.3.20", "10.10.4.11", "10.10.10.10", "10.10.10.11",
       "10.10.10.53", "10.10.10.2", "10.10.1.2", "192.168.5.5", "10.10.10.99", "fd00::1", "fd00::2"]
LABELS = ["BENIGN"] * 6 + ["DDoS", "PortScan", "DoS Hulk", "bruteforce", "SSH-Patator"]
DURATIONS = [None, 0.0, 0.0005, 0.001, 0.0099, 0.05, 0.5, 2.0, 30.0, 59.999, 61.0, 300.0]


def make_flows(rng: random.Random, n: int, prefix: str) -> list[ResultFlow]:
    flows = []
    for i in range(n):
        if i == 0:      # two interfaces of the same router: counted twice on Devices, not drawn on the map
            src, dst = "10.10.1.2", "10.10.10.2"
        else:
            src, dst = rng.sample(IPS[:12], 2) if rng.random() < 0.95 else ("fd00::1", "fd00::2")
        proto = rng.choice(["TCP", "TCP", "UDP", "ICMP"])
        sport, dport = (None, None) if proto == "ICMP" else (rng.randint(30000, 30005), rng.choice([22, 53, 80, 443, 445]))
        label = rng.choice(LABELS)
        flows.append(ResultFlow(
            flow_key=f"{prefix}{i}", ts=T0 + rng.randrange(0, 7200 * 2) / 2,     # half seconds: many equal times
            src_ip=src, src_port=sport, dst_ip=dst, dst_port=dport, protocol=proto, duration=rng.choice(DURATIONS),
            packets=None if rng.random() < 0.05 else rng.randint(1, 40),
            bytes=None if rng.random() < 0.1 else rng.choice([60, 120, 1500, 9000]),
            label=label, confidence=None,
            conversation_key=conversation_key(proto, src, sport, dst, dport)))
    return flows


def edge_flows() -> list[ResultFlow]:
    """Flows at the map's time limits, counted back from the newest flow (T0 + 7300 s):
    an alert last seen 10.5 min before (not active: limit 10 min), one 9.5 min before (active),
    and a device last seen 4.5 min before (Active: limit 5 min) and 5.5 min before (Idle).
    Plus an alert from an address to itself (counted once on Devices, twice for the flow)."""
    def f(key, ts, src, dst, label):
        return ResultFlow(flow_key=key, ts=ts, src_ip=src, src_port=40000, dst_ip=dst, dst_port=443, protocol="TCP",
                          duration=1.0, packets=3, bytes=300, label=label, confidence=None,
                          conversation_key=conversation_key("TCP", src, 40000, dst, 443))
    newest = T0 + 7300
    return [f("e-new", newest, "10.10.1.21", "10.10.10.12", "BENIGN"),
            f("e-old-alert", newest - 630, "10.10.4.20", "10.10.10.30", "Heartbleed"),
            f("e-new-alert", newest - 570, "10.10.3.21", "10.10.10.30", "Heartbleed"),
            f("e-active", newest - 270, "10.10.1.22", "10.10.10.12", "BENIGN"),
            f("e-idle", newest - 330, "10.10.4.21", "10.10.10.12", "BENIGN"),
            f("e-self", T0 + 100, "10.10.10.99", "10.10.10.99", "DDoS")]      # same address at both ends


@pytest.fixture
def dataset(client, db, users):
    """Two captures with stored runs, and a few alerts closed or acknowledged."""
    rng = random.Random(7)
    runs = []
    for c in range(2):
        cap = Capture(file_name=f"lab{c}.pcap", path=f"x{c}", sha256=f"{c:064d}", size_bytes=1, format="pcap")
        db.add(cap)
        db.flush()
        job = AnalysisJob(capture_id=cap.id, state="done", progress=100)
        db.add(job)
        db.flush()
        runs.append(store_results(db, job, Results(flows=make_flows(rng, 350 if c == 0 else 250, f"c{c}-") + (edge_flows() if c == 0 else []))).run_id)
    alerts = db.scalars(select(Alert).order_by(Alert.id)).all()
    for a in alerts[::4]:
        a.status = "closed"
    for a in alerts[1::5]:
        a.status = "acknowledged"
    db.commit()
    return {"runs": runs, "h": users["tier2"]}


def api(client, h, url, **params):
    r = client.get(url, headers=h, params={k: v for k, v in params.items() if v is not None})
    assert r.status_code == 200, r.text
    return r.json()


def all_flows(client, h) -> list[dict]:
    out, offset = [], 0
    while True:
        page = api(client, h, "/api/flows", limit=1000, offset=offset)
        out += page["items"]
        offset += 1000
        if offset >= page["total"]:
            return out


def dashboard(client, h, filters: dict, device: str | None = None, with_benign: bool = False) -> dict:
    statuses = {a["key"]: a["status"] for a in api(client, h, "/api/alerts", limit=1000)["items"]}
    payload = {"flows": all_flows(client, h), "statuses": statuses, "filters": filters, "device": device,
               "withBenign": with_benign}
    out = subprocess.run([NODE, str(SCRIPT)], input=json.dumps(payload), capture_output=True, text=True,
                         encoding="utf-8", timeout=120)
    assert out.returncode == 0, out.stderr
    return json.loads(out.stdout)


def params_for(filters: dict) -> dict:
    """The dashboard's filter state -> the API's query parameters."""
    window = filters.get("window") or {}
    return {"run_id": filters.get("session"), "range": filters.get("range"), "from_ms": window.get("fromMs"),
            "to_ms": window.get("toMs"), "src_ip": filters.get("srcIp"), "dst_ip": filters.get("dstIp"),
            "proto": filters.get("proto"), "label": filters.get("label")}


def pairs(items: list[dict]) -> list[list]:
    return [[i["key"], i["value"]] for i in items]


def js_buckets(rows: list[dict], series: list[str]) -> list[dict]:
    return [{"t": r["t"], "total": r["total"], "malicious": r["malicious"], "benign": r["benign"],
             "unclassified": r["unclassified"], "packets": r["packets"], "bytes": r["bytes"],
             "labels": {name: r[f"l{i}"] for i, name in enumerate(series)}} for r in rows]


FILTERS = [
    {},
    {"session": "RUN0"},
    {"range": "15m"},
    {"range": "1h", "srcIp": "10.10.1.", "session": "RUN1"},
    {"window": {"fromMs": (T0 + 1800) * 1000, "toMs": (T0 + 3600) * 1000}},
    {"dstIp": "10.10.10.1"},
    {"proto": "UDP"},
    {"label": "DDoS"},
    {"label": "nothing-has-this"},
]


@pytest.mark.parametrize("filters", FILTERS, ids=lambda f: json.dumps(f)[:60])
def test_pages_match_the_dashboard(client, dataset, filters):
    h = dataset["h"]
    filters = {k: (dataset["runs"][int(v[3:])] if k == "session" else v) for k, v in filters.items()}
    js = dashboard(client, h, filters)
    q = params_for(filters)

    # Overview
    o, jo = api(client, h, "/api/overview", **q), js["overview"]
    assert o["newest_ms"] == js["newestMs"]
    for ours, theirs in [("flows", "flows"), ("malicious", "malicious"), ("packets", "packets"), ("bytes", "bytes"),
                         ("with_bytes", "withBytes"), ("malicious_share", "maliciousShare"), ("open_alerts", "openAlerts"),
                         ("alerts", "alerts"), ("sources", "sources"), ("targets", "targets")]:
        assert o[ours] == jo[theirs], ours
    assert o["labels"] == jo["series"]
    assert o["buckets"]["rows"] == js_buckets(jo["buckets"], jo["series"])
    assert pairs(o["top_sources"]) == jo["topSources"] and pairs(o["top_targets"]) == jo["topTargets"]
    assert pairs(o["top_ports"]) == jo["topPorts"]
    assert [[p["protocol"], p["flows"], p["bytes"]] for p in o["protocols"]] == jo["protocols"]
    assert [[a["id"], a["flow_count"], a["last_seen_ms"]] for a in o["latest_alerts"]] == jo["latestAlerts"]
    assert [f["id"] for f in o["latest_malicious"]] == jo["latestSuspicious"]
    assert [[d["ip"], d["last_seen_ms"]] for d in o["active_devices"]] == jo["activeDevices"]

    # Analytics
    a, ja = api(client, h, "/api/analytics", **q), js["analytics"]
    assert (a["packets"], a["bytes"], a["label_count"], a["sources"]) == (ja["packets"], ja["bytes"], ja["labelCount"], ja["sourcesCount"])
    assert a["attack_labels"] == ja["attackSeries"]
    assert a["buckets"]["rows"] == js_buckets(ja["buckets"], ja["attackSeries"])
    assert [[d["label"], d["value"]] for d in a["distribution"]] == ja["distribution"]
    for ours, theirs in [("top_attackers", "topAttackers"), ("talkers_bytes", "talkersBytes"), ("talkers_packets", "talkersPackets"),
                         ("destinations", "destinations"), ("ports", "ports"), ("target_ports", "targetPorts")]:
        assert pairs(a[ours]) == ja[theirs], ours
    assert [d["value"] for d in a["durations"]] == ja["durations"] and a["has_durations"] == ja["hasDurations"]
    assert [[p["protocol"], p["flows"], p["packets"], p["bytes"], p["malicious"]] for p in a["protocols"]] == \
           [[p["proto"], p["flows"], p["packets"], p["bytes"], p["malicious"]] for p in ja["protocols"]]
    assert [[r["label"], r["status"], r["flows"], r["packets"], r["bytes"], r["sources"], r["targets"], r["first_ms"], r["last_ms"]]
            for r in a["labels"]] == \
           [[r["label"], r["status"], r["flows"], r["packets"], r["bytes"], r["sources"], r["targets"], r["first"], r["last"]]
            for r in ja["labels"]]

    # Compare periods (time windows)
    c = api(client, h, "/api/analytics/compare", **q)
    if js["compare"] is None:
        assert c["a"] is None
    else:
        for side in ("a", "b"):
            ours, theirs = c[side], js["compare"][side]
            for key in ("flows", "packets", "bytes", "malicious", "sources", "targets", "protocol", "port"):
                assert ours[key] == theirs[key], (side, key)
            assert ours["duration_ms"] == pytest.approx(theirs["duration"], abs=1e-6) if theirs["duration"] is not None else ours["duration_ms"] is None

    # Devices
    d = api(client, h, "/api/devices", **q)
    assert [[r["id"], r["ip"], r["type"], r["segment"], r["known"], r["ips"], r["flows"], r["malicious"], r["packets"],
             r["bytes"], r["alerts"], r["last_seen_ms"]] for r in d["items"]] == \
           [[r["id"], r["ip"], r["type"], r["segment"], r["known"], r["ips"], r["flows"], r["malicious"], r["packets"],
             r["bytes"], r["alerts"], r["lastSeenMs"]] for r in js["devices"]]

    # Network map
    m, jm = api(client, h, "/api/map", **q), js["map"]
    assert [[x["id"], x["status"], x["in_active_alert"]] for x in m["devices"]] == [[x["id"], x["status"], x["alert"]] for x in jm["devices"]]
    assert [[f"c-dev-{l['source']}>dev-{l['target']}", f"{l['label']} ({l['malicious']})" if l["malicious"] else None, bool(l["malicious"])]
            for l in m["links"]] == [[x["id"], x["label"], x["malicious"]] for x in jm["links"]]
    assert m["outside"] == jm["outside"]


@pytest.mark.parametrize("ip, with_benign", [("10.10.10.10", False), ("10.10.1.2", True), ("192.168.5.5", True),
                                             ("fd00::1", False), ("10.10.4.21", False)])
def test_device_detail_matches_the_dashboard(client, dataset, ip, with_benign):
    h = dataset["h"]
    js = dashboard(client, h, {}, device=ip, with_benign=with_benign)["device"]
    d = api(client, h, f"/api/devices/{ip}", with_benign=str(with_benign).lower())
    for ours, theirs in [("flows", "flows"), ("malicious", "malicious"), ("benign", "benign"), ("packets", "packets"),
                         ("bytes", "bytes"), ("last_seen_ms", "lastSeenMs")]:
        assert d[ours] == js[theirs], ours
    assert [a["id"] for a in d["alert_list"]] == js["alerts"] and d["alerts"] == len(js["alerts"])
    assert d["labels"] == js["series"] and d["buckets"]["rows"] == js_buckets(js["buckets"], js["series"])
    assert [[p["ip"], p["out"], p["in"], p["total"], p["malicious"], p["top_ports"]] for p in d["partners"]] == \
           [[p["ip"], p["out"], p["in"], p["total"], p["malicious"], p["topPorts"]] for p in js["partners"]]
    assert [f["id"] for f in d["timeline"]] == js["timeline"]
