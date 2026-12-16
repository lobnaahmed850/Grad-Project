"""Parameterized UDP syslog load generator and loss/latency analyzer.

Consolidates the Linux (Lobna) and Windows/NXLog (Shahinda) load scripts into one
tool with no hard-coded addresses.

  send      send tagged events to a running collector
  analyze   measure loss and latency for a tag in a collector SQLite database
  selftest  run the real ``syslog_loop`` + ``EventStore`` in-process and measure it
"""
from __future__ import annotations

import argparse
import json
import platform
import socket
import sqlite3
import sys
import tempfile
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

FORMATS = ("linux", "cisco", "nxlog")


def build(fmt, tag, seq):
    stamp = time.time_ns()
    marker = f"ngload {tag} seq={seq} sent_ns={stamp}"
    now = datetime.now(timezone.utc)
    if fmt == "linux":
        return f"<14>{now:%b} {now.day:>2} {now:%H:%M:%S} loadgen ngload[{seq % 65535}]: {marker}"
    if fmt == "cisco":
        return f"<189>{seq}: loadgen: *{now:%b} {now.day:>2} {now:%H:%M:%S}.{now.microsecond // 1000:03d}: %SYS-5-CONFIG_I: {marker}"
    return json.dumps({"EventTime": now.strftime("%Y-%m-%d %H:%M:%S"), "Hostname": "loadgen", "EventID": 4625,
                       "TargetUserName": "ngload", "SeverityValue": 3, "Severity": "WARNING",
                       "Channel": "Security", "Message": marker})


def send(host, port, rate, seconds, fmt, tag):
    if not 1 <= rate <= 50000 or not 1 <= seconds <= 3600:
        raise ValueError("rate must be 1..50000 and seconds 1..3600")
    total = rate * seconds
    started = time.perf_counter()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        for seq in range(1, total + 1):
            due = started + (seq - 1) / rate
            delay = due - time.perf_counter()
            if delay > 0:
                time.sleep(delay)
            sock.sendto(build(fmt, tag, seq).encode(), (host, port))
    elapsed = time.perf_counter() - started
    return {"tag": tag, "format": fmt, "sent": total, "target_eps": rate, "send_seconds": round(elapsed, 3),
            "achieved_send_eps": round(total / elapsed, 1)}


def _percentile(values, pct):
    if not values:
        return None
    ordered = sorted(values)
    index = (len(ordered) - 1) * pct / 100
    lower = int(index)
    upper = min(lower + 1, len(ordered) - 1)
    return round(ordered[lower] + (ordered[upper] - ordered[lower]) * (index - lower), 3)


def analyze(database, tag, expected):
    db = sqlite3.connect(f"file:{database}?mode=ro", uri=True)
    rows = db.execute("SELECT stored_at, payload FROM events WHERE source='syslog' AND payload LIKE ?",
                      (f"%ngload {tag} seq=%",)).fetchall()
    quarantined = db.execute("SELECT COUNT(*) FROM quarantine WHERE payload LIKE ?", (f"%ngload {tag} seq=%",)).fetchone()[0]
    db.close()
    seqs, latencies = set(), []
    for stored_at, payload in rows:
        text = json.loads(payload)["explanation"]
        part = text.split(f"ngload {tag} seq=", 1)[1].split()
        seq, sent_ns = int(part[0]), int(part[1].split("=", 1)[1].strip('"}'))
        seqs.add(seq)
        stored = datetime.fromisoformat(stored_at.replace("Z", "+00:00")).timestamp()
        latencies.append(stored * 1000 - sent_ns / 1e6)
    missing = sorted(set(range(1, expected + 1)) - seqs)
    return {"expected": expected, "stored": len(seqs), "quarantined": quarantined, "lost": len(missing),
            "loss_pct": round(100 * len(missing) / expected, 4) if expected else None,
            "first_missing": missing[:10],
            "latency_ms": {"note": "stored_at has millisecond resolution", "min": _percentile(latencies, 0),
                           "p50": _percentile(latencies, 50), "p95": _percentile(latencies, 95),
                           "p99": _percentile(latencies, 99), "max": _percentile(latencies, 100)}}


def selftest(rate, seconds, fmt, rcvbuf):
    from netguard.service import syslog_loop
    from netguard.storage import EventStore

    workdir = Path(tempfile.mkdtemp(prefix="ngload-"))
    database = workdir / "events.sqlite"
    store = EventStore(database, max_events=max(100000, rate * seconds * 2))
    stop, ready = threading.Event(), threading.Event()
    bound = {}
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    if rcvbuf:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, rcvbuf)
    sock.bind(("127.0.0.1", 0))
    effective = sock.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)
    thread = threading.Thread(target=syslog_loop, args=(None, store, stop),
                              kwargs={"ready": lambda address: (bound.update(address=address), ready.set()),
                                      "bound_socket": sock}, daemon=True)
    thread.start()
    ready.wait(5)
    tag = uuid.uuid4().hex[:12]
    sent = send("127.0.0.1", bound["address"][1], rate, seconds, fmt, tag)
    time.sleep(2)
    stop.set()
    thread.join(5)
    store.close()
    result = analyze(database, tag, sent["sent"])
    return {"mode": "selftest-loopback", "rcvbuf_requested": rcvbuf, "rcvbuf_effective": effective,
            "python": platform.python_version(), "machine": platform.machine(), **sent, **result,
            "database": str(database)}


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("send", "selftest"):
        command = sub.add_parser(name)
        command.add_argument("--rate", type=int, required=True, help="events per second")
        command.add_argument("--seconds", type=int, required=True)
        command.add_argument("--format", choices=FORMATS, default="linux")
    sub.choices["send"].add_argument("--host", required=True, help="collector address (lab only)")
    sub.choices["send"].add_argument("--port", type=int, default=5514)
    sub.choices["send"].add_argument("--tag", default=None)
    sub.choices["selftest"].add_argument("--rcvbuf", type=int, default=0, help="SO_RCVBUF bytes; 0 keeps the OS default")
    analyzer = sub.add_parser("analyze")
    analyzer.add_argument("--database", required=True)
    analyzer.add_argument("--tag", required=True)
    analyzer.add_argument("--expected", type=int, required=True)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.command == "send":
        result = send(args.host, args.port, args.rate, args.seconds, args.format, args.tag or uuid.uuid4().hex[:12])
    elif args.command == "selftest":
        result = selftest(args.rate, args.seconds, args.format, args.rcvbuf)
    else:
        result = analyze(args.database, args.tag, args.expected)
    text = json.dumps(result, indent=2)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text + "\n")
    print(text)


if __name__ == "__main__":
    main()
