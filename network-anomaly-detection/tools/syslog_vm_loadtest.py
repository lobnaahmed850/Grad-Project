"""Two-host syslog load test for GNS3 or VM labs, with acceptance criteria.

Run ``send`` on the sender VM and ``evaluate`` on the collector host:

  send      run a fixed matrix of (format, rate, duration) bursts and write a sender record
  evaluate  read the sender record, measure every run in the collector database
            and check the acceptance criteria (exit code 1 if any check fails)

Only send to a collector inside the isolated lab. See docs/siem/gns3-vm-load-test.md.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import platform
import shutil
import subprocess
import sys
import time
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from syslog_load import FORMATS, analyze, send  # noqa: E402

DEFAULT_MATRIX = [(fmt, 300, 600) for fmt in FORMATS] + [(fmt, 1500, 60) for fmt in FORMATS]
CRITERIA = {
    "max_loss_pct_sustained": 0.1,
    "sustained_max_eps": 300,
    "max_loss_pct_burst": 1.0,
    "max_quarantined": 0,
    "min_send_ratio": 0.95,
    "max_p99_latency_ms": 1000.0,
    "max_clock_offset_ms": 50.0,
}


def parse_matrix(text):
    runs = []
    for item in text.split(","):
        fmt, rate, seconds = item.strip().split(":")
        if fmt not in FORMATS:
            raise ValueError(f"unknown format {fmt!r}; use one of {FORMATS}")
        runs.append((fmt, int(rate), int(seconds)))
    return runs


def clock_offset_ms():
    if not shutil.which("chronyc"):
        return None
    output = subprocess.run(["chronyc", "tracking"], capture_output=True, text=True, timeout=5, check=False).stdout
    for line in output.splitlines():
        if line.startswith("System time"):
            value = float(line.split(":", 1)[1].split()[0]) * 1000
            return -value if "slow" in line else value
    return None


def check_target(host, allow_public):
    address = ipaddress.ip_address(host)
    if not allow_public and not (address.is_private or address.is_loopback):
        raise ValueError(f"{host} is not a private lab address; refusing to send")


def run_sender(host, port, matrix, pause, session):
    record = {"schema": "netguard-syslog-vmload-v1", "session": session, "collector": f"{host}:{port}",
              "sender": {"host": platform.node(), "python": platform.python_version(),
                         "clock_offset_ms": clock_offset_ms()},
              "started_unix": time.time(), "runs": []}
    for index, (fmt, rate, seconds) in enumerate(matrix, 1):
        tag = f"{session}-r{index}"
        record["runs"].append(send(host, port, rate, seconds, fmt, tag))
        time.sleep(pause)
    record["finished_unix"] = time.time()
    return record


def judge(record, measured, collector_offset_ms=None, criteria=CRITERIA):
    """Apply the acceptance criteria. ``measured`` maps tag -> analyze() result."""
    offsets = [record["sender"].get("clock_offset_ms"), collector_offset_ms]
    latency_judged = all(o is not None and abs(o) <= criteria["max_clock_offset_ms"] for o in offsets)
    runs, passed = [], True
    for sent in record["runs"]:
        result = measured[sent["tag"]]
        sustained = sent["target_eps"] <= criteria["sustained_max_eps"]
        limit = criteria["max_loss_pct_sustained"] if sustained else criteria["max_loss_pct_burst"]
        checks = {
            "sender_reached_rate": sent["achieved_send_eps"] >= criteria["min_send_ratio"] * sent["target_eps"],
            "loss_within_limit": result["loss_pct"] is not None and result["loss_pct"] <= limit,
            "no_quarantine": result["quarantined"] <= criteria["max_quarantined"],
        }
        p99 = result["latency_ms"]["p99"]
        checks["p99_latency"] = (p99 is not None and p99 <= criteria["max_p99_latency_ms"]) if latency_judged else None
        ok = all(value is not False for value in checks.values())
        passed &= ok
        runs.append({**sent, **result, "loss_limit_pct": limit, "checks": checks, "passed": ok})
    return {"schema": record["schema"], "session": record["session"], "criteria": criteria,
            "latency_judged": latency_judged, "clock_offsets_ms": {"sender": offsets[0], "collector": offsets[1]},
            "runs": runs, "passed": passed}


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    sender = sub.add_parser("send")
    sender.add_argument("--host", required=True, help="collector address inside the lab")
    sender.add_argument("--port", type=int, default=5514)
    sender.add_argument("--matrix", default=",".join(f"{f}:{r}:{s}" for f, r, s in DEFAULT_MATRIX),
                        help="comma list of format:rate:seconds")
    sender.add_argument("--pause", type=float, default=10.0, help="seconds between runs")
    sender.add_argument("--session", default=None)
    sender.add_argument("--allow-public-target", action="store_true", help=argparse.SUPPRESS)
    evaluator = sub.add_parser("evaluate")
    evaluator.add_argument("--record", type=Path, required=True, help="JSON written by send")
    evaluator.add_argument("--database", required=True, help="collector SQLite database")
    evaluator.add_argument("--collector-clock-offset-ms", type=float, default=None)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.command == "send":
        check_target(args.host, args.allow_public_target)
        session = args.session or f"vm{time.strftime('%Y%m%dT%H%M%S')}{uuid.uuid4().hex[:4]}"
        result = run_sender(args.host, args.port, parse_matrix(args.matrix), args.pause, session)
    else:
        record = json.loads(args.record.read_text())
        offset = args.collector_clock_offset_ms if args.collector_clock_offset_ms is not None else clock_offset_ms()
        measured = {run["tag"]: analyze(args.database, run["tag"], run["sent"]) for run in record["runs"]}
        result = judge(record, measured, offset)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result if args.command == "send" else {"passed": result["passed"],
          "runs": [(r["tag"], r["format"], r["target_eps"], r["loss_pct"], r["passed"]) for r in result["runs"]]},
          indent=2))
    return 0 if args.command == "send" or result["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
