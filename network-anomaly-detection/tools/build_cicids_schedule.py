"""
General multi-day CIC-IDS2017 session builder (Monday - Friday).
Supports block windows (ARES, LOIT, DoS), discrete intervals (Port Scan, Web),
and safe-zone BENIGN extraction, plus manifest merging.


"""
from __future__ import annotations

import argparse
import csv
import json
import math
import socket
import struct
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

PROJECT_DIR = Path(__file__).resolve().parents[1]
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(PROJECT_DIR))

from src.flow_extractor import _classic_frames, _pcapng_frames, decode_frame  # noqa: E402
from src.release import sha256  # noqa: E402
from src.sessions import read_manifest  # noqa: E402
from src.streaming import FlowConfig, replay_capture  # noqa: E402

CLASSIC_MAGIC = (
    b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4",
    b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d",
)
FLOW_CONFIG = FlowConfig(idle_seconds=1.0, active_seconds=8.0, rate_window_seconds=1.0)
DEFAULT_PATTERN = ["train", "train", "train", "calibration", "test"]


def iter_frames(path: Path):
    with path.open("rb") as stream:
        magic = stream.read(4)
        if magic == b"\x0a\x0d\x0d\x0a":
            stream.seek(0)
            yield from _pcapng_frames(stream)
        elif magic in CLASSIC_MAGIC:
            yield from _classic_frames(stream, magic)
        else:
            raise ValueError(f"Unsupported capture format: {path}")


def to_epoch(date_text: str, time_text: str, tz_name: str) -> int:
    dt = datetime.strptime(f"{date_text} {time_text}", "%Y-%m-%d %H:%M:%S")
    return int(dt.replace(tzinfo=ZoneInfo(tz_name)).timestamp())


def assign_roles_after_filter(kept_items: list[dict], split_ratios=(0.6, 0.2, 0.2)):
    """Assign train / calibration / test chronologically over surviving non-empty sessions."""
    n = len(kept_items)
    if n < 3:
        # Fallback if a small group has < 3 surviving sessions
        roles = ["train", "calibration", "test"][:n]
    else:
        n_cal = max(1, round(n * split_ratios[1]))
        n_test = max(1, round(n * split_ratios[2]))
        n_train = max(1, n - n_cal - n_test)
        while n_train + n_cal + n_test > n:
            n_train -= 1
        roles = ["train"] * n_train + ["calibration"] * n_cal + ["test"] * n_test
    for item, role in zip(kept_items, roles):
        item["role"] = role


def load_schedule(config_path: Path):
    cfg = json.loads(config_path.read_text(encoding="utf-8"))
    if cfg.get("schema") != "netguard-cicids-schedule-v2":
        raise ValueError("Unsupported schema; expected 'netguard-cicids-schedule-v2'")

    day = cfg["day_tag"]
    date_text = cfg["date"]
    tz_name = cfg.get("timezone", "America/Moncton")
    specs = []

    # 1. Block windows (continuous attacks sliced into blocks with gaps: ARES, LOIT, DoS, Patator)
    for grp in cfg.get("block_windows", []):
        s = to_epoch(date_text, grp["start"], tz_name)
        e = to_epoch(date_text, grp["end"], tz_name)
        block_sec = int(grp["block_seconds"])
        gap_sec = int(grp.get("gap_seconds", 60))
        per_actor = bool(grp.get("per_actor", False))
        actor_lists = [[ip] for ip in grp["actor_ips"]] if per_actor else [grp["actor_ips"]]

        for actors in actor_lists:
            actor_tag = actors[0].replace(".", "-") if per_actor else grp["id"]
            cursor = s
            idx = 0
            while cursor + block_sec <= e:
                specs.append({
                    "session_id": f"{day}-{grp['id']}-{actor_tag}-{idx:02d}",
                    "group_key": f"block:{grp['id']}:{actor_tag}",
                    "label": grp["label"],
                    "scenario": f"cicids2017-{day}-{grp['id']}",
                    "actors": actors,
                    "server_ip": grp["server_ip"],
                    "start": cursor,
                    "end": cursor + block_sec,
                    "split_ratios": grp.get("split_ratios", [0.6, 0.2, 0.2]),
                    "metadata": {"attack_name": grp["name"], "day": day, "timezone": tz_name},
                })
                cursor += block_sec + gap_sec
                idx += 1

    # 2. Interval groups (discrete named runs: Port Scan firewall_on / firewall_off, Web Attacks)
    for grp in cfg.get("interval_groups", []):
        for idx, item in enumerate(grp["intervals"], 1):
            s = to_epoch(date_text, item["start"], tz_name)
            e = to_epoch(date_text, item["end"], tz_name)
            exp = item.get("experiment", f"{idx:02d}")
            specs.append({
                "session_id": f"{day}-{grp['id']}-{idx:02d}-{exp}",
                "group_key": f"interval:{grp['id']}",
                "label": grp["label"],
                "scenario": f"cicids2017-{day}-{grp['id']}",
                "actors": grp["actor_ips"],
                "server_ip": grp["server_ip"],
                "start": s,
                "end": e,
                "split_ratios": grp.get("split_ratios", [0.6, 0.2, 0.2]),
                "metadata": {
                    "attack_name": grp["name"],
                    "experiment": exp,
                    "day": day,
                    "timezone": tz_name,
                },
            })

    # 3. BENIGN safe zones (clean clients -> clean servers during attack-free windows)
    for b_grp in cfg.get("benign_safe_zones", []):
        denied = set(b_grp.get("exclude_actor_ips", []))
        clean_actors = sorted(ip for ip in b_grp["actor_ips"] if ip not in denied)
        if not clean_actors:
            raise ValueError(f"No clean actors left in benign safe zone {b_grp['id']}")
        block_sec = int(b_grp.get("block_seconds", 600))
        gap_sec = int(b_grp.get("gap_seconds", 120))
        idx = 0
        for win in b_grp["safe_windows"]:
            s = to_epoch(date_text, win["start"], tz_name)
            e = to_epoch(date_text, win["end"], tz_name)
            cursor = s
            while cursor + block_sec <= e:
                specs.append({
                    "session_id": f"{day}-benign-{b_grp['id']}-{idx:02d}",
                    "group_key": f"benign:{b_grp['id']}",
                    "label": "BENIGN",
                    "scenario": f"cicids2017-{day}-benign",
                    "actors": clean_actors,
                    "server_ip": b_grp["server_ip"],
                    "start": cursor,
                    "end": cursor + block_sec,
                    "split_ratios": b_grp.get("split_ratios", [0.6, 0.2, 0.2]),
                    "metadata": {
                        "benign_zone": b_grp["id"],
                        "excluded_ips": sorted(denied),
                        "day": day,
                        "timezone": tz_name,
                    },
                })
                cursor += block_sec + gap_sec
                idx += 1

    return cfg, specs


class PcapWriter:
    def __init__(self, path: Path):
        self.path = path
        self.handle = None
        self.link_type = None

    def write(self, timestamp_us, frame, original_length, link_type):
        if self.handle is None:
            if self.path.exists():
                raise FileExistsError(f"Refusing to overwrite {self.path}")
            self.handle = self.path.open("xb")
            self.link_type = int(link_type)
            self.handle.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, self.link_type))
        elif int(link_type) != self.link_type:
            raise ValueError(f"Mixed link types in {self.path.name}")
        seconds, micros = divmod(int(timestamp_us), 1_000_000)
        self.handle.write(struct.pack("<IIII", seconds, micros, len(frame), int(original_length)))
        self.handle.write(frame)

    def close(self):
        if self.handle is not None:
            self.handle.close()
            self.handle = None


def extract_sessions(pcap_path: Path, specs, out_dir: Path):
    writers = {}
    packet_counts = defaultdict(int)
    prepared = [{
        **s,
        "actor_bytes": {socket.inet_aton(ip) for ip in s["actors"]},
        "server_bytes": socket.inet_aton(s["server_ip"]),
        "start_us": s["start"] * 1_000_000,
        "end_us": s["end"] * 1_000_000,
    } for s in specs]

    ordered = sorted(prepared, key=lambda s: s["start_us"])
    next_idx = 0
    active = []

    try:
        for seen, (ts, frame, orig, link_type) in enumerate(iter_frames(pcap_path), 1):
            while next_idx < len(ordered) and ordered[next_idx]["start_us"] <= ts:
                active.append(ordered[next_idx])
                next_idx += 1
            active = [s for s in active if s["end_us"] > ts]
            if not active:
                continue

            pkt = decode_frame(ts, frame, orig, link_type)
            if pkt is None:
                continue
            src, dst = pkt[1], pkt[3]
            for s in active:
                if (src in s["actor_bytes"] and dst == s["server_bytes"]) or (
                    dst in s["actor_bytes"] and src == s["server_bytes"]
                ):
                    sid = s["session_id"]
                    if sid not in writers:
                        writers[sid] = PcapWriter(out_dir / f"{sid}.pcap")
                    writers[sid].write(ts, frame, orig, link_type)
                    packet_counts[sid] += 1
            if seen % 2_000_000 == 0:
                print(f"  scanned {seen:,} source packets...", flush=True)
    finally:
        for w in writers.values():
            w.close()
    print(f"Read {seen:,} source packets in one pass.")
    return packet_counts


def build_day(args):
    cfg, specs = load_schedule(args.config.resolve())
    pcap_path = args.pcap.resolve()
    out_dir = args.out_dir.resolve()
    relative_dir = out_dir.relative_to(ROOT.resolve())
    out_dir.mkdir(parents=True, exist_ok=True)

    manifest_path = out_dir / f"manifest.{cfg['day_tag']}.json"
    report_path = out_dir / f"verification.{cfg['day_tag']}.csv"
    if manifest_path.exists():
        raise FileExistsError(f"Refusing to overwrite {manifest_path}")

    packet_counts = extract_sessions(pcap_path, specs, out_dir)
    min_flows = int(cfg.get("min_flows_per_session", 1))
    kept_by_group = defaultdict(list)
    report_rows = []

    for spec in specs:
        pcap_file = out_dir / f"{spec['session_id']}.pcap"
        packets = packet_counts.get(spec["session_id"], 0)
        flows, dst_ports, max_rate = 0, 0, 0.0
        observed = set()

        if pcap_file.exists() and packets:
            replayed = replay_capture(pcap_file, FLOW_CONFIG)
            if not replayed.empty:
                actor_to_server = replayed[
                    replayed["source ip"].isin(spec["actors"])
                    & replayed["destination ip"].eq(spec["server_ip"])
                ]
                flows = int(len(actor_to_server))
                if flows > 0:
                    observed = set(actor_to_server["source ip"].astype(str).unique())
                    dst_ports = int(actor_to_server["destination port"].nunique())
                    max_rate = float(actor_to_server["source flow rate"].max())

        status = "kept"
        if flows < min_flows:
            status = "dropped_too_few_flows"
        elif spec["label"] == "BENIGN" and (dst_ports > 50 or max_rate > 100.0):
            status = "dropped_benign_anomaly_outlier"

        if status != "kept":
            pcap_file.unlink(missing_ok=True)
            print(f"  DROP {spec['session_id']}: {packets} pkts, {flows} flows ({status})")
            report_rows.append({
                "session_id": spec["session_id"], "label": spec["label"], "role": "",
                "packets": packets, "flows": flows, "dst_ports": dst_ports,
                "max_rate": round(max_rate, 2), "status": status,
            })
            continue

        spec["packets"] = packets
        spec["flows"] = flows
        spec["dst_ports"] = dst_ports
        spec["max_rate"] = max_rate
        spec["observed"] = sorted(observed)
        spec["pcap_file"] = pcap_file
        kept_by_group[spec["group_key"]].append(spec)

    # Assign train/calibration/test AFTER dropping 0-flow intervals so empty slots never break splits
    sessions = []
    for group_key, items in kept_by_group.items():
        items.sort(key=lambda x: x["start"])
        assign_roles_after_filter(items, items[0]["split_ratios"])
        for s in items:
            pcap_file = s["pcap_file"]
            final_id = f"{s['session_id']}-{s['role']}"
            final_pcap = out_dir / f"{final_id}.pcap"
            pcap_file.rename(final_pcap)

            report_rows.append({
                "session_id": final_id, "label": s["label"], "role": s["role"],
                "packets": s["packets"], "flows": s["flows"], "dst_ports": s["dst_ports"],
                "max_rate": round(s["max_rate"], 2), "status": "kept",
            })
            sessions.append({
                "session_id": final_id,
                "role": s["role"],
                "scenario": s["scenario"],
                "label": s["label"],
                "pcap": (relative_dir / final_pcap.name).as_posix(),
                "sha256": sha256(final_pcap),
                "bytes": final_pcap.stat().st_size,
                "actor_ips": s["actors"],
                "server_ip": s["server_ip"],
                "metadata": {
                    **s["metadata"],
                    "window_start_unix": s["start"],
                    "window_end_unix": s["end"],
                    "packets_written": s["packets"],
                    "flows_extracted": s["flows"],
                    "observed_actor_source_ips": s["observed"],
                    "pcap_source_sha256": sha256(pcap_path),
                },
                "capture_statistics": "CIC-IDS2017 schedule-extracted block; original drop counter unknown.",
                "capture_dropped_packets": 0,
            })

    if not sessions:
        raise RuntimeError("No sessions survived validation. Check timezone and IP addresses.")

    manifest = {
        "schema": "netguard-sessions-v1",
        "scope": f"CIC-IDS2017 {cfg['day_tag']} schedule-derived sessions",
        "sessions": sessions,
        "collection_config": {
            "source_pcap": str(pcap_path),
            "source_pcap_sha256": sha256(pcap_path),
            "schedule_file": args.config.name,
            "timezone": cfg.get("timezone", "America/Moncton"),
        },
    }
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    read_manifest(manifest_path, ROOT)

    with report_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(report_rows[0].keys()))
        writer.writeheader()
        writer.writerows(report_rows)

    print("\nKept sessions by label and role:")
    counts = defaultdict(int)
    flow_sums = defaultdict(int)
    for s in sessions:
        counts[(s["label"], s["role"])] += 1
        flow_sums[(s["label"], s["role"])] += s["metadata"]["flows_extracted"]
    for label in sorted({s["label"] for s in sessions}):
        for role in ("train", "calibration", "test"):
            print(f"  {label:12s} {role:12s}: {counts[(label, role)]:3d} sessions, {flow_sums[(label, role)]:8d} flows")
    print(f"\nManifest: {manifest_path}\nReport:   {report_path}")


def merge_manifests(args):
    merged, seen, hashes, scopes = [], set(), set(), []
    for path in args.manifests:
        m = read_manifest(path.resolve(), ROOT)
        scopes.append(m.get("scope", path.name))
        for s in m["sessions"]:
            if s["session_id"] in seen:
                raise ValueError(f"Duplicate session_id: {s['session_id']}")
            if s["sha256"] in hashes:
                raise ValueError(f"Duplicate capture checksum: {s['session_id']}")
            seen.add(s["session_id"])
            hashes.add(s["sha256"])
            merged.append(s)
    out = args.out.resolve()
    combined = {"schema": "netguard-sessions-v1", "scope": " + ".join(scopes), "sessions": merged}
    with out.open("x", encoding="utf-8") as output:
        json.dump(combined, output, indent=2)
        output.write("\n")
    read_manifest(out, ROOT)
    print(f"Merged {len(merged)} sessions into {out}")


def main():
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build")
    b.add_argument("--config", type=Path, required=True)
    b.add_argument("--pcap", type=Path, required=True)
    b.add_argument("--out-dir", type=Path, required=True)
    m = sub.add_parser("merge")
    m.add_argument("--manifests", type=Path, nargs="+", required=True)
    m.add_argument("--out", type=Path, required=True)
    args = p.parse_args()
    build_day(args) if args.cmd == "build" else merge_manifests(args)


if __name__ == "__main__":
    main()
