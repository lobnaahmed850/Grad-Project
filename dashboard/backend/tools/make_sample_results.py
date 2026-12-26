"""Makes SAMPLE result files from a lab capture, to try the results import before the AI pipeline exists.

    python tools/make_sample_results.py D:\\captures\\sess_d01_ddos.pcap --out D:\\tmp\\d01
    -> flows.csv, predictions.csv, meta.json

THIS IS NOT A MODEL. Flows are cut from the packets (same addresses, ports and protocol; a new flow after
120 s of silence), and labelled from the lab's own actor list (<capture>.actors.txt next to the capture):
a flow to or from an ATTACK actor gets the attack label taken from the file name, everything else BENIGN.
meta.json says so ("model_name": "sample labeller (lab actor list, not a model)").
"""
from __future__ import annotations

import argparse
import csv
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.packets.decode import decode_frame  # noqa: E402
from app.packets.reader import ReadInfo, iter_records  # noqa: E402

IDLE_TIMEOUT_S = 120
# File name part -> CIC-IDS 2017 style label.
ATTACK_LABELS = [("ssh_patator", "SSH-Patator"), ("ftp_patator", "FTP-Patator"), ("heartbleed", "Heartbleed"),
                 ("goldeneye", "DoS GoldenEye"), ("slowhttptest", "DoS Slowhttptest"), ("slowloris", "DoS slowloris"),
                 ("hulk", "DoS Hulk"), ("ddos", "DDoS"), ("scan", "PortScan")]
FLOW_HEADER = ["flow id", "source ip", "source port", "destination ip", "destination port", "protocol",
               "flow start us", "flow duration", "total fwd packets", "total backward packets",
               "total length of fwd packets", "total length of bwd packets"]
PROTO_NUMBERS = {"TCP": 6, "UDP": 17, "ICMP": 1, "ICMPv6": 58}


def attack_label(name: str) -> str | None:
    lower = name.lower()
    return next((label for part, label in ATTACK_LABELS if part in lower), None)


def read_actors(path: Path) -> set[str]:
    attackers = set()
    if path.is_file():
        for line in path.read_text(encoding="utf-8").splitlines():
            parts = line.split()
            if len(parts) >= 3 and parts[2].upper() == "ATTACK":
                attackers.add(parts[1])
    return attackers


def build_flows(capture: Path) -> list[dict]:
    open_flows: dict[tuple, dict] = {}
    done: list[dict] = []
    for _no, ts, _offset, _cap, orig_len, frame in iter_records(capture, ReadInfo()):
        p = decode_frame(frame)
        proto = p["proto"]
        if proto not in PROTO_NUMBERS or not p["src_ip"]:
            continue
        a, b = (p["src_ip"], p["src_port"]), (p["dst_ip"], p["dst_port"])
        key = (proto, min(a, b, key=str), max(a, b, key=str))
        flow = open_flows.get(key)
        if flow is not None and ts - flow["last"] > IDLE_TIMEOUT_S:
            done.append(open_flows.pop(key))
            flow = None
        if flow is None:
            flow = {"proto": proto, "src": a, "dst": b, "first": ts, "last": ts,
                    "fwd_pk": 0, "bwd_pk": 0, "fwd_b": 0, "bwd_b": 0}
            open_flows[key] = flow
        forward = a == flow["src"]
        flow["fwd_pk" if forward else "bwd_pk"] += 1
        flow["fwd_b" if forward else "bwd_b"] += orig_len
        flow["last"] = ts
    done.extend(open_flows.values())
    done.sort(key=lambda f: f["first"])
    return done


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("capture", type=Path)
    parser.add_argument("--out", type=Path, required=True, help="folder for flows.csv, predictions.csv, meta.json")
    parser.add_argument("--label", help="attack label (default: from the file name)")
    parser.add_argument("--actors", type=Path, help="actor list (default: <capture>.actors.txt)")
    args = parser.parse_args(argv)

    actors_path = args.actors or args.capture.with_suffix(".actors.txt")
    attackers = read_actors(actors_path)
    label = args.label or attack_label(args.capture.stem) or "Attack"
    flows = build_flows(args.capture)
    args.out.mkdir(parents=True, exist_ok=True)
    counts: dict[str, int] = {}
    with open(args.out / "flows.csv", "w", newline="", encoding="utf-8") as ff, \
         open(args.out / "predictions.csv", "w", newline="", encoding="utf-8") as pf:
        fw, pw = csv.writer(ff), csv.writer(pf)
        fw.writerow(FLOW_HEADER)
        pw.writerow(["flow id", "label"])
        for i, f in enumerate(flows, start=1):
            flow_id = f"F{i:07d}"
            src, dst = f["src"], f["dst"]
            fw.writerow([flow_id, src[0], "" if src[1] is None else src[1], dst[0], "" if dst[1] is None else dst[1],
                         PROTO_NUMBERS[f["proto"]], round(f["first"] * 1e6), round((f["last"] - f["first"]) * 1e6),
                         f["fwd_pk"], f["bwd_pk"], f["fwd_b"], f["bwd_b"]])
            flow_label = label if (src[0] in attackers or dst[0] in attackers) else "BENIGN"
            counts[flow_label] = counts.get(flow_label, 0) + 1
            pw.writerow([flow_id, flow_label])
    (args.out / "meta.json").write_text(json.dumps({
        "extractor_version": "sample flow cutter (tools/make_sample_results.py)",
        "model_name": "sample labeller (lab actor list, not a model)", "model_version": "0"}, indent=2), encoding="utf-8")
    print(f"{len(flows):,} flows from {args.capture.name} -> {args.out}")
    print(f"Attackers from {actors_path.name}: {', '.join(sorted(attackers)) or 'none'}")
    for name, count in sorted(counts.items(), key=lambda item: -item[1]):
        print(f"  {name:<20} {count:>8,}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
