"""Writes result files (flows.csv / predictions.csv / meta.json) for tests, in the AI pipeline's format."""
from __future__ import annotations

import csv
import json
from pathlib import Path

START = 1_765_670_000.0          # same start as pcap_samples.make_pcap; packet n is at START + (n-1) * 0.25

EXTRACTOR_HEADER = ["flow id", "source ip", "source port", "destination ip", "destination port", "protocol",
                    "flow start us", "flow duration", "total fwd packets", "total backward packets",
                    "total length of fwd packets", "total length of bwd packets"]


def flow(flow_id, src, sport, dst, dport, proto=6, start=START, duration=0.5, packets=(3, 2), sizes=(300, 200),
         label="BENIGN", confidence=None):
    return dict(flow_id=flow_id, src=src, sport=sport, dst=dst, dport=dport, proto=proto, start=start,
                duration=duration, packets=packets, sizes=sizes, label=label, confidence=confidence)


def write_results(folder: Path, flows: list[dict], predictions: bool = True, meta: dict | None = None,
                  name: str = "flows.csv") -> dict:
    """Returns {"flows": path, "predictions": path | None, "meta": path | None}."""
    folder.mkdir(parents=True, exist_ok=True)
    header = EXTRACTOR_HEADER + ([] if predictions else ["label"])
    with open(folder / name, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(header)
        for f in flows:
            row = [f["flow_id"], f["src"], "" if f["sport"] is None else f["sport"], f["dst"],
                   "" if f["dport"] is None else f["dport"], f["proto"], round(f["start"] * 1e6),
                   round(f["duration"] * 1e6), *f["packets"], *f["sizes"]]
            w.writerow(row + ([] if predictions else [f["label"]]))
    paths = {"flows": folder / name, "predictions": None, "meta": None}
    if predictions:
        with open(folder / "predictions.csv", "w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(["flow id", "label", "confidence"])
            for f in flows:
                w.writerow([f["flow_id"], f["label"], "" if f["confidence"] is None else f["confidence"]])
        paths["predictions"] = folder / "predictions.csv"
    if meta is not None:
        (folder / "meta.json").write_text(json.dumps(meta), encoding="utf-8")
        paths["meta"] = folder / "meta.json"
    return paths


def write_csv(path: Path, header: list[str], rows: list[list]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(header)
        w.writerows(rows)
    return path


# The flows used across the phase 6 tests. They match packets of pcap_samples.protocol_zoo():
#   packets 5-7  TCP 10.10.1.11:40003 -> 10.10.10.10:443 at START+1.0 .. START+1.5
#   packets 16-19 ICMP 10.10.1.11 <-> 10.10.10.10 at START+3.75 .. START+4.5
#   packets 12-13 UDP 10.10.1.11:53000 -> 10.10.10.53:53 at START+2.75 .. START+3.0
def lab_flows() -> list[dict]:
    return [
        flow("F1", "10.10.1.11", 40003, "10.10.10.10", 443, start=START + 1.0, duration=0.5, label="DDoS", confidence=0.97),
        flow("F2", "10.10.1.11", 40001, "10.10.10.10", 443, start=START + 0.0, duration=0.25, label="DDoS", confidence=0.91),
        flow("F3", "10.10.1.11", 40002, "10.10.10.10", 80, start=START + 0.5, duration=0.25, label="DDoS"),
        flow("F4", "10.10.1.11", None, "10.10.10.10", None, proto=1, start=START + 3.75, duration=0.75,
             packets=(2, 2), sizes=(196, 196), label="PortScan"),
        flow("F5", "10.10.1.11", 53000, "10.10.10.53", 53, proto=17, start=START + 2.75, duration=0.25,
             packets=(1, 1), sizes=(80, 120), label="BENIGN"),
        flow("F6", "10.10.1.20", 50000, "10.10.10.10", 443, start=START + 10, duration=1.0, label="BENIGN"),
    ]
