"""Reading the AI pipeline's result files (the "validate" step of the flow). See docs/RESULTS_FORMAT.md.

    flows.csv        required. One row per flow, columns named as the dashboard's flow CSV importer reads them
                     (Frontend/src/importers/flowCsv.js): CICFlowMeter and src/flow_extractor.py names both work.
    predictions.csv  optional. flow id, label, confidence. Without it the flows file needs its own Label column.
    meta.json        optional. {"extractor_version": ..., "model_name": ..., "model_version": ...}

Nothing is guessed. A file that breaks the contract is refused as a whole with the reasons, so a half-read
result can never reach the database.
"""
from __future__ import annotations

import csv
import ipaddress
import json
import math
from dataclasses import dataclass, field
from datetime import UTC, datetime
from functools import lru_cache
from pathlib import Path

from ..packets.decode import conversation_key

# Same names as COLUMNS in Frontend/src/importers/flowCsv.js (compared trimmed and lower-case).
FLOW_COLUMNS = {
    "flow_id": ["flow id", "flow_id"],
    "src_ip": ["src ip", "source ip"],
    "src_port": ["src port", "source port"],
    "dst_ip": ["dst ip", "destination ip"],
    "dst_port": ["dst port", "destination port"],
    "protocol": ["protocol"],
    "timestamp": ["timestamp"],
    "start_us": ["flow start us"],
    "duration_us": ["flow duration"],
    "fwd_packets": ["tot fwd pkts", "total fwd packets"],
    "bwd_packets": ["tot bwd pkts", "total backward packets", "total bwd packets"],
    "fwd_bytes": ["totlen fwd pkts", "total length of fwd packets"],
    "bwd_bytes": ["totlen bwd pkts", "total length of bwd packets"],
    "label": ["label"],
    "confidence": ["confidence"],
}
PREDICTION_COLUMNS = {"flow_id": ["flow id", "flow_id"], "label": ["label", "prediction"],
                      "confidence": ["confidence", "probability", "score"]}
META_FIELDS = ("extractor_version", "model_name", "model_version")

# Protocol numbers -> the name shown in the dashboard, and the name the packet decoder uses in conversation keys.
PROTOCOL_NAMES = {1: "ICMP", 6: "TCP", 17: "UDP", 58: "ICMPv6"}
PORTED = {"TCP", "UDP"}
MAX_PROBLEMS = 20                  # problems listed in one error; the total is always given


class ResultsError(Exception):
    """The results break the contract. `problems` lists what is wrong (row numbers count the header as row 1)."""

    def __init__(self, message: str, problems: list[str] | None = None):
        super().__init__(message)
        self.message = message
        self.problems = problems or []


@dataclass
class ResultFlow:
    flow_key: str
    ts: float | None
    src_ip: str
    src_port: int | None
    dst_ip: str
    dst_port: int | None
    protocol: str
    duration: float | None
    packets: int | None
    bytes: int | None
    label: str
    confidence: float | None
    conversation_key: str

    @property
    def benign(self) -> bool:
        return is_benign(self.label)


@dataclass
class Results:
    flows: list[ResultFlow]
    meta: dict = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)


def is_benign(label: str) -> bool:
    """Same rule as isBenignLabel() in Frontend/src/utils/labels.js."""
    return label.strip().lower() == "benign"


def is_unclassified(label: str | None) -> bool:
    """Same rule as isUnclassified(): empty, or CICFlowMeter's "NeedManualLabel"."""
    return label is None or label.strip() == "" or label.strip().lower() == "needmanuallabel"


# --- small value parsers ---------------------------------------------------------------------------------
def _number(text: str | None) -> float | None:
    if text is None:
        return None
    text = text.strip()
    if text == "" or text.lower() in ("nan", "inf", "-inf", "infinity", "-infinity"):
        return None
    try:
        value = float(text)
    except ValueError:
        return None
    return value if math.isfinite(value) else None


def _int(text: str | None) -> int | None:
    value = _number(text)
    return int(value) if value is not None and value == int(value) else None


@lru_cache(maxsize=65536)
def _ip(text: str | None) -> str | None:
    """The address in its standard form (IPv6 shortened, as the packet decoder writes it), or None."""
    try:
        return str(ipaddress.ip_address((text or "").strip()))
    except ValueError:
        return None


@lru_cache(maxsize=1024)
def _protocol(text: str | None) -> tuple[str, str]:
    """(name shown, name the packet decoder uses). "6" -> TCP; "tcp" -> TCP; "47" -> IP/47 (decoder: IP proto 47)."""
    raw = (text or "").strip()
    number = _int(raw)
    if number is not None:
        if number in PROTOCOL_NAMES:
            return PROTOCOL_NAMES[number], PROTOCOL_NAMES[number]
        return f"IP/{number}", f"IP proto {number}"
    upper = raw.upper()
    if upper == "ICMPV6":
        return "ICMPv6", "ICMPv6"
    return upper, upper


def _timestamp(text: str) -> float | str:
    """Epoch seconds from a number (seconds, or ms/µs judged by size) or ISO-8601 text with a time zone.
    Returns an error text instead when the value can't be placed in time without guessing."""
    value = _number(text)
    if value is not None:
        if value > 1e14:          # microseconds
            return value / 1e6
        if value > 1e11:          # milliseconds
            return value / 1e3
        return value
    try:
        parsed = datetime.fromisoformat(text.strip().replace(" ", "T", 1))
    except ValueError:
        return "is not a time the backend can read (use 'flow start us', epoch seconds, or ISO-8601 with a time zone)"
    if parsed.tzinfo is None:
        return "has no time zone (add one, e.g. 2026-12-21T10:00:00Z, or give the 'flow start us' column)"
    return parsed.astimezone(UTC).timestamp()


def _columns(header: list[str], wanted: dict[str, list[str]]) -> dict[str, int]:
    names = [name.strip().lower() for name in header]
    found = {}
    for key, aliases in wanted.items():
        for i, name in enumerate(names):
            if name in aliases:
                found[key] = i
                break
    return found


def _sum(a: float | None, b: float | None) -> int | None:
    return None if a is None and b is None else int((a or 0) + (b or 0))


class _Problems:
    def __init__(self):
        self.items: list[str] = []
        self.count = 0

    def add(self, text: str) -> None:
        self.count += 1
        if len(self.items) < MAX_PROBLEMS:
            self.items.append(text)

    def raise_if_any(self, what: str) -> None:
        if self.count:
            more = f" (first {MAX_PROBLEMS} listed)" if self.count > MAX_PROBLEMS else ""
            raise ResultsError(f"{what}: {self.count} problem{'s' if self.count != 1 else ''} found{more}. "
                               "Nothing was stored.", self.items)


def _open_csv(path: Path) -> tuple[list[str], list[tuple[int, list[str]]]]:
    if not path.is_file():
        raise ResultsError(f"{path.name}: file not found.")
    with open(path, newline="", encoding="utf-8-sig", errors="replace") as fh:
        reader = csv.reader(fh)
        header = next(reader, None)
        if not header:
            raise ResultsError(f"{path.name}: the file is empty.")
        rows = [(n, row) for n, row in enumerate(reader, start=2) if row and any(cell.strip() for cell in row)]
    return header, rows


# --- the three files ---------------------------------------------------------------------------------------
def read_meta(path: Path | None) -> dict:
    if path is None:
        return {}
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    except FileNotFoundError:
        raise ResultsError(f"{Path(path).name}: file not found.") from None
    except (ValueError, UnicodeDecodeError) as exc:
        raise ResultsError(f"{Path(path).name}: not valid JSON ({exc}).") from None
    if not isinstance(data, dict):
        raise ResultsError(f"{Path(path).name}: must be a JSON object.")
    meta = {}
    for key in META_FIELDS:
        value = data.get(key)
        if value is not None:
            meta[key] = str(value)[:200]
    return meta


def _read_predictions(path: Path) -> tuple[bool, list[tuple[int, str | None, str, float | None]]]:
    """Returns (has_flow_id, rows as (row number, flow id, label, confidence))."""
    header, rows = _open_csv(path)
    index = _columns(header, PREDICTION_COLUMNS)
    if "label" not in index:
        raise ResultsError(f"{path.name}: no label column. Expected columns: flow id, label, confidence (optional).")
    problems = _Problems()
    out = []
    for n, row in rows:
        def get(key):
            i = index.get(key)
            return row[i].strip() if i is not None and i < len(row) else None
        label = get("label")
        if is_unclassified(label):
            problems.add(f"row {n}: no label (every flow needs one; 'NeedManualLabel' counts as none).")
            continue
        confidence = _confidence(get("confidence"), n, problems)
        out.append((n, get("flow_id") or None, label, confidence))
    problems.raise_if_any(path.name)
    return "flow_id" in index, out


def _confidence(text: str | None, n: int, problems: _Problems) -> float | None:
    if text is None or text == "":
        return None
    value = _number(text)
    if value is None or not 0 <= value <= 1:
        problems.add(f"row {n}: confidence {text!r} is not a number from 0 to 1.")
        return None
    return value


def read_results(flows_path: Path, predictions_path: Path | None = None, meta_path: Path | None = None) -> Results:
    flows_path = Path(flows_path)
    header, rows = _open_csv(flows_path)
    index = _columns(header, FLOW_COLUMNS)
    missing = [FLOW_COLUMNS[k][0] for k in ("src_ip", "dst_ip", "protocol") if k not in index]
    if "start_us" not in index and "timestamp" not in index:
        missing.append("flow start us (or timestamp)")
    if predictions_path is None and "label" not in index:
        missing.append("label (or a predictions file)")
    if missing:
        raise ResultsError(f"{flows_path.name}: missing column{'s' if len(missing) > 1 else ''}: {', '.join(missing)}.")

    warnings: list[str] = []
    problems = _Problems()
    flows: list[ResultFlow] = []
    flow_ids: list[str | None] = []
    row_numbers: list[int] = []
    repeated_headers = 0
    for n, row in rows:
        def get(key):
            i = index.get(key)
            return row[i].strip() if i is not None and i < len(row) else None
        # CICFlowMeter sometimes repeats the header line inside the file; the dashboard skips those too.
        if (get("src_ip") or "").lower() in FLOW_COLUMNS["src_ip"]:
            repeated_headers += 1
            continue
        src, dst = _ip(get("src_ip")), _ip(get("dst_ip"))
        if src is None or dst is None:
            problems.add(f"row {n}: source or destination IP is not an IP address "
                         f"({get('src_ip')!r} -> {get('dst_ip')!r}).")
            continue
        if not get("protocol"):
            problems.add(f"row {n}: no protocol.")
            continue
        start_us = _number(get("start_us"))
        if start_us is not None:
            ts: float | str = start_us / 1e6
        elif get("timestamp"):
            ts = _timestamp(get("timestamp"))
        else:
            ts = "is empty"
        if isinstance(ts, str):
            problems.add(f"row {n}: the flow start time {ts}.")
            continue
        shown, decoder_name = _protocol(get("protocol"))
        src_port, dst_port = _int(get("src_port")), _int(get("dst_port"))
        key_ports = (src_port, dst_port) if decoder_name in PORTED else (None, None)
        duration_us = _number(get("duration_us"))
        label = get("label")
        flows.append(ResultFlow(
            flow_key="", ts=ts, src_ip=src, src_port=src_port, dst_ip=dst, dst_port=dst_port, protocol=shown,
            duration=duration_us / 1e6 if duration_us is not None and duration_us >= 0 else None,
            packets=_sum(_number(get("fwd_packets")), _number(get("bwd_packets"))),
            bytes=_sum(_number(get("fwd_bytes")), _number(get("bwd_bytes"))),
            label=label or "", confidence=_confidence(get("confidence"), n, problems),
            conversation_key=conversation_key(decoder_name, src, key_ports[0], dst, key_ports[1])))
        flow_ids.append(get("flow_id") or None)
        row_numbers.append(n)
        flows[-1].flow_key = f"row:{n}"
    problems.raise_if_any(flows_path.name)
    if not flows:
        raise ResultsError(f"{flows_path.name}: no flows in the file. Nothing was stored.")
    if repeated_headers:
        warnings.append(f"{repeated_headers} repeated header line{'s were' if repeated_headers > 1 else ' was'} skipped.")

    # The pipeline's own flow ids are kept as flow keys when they name each flow once.
    # (CICFlowMeter's "Flow ID" repeats for flows on the same 5-tuple; then the row number is the key.)
    unique_ids = all(flow_ids) and len(set(flow_ids)) == len(flow_ids)
    if unique_ids:
        for flow, flow_id in zip(flows, flow_ids):
            flow.flow_key = flow_id[:200]

    if predictions_path is not None:
        _attach_predictions(flows, flow_ids if unique_ids else None, Path(predictions_path), warnings)
    else:
        problems = _Problems()
        for flow, n in zip(flows, row_numbers):
            if is_unclassified(flow.label):
                problems.add(f"row {n}: no label (every flow needs one; 'NeedManualLabel' counts as none).")
        problems.raise_if_any(flows_path.name)

    return Results(flows=flows, meta=read_meta(meta_path), warnings=warnings)


def _attach_predictions(flows: list[ResultFlow], flow_ids: list[str] | None, path: Path, warnings: list[str]) -> None:
    """One prediction per flow: matched by flow id when both files have unique ids, otherwise row by row."""
    has_ids, predictions = _read_predictions(path)
    problems = _Problems()
    if has_ids and flow_ids is not None:
        by_id: dict[str, tuple[int, str, float | None]] = {}
        for n, flow_id, label, confidence in predictions:
            if flow_id is None:
                problems.add(f"{path.name} row {n}: no flow id.")
            elif flow_id in by_id:
                problems.add(f"{path.name} row {n}: flow id {flow_id!r} is predicted twice (also row {by_id[flow_id][0]}).")
            else:
                by_id[flow_id] = (n, label, confidence)
        known = set(flow_ids)
        for flow_id, (n, _label, _conf) in by_id.items():
            if flow_id not in known:
                problems.add(f"{path.name} row {n}: flow id {flow_id!r} is not in the flows file.")
        for flow, flow_id in zip(flows, flow_ids):
            match = by_id.get(flow_id)
            if match is None:
                problems.add(f"flow id {flow_id!r} has no prediction.")
            else:
                flow.label, flow.confidence = match[1], match[2] if match[2] is not None else flow.confidence
        problems.raise_if_any("The predictions don't match the flows")
        return
    if len(predictions) != len(flows):
        raise ResultsError(f"The predictions don't match the flows: {len(flows)} flows but {len(predictions)} "
                           "predictions (matched row by row because the files have no unique flow ids). "
                           "Nothing was stored.")
    for flow, (_n, _flow_id, label, confidence) in zip(flows, predictions):
        flow.label = label
        if confidence is not None:
            flow.confidence = confidence
    warnings.append("Predictions were matched to flows row by row (no unique flow ids).")
