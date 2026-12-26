"""The indexing stage: one row per packet in packet_index, for the Packet Analyzer.

For each packet it stores where its bytes are (byte offset, lengths), its time, addresses, ports, the
protocol and the one-line info the dashboard shows, and its conversation key. The packet bytes stay in
the capture file and are read back on demand. No features are computed here.

Rows are written in batches of 5,000, each in its own short transaction, so the API stays responsive.
The capture's packet_count is set only at the very end: until then the capture counts as "not indexed"
and the packet endpoints refuse it. If anything fails, the job runner deletes the rows written so far.
"""
from __future__ import annotations

import json

from sqlalchemy import insert, update

from ..jobs.stages import JobError
from ..models import Capture, PacketIndex
from .decode import decode_frame, display_protocol, packet_key
from .reader import CaptureDamaged, ReadInfo, iter_records

BATCH = 5000
INFO_MAX = 300


def index_capture(ctx) -> None:
    path = ctx.capture_path
    size = path.stat().st_size
    info = ReadInfo()
    rows: list[dict] = []
    count = total_bytes = 0
    first = last = None
    table = PacketIndex.__table__

    def flush() -> None:
        with ctx.session_factory() as db:
            db.execute(insert(table), rows)
            db.commit()
        rows.clear()

    try:
        for no, ts, offset, cap_len, orig_len, frame in iter_records(path, info):
            p = decode_frame(frame)
            rows.append({"capture_id": ctx.capture.id, "packet_no": no, "byte_offset": offset, "ts": ts,
                         "captured_len": cap_len, "original_len": orig_len, "protocol": display_protocol(p),
                         "src_ip": p["src_ip"], "src_port": p["src_port"], "dst_ip": p["dst_ip"],
                         "dst_port": p["dst_port"], "info": p["info"][:INFO_MAX], "conversation_key": packet_key(p)})
            count += 1
            total_bytes += orig_len
            first = ts if first is None or ts < first else first
            last = ts if last is None or ts > last else last
            if len(rows) >= BATCH:
                flush()
                ctx.progress(offset / size)
                ctx.check_cancel()
        if rows:
            flush()
    except CaptureDamaged as exc:
        raise JobError(f"The capture file is damaged: {exc}. No packets were kept.") from None

    if count == 0:
        info.warnings.append("The file has no packets.")
    with ctx.session_factory() as db:
        db.execute(update(Capture).where(Capture.id == ctx.capture.id).values(
            packet_count=count, first_ts=first, last_ts=last, total_bytes=total_bytes,
            snap_length=info.snap_length, index_warnings=json.dumps(info.warnings) if info.warnings else None))
        db.commit()
    ctx.progress(1.0)
    ctx.log(f"Indexed {count} packets ({info.format}, snap length {info.snap_length}, {total_bytes} bytes on the wire)")
    for warning in info.warnings:
        ctx.log(f"Warning: {warning}")
