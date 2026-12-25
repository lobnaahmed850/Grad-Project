"""Packet Analyzer queries over packet_index, and one packet decoded from the capture file.

The filters are the Packet Analyzer page's own (Frontend/src/pages/PacketAnalyzerPage.jsx):
    ip      part of the source or destination address
    port    source or destination port, exactly
    proto   the Protocol column (DNS, HTTP, TLS, TCP, UDP, ICMP, ARP, ...)
    q       text in the Info column (case-insensitive)
    stream  one conversation key (Follow stream)
"""
from __future__ import annotations

import json
import math
from dataclasses import dataclass

from sqlalchemy import Integer, Select, and_, cast, func, or_, select
from sqlalchemy.orm import Session

from ..config import Settings
from ..errors import ApiError, not_found
from ..models import AnalysisJob, Capture, PacketIndex
from ..packets.decode import decode_frame, display_protocol, packet_key, tcp_flag_text
from ..packets.reader import CaptureDamaged, read_packet

# Same time steps and target bucket count as timeBuckets() in Frontend/src/utils/stats.js (the page asks for 80).
STEPS_MS = [1000, 5000, 10000, 30000, 60000, 300000, 900000, 1800000, 3600000, 3 * 3600000, 6 * 3600000,
            12 * 3600000, 86400000]
BUCKETS_TARGET = 80


@dataclass
class PacketFilters:
    ip: str | None = None
    port: int | None = None
    proto: str | None = None
    q: str | None = None
    stream: str | None = None

    def apply(self, query: Select, capture_id: int) -> Select:
        query = query.where(PacketIndex.capture_id == capture_id)
        if self.ip:
            query = query.where(or_(PacketIndex.src_ip.contains(self.ip.strip(), autoescape=True),
                                    PacketIndex.dst_ip.contains(self.ip.strip(), autoescape=True)))
        if self.port is not None:
            query = query.where(or_(PacketIndex.src_port == self.port, PacketIndex.dst_port == self.port))
        if self.proto:
            query = query.where(PacketIndex.protocol == self.proto)
        if self.q:
            query = query.where(PacketIndex.info.icontains(self.q.strip(), autoescape=True))
        if self.stream:
            query = query.where(PacketIndex.conversation_key == self.stream)
        return query


def indexed_capture(db: Session, capture_id: int) -> Capture:
    """The capture, if its packets are indexed; otherwise a clear 404 / 409."""
    capture = db.get(Capture, capture_id)
    if capture is None:
        raise not_found(f"Capture {capture_id}")
    if capture.packet_count is None:
        job = db.scalar(select(AnalysisJob).where(AnalysisJob.capture_id == capture_id).order_by(AnalysisJob.id.desc()))
        if job is None:
            why = "it has no analysis job (start one with POST /api/captures/{id}/analyze)"
        elif job.state == "failed":
            why = f"its job {job.id} failed: {job.error}"
        else:
            why = f"its job {job.id} is {job.state}"
        raise ApiError(409, "not_indexed", f"The packets of capture {capture_id} aren't available yet: {why}.",
                       {"job_id": job.id if job else None, "job_state": job.state if job else None})
    return capture


def _ms(ts: float | None) -> float | None:
    return None if ts is None else round(ts * 1000, 3)


def packet_row_json(row: PacketIndex) -> dict:
    return {"no": row.packet_no, "ts_ms": _ms(row.ts), "src_ip": row.src_ip, "src_port": row.src_port,
            "dst_ip": row.dst_ip, "dst_port": row.dst_port, "protocol": row.protocol, "length": row.original_len,
            "captured_length": row.captured_len, "info": row.info, "conversation_key": row.conversation_key}


def capture_packet_info(capture: Capture) -> dict:
    return {"id": capture.id, "file_name": capture.file_name, "format": capture.format,
            "packet_count": capture.packet_count, "total_bytes": capture.total_bytes,
            "snap_length": capture.snap_length, "first_ts_ms": _ms(capture.first_ts), "last_ts_ms": _ms(capture.last_ts),
            "warnings": json.loads(capture.index_warnings) if capture.index_warnings else []}


# --- one packet, decoded from the file -------------------------------------------------------------
def tcpdump_filter(p: dict) -> str:
    """This packet's conversation as a tcpdump filter (filterFor() in PacketDetail.jsx)."""
    parts = []
    proto = (p["proto"] or "").lower()
    if proto in ("tcp", "udp", "icmp"):
        parts.append(proto)
    if p["src_ip"] and p["dst_ip"]:
        parts.append(f"host {p['src_ip']} and host {p['dst_ip']}")
    if p["src_port"] is not None and p["dst_port"] is not None:
        parts.append(f"port {p['src_port']} and port {p['dst_port']}")
    return " and ".join(parts)


def packet_detail(db: Session, settings: Settings, capture: Capture, packet_no: int) -> dict:
    row = db.get(PacketIndex, (capture.id, packet_no))
    if row is None:
        raise not_found(f"Packet {packet_no} of capture {capture.id}")
    try:
        data = read_packet(settings.capture_path / capture.path, row.byte_offset, row.captured_len)
    except (OSError, CaptureDamaged) as exc:
        raise ApiError(409, "capture_file_unreadable",
                       f"The capture file can't be read ({exc}). Run the job again or upload the capture again.") from None
    p = decode_frame(data)
    detail = {key: p.get(key) for key in (
        "proto", "app", "info", "src_ip", "dst_ip", "src_port", "dst_port", "eth_src", "eth_dst", "vlan",
        "ether_type", "ip_version", "ttl", "ip_length", "ip_id", "dont_fragment", "fragment_offset", "proto_num",
        "tcp_flags", "seq", "ack", "window", "payload_len", "icmp_type", "icmp_code")}
    detail["flag_text"] = tcp_flag_text(p["tcp_flags"]) if p.get("tcp_flags") is not None else None
    return {"no": row.packet_no, "ts_ms": _ms(row.ts), "length": row.original_len, "captured_length": row.captured_len,
            "truncated": row.captured_len < row.original_len, "snap_length": capture.snap_length,
            "capture_id": capture.id, "capture_file_name": capture.file_name, "protocol": display_protocol(p),
            "conversation_key": packet_key(p), "tcpdump_filter": tcpdump_filter(p), "decoded": detail,
            "bytes_hex": data.hex()}


# --- statistics (the panels under the packet table) ------------------------------------------------
def _top(db: Session, query: Select, limit: int) -> list:
    return db.execute(query.limit(limit)).all()


def packet_stats(db: Session, capture: Capture, filters: PacketFilters) -> dict:
    base = filters.apply(select(PacketIndex), capture.id).subquery()
    c = base.c
    packets, total, first, last = db.execute(
        select(func.count(), func.coalesce(func.sum(c.original_len), 0), func.min(c.ts), func.max(c.ts))).one()
    # Ties are broken by first appearance, as the browser's Map-based counts do.
    protocols = _top(db, select(c.protocol, func.count().label("n")).group_by(c.protocol)
                     .order_by(func.count().desc(), func.min(c.packet_no)), 8)
    by_packets = _top(db, select(c.src_ip, func.count().label("n")).where(c.src_ip.is_not(None)).group_by(c.src_ip)
                      .order_by(func.count().desc(), func.min(c.packet_no)), 6)
    by_bytes = _top(db, select(c.src_ip, func.sum(c.original_len).label("n")).where(c.src_ip.is_not(None))
                    .group_by(c.src_ip).order_by(func.sum(c.original_len).desc(), func.min(c.packet_no)), 6)
    ports = _top(db, select(c.dst_port, func.count().label("n")).where(c.dst_port.is_not(None)).group_by(c.dst_port)
                 .order_by(func.count().desc(), func.min(c.packet_no)), 6)

    buckets = {"bucket_ms": None, "rows": []}
    if packets:
        lo, hi = first * 1000, last * 1000
        span = max(1, hi - lo)
        bucket = next((s for s in STEPS_MS if span / s <= BUCKETS_TARGET), None) \
            or math.ceil(span / BUCKETS_TARGET / 86400000) * 86400000
        start = math.floor(lo / bucket) * bucket
        index = cast((c.ts * 1000 - start) / bucket, Integer)          # floor, since the values are >= 0
        counts = {i: (n, b) for i, n, b in db.execute(
            select(index, func.count(), func.sum(c.original_len)).group_by(index))}
        rows, t, i = [], start, 0
        while t <= hi:
            n, b = counts.get(i, (0, 0))
            rows.append({"t": t, "packets": n, "bytes": b})
            t += bucket
            i += 1
        buckets = {"bucket_ms": bucket, "rows": rows}

    options = db.scalars(select(PacketIndex.protocol).where(PacketIndex.capture_id == capture.id)
                         .group_by(PacketIndex.protocol).order_by(PacketIndex.protocol)).all()
    return {
        "packets": packets, "bytes": total, "first_ts_ms": _ms(first), "last_ts_ms": _ms(last),
        "duration_ms": None if first is None else round((last - first) * 1000, 3),
        "protocols": [{"name": name, "packets": n} for name, n in protocols],
        "talkers_by_packets": [{"ip": ip, "packets": n} for ip, n in by_packets],
        "talkers_by_bytes": [{"ip": ip, "bytes": n} for ip, n in by_bytes],
        "ports": [{"port": port, "packets": n} for port, n in ports],
        "buckets": buckets,
        "protocol_options": list(options),     # for the protocol chips: every protocol in the capture
    }


def stream_summary(db: Session, capture: Capture, key: str) -> dict | None:
    c = PacketIndex
    row = db.execute(select(func.count(), func.sum(c.original_len), func.min(c.ts), func.max(c.ts), func.min(c.packet_no))
                     .where(and_(c.capture_id == capture.id, c.conversation_key == key))).one()
    if not row[0]:
        return None
    proto, a, b = key.split("|", 2) if key.count("|") >= 2 else (None, None, None)
    return {"key": key, "protocol": proto, "endpoints": [a, b], "packets": row[0], "bytes": row[1],
            "first_ts_ms": _ms(row[2]), "last_ts_ms": _ms(row[3]), "duration_ms": round((row[3] - row[2]) * 1000, 3),
            "first_packet_no": row[4]}
