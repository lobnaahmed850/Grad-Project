"""The numbers behind Overview, Analytics, Devices and the network map.

Each function does in SQL what the page does in the browser over the flows left after the global filters
(Frontend/src/hooks/useFilters.jsx), so the backend shows the same numbers the dashboard computed:
    OverviewPage.jsx, AnalyticsPage.jsx (+ analytics/ComparePeriods.jsx), utils/deviceStats.js,
    DeviceDetailPage.jsx, network-map/buildGraph.js, helpers in utils/stats.js.

Two details matter for "the same numbers":
  * Ties. The pages sort with JavaScript's stable sort, so equal counts keep the order in which the key
    first appeared in the flow list (oldest flow first). Every top list here breaks ties the same way, with
    `rn` = the flow's position in the filtered list (ORDER BY ts, id).
  * Alerts under filters. The dashboard groups the *filtered* flows into alerts, so "alerts in the filters"
    are the stored alerts that have at least one matching flow, with first/last seen and counts taken from
    those flows only.
"""
from __future__ import annotations

import functools
import math
import uuid
from dataclasses import dataclass

from sqlalchemy import Column, Integer, MetaData, Select, Table, case, cast, desc, func, insert, or_, select
from sqlalchemy.orm import Session

from ..models import Alert, AlertFlow, Flow
from .flows import FlowFilters, ms
from .topology import Topology

TOP = 6
STEPS_MS = [1000, 5000, 10000, 30000, 60000, 300000, 900000, 1800000, 3600000, 3 * 3600000, 6 * 3600000,
            12 * 3600000, 86400000]
TIME_RANGES_MS = {"all": None, "5m": 5 * 60000, "15m": 15 * 60000, "1h": 3600000, "6h": 6 * 3600000,
                  "24h": 24 * 3600000}
DURATION_EDGES_MS = [0, 1, 10, 100, 1000, 10000, 60000, math.inf]
DURATION_NAMES = ["<1 ms", "<10 ms", "<100 ms", "<1 s", "<10 s", "<60 s", "≥60 s"]
ACTIVE_MS = 10 * 60000      # buildGraph: alerts in the last 10 minutes of data are "active"
RECENT_MS = 5 * 60000       # buildGraph: a device seen in the last 5 minutes is "Active"


# --- the global filters --------------------------------------------------------------------------------
@dataclass
class GlobalFilters:
    """The top bar's filters. A time window (from/to) wins over a range, as in the dashboard."""
    run_id: int | None = None
    capture_id: int | None = None
    range: str = "all"
    from_ms: float | None = None
    to_ms: float | None = None
    src_ip: str | None = None
    dst_ip: str | None = None
    proto: str | None = None
    label: str | None = None

    def flow_filters(self, newest_ms: float | None) -> FlowFilters:
        from_ms, to_ms = self.from_ms, self.to_ms
        if from_ms is None and to_ms is None and TIME_RANGES_MS.get(self.range) and newest_ms is not None:
            from_ms = newest_ms - TIME_RANGES_MS[self.range]       # counted back from the newest record
        return FlowFilters(run_id=self.run_id, capture_id=self.capture_id, src_ip=self.src_ip, dst_ip=self.dst_ip,
                           proto=self.proto, label=self.label, from_ms=from_ms, to_ms=to_ms)


def newest_ms(db: Session) -> float | None:
    """The newest flow of all (not only the filtered ones): what time ranges count back from."""
    return ms(db.scalar(select(func.max(Flow.ts))))


_FLOW_COLUMNS = ("id", "ts", "src_ip", "src_port", "dst_ip", "dst_port", "protocol", "duration", "packets", "bytes",
                 "label", "status", "run_id")


def filtered(db: Session, filters: FlowFilters) -> Table:
    """The filtered flows with their position in the list (rn), computed once into a temporary table.
    (A page runs ~10 aggregates over them; as a subquery, each one re-ran the filter and the numbering.)
    Dropped when the endpoint function returns (see temp_tables)."""
    name = f"tmp_flows_{uuid.uuid4().hex[:12]}"
    columns = [Column(c.name, c.type, primary_key=c.name == "id") for c in Flow.__table__.columns if c.name in _FLOW_COLUMNS]
    table = Table(name, MetaData(), *columns, Column("rn", Integer, index=True), prefixes=["TEMPORARY"])
    table.create(db.connection())
    query = select(*(getattr(Flow, c) for c in _FLOW_COLUMNS),
                   func.row_number().over(order_by=(Flow.ts, Flow.id)).label("rn"))
    db.execute(insert(table).from_select([*_FLOW_COLUMNS, "rn"], filters.apply(query)))
    db.info.setdefault("ng_temp_tables", []).append(table)
    return table


def temp_tables(fn):
    """Drops the temporary tables an endpoint function created, however it ends."""
    @functools.wraps(fn)
    def wrapper(db: Session, *args, **kwargs):
        created = db.info.setdefault("ng_temp_tables", [])
        mark = len(created)
        try:
            return fn(db, *args, **kwargs)
        finally:
            for table in created[mark:]:
                table.drop(db.connection(), checkfirst=True)
            del created[mark:]
    return wrapper


# --- small helpers like utils/stats.js -----------------------------------------------------------------
def malicious(f):
    return f.c.status == "malicious"


def top(db: Session, f, key, value=None, where=None, limit: int = TOP) -> list[dict]:
    """topEntries(countBy(...)) or, with value, topEntries(sumByKey(...)): null keys (and null values) skipped."""
    agg = func.count() if value is None else func.sum(value)
    query = select(key.label("key"), agg.label("value")).select_from(f).where(key.is_not(None))
    if value is not None:
        query = query.where(value.is_not(None))
    if where is not None:
        query = query.where(where)
    query = query.group_by(key).order_by(desc("value"), func.min(f.c.rn)).limit(limit)
    return [{"key": r.key, "value": r.value} for r in db.execute(query)]


def label_order(labels) -> list[str]:
    """orderLabels(): benign first, then by name (localeCompare: case-insensitive, lower case first on ties)."""
    def rank(label: str) -> tuple:
        return (0 if label.strip().lower() == "benign" else 1, label.casefold(), label.swapcase())
    return sorted(set(labels), key=rank)


def totals(db: Session, f) -> dict:
    row = db.execute(select(
        func.count().label("flows"), func.sum(f.c.packets).label("packets"), func.sum(f.c.bytes).label("bytes"),
        func.count(f.c.bytes).label("with_bytes"), func.count(func.distinct(f.c.src_ip)).label("sources"),
        func.count(func.distinct(f.c.dst_ip)).label("targets"),
        func.coalesce(func.sum(cast(malicious(f), Integer)), 0).label("malicious"),
        func.count(f.c.duration).label("with_duration"),
    ).select_from(f)).one()
    data = dict(row._mapping)
    data["malicious_share"] = data["malicious"] / data["flows"] if data["flows"] else None
    data["unclassified"] = 0          # every stored flow has a label (results without one are refused)
    return data


def _t_ms(column):
    """Epoch ms as the API sends them (3 decimals), so buckets fall where the page puts them."""
    return func.round(column * 1000, 3)


def time_buckets(db: Session, f, series: list[str], target: int = 90) -> dict:
    """timeBuckets(): bucket size from the same steps, empty buckets kept; per-label counts for `series`."""
    lo, hi = db.execute(select(func.min(_t_ms(f.c.ts)), func.max(_t_ms(f.c.ts))).select_from(f)).one()
    if lo is None:
        return {"bucket_ms": None, "rows": []}
    span = max(1, hi - lo)
    bucket = next((step for step in STEPS_MS if span / step <= target), None) \
        or math.ceil(span / target / 86400000) * 86400000
    start = math.floor(lo / bucket) * bucket
    out = []
    t = start
    while t <= hi:
        out.append({"t": t, "total": 0, "malicious": 0, "benign": 0, "unclassified": 0, "packets": 0, "bytes": 0,
                    "labels": {label: 0 for label in series}})
        t += bucket
    index = cast((_t_ms(f.c.ts) - start) / bucket, Integer)      # never negative, so the cast is floor()
    wanted = set(series)
    for r in db.execute(select(index.label("i"), f.c.status, f.c.label, func.count().label("n"),
                               func.coalesce(func.sum(f.c.packets), 0).label("packets"),
                               func.coalesce(func.sum(f.c.bytes), 0).label("bytes"))
                        .select_from(f).where(f.c.ts.is_not(None)).group_by(index, f.c.status, f.c.label)):
        row = out[r.i]
        row["total"] += r.n
        row[r.status] += r.n
        row["packets"] += r.packets
        row["bytes"] += r.bytes
        if r.label in wanted:
            row["labels"][r.label] += r.n
    return {"bucket_ms": bucket, "rows": out}


def labels_in(db: Session, f, where=None) -> list[str]:
    query = select(f.c.label).select_from(f).distinct()
    if where is not None:
        query = query.where(where)
    return label_order(db.scalars(query).all())


def alert_groups(db: Session, f, where=None) -> Select:
    """Stored alerts with at least one filtered flow, with counts and times over those flows only."""
    query = select(Alert.id, Alert.label, Alert.src_ip, Alert.dst_ip, Alert.status, Alert.assignee, Alert.severity,
                   func.count().label("flows"), func.min(f.c.ts).label("first_seen"), func.max(f.c.ts).label("last_seen"),
                   func.sum(f.c.packets).label("packets"), func.sum(f.c.bytes).label("bytes"),
                   func.min(f.c.rn).label("first_rn")) \
        .select_from(AlertFlow).join(f, f.c.id == AlertFlow.flow_id).join(Alert, Alert.id == AlertFlow.alert_id) \
        .group_by(Alert.id)
    if where is not None:
        query = query.where(where)
    return query


def group_json(r) -> dict:
    return {"id": r.id, "label": r.label, "src_ip": r.src_ip, "dst_ip": r.dst_ip, "status": r.status,
            "assignee": r.assignee, "severity": r.severity, "flow_count": r.flows, "packets": r.packets,
            "bytes": r.bytes, "first_seen_ms": ms(r.first_seen), "last_seen_ms": ms(r.last_seen)}


def flows_by_ids(db: Session, ids: list[int]) -> list[dict]:
    rows = {r.id: r for r in db.execute(select(Flow).where(Flow.id.in_(ids))).scalars()}
    return [flow_row_json(rows[i]) for i in ids]


def flow_row_json(r) -> dict:
    return {"id": r.id, "run_id": r.run_id, "flow_key": r.flow_key, "ts_ms": ms(r.ts), "src_ip": r.src_ip,
            "src_port": r.src_port, "dst_ip": r.dst_ip, "dst_port": r.dst_port, "protocol": r.protocol,
            "duration_ms": None if r.duration is None else round(r.duration * 1000, 3), "packets": r.packets,
            "bytes": r.bytes, "label": r.label, "status": r.status, "confidence": r.confidence}


def per_ip(db: Session, f) -> dict[str, dict]:
    """Per address, counting each flow once per end (as `for ip of [flow.srcIp, flow.dstIp]` in the pages):
    flows, packets, bytes, malicious flows, last seen, and where it first appeared (pos), in that order."""
    out: dict[str, dict] = {}
    for column, side in ((f.c.src_ip, 0), (f.c.dst_ip, 1)):
        for r in db.execute(select(
                column.label("ip"), func.count().label("flows"), func.coalesce(func.sum(f.c.packets), 0).label("packets"),
                func.sum(f.c.bytes).label("bytes"), func.coalesce(func.sum(cast(malicious(f), Integer)), 0).label("malicious"),
                func.max(f.c.ts).label("last"), func.min(f.c.rn).label("rn"))
                .select_from(f).where(column.is_not(None)).group_by(column)):
            row = out.setdefault(r.ip, {"flows": 0, "packets": 0, "bytes": None, "malicious": 0, "last": None,
                                        "pos": math.inf})
            row["flows"] += r.flows
            row["packets"] += r.packets
            row["malicious"] += r.malicious
            if r.bytes is not None:
                row["bytes"] = (row["bytes"] or 0) + r.bytes
            if r.last is not None:
                row["last"] = r.last if row["last"] is None else max(row["last"], r.last)
            row["pos"] = min(row["pos"], r.rn * 2 + side)
    return dict(sorted(out.items(), key=lambda item: item[1]["pos"]))


# --- Overview ------------------------------------------------------------------------------------------
@temp_tables
def overview(db: Session, gf: GlobalFilters) -> dict:
    newest = newest_ms(db)
    f = filtered(db, gf.flow_filters(newest))
    data = totals(db, f)
    series = labels_in(db, f)
    groups = alert_groups(db, f).subquery()
    alert_counts = db.execute(select(func.count(), func.coalesce(func.sum(cast(groups.c.status != "closed", Integer)), 0))
                              .select_from(groups)).one()
    proto_bytes = {r.protocol: r.bytes for r in db.execute(
        select(f.c.protocol, func.sum(f.c.bytes).label("bytes")).select_from(f).group_by(f.c.protocol))}
    seen = [(ip, r["last"], r["pos"]) for ip, r in per_ip(db, f).items() if r["last"] is not None]
    active = sorted(seen, key=lambda item: (-item[1], item[2]))[:8]
    latest_malicious = db.scalars(select(f.c.id).where(malicious(f)).order_by(f.c.rn.desc()).limit(8)).all()
    return {
        **data, "newest_ms": newest, "alerts": alert_counts[0], "open_alerts": alert_counts[1],
        "labels": series, "buckets": time_buckets(db, f, series),
        "protocols": [{"protocol": p["key"], "flows": p["value"], "bytes": proto_bytes.get(p["key"])}
                      for p in top(db, f, f.c.protocol)],
        "top_sources": top(db, f, f.c.src_ip), "top_targets": top(db, f, f.c.dst_ip),
        "top_ports": top(db, f, f.c.dst_port),
        "latest_alerts": [group_json(r) for r in db.execute(
            alert_groups(db, f).order_by(desc("last_seen"), func.min(f.c.rn)).limit(6))],
        "latest_malicious": flows_by_ids(db, list(latest_malicious)),
        "active_devices": [{"ip": ip, "last_seen_ms": ms(ts)} for ip, ts, _pos in active],
    }


# --- Analytics -----------------------------------------------------------------------------------------
@temp_tables
def analytics(db: Session, gf: GlobalFilters) -> dict:
    newest = newest_ms(db)
    f = filtered(db, gf.flow_filters(newest))
    data = totals(db, f)
    attack = labels_in(db, f, malicious(f))
    by_label = {r.label: r.n for r in db.execute(select(f.c.label, func.count().label("n")).select_from(f)
                                                   .where(malicious(f)).group_by(f.c.label))}
    duration_ms = func.round(f.c.duration * 1000, 3)            # as the API sends it
    band = case(*[(duration_ms < edge, i) for i, edge in enumerate(DURATION_EDGES_MS[1:-1])],
                else_=len(DURATION_NAMES) - 1)
    durations = [0] * len(DURATION_NAMES)
    for i, n in db.execute(select(band, func.count()).select_from(f)
                           .where(f.c.duration.is_not(None), duration_ms >= 0).group_by(band)):
        durations[i] = n
    protocols = db.execute(select(
        f.c.protocol, func.count().label("flows"), func.coalesce(func.sum(f.c.packets), 0).label("packets"),
        func.sum(f.c.bytes).label("bytes"), func.coalesce(func.sum(cast(malicious(f), Integer)), 0).label("malicious"))
        .select_from(f).group_by(f.c.protocol).order_by(func.min(f.c.rn))).all()
    labels = db.execute(select(
        f.c.label, func.min(f.c.status).label("status"), func.count().label("flows"),
        func.coalesce(func.sum(f.c.packets), 0).label("packets"), func.sum(f.c.bytes).label("bytes"),
        func.count(func.distinct(f.c.src_ip)).label("sources"), func.count(func.distinct(f.c.dst_ip)).label("targets"),
        func.min(f.c.ts).label("first"), func.max(f.c.ts).label("last"))
        .select_from(f).group_by(f.c.label).order_by(func.min(f.c.rn))).all()
    return {
        **data, "newest_ms": newest, "label_count": len(labels), "attack_labels": attack,
        "buckets": time_buckets(db, f, attack),
        "distribution": [{"label": label, "value": by_label.get(label, 0)} for label in attack],
        "top_attackers": top(db, f, f.c.src_ip, where=malicious(f)),
        "talkers_bytes": top(db, f, f.c.src_ip, value=f.c.bytes),
        "talkers_packets": top(db, f, f.c.src_ip, value=f.c.packets),
        "destinations": top(db, f, f.c.dst_ip),
        "ports": top(db, f, f.c.dst_port),
        "target_ports": top(db, f, f.c.dst_port, where=malicious(f)),
        "durations": [{"name": n, "value": v} for n, v in zip(DURATION_NAMES, durations)],
        "has_durations": data["with_duration"] > 0,
        "protocols": [dict(r._mapping) for r in protocols],
        "labels": [{"label": r.label, "status": r.status, "flows": r.flows, "packets": r.packets, "bytes": r.bytes,
                    "sources": r.sources, "targets": r.targets, "first_ms": ms(r.first), "last_ms": ms(r.last)}
                   for r in labels],
    }


@temp_tables
def summary(db: Session, filters: FlowFilters) -> dict:
    """summarize() in ComparePeriods.jsx."""
    f = filtered(db, filters)
    t = totals(db, f)
    proto = top(db, f, f.c.protocol, limit=1)
    port = top(db, f, f.c.dst_port, limit=1)
    mean = db.scalar(select(func.avg(f.c.duration)).select_from(f))
    return {"flows": t["flows"], "packets": t["packets"], "bytes": t["bytes"], "malicious": t["malicious"],
            "unclassified": 0, "sources": t["sources"], "targets": t["targets"],
            "protocol": proto[0]["key"] if proto else None, "port": port[0]["key"] if port else None,
            "duration_ms": None if mean is None else mean * 1000}


@temp_tables
def compare(db: Session, gf: GlobalFilters, mode: str, run_a: int | None, run_b: int | None) -> dict:
    """ComparePeriods: two runs, or the time window (default: the newer half of the data) against the same
    length just before it. Like the panel, the window mode uses only the run and time filters."""
    if mode == "runs":
        runs = db.scalars(select(Flow.run_id).distinct().order_by(Flow.run_id)).all()
        a = run_a if run_a is not None else (runs[-1] if runs else None)
        b = run_b if run_b is not None else (runs[-2] if len(runs) > 1 else a)
        return {"mode": "runs",
                "a": {"run_id": a, **summary(db, FlowFilters(run_id=a if a is not None else -1))},
                "b": {"run_id": b, **summary(db, FlowFilters(run_id=b if b is not None else -1))}}
    newest = newest_ms(db)
    base = FlowFilters(run_id=gf.run_id, capture_id=gf.capture_id)
    first = ms(db.scalar(base.apply(select(func.min(Flow.ts)))))
    if first is None:
        return {"mode": "window", "a": None, "b": None}
    window = gf.flow_filters(newest)
    last = newest if newest is not None else first
    to = window.to_ms if window.to_ms is not None else last
    frm = window.from_ms if window.from_ms is not None else first + (last - first) / 2
    length = max(1, to - frm)

    def period(start, end):
        return {"from_ms": start, "to_ms": end,
                **summary(db, FlowFilters(run_id=gf.run_id, capture_id=gf.capture_id, from_ms=start, to_ms=end))}
    return {"mode": "window", "a": period(frm, to), "b": period(frm - length, frm - 1)}


# --- Devices -------------------------------------------------------------------------------------------
@temp_tables
def device_rows(db: Session, gf: GlobalFilters, topo: Topology) -> dict:
    """deviceRows(): every lab device, then each other address seen, with flows / malicious / packets / bytes /
    alerts / last seen. A flow counts once for each end (both ends on one device count twice, as in the page)."""
    newest = newest_ms(db)
    f = filtered(db, gf.flow_filters(newest))
    rows: dict[str, dict] = {}

    def ensure(ip: str) -> dict:
        info = topo.device_info(ip)
        key = info["id"] if info["known"] else ip
        if key not in rows:
            ips = topo.device_ips(info) if info["known"] else [ip]
            rows[key] = {**info, "segment_name": topo.segment_name(info["segment"]), "ips": ips, "flows": 0,
                         "malicious": 0, "packets": 0, "bytes": None, "alerts": 0, "last_seen_ms": None}
        return rows[key]

    for device in topo.devices:
        ensure(device["ip"])
    for ip, a in per_ip(db, f).items():
        row = ensure(ip)
        row["flows"] += a["flows"]
        row["packets"] += a["packets"]
        row["malicious"] += a["malicious"]
        if a["last"] is not None:
            row["last_seen_ms"] = max(row["last_seen_ms"] or 0, ms(a["last"]))
        if a["bytes"] is not None:
            row["bytes"] = (row["bytes"] or 0) + a["bytes"]
    for g in db.execute(alert_groups(db, f).order_by(func.min(f.c.rn))):
        for ip in dict.fromkeys((g.src_ip, g.dst_ip)):
            ensure(ip)["alerts"] += 1
    return {"newest_ms": newest, "devices_in_file": len(topo.devices), "items": list(rows.values())}


@temp_tables
def device_detail(db: Session, gf: GlobalFilters, topo: Topology, ip: str, with_benign: bool = False) -> dict:
    """DeviceDetailPage: the device's flows (either end on any of its addresses), partners, alerts, timeline."""
    newest = newest_ms(db)
    device = topo.device_info(ip)
    ips = topo.device_ips(device) if device["known"] else [ip]
    mine = gf.flow_filters(newest)
    f_all = filtered(db, mine)
    f = select(f_all).where(or_(f_all.c.src_ip.in_(ips), f_all.c.dst_ip.in_(ips))).subquery("m")
    data = totals(db, f)
    benign = db.scalar(select(func.count()).select_from(f).where(f.c.status == "benign"))
    series = labels_in(db, f)
    outbound = f.c.src_ip.in_(ips)
    peer = case((outbound, f.c.dst_ip), else_=f.c.src_ip)
    partners = db.execute(select(
        peer.label("ip"), func.coalesce(func.sum(cast(outbound, Integer)), 0).label("out"),
        func.coalesce(func.sum(cast(~outbound, Integer)), 0).label("in_"),
        func.coalesce(func.sum(cast(malicious(f), Integer)), 0).label("malicious"))
        .select_from(f).group_by(peer).order_by(func.min(f.c.rn))).all()
    ports: dict[str, list] = {}
    for r in db.execute(select(peer.label("ip"), f.c.dst_port, func.count().label("n")).select_from(f)
                        .where(f.c.dst_port.is_not(None)).group_by(peer, f.c.dst_port)
                        .order_by(peer, desc("n"), func.min(f.c.rn))):
        ports.setdefault(r.ip, []).append(r.dst_port)
    groups = db.execute(alert_groups(db, f_all, or_(Alert.src_ip.in_(ips), Alert.dst_ip.in_(ips)))
                        .order_by(desc("last_seen"), func.min(f_all.c.rn))).all()
    timeline_q = select(f.c.id).order_by(f.c.ts.desc(), f.c.rn).limit(60)
    if not with_benign:
        timeline_q = timeline_q.where(malicious(f))
    return {
        "device": {**device, "ips": ips, "segment_name": topo.segment_name(device["segment"])},
        "newest_ms": newest, "flows": data["flows"], "packets": data["packets"], "bytes": data["bytes"],
        "benign": benign, "malicious": data["malicious"], "alerts": len(groups),
        "last_seen_ms": ms(db.scalar(select(func.max(f.c.ts)).select_from(f))),
        "labels": series, "buckets": time_buckets(db, f, series),
        "partners": [{"ip": r.ip, "out": r.out, "in": r.in_, "total": r.out + r.in_, "malicious": r.malicious,
                      "top_ports": ports.get(r.ip, [])[:3]} for r in partners],
        "alert_list": [group_json(g) for g in groups],
        "timeline": flows_by_ids(db, list(db.scalars(timeline_q))),
    }


# --- Network map ---------------------------------------------------------------------------------------
@temp_tables
def network_map(db: Session, gf: GlobalFilters, topo: Topology) -> dict:
    """buildGraph()'s data: each device's status, the communication between device pairs, and the addresses
    outside the lab file. Positions and colours stay in the page."""
    newest = newest_ms(db)
    f = filtered(db, gf.flow_filters(newest))
    now = newest   # the page uses Date.now() when there is no data at all; then nothing is recent anyway

    attacking, targeted, alerted = set(), set(), set()
    if now is not None:
        for g in db.execute(alert_groups(db, f)):
            if g.last_seen is None or ms(g.last_seen) < now - ACTIVE_MS:
                continue
            alerted.update((g.src_ip, g.dst_ip))
            attacking.add(g.src_ip)
            targeted.add(g.dst_ip)
    ip_stats = per_ip(db, f)
    last_seen = {ip: a["last"] for ip, a in ip_stats.items() if a["last"] is not None}

    devices = []
    for d in topo.devices:
        ips = topo.device_ips(d)
        seen = max([ms(last_seen[ip]) for ip in ips if ip in last_seen] or [0])
        if seen:
            status = "Active" if now is not None and seen >= now - RECENT_MS else "Idle"
        else:
            status = "Router" if d["type"] == "router" else "No traffic in the data"
        if any(ip in attacking for ip in ips):
            status = "Source of an active alert"
        if any(ip in targeted for ip in ips):
            status = "Target of an active alert"
        devices.append({"id": d["id"], "ips": ips, "last_seen_ms": seen or None, "status": status,
                        "in_active_alert": any(ip in alerted for ip in ips)})

    # Communication per device pair (by any of a device's addresses).
    node = {ip: d["id"] for ip, d in topo.by_ip.items()}
    pairs: dict[tuple, dict] = {}
    for r in db.execute(select(f.c.src_ip, f.c.dst_ip, func.count().label("n"),
                               func.coalesce(func.sum(cast(malicious(f), Integer)), 0).label("m"),
                               func.min(f.c.rn).label("rn"))
                        .select_from(f).group_by(f.c.src_ip, f.c.dst_ip).order_by(func.min(f.c.rn))):
        source, target = node.get(r.src_ip), node.get(r.dst_ip)
        if not source or not target or source == target:
            continue
        pair = pairs.setdefault((source, target), {"source": source, "target": target, "total": 0, "malicious": 0,
                                                   "labels": {}, "last_malicious_ms": None, "rn": r.rn})
        pair["total"] += r.n
        pair["malicious"] += r.m
    for r in db.execute(select(f.c.src_ip, f.c.dst_ip, f.c.label, func.count().label("n"),
                               func.max(f.c.ts).label("last"), func.min(f.c.rn).label("rn"))
                        .select_from(f).where(malicious(f)).group_by(f.c.src_ip, f.c.dst_ip, f.c.label)):
        pair = pairs.get((node.get(r.src_ip), node.get(r.dst_ip)))
        if pair is None:
            continue
        entry = pair["labels"].setdefault(r.label, {"count": 0, "rn": r.rn})
        entry["count"] += r.n
        entry["rn"] = min(entry["rn"], r.rn)
        if r.last is not None:
            pair["last_malicious_ms"] = max(pair["last_malicious_ms"] or 0, ms(r.last))
    links = []
    for pair in sorted(pairs.values(), key=lambda p: p["rn"]):
        labels = sorted(pair["labels"].items(), key=lambda item: (-item[1]["count"], item[1]["rn"]))
        recent = pair["last_malicious_ms"] is not None and now is not None and pair["last_malicious_ms"] >= now - ACTIVE_MS
        links.append({"source": pair["source"], "target": pair["target"], "total": pair["total"],
                      "malicious": pair["malicious"], "label": labels[0][0] if labels else None,
                      "label_flows": labels[0][1]["count"] if labels else 0,
                      "last_malicious_ms": pair["last_malicious_ms"], "recent": recent})

    outside = [ip for ip in ip_stats if ip not in topo.by_ip]
    return {"newest_ms": newest, "devices": devices, "links": links, "outside": outside}


# --- filter choices ------------------------------------------------------------------------------------
def filter_options(db: Session) -> dict:
    """What the top bar's Filters menu offers: runs, labels, protocols (over all flows), and the time ranges."""
    from ..models import AnalysisJob, Capture, PipelineRun
    runs = db.execute(select(PipelineRun.id, Capture.id.label("capture_id"), Capture.file_name, func.count(Flow.id).label("flows"))
                      .join(AnalysisJob, AnalysisJob.id == PipelineRun.job_id).join(Capture, Capture.id == AnalysisJob.capture_id)
                      .outerjoin(Flow, Flow.run_id == PipelineRun.id).group_by(PipelineRun.id, Capture.id, Capture.file_name)
                      .order_by(PipelineRun.id)).all()
    return {"runs": [{"id": r.id, "capture_id": r.capture_id, "capture_file_name": r.file_name, "flows": r.flows} for r in runs],
            "labels": label_order(db.scalars(select(Flow.label).distinct()).all()),
            "protocols": sorted(db.scalars(select(Flow.protocol).distinct()).all()),
            "time_ranges": list(TIME_RANGES_MS), "newest_ms": newest_ms(db)}
