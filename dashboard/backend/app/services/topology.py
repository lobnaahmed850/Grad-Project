"""The lab topology: segments, devices and where the lab captures (decision 18: a JSON copy of the dashboard's
Frontend/src/config/labTopology.js, in app/data/lab_topology.json or NG_TOPOLOGY_FILE).

Loaded and checked at startup, kept in app.state.topology, and copied into the segments / devices tables.
Device lookups follow Frontend/src/utils/devices.js: a router is found by any of its interface addresses; an address
not in the file is an "unknown device", placed in a segment by its subnet when it falls in one.
"""
from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass, field
from pathlib import Path

from sqlalchemy import delete
from sqlalchemy.orm import Session

from ..models import Device, Segment

DEVICE_TYPES = ("router", "attacker", "client", "windows", "server", "dns")


class TopologyError(Exception):
    pass


@dataclass
class Topology:
    segments: list[dict]
    capture: dict
    devices: list[dict]
    type_text: dict[str, str]
    by_ip: dict[str, dict] = field(default_factory=dict)

    def device_ips(self, device: dict) -> list[str]:
        """The device's own address first, then its interface addresses (as `ips` in deviceStats.js)."""
        ips = [device["ip"]]
        for ip in (device.get("interfaces") or {}).values():
            if ip not in ips:
                ips.append(ip)
        return ips

    def segment_of_ip(self, ip: str | None) -> dict | None:
        """segmentOfIp(): the first segment whose IPv4 subnet holds the address."""
        try:
            address = ipaddress.ip_address(ip or "")
        except ValueError:
            return None
        if address.version != 4:
            return None
        for segment in self.segments:
            if address in ipaddress.ip_network(segment["subnet"], strict=False):
                return segment
        return None

    def device_info(self, ip: str) -> dict:
        """deviceInfo(): the lab device, or an unknown-device record for an address seen in the data."""
        known = self.by_ip.get(ip)
        if known is not None:
            return {**known, "known": True, "type_text": self.type_text.get(known["type"], known["type"])}
        segment = self.segment_of_ip(ip)
        return {"id": ip, "name": ip, "type": "unknown", "segment": segment["id"] if segment else None, "ip": ip,
                "known": False, "type_text": self.type_text.get("unknown", "Unknown device")}

    def device_name(self, ip: str | None) -> str | None:
        device = self.by_ip.get(ip) if ip else None
        return device["name"] if device else ip

    def segment_name(self, segment_id: str | None) -> str:
        return next((s["name"] for s in self.segments if s["id"] == segment_id), "Outside the lab")

    def as_json(self) -> dict:
        return {"segments": self.segments, "capture": self.capture, "devices": self.devices,
                "device_type_text": self.type_text}


def load_topology(path: Path) -> Topology:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise TopologyError(f"Topology file not found: {path}") from None
    except ValueError as exc:
        raise TopologyError(f"Topology file {path} is not valid JSON: {exc}") from None
    problems = []
    segments = data.get("segments") or []
    devices = data.get("devices") or []
    segment_ids = set()
    for s in segments:
        try:
            ipaddress.ip_network(s["subnet"], strict=False)
            segment_ids.add(s["id"])
            s["name"]
        except (KeyError, TypeError, ValueError) as exc:
            problems.append(f"segment {s!r}: {exc}")
    seen_ids, by_ip = set(), {}
    topo = Topology(segments=segments, capture=data.get("capture") or {}, devices=devices,
                    type_text=data.get("device_type_text") or {})
    for d in devices:
        try:
            if d["id"] in seen_ids:
                problems.append(f"device id {d['id']!r} used twice")
            seen_ids.add(d["id"])
            if d["type"] not in DEVICE_TYPES:
                problems.append(f"device {d['id']}: unknown type {d['type']!r}")
            if d.get("segment") not in segment_ids:
                problems.append(f"device {d['id']}: unknown segment {d.get('segment')!r}")
            for ip in topo.device_ips(d):
                ipaddress.ip_address(ip)
                # As BY_IP in devices.js: a later device with the same address wins.
                by_ip[ip] = d
        except (KeyError, TypeError, ValueError) as exc:
            problems.append(f"device {d!r}: {exc}")
    if problems:
        raise TopologyError(f"Topology file {path} has problems: " + "; ".join(problems[:10]))
    topo.by_ip = by_ip
    return topo


def sync_topology(db: Session, topo: Topology) -> None:
    """The tables mirror the file (the file is the source of truth)."""
    db.execute(delete(Device))
    db.execute(delete(Segment))
    db.add_all(Segment(id=s["id"], name=s["name"], subnet=s["subnet"], role=s.get("role")) for s in topo.segments)
    db.flush()
    db.add_all(Device(id=d["id"], name=d["name"], type=d["type"], segment_id=d.get("segment"), ip=d["ip"],
                      interfaces=json.dumps(d.get("interfaces") or {}), note=d.get("note")) for d in topo.devices)
    db.flush()
