"""Decodes one Ethernet frame for display. A line-by-line port of decodeFrame() in the dashboard's
Frontend/src/importers/pcap.js, so the backend shows exactly what the browser showed: same protocol names, same
one-line info, same conversation key. tests/test_decoder_parity.py runs both decoders on the same
captures and compares every packet.

Layers: Ethernet (+ VLAN), IPv4, IPv6 (+ extension headers), ARP, TCP, UDP, ICMP, ICMPv6, and the first
line of DNS, HTTP and TLS when the captured bytes include it. Nothing is classified here.
"""
from __future__ import annotations

import re
from typing import Any

TCP_FLAG_NAMES = [(2, "SYN"), (16, "ACK"), (1, "FIN"), (4, "RST"), (8, "PSH"), (32, "URG"), (64, "ECE"), (128, "CWR")]
DNS_TYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV",
             65: "HTTPS", 255: "ANY"}
ICMP_TYPES = {0: "Echo reply", 3: "Destination unreachable", 5: "Redirect", 8: "Echo request", 11: "Time exceeded"}
ICMP6_TYPES = {1: "Destination unreachable", 3: "Time exceeded", 128: "Echo request", 129: "Echo reply",
               133: "Router solicitation", 134: "Router advertisement", 135: "Neighbor solicitation",
               136: "Neighbor advertisement"}
HTTP_START = re.compile(r"^(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|CONNECT|TRACE) \S+|^HTTP/\d\.\d \d{3}")


def tcp_flag_text(flags: int) -> str:
    return ", ".join(name for bit, name in TCP_FLAG_NAMES if flags & bit)


def _mac(b: bytes, o: int) -> str:
    return ":".join(f"{x:02x}" for x in b[o:o + 6])


def _ipv4(b: bytes, o: int) -> str:
    return f"{b[o]}.{b[o + 1]}.{b[o + 2]}.{b[o + 3]}"


def _ipv6(b: bytes, o: int) -> str:
    parts = [format((b[o + i] << 8) | b[o + i + 1], "x") for i in range(0, 16, 2)]
    best_start, best_len, i = -1, 0, 0
    while i < 8:                                   # compress the longest run of zero groups (first one wins)
        if parts[i] != "0":
            i += 1
            continue
        j = i
        while j < 8 and parts[j] == "0":
            j += 1
        if j - i > best_len:
            best_start, best_len = i, j - i
        i = j
    if best_len < 2:
        return ":".join(parts)
    return ":".join(parts[:best_start]) + "::" + ":".join(parts[best_start + best_len:])


def _u16(b: bytes, o: int) -> int:
    return (b[o] << 8) | b[o + 1]


def _u32(b: bytes, o: int) -> int:
    return (b[o] << 24) + (b[o + 1] << 16) + (b[o + 2] << 8) + b[o + 3]


def _at(b: bytes, i: int) -> int | None:
    """b[i] or None past the end (JavaScript gives undefined there instead of failing)."""
    return b[i] if 0 <= i < len(b) else None


def _printable_line(b: bytes, o: int) -> str | None:
    chars = []
    for i in range(o, min(len(b), o + 120)):
        c = b[i]
        if c in (13, 10):
            break
        if c < 32 or c > 126:
            return None
        chars.append(chr(c))
    return "".join(chars)


def _dns_name(b: bytes, o: int) -> tuple[str, int] | None:
    labels, i = [], o
    for _ in range(64):
        if i >= len(b):
            break
        length = b[i]
        if length == 0:
            return ".".join(labels) or "<Root>", i + 1
        if (length & 0xC0) == 0xC0:
            return ".".join(labels), i + 2
        if i + 1 + length > len(b):
            return None
        labels.append(b[i + 1:i + 1 + length].decode("latin-1"))
        i += 1 + length
    return None


def _dns_info(b: bytes, o: int) -> str | None:
    if o + 12 > len(b):
        return None
    ident = _u16(b, o)
    response = (b[o + 2] & 0x80) != 0
    rcode = b[o + 3] & 0x0F
    questions = _u16(b, o + 4)
    text = f"{'Standard query response' if response else 'Standard query'} 0x{ident:04x}"
    if questions > 0:
        name = _dns_name(b, o + 12)
        if name and name[1] + 2 <= len(b):
            qtype = _u16(b, name[1])
            text += f" {DNS_TYPES.get(qtype, f'type {qtype}')} {name[0]}"
        elif name:
            text += f" {name[0]}"
    if response and rcode == 3:
        text += " (No such name)"
    return text


def _transport(p: dict, b: bytes, off: int, length: int | None, proto: int) -> None:
    p["proto_num"] = proto
    if p["fragment_offset"] > 0:
        p["proto"] = "IP fragment"
        p["info"] = f"Fragment of protocol {proto}, offset {p['fragment_offset'] * 8}"
        return
    if proto == 6:
        p["proto"] = "TCP"
        if off + 4 > len(b):
            p["info"] = "TCP header not captured"
            return
        p["src_port"], p["dst_port"] = _u16(b, off), _u16(b, off + 2)
        if off + 14 > len(b):
            p["info"] = f"{p['src_port']} → {p['dst_port']} (header cut by snap length)"
            return
        p["seq"], p["ack"] = _u32(b, off + 4), _u32(b, off + 8)
        data_offset = (b[off + 12] >> 4) * 4
        p["tcp_flags"] = b[off + 13] | ((b[off + 12] & 1) << 8)
        p["flag_text"] = tcp_flag_text(p["tcp_flags"])
        p["window"] = _u16(b, off + 14) if off + 16 <= len(b) else None
        p["payload_len"] = max(0, length - data_offset) if length is not None else None
        p["info"] = (f"{p['src_port']} → {p['dst_port']} [{p['flag_text']}]"
                     + (f" Win={p['window']}" if p["window"] is not None else "")
                     + (f" Len={p['payload_len']}" if p["payload_len"] is not None else ""))
        data = off + data_offset
        if p["payload_len"] and p["payload_len"] > 0 and data < len(b):
            first = _printable_line(b, data)
            if first and HTTP_START.search(first):
                p["app"], p["info"] = "HTTP", first
            elif b[data] == 0x16 and _at(b, data + 1) == 3:
                kind = {1: " (Client Hello)", 2: " (Server Hello)"}.get(_at(b, data + 5), "")
                p["app"], p["info"] = "TLS", f"{p['src_port']} → {p['dst_port']} TLS handshake{kind}"
            elif b[data] == 0x17 and _at(b, data + 1) == 3:
                p["app"], p["info"] = "TLS", f"{p['src_port']} → {p['dst_port']} TLS application data"
    elif proto == 17:
        p["proto"] = "UDP"
        if off + 4 > len(b):
            p["info"] = "UDP header not captured"
            return
        p["src_port"], p["dst_port"] = _u16(b, off), _u16(b, off + 2)
        p["payload_len"] = max(0, _u16(b, off + 4) - 8) if off + 6 <= len(b) else None
        p["info"] = f"{p['src_port']} → {p['dst_port']}" + (f" Len={p['payload_len']}" if p["payload_len"] is not None else "")
        if 53 in (p["src_port"], p["dst_port"]) or 5353 in (p["src_port"], p["dst_port"]):
            dns = _dns_info(b, off + 8)
            if dns:
                p["app"], p["info"] = "DNS", dns
    elif proto in (1, 58):
        p["proto"] = "ICMP" if proto == 1 else "ICMPv6"
        if off + 2 > len(b):
            p["info"] = f"{p['proto']} header not captured"
            return
        p["icmp_type"], p["icmp_code"] = b[off], b[off + 1]
        name = (ICMP_TYPES if proto == 1 else ICMP6_TYPES).get(p["icmp_type"])
        p["info"] = (name or f"Type {p['icmp_type']}") + (f" (code {p['icmp_code']})" if p["icmp_code"] else "")
    else:
        p["proto"] = f"IP proto {proto}"
        p["info"] = f"Protocol {proto}"


def _ip(p: dict, b: bytes, off: int, ether_type: int) -> None:
    if ether_type == 0x0800:
        if off + 20 > len(b):
            p["proto"], p["info"] = "IPv4", "IPv4 header not captured"
            return
        ihl = (b[off] & 0x0F) * 4
        p["ip_version"] = 4
        p["ip_length"] = _u16(b, off + 2)
        p["ip_id"] = _u16(b, off + 4)
        flags_frag = _u16(b, off + 6)
        p["dont_fragment"] = (flags_frag & 0x4000) != 0
        p["fragment_offset"] = flags_frag & 0x1FFF
        p["ttl"] = b[off + 8]
        p["src_ip"], p["dst_ip"] = _ipv4(b, off + 12), _ipv4(b, off + 16)
        _transport(p, b, off + ihl, p["ip_length"] - ihl, b[off + 9])
    elif ether_type == 0x86DD:
        if off + 40 > len(b):
            p["proto"], p["info"] = "IPv6", "IPv6 header not captured"
            return
        p["ip_version"] = 6
        p["ttl"] = b[off + 7]
        p["src_ip"], p["dst_ip"] = _ipv6(b, off + 8), _ipv6(b, off + 24)
        nxt, pos, remaining = b[off + 6], off + 40, _u16(b, off + 4)
        p["fragment_offset"] = 0
        for _ in range(6):
            if not (nxt in (0, 43, 60, 44) and pos + 8 <= len(b)):
                break
            size = 8 if nxt == 44 else (b[pos + 1] + 1) * 8
            if nxt == 44:
                p["fragment_offset"] = _u16(b, pos + 2) >> 3
            nxt = b[pos]
            pos += size
            remaining -= size
        _transport(p, b, pos, remaining, nxt)


def decode_frame(b: bytes) -> dict[str, Any]:
    """Decodes an Ethernet frame. Keys mirror the dashboard's packet object, in snake_case."""
    p: dict[str, Any] = {"proto": "Unknown", "app": None, "info": "", "src_ip": None, "dst_ip": None,
                         "src_port": None, "dst_port": None, "fragment_offset": 0}
    if len(b) < 14:
        p["proto"], p["info"] = "Ethernet", "Frame shorter than an Ethernet header"
        return p
    p["eth_dst"], p["eth_src"] = _mac(b, 0), _mac(b, 6)
    ether_type, off = _u16(b, 12), 14
    while ether_type in (0x8100, 0x88A8) and off + 4 <= len(b):
        p["vlan"] = _u16(b, off) & 0x0FFF
        ether_type = _u16(b, off + 2)
        off += 4
    p["ether_type"] = ether_type
    if ether_type in (0x0800, 0x86DD):
        _ip(p, b, off, ether_type)
    elif ether_type == 0x0806:
        p["proto"] = "ARP"
        if off + 28 <= len(b):
            op = _u16(b, off + 6)
            p["src_ip"], p["dst_ip"] = _ipv4(b, off + 14), _ipv4(b, off + 24)
            p["info"] = (f"Who has {p['dst_ip']}? Tell {p['src_ip']}" if op == 1
                         else f"{p['src_ip']} is at {_mac(b, off + 8)}" if op == 2 else f"ARP opcode {op}")
    else:
        p["proto"] = f"0x{ether_type:04x}"
        p["info"] = f"EtherType 0x{ether_type:04x}"
    return p


def display_protocol(p: dict) -> str:
    """What the Protocol column shows: the application layer if recognised, else the decoded layer."""
    return p["app"] or p["proto"]


def conversation_key(proto: str, ip_a: str, port_a: int | None, ip_b: str, port_b: int | None) -> str:
    """Same key for both directions, exactly as conversationKey() in the dashboard."""
    a = f"{ip_a}:{'' if port_a is None else port_a}"
    b = f"{ip_b}:{'' if port_b is None else port_b}"
    return f"{proto}|{a}|{b}" if a < b else f"{proto}|{b}|{a}"


def packet_key(p: dict) -> str | None:
    """A packet's conversation key, or None for packets without addresses (as keyOfPacket() in the page)."""
    if not p["src_ip"]:
        return None
    return conversation_key(p["proto"], p["src_ip"], p["src_port"], p["dst_ip"], p["dst_port"])
