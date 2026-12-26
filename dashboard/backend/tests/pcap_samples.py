"""Builds small, valid capture files in memory for tests: classic PCAP (any byte order / precision) and PCAPNG,
and frames of every kind the decoder knows (TCP, HTTP, TLS, UDP, DNS, ICMP, IPv6, VLAN, ARP, fragments...)."""
from __future__ import annotations

import ipaddress
import struct

MAC_A, MAC_B = bytes.fromhex("020000000001"), bytes.fromhex("020000000002")


# --- layers ----------------------------------------------------------------------------------------
def ether(payload: bytes, ether_type: int = 0x0800, vlan: int | None = None, src=MAC_A, dst=MAC_B) -> bytes:
    tag = struct.pack("!HH", 0x8100, vlan) if vlan is not None else b""
    return dst + src + tag + struct.pack("!H", ether_type) + payload


def ipv4(src: str, dst: str, proto: int, payload: bytes, frag: int = 0, df: bool = True, ttl: int = 64,
         ident: int = 1, total: int | None = None) -> bytes:
    flags = (0x4000 if df else 0) | frag
    return struct.pack("!BBHHHBBH4s4s", 0x45, 0, total if total is not None else 20 + len(payload), ident, flags,
                       ttl, proto, 0, ipaddress.IPv4Address(src).packed, ipaddress.IPv4Address(dst).packed) + payload


def ipv6(src: str, dst: str, next_header: int, payload: bytes, hop_limit: int = 64) -> bytes:
    return (struct.pack("!IHBB", 0x60000000, len(payload), next_header, hop_limit)
            + ipaddress.IPv6Address(src).packed + ipaddress.IPv6Address(dst).packed + payload)


def tcp(sport: int, dport: int, flags: int = 0x18, payload: bytes = b"", seq: int = 1, ack: int = 0,
        window: int = 64240) -> bytes:
    return struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 5 << 4, flags, window, 0, 0) + payload


def udp(sport: int, dport: int, payload: bytes = b"") -> bytes:
    return struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload


def icmp(icmp_type: int, code: int = 0, payload: bytes = b"abcd") -> bytes:
    return struct.pack("!BBHHH", icmp_type, code, 0, 1, 1) + payload


def dns(name: str, qtype: int = 1, ident: int = 0x1234, response: bool = False, rcode: int = 0) -> bytes:
    flags = (0x8180 if response else 0x0100) | rcode
    qname = b"".join(bytes([len(label)]) + label.encode() for label in name.split(".")) + b"\x00"
    return struct.pack("!HHHHHH", ident, flags, 1, 0, 0, 0) + qname + struct.pack("!HH", qtype, 1)


def arp(op: int, sender_ip: str, target_ip: str, sender_mac=MAC_A, target_mac=b"\x00" * 6) -> bytes:
    return (struct.pack("!HHBBH", 1, 0x0800, 6, 4, op) + sender_mac + ipaddress.IPv4Address(sender_ip).packed
            + target_mac + ipaddress.IPv4Address(target_ip).packed)


def tcp_frame(src="10.10.1.11", dst="10.10.10.10", sport=40000, dport=80, payload=b"", flags=0x18) -> bytes:
    """Ethernet II + IPv4 + TCP, checksums left at zero (decoders don't verify them)."""
    return ether(ipv4(src, dst, 6, tcp(sport, dport, flags, payload)))


def frames(count: int, seed: int = 0) -> list[bytes]:
    return [tcp_frame(sport=40000 + i % 20000, payload=f"seed {seed} packet {i}".encode()) for i in range(count)]


A, S, DNS_SRV, V6A, V6S = "10.10.1.11", "10.10.10.10", "10.10.10.53", "fd00:10:10:1::11", "fd00:10:10:10::10"


def protocol_zoo() -> list[bytes]:
    """One frame of every kind the decoder distinguishes, for unit and parity tests."""
    client_hello = b"\x16\x03\x01\x00\x30\x01" + b"\x00" * 46
    return [
        tcp_frame(A, S, 40001, 443, flags=0x02),                                                   # SYN
        tcp_frame(S, A, 443, 40001, flags=0x12),                                                   # SYN, ACK
        tcp_frame(A, S, 40002, 80, payload=b"GET /index.html HTTP/1.1\r\nHost: web.corp.lab\r\n\r\n"),
        tcp_frame(S, A, 80, 40002, payload=b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n"),
        tcp_frame(A, S, 40003, 443, payload=client_hello),                                         # TLS Client Hello
        tcp_frame(S, A, 443, 40003, payload=b"\x16\x03\x03\x00\x30\x02" + b"\x00" * 46),          # Server Hello
        tcp_frame(A, S, 40003, 443, payload=b"\x17\x03\x03\x00\x10" + b"x" * 16),                 # application data
        tcp_frame(A, S, 40004, 21, payload=b"USER anonymous\r\n"),                                 # plain TCP payload
        tcp_frame(A, S, 40005, 22, payload=b"\x00\x01\xff binary"),                                # non-printable
        tcp_frame(A, S, 40006, 80, flags=0x04),                                                    # RST
        tcp_frame(A, S, 40007, 80, flags=0x11),                                                    # FIN, ACK
        ether(ipv4(A, DNS_SRV, 17, udp(53000, 53, dns("web.corp.lab")))),                          # DNS query A
        ether(ipv4(DNS_SRV, A, 17, udp(53, 53000, dns("nothere.corp.lab", 28, response=True, rcode=3)))),
        ether(ipv4(A, DNS_SRV, 17, udp(53001, 53, dns("corp.lab", 99)))),                         # unknown qtype
        ether(ipv4(A, S, 17, udp(50000, 9999, b"hello"))),                                         # plain UDP
        ether(ipv4(A, S, 1, icmp(8))),                                                             # echo request
        ether(ipv4(S, A, 1, icmp(0))),                                                             # echo reply
        ether(ipv4(S, A, 1, icmp(3, 3))),                                                          # unreachable code 3
        ether(ipv4(S, A, 1, icmp(42))),                                                            # unknown type
        ether(ipv4(A, S, 47, b"\x00" * 8)),                                                        # GRE: other proto
        ether(ipv4(A, S, 6, b"\x00" * 24, frag=185, df=False)),                                    # IP fragment
        ether(ipv6(V6A, V6S, 6, tcp(40008, 443, flags=0x02)), 0x86DD),                             # IPv6 TCP
        ether(ipv6("fe80::1", "ff02::1", 58, icmp(135)), 0x86DD),                                  # ICMPv6
        ether(ipv6("2001:db8::1", "2001:db8:0:1::", 17, udp(5353, 5353, dns("printer.local", 12))), 0x86DD),
        ether(ipv4(A, S, 6, tcp(40009, 8080, payload=b"POST /api HTTP/1.1\r\n")), vlan=10),       # VLAN
        ether(arp(1, A, "10.10.1.2"), 0x0806),                                                     # ARP request
        ether(arp(2, "10.10.1.2", A, sender_mac=MAC_B, target_mac=MAC_A), 0x0806),                 # ARP reply
        ether(b"\x00" * 30, 0x88CC),                                                               # LLDP: other EtherType
        MAC_B + MAC_A,                                                                             # shorter than Ethernet
        ether(ipv4(A, S, 6, b"")[:12]),                                                            # IPv4 cut
        ether(ipv4(A, S, 6, b"\x9c\x40\x00\x50\x00")),                                             # TCP header cut
        ether(ipv4(A, S, 6, b"\x9c\x40")),                                                         # TCP ports cut
    ]


# --- files ---------------------------------------------------------------------------------------
def make_pcap(packets: int = 3, endian: str = "<", nanos: bool = False, link_type: int = 1, seed: int = 0,
              start: float = 1_765_670_000.0, frame_list: list[bytes] | None = None, snap: int = 262144,
              step: float = 0.25) -> bytes:
    magic = 0xA1B23C4D if nanos else 0xA1B2C3D4
    out = [struct.pack(endian + "IHHiIII", magic, 2, 4, 0, 0, snap, link_type)]
    scale = 1_000_000_000 if nanos else 1_000_000
    for i, frame in enumerate(frame_list if frame_list is not None else frames(packets, seed)):
        ts = start + i * step
        sec = int(ts)
        frac = round((ts - sec) * scale)
        cap = frame[:snap]
        out.append(struct.pack(endian + "IIII", sec, frac, len(cap), len(frame)) + cap)
    return b"".join(out)


def _block(endian: str, block_type: int, body: bytes) -> bytes:
    body += b"\x00" * (-len(body) % 4)
    length = 12 + len(body)
    return struct.pack(endian + "II", block_type, length) + body + struct.pack(endian + "I", length)


def make_pcapng(packets: int = 3, endian: str = "<", link_type: int = 1, seed: int = 0,
                with_interface: bool = True, start: float = 1_765_670_000.0, tsresol: int | None = None,
                frame_list: list[bytes] | None = None, extra_interfaces: tuple[int, ...] = ()) -> bytes:
    """tsresol: if_tsresol option value (e.g. 9 = nanoseconds); None = default microseconds."""
    shb = _block(endian, 0x0A0D0D0A, struct.pack(endian + "IHHq", 0x1A2B3C4D, 1, 0, -1))
    out = [shb]
    if with_interface:
        options = b""
        if tsresol is not None:
            options = struct.pack(endian + "HH", 9, 1) + bytes([tsresol]) + b"\x00" * 3 + struct.pack(endian + "HH", 0, 0)
        out.append(_block(endian, 1, struct.pack(endian + "HHI", link_type, 0, 262144) + options))
    for extra in extra_interfaces:
        out.append(_block(endian, 1, struct.pack(endian + "HHI", extra, 0, 262144)))
    units = 10 ** (tsresol if tsresol is not None and tsresol < 128 else 6)
    for i, frame in enumerate(frame_list if frame_list is not None else frames(packets, seed)):
        ticks = round((start + i * 0.25) * units)
        epb = struct.pack(endian + "IIIII", 0, ticks >> 32, ticks & 0xFFFFFFFF, len(frame), len(frame)) + frame
        out.append(_block(endian, 6, epb))
    return b"".join(out)
