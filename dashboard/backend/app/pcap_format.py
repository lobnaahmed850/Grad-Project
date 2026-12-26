"""Recognises a capture file from its first bytes: PCAP or PCAPNG, byte order, link type.

Only Ethernet (LINKTYPE_ETHERNET = 1, tcpdump's EN10MB) is accepted: every lab capture is Ethernet,
and the packet decoder only understands Ethernet frames.

    PCAP    24-byte global header. Magic (as stored on disk):
              d4 c3 b2 a1  little-endian, microseconds      a1 b2 c3 d4  big-endian, microseconds
              4d 3c b2 a1  little-endian, nanoseconds       a1 b2 3c 4d  big-endian, nanoseconds
            Link type: uint32 at offset 20 (low 28 bits).
    PCAPNG  Section Header Block, type 0a 0d 0d 0a, byte-order magic 1a2b3c4d at offset 8.
            Link type: uint16 at offset 8 of each Interface Description Block (type 1).
"""
from __future__ import annotations

import struct
from dataclasses import dataclass

LINKTYPE_ETHERNET = 1
SNIFF_BYTES = 64 * 1024   # enough to reach the first interface block of any sane pcapng

_PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1": ("<", "us"),
    b"\xa1\xb2\xc3\xd4": (">", "us"),
    b"\x4d\x3c\xb2\xa1": ("<", "ns"),
    b"\xa1\xb2\x3c\x4d": (">", "ns"),
}
_PCAPNG_SHB = b"\x0a\x0d\x0d\x0a"
_PCAPNG_BOM = 0x1A2B3C4D
_LINK_NAMES = {0: "BSD loopback", 1: "Ethernet", 101: "raw IP", 105: "802.11", 113: "Linux cooked (SLL)",
               127: "802.11 radiotap", 276: "Linux cooked v2 (SLL2)"}


class CaptureFormatError(Exception):
    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status, self.code, self.message = status, code, message


@dataclass(frozen=True)
class CaptureInfo:
    format: str          # "pcap" | "pcapng"
    endian: str          # "<" | ">"
    link_type: int
    ts_unit: str | None  # "us" | "ns" for pcap; pcapng sets it per interface (None here)


def _not_a_capture(head: bytes) -> CaptureFormatError:
    shown = head[:4].hex(" ") if head else "nothing"
    return CaptureFormatError(415, "not_a_capture",
                              f"This file is not a PCAP or PCAPNG capture (it starts with {shown}). "
                              "Upload a .pcap or .pcapng file.")


def _corrupt(detail: str) -> CaptureFormatError:
    return CaptureFormatError(400, "corrupt_capture", f"The capture file is damaged: {detail}")


def _check_link(link_type: int) -> None:
    if link_type != LINKTYPE_ETHERNET:
        name = _LINK_NAMES.get(link_type, "unknown")
        raise CaptureFormatError(422, "unsupported_link_type",
                                 f"Only Ethernet captures are supported; this one uses link type {link_type} "
                                 f"({name}). Capture with tcpdump on an Ethernet interface, not '-i any'.")


def could_be_capture(head: bytes) -> bool:
    """False as soon as the first bytes rule out both formats (used to stop a wrong upload early)."""
    n = min(len(head), 4)
    return any(m[:n] == head[:n] for m in (*_PCAP_MAGICS, _PCAPNG_SHB))


def sniff(head: bytes, complete: bool) -> CaptureInfo:
    """Checks the start of a file. `complete` = head is the whole file (so a short head means a short file)."""
    if not head:
        raise CaptureFormatError(400, "empty_file", "The file is empty.")
    magic = head[:4]
    if magic in _PCAP_MAGICS:
        return _sniff_pcap(head, *_PCAP_MAGICS[magic])
    if magic == _PCAPNG_SHB:
        return _sniff_pcapng(head, complete)
    if len(head) < 4 and could_be_capture(head):
        raise _corrupt("it ends inside the file header.")
    raise _not_a_capture(head)


def _sniff_pcap(head: bytes, endian: str, unit: str) -> CaptureInfo:
    if len(head) < 24:
        raise _corrupt("it ends inside the 24-byte PCAP header.")
    major, _minor = struct.unpack_from(endian + "HH", head, 4)
    if major != 2:
        raise _corrupt(f"unknown PCAP version {major}.")
    link_type = struct.unpack_from(endian + "I", head, 20)[0] & 0x0FFFFFFF
    _check_link(link_type)
    return CaptureInfo("pcap", endian, link_type, unit)


def _sniff_pcapng(head: bytes, complete: bool) -> CaptureInfo:
    if len(head) < 12:
        raise _corrupt("it ends inside the PCAPNG section header.")
    for endian in ("<", ">"):
        if struct.unpack_from(endian + "I", head, 8)[0] == _PCAPNG_BOM:
            break
    else:
        raise _corrupt("the PCAPNG byte-order mark is wrong.")
    offset = 0
    while offset + 12 <= len(head):
        block_type, block_len = struct.unpack_from(endian + "II", head, offset)
        if block_len < 12 or block_len % 4:
            raise _corrupt(f"bad PCAPNG block length {block_len} at byte {offset}.")
        if block_type == 1:                                    # Interface Description Block
            if offset + 10 > len(head):
                break
            link_type = struct.unpack_from(endian + "H", head, offset + 8)[0]
            _check_link(link_type)
            return CaptureInfo("pcapng", endian, link_type, None)
        if block_type in (2, 3, 6):                            # packet blocks before any interface
            raise _corrupt("packets appear before any interface description.")
        offset += block_len
    if complete:
        raise _corrupt("no interface description block was found.")
    raise _corrupt(f"no interface description block in the first {SNIFF_BYTES // 1024} KB.")
