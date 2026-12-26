"""Walks a PCAP / PCAPNG file record by record, yielding where each packet's bytes are.

The file is memory-mapped, so a 370 MB capture is never loaded whole. For every packet:
    (packet_no, ts_seconds, data_offset, captured_len, original_len, frame_bytes)
Later the bytes of one packet are read back with read_packet(path, data_offset, captured_len).

What counts as damage (the job fails, nothing is kept) and what only earns a warning (packets are kept):
  * a file that ends in the middle of its last packet: WARNING, as Wireshark does ("cut short in the middle
    of a packet"), since tcpdump stopped abruptly leaves exactly that;
  * an impossible length in the middle of the file, a non-Ethernet interface, a block of the wrong size: DAMAGE.
"""
from __future__ import annotations

import mmap
import struct
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

from ..pcap_format import LINKTYPE_ETHERNET

MAX_CAPTURED_LEN = 262144 * 4        # far above any snap length tcpdump uses; anything bigger is corruption


class CaptureDamaged(Exception):
    """The file can't be read reliably. The message says where."""


@dataclass
class ReadInfo:
    format: str = ""
    snap_length: int | None = None
    warnings: list[str] = field(default_factory=list)


# no, ts (epoch s), data offset, captured length, original length, the captured bytes
Record = tuple[int, float, int, int, int, bytes]


def read_packet(path: Path, offset: int, length: int) -> bytes:
    with open(path, "rb") as handle:
        handle.seek(offset)
        data = handle.read(length)
    if len(data) != length:
        raise CaptureDamaged(f"the capture file is shorter than expected at byte {offset}")
    return data


def iter_records(path: Path, info: ReadInfo) -> Iterator[Record]:
    with open(path, "rb") as handle:
        size = handle.seek(0, 2)
        if size == 0:
            raise CaptureDamaged("the file is empty")
        with mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ) as mm:
            magic = mm[:4]
            if magic == b"\x0a\x0d\x0d\x0a":
                yield from _pcapng(mm, size, info)
            else:
                yield from _pcap(mm, size, info)


# --- classic PCAP --------------------------------------------------------------------------------
_PCAP = {b"\xd4\xc3\xb2\xa1": ("<", 1e-6), b"\xa1\xb2\xc3\xd4": (">", 1e-6),
         b"\x4d\x3c\xb2\xa1": ("<", 1e-9), b"\xa1\xb2\x3c\x4d": (">", 1e-9)}


def _pcap(mm, size: int, info: ReadInfo) -> Iterator[Record]:
    if mm[:4] not in _PCAP or size < 24:
        raise CaptureDamaged("the PCAP file header is not valid")
    endian, unit = _PCAP[mm[:4]]
    info.format = "pcap" if unit == 1e-6 else "pcap (nanosecond)"
    snap, link = struct.unpack_from(endian + "II", mm, 16)
    info.snap_length = snap
    if link & 0x0FFFFFFF != LINKTYPE_ETHERNET:
        raise CaptureDamaged(f"the capture uses link type {link & 0x0FFFFFFF}, not Ethernet")
    header = struct.Struct(endian + "IIII")
    limit = max(snap, MAX_CAPTURED_LEN)
    offset, number = 24, 0
    while offset + 16 <= size:
        sec, frac, cap_len, orig_len = header.unpack_from(mm, offset)
        if cap_len > limit:
            raise CaptureDamaged(f"packet {number + 1} at byte {offset} claims {cap_len} captured bytes, "
                                 f"more than the snap length {snap}")
        data = offset + 16
        if data + cap_len > size:
            info.warnings.append(f"The file ends in the middle of packet {number + 1} (capture cut off); "
                                 f"the {number} complete packets before it are kept.")
            return
        number += 1
        yield number, sec + frac * unit, data, cap_len, orig_len, mm[data:data + cap_len]
        offset = data + cap_len
    if offset != size:
        info.warnings.append(f"The file ends with {size - offset} stray bytes after packet {number}.")


# --- PCAPNG --------------------------------------------------------------------------------------
def _ts_resolution(mm, start: int, end: int, endian: str) -> float:
    """Seconds per timestamp unit, from the interface's if_tsresol option (code 9). Default: microseconds."""
    pos = start
    while pos + 4 <= end:
        code, length = struct.unpack_from(endian + "HH", mm, pos)
        if code == 0:
            break
        if code == 9 and length >= 1 and pos + 4 < end:
            value = mm[pos + 4]
            return 2.0 ** -(value & 0x7F) if value & 0x80 else 10.0 ** -value
        pos += 4 + (length + 3) // 4 * 4
    return 1e-6


def _pcapng(mm, size: int, info: ReadInfo) -> Iterator[Record]:
    info.format = "pcapng"
    endian = "<"
    interfaces: list[float] = []          # seconds per unit, per interface of the current section
    offset, number = 0, 0
    while offset + 12 <= size:
        block_type = struct.unpack_from("<I", mm, offset)[0]
        if block_type == 0x0A0D0D0A:      # section header: byte order may change
            bom = struct.unpack_from("<I", mm, offset + 8)[0]
            endian = "<" if bom == 0x1A2B3C4D else ">"
            interfaces = []
        else:
            block_type = struct.unpack_from(endian + "I", mm, offset)[0]
        length = struct.unpack_from(endian + "I", mm, offset + 4)[0]
        if length < 12 or length % 4:
            raise CaptureDamaged(f"block at byte {offset} has an impossible length {length}")
        if offset + length > size:
            info.warnings.append(f"The file ends in the middle of a block after packet {number} (capture cut off); "
                                 f"the {number} complete packets before it are kept.")
            return
        if block_type == 1:                                   # interface description
            link, _res, snap = struct.unpack_from(endian + "HHI", mm, offset + 8)
            if link != LINKTYPE_ETHERNET:
                raise CaptureDamaged(f"interface {len(interfaces)} uses link type {link}, not Ethernet")
            info.snap_length = snap
            interfaces.append(_ts_resolution(mm, offset + 16, offset + length - 4, endian))
        elif block_type in (6, 2):                            # enhanced / obsolete packet block
            if block_type == 6:
                iface, high, low, cap_len, orig_len = struct.unpack_from(endian + "IIIII", mm, offset + 8)
            else:
                iface, _drops, high, low, cap_len, orig_len = struct.unpack_from(endian + "HHIIII", mm, offset + 8)
            if iface >= len(interfaces):
                raise CaptureDamaged(f"packet {number + 1} at byte {offset} refers to interface {iface}, "
                                     "which is not described")
            data = offset + 28
            cap_len = min(cap_len, offset + length - 4 - data)
            number += 1
            yield number, ((high << 32) | low) * interfaces[iface], data, cap_len, orig_len, mm[data:data + cap_len]
        elif block_type == 3:                                 # simple packet block: no timestamp
            raise CaptureDamaged("the file contains Simple Packet Blocks, which carry no timestamps")
        offset += length
    if offset != size:
        info.warnings.append(f"The file ends with {size - offset} stray bytes after packet {number}.")
