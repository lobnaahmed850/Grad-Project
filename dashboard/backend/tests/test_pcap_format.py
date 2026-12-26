"""Recognising capture files from their first bytes."""
import pytest

from app.pcap_format import CaptureFormatError, could_be_capture, sniff
from pcap_samples import make_pcap, make_pcapng


@pytest.mark.parametrize("endian", ["<", ">"])
@pytest.mark.parametrize("nanos", [False, True])
def test_pcap_variants(endian, nanos):
    info = sniff(make_pcap(endian=endian, nanos=nanos), complete=True)
    assert (info.format, info.endian, info.link_type, info.ts_unit) == ("pcap", endian, 1, "ns" if nanos else "us")


@pytest.mark.parametrize("endian", ["<", ">"])
def test_pcapng_variants(endian):
    info = sniff(make_pcapng(endian=endian), complete=True)
    assert (info.format, info.endian, info.link_type) == ("pcapng", endian, 1)


def test_lab_capture_header():
    """The exact first 24 bytes of D:\\captures\\sess_b01.pcap (tcpdump in the capture sidecar)."""
    head = bytes.fromhex("d4c3b2a1 02000400 00000000 00000000 00000400 01000000".replace(" ", ""))
    info = sniff(head, complete=False)
    assert (info.format, info.endian, info.link_type, info.ts_unit) == ("pcap", "<", 1, "us")


def _code(data: bytes, complete=True) -> str:
    with pytest.raises(CaptureFormatError) as exc:
        sniff(data, complete)
    return exc.value.code


@pytest.mark.parametrize("data, code", [
    (b"", "empty_file"),
    (b"hello, this is a text file", "not_a_capture"),
    (b"PK\x03\x04zipfile", "not_a_capture"),
    (b"\xd4\xc3\xb2", "corrupt_capture"),                 # starts like pcap, ends too soon
    (make_pcap()[:20], "corrupt_capture"),                # header cut short
    (make_pcap(link_type=113), "unsupported_link_type"),  # Linux cooked (tcpdump -i any)
    (make_pcap(link_type=101), "unsupported_link_type"),  # raw IP
    (make_pcapng(link_type=113), "unsupported_link_type"),
    (make_pcapng(with_interface=False), "corrupt_capture"),
    (make_pcapng()[:8] + b"\x00\x00\x00\x00" + make_pcapng()[12:], "corrupt_capture"),   # bad byte-order mark
])
def test_rejected(data, code):
    assert _code(data) == code


def test_unknown_pcap_version():
    data = bytearray(make_pcap())
    data[4] = 9
    assert _code(bytes(data)) == "corrupt_capture"


def test_could_be_capture_stops_early():
    assert could_be_capture(b"\xd4\xc3")
    assert could_be_capture(b"\x0a\x0d\x0d\x0a")
    assert not could_be_capture(b"GIF8")
    assert not could_be_capture(b"<h")


def test_messages_are_readable():
    with pytest.raises(CaptureFormatError) as exc:
        sniff(make_pcap(link_type=113), complete=True)
    assert "Linux cooked" in exc.value.message and "Ethernet" in exc.value.message
