"""The indexing stage, run through the real job runner: rows, byte offsets, times, damage, cut-off files."""
import json
import struct

import pytest
from sqlalchemy import func, select

from app.models import Capture, PacketIndex
from app.packets.decode import decode_frame, display_protocol, packet_key
from app.packets.reader import read_packet
from pcap_samples import frames, make_pcap, make_pcapng, protocol_zoo
from test_captures import upload
from test_jobs import job

START = 1_765_670_000.0


def index(client, users, data: bytes, name="zoo.pcap"):
    body = upload(client, users["tier2"], data, name).json()
    assert client.app.state.runner.run_once() is True
    return body["capture"]["id"], job(client, users, body["job"]["id"])


def rows(db, capture_id):
    db.expire_all()
    return db.scalars(select(PacketIndex).where(PacketIndex.capture_id == capture_id).order_by(PacketIndex.packet_no)).all()


def test_index_every_frame_kind(client, users, db, settings):
    zoo = protocol_zoo()
    cap_id, j = index(client, users, make_pcap(frame_list=zoo, start=START))
    assert (j["state"], j["progress"], j["error"]) == ("done", 100, None)
    cap = db.get(Capture, cap_id)
    assert (cap.packet_count, cap.total_bytes, cap.snap_length, cap.index_warnings) == (len(zoo), sum(map(len, zoo)), 262144, None)
    assert cap.first_ts == pytest.approx(START) and cap.last_ts == pytest.approx(START + (len(zoo) - 1) * 0.25)
    path = settings.capture_path / cap.path
    for row, frame in zip(rows(db, cap_id), zoo):
        assert read_packet(path, row.byte_offset, row.captured_len) == frame      # offsets point at the right bytes
        p = decode_frame(frame)
        assert (row.protocol, row.info, row.src_ip, row.src_port, row.dst_ip, row.dst_port, row.conversation_key) == \
               (display_protocol(p), p["info"], p["src_ip"], p["src_port"], p["dst_ip"], p["dst_port"], packet_key(p))
        assert row.original_len == len(frame)
    assert any("Indexed 32 packets" in line for line in j["log_tail"])


@pytest.mark.parametrize("data", [
    make_pcap(packets=7, endian=">", start=START),
    make_pcap(packets=7, nanos=True, start=START),
    make_pcapng(packets=7, start=START),
    make_pcapng(packets=7, tsresol=9, start=START),
    make_pcapng(packets=7, endian=">", start=START),
], ids=["pcap-big-endian", "pcap-ns", "pcapng", "pcapng-ns", "pcapng-big-endian"])
def test_formats_and_time_precision(client, users, db, data):
    cap_id, j = index(client, users, data)
    assert j["state"] == "done"
    times = [r.ts for r in rows(db, cap_id)]
    assert times == pytest.approx([START + i * 0.25 for i in range(7)], abs=1e-6)


def test_snap_length_cut_packets(client, users, db):
    zoo = protocol_zoo()
    cap_id, j = index(client, users, make_pcap(frame_list=zoo, snap=54))
    assert j["state"] == "done"
    cap = db.get(Capture, cap_id)
    assert cap.snap_length == 54 and cap.total_bytes == sum(map(len, zoo))     # length on the wire, not captured
    assert all(r.captured_len <= 54 for r in rows(db, cap_id))


def test_file_cut_off_in_last_packet_keeps_the_rest(client, users, db):
    data = make_pcap(packets=10, start=START)[:-7]
    cap_id, j = index(client, users, data)
    assert j["state"] == "done"
    cap = db.get(Capture, cap_id)
    assert cap.packet_count == 9
    assert "ends in the middle of packet 10" in json.loads(cap.index_warnings)[0]
    assert any("Warning:" in line for line in j["log_tail"])


def test_damaged_file_fails_and_keeps_nothing(client, users, db):
    data = bytearray(make_pcap(packets=20_000, start=START))           # > one batch of 5,000 rows
    record = 24 + 16 * 15_000 + sum(len(f) for f in frames(15_000))
    struct.pack_into("<I", data, record + 8, 50_000_000)                  # packet 15,001 claims 50 MB
    cap_id, j = index(client, users, bytes(data))
    assert j["state"] == "failed"
    assert "damaged" in j["error"] and "packet 15001" in j["error"]
    assert rows(db, cap_id) == []                                         # the 15,000 rows written are gone
    assert db.get(Capture, cap_id).packet_count is None


def test_non_ethernet_second_interface_fails(client, users, db):
    cap_id, j = index(client, users, make_pcapng(packets=3, extra_interfaces=(113,)))
    assert j["state"] == "failed" and "link type 113" in j["error"]
    assert rows(db, cap_id) == []


def test_capture_with_no_packets(client, users, db):
    cap_id, j = index(client, users, make_pcap(packets=0))
    assert j["state"] == "done"
    cap = db.get(Capture, cap_id)
    assert cap.packet_count == 0 and json.loads(cap.index_warnings) == ["The file has no packets."]


def test_retry_replaces_the_index(client, users, db):
    cap_id, j = index(client, users, make_pcap(packets=12))
    client.post(f"/api/jobs/{j['id']}/retry", headers=users["tier2"])
    client.app.state.runner.run_once()
    assert len(rows(db, cap_id)) == 12
    assert db.scalar(select(func.count()).select_from(PacketIndex)) == 12


def test_deleting_capture_removes_its_index(client, users, db):
    cap_id, _ = index(client, users, make_pcap(packets=12))
    assert client.delete(f"/api/captures/{cap_id}", headers=users["tier3"]).status_code == 204
    assert db.scalar(select(func.count()).select_from(PacketIndex)) == 0


def test_capture_json_shows_index_details(client, users):
    cap_id, _ = index(client, users, make_pcap(packets=4))
    cap = client.get(f"/api/captures/{cap_id}", headers=users["tier1"]).json()
    assert cap["packet_count"] == 4 and cap["snap_length"] == 262144 and cap["warnings"] == []
    assert cap["first_ts_ms"] is not None and cap["total_bytes"] > 0
