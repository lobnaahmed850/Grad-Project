"""Packet Analyzer endpoints: list + filters, one packet, follow stream, stats, access rules."""
from urllib.parse import quote

import pytest
from sqlalchemy import func, select

from app.models import PacketIndex
from app.packets.decode import decode_frame, packet_key
from pcap_samples import make_pcap, protocol_zoo
from test_api_system import assert_error
from test_captures import upload
from test_jobs import job

ZOO = protocol_zoo()


@pytest.fixture
def cap(client, users):
    """The protocol zoo, uploaded and indexed. Returns (capture id, headers of a Tier 2 user)."""
    cap_id = upload(client, users["tier2"], make_pcap(frame_list=ZOO, start=1_765_670_000.0), "zoo.pcap").json()["capture"]["id"]
    client.app.state.runner.run_once()
    return cap_id, users["tier2"]


def get(client, h, url, **params):
    r = client.get(url, headers=h, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def numbers(body):
    return [p["no"] for p in body["items"]]


def test_list_packets(client, cap):
    cap_id, h = cap
    body = get(client, h, f"/api/captures/{cap_id}/packets", limit=5)
    assert body["total"] == len(ZOO) and numbers(body) == [1, 2, 3, 4, 5]
    first = body["items"][0]
    assert first == {"no": 1, "ts_ms": 1765670000000.0, "src_ip": "10.10.1.11", "src_port": 40001,
                     "dst_ip": "10.10.10.10", "dst_port": 443, "protocol": "TCP", "length": len(ZOO[0]),
                     "captured_length": len(ZOO[0]), "info": "40001 → 443 [SYN] Win=64240 Len=0",
                     "conversation_key": "TCP|10.10.1.11:40001|10.10.10.10:443"}
    assert body["capture"]["packet_count"] == len(ZOO)
    assert numbers(get(client, h, f"/api/captures/{cap_id}/packets", limit=5, offset=30)) == [31, 32]


@pytest.mark.parametrize("params, expected", [
    ({"proto": "DNS"}, [12, 13, 14, 24]),
    ({"proto": "TLS"}, [5, 6, 7]),
    ({"proto": "HTTP"}, [3, 4, 25]),
    ({"ip": "10.10.10.53"}, [12, 13, 14]),
    ({"ip": "fd00:10"}, [22]),
    ({"port": 53}, [12, 13, 14]),
    ({"port": 443, "proto": "TCP"}, [1, 2, 22]),
    ({"q": "client hello"}, [5]),                       # case-insensitive
    ({"q": "Who has"}, [26]),
    ({"q": "100%"}, []),                                # % is literal text, not a wildcard
    ({"stream": "TCP|10.10.1.11:40003|10.10.10.10:443"}, [5, 6, 7]),
])
def test_filters(client, cap, params, expected):
    cap_id, h = cap
    assert numbers(get(client, h, f"/api/captures/{cap_id}/packets", **params)) == expected


def test_sort(client, cap):
    cap_id, h = cap
    lengths = [p["length"] for p in get(client, h, f"/api/captures/{cap_id}/packets", sort="-length", limit=1000)["items"]]
    assert lengths == sorted(lengths, reverse=True)
    assert_error(client.get(f"/api/captures/{cap_id}/packets", headers=h, params={"sort": "bytes_hex"}), 422, "validation_error")


def test_one_packet(client, cap):
    cap_id, h = cap
    p = get(client, h, f"/api/captures/{cap_id}/packets/3")
    assert p["bytes_hex"] == ZOO[2].hex()
    assert (p["protocol"], p["decoded"]["info"], p["decoded"]["flag_text"]) == ("HTTP", "GET /index.html HTTP/1.1", "ACK, PSH")
    assert p["decoded"]["eth_src"] == "02:00:00:00:00:01" and p["decoded"]["ttl"] == 64 and p["decoded"]["ip_version"] == 4
    assert p["tcpdump_filter"] == "tcp and host 10.10.1.11 and host 10.10.10.10 and port 40002 and port 80"
    assert p["conversation_key"] == packet_key(decode_frame(ZOO[2])) and p["truncated"] is False
    assert p["capture_file_name"] == "zoo.pcap"
    arp = get(client, h, f"/api/captures/{cap_id}/packets/26")
    assert arp["tcpdump_filter"] == "host 10.10.1.11 and host 10.10.1.2" and arp["decoded"]["src_port"] is None
    assert_error(client.get(f"/api/captures/{cap_id}/packets/999", headers=h), 404, "not_found")


def test_one_packet_when_file_is_gone(client, cap, settings, db):
    cap_id, h = cap
    for f in settings.capture_path.glob("*.pcap"):
        f.unlink()
    assert_error(client.get(f"/api/captures/{cap_id}/packets/1", headers=h), 409, "capture_file_unreadable")


def test_follow_stream(client, cap):
    cap_id, h = cap
    key = "TCP|10.10.1.11:40003|10.10.10.10:443"
    body = get(client, h, f"/api/captures/{cap_id}/streams/{quote(key, safe='')}")
    s = body["stream"]
    assert (s["packets"], s["protocol"], s["endpoints"], s["first_packet_no"]) == (3, "TCP", ["10.10.1.11:40003", "10.10.10.10:443"], 5)
    assert s["bytes"] == sum(len(ZOO[i]) for i in (4, 5, 6)) and s["duration_ms"] == 500.0
    assert numbers(body) == [5, 6, 7]
    assert_error(client.get(f"/api/captures/{cap_id}/streams/{quote('TCP|1.1.1.1:1|2.2.2.2:2', safe='')}", headers=h),
                 404, "not_found")


def test_stats_match_the_rows(client, cap, db):
    cap_id, h = cap
    s = get(client, h, f"/api/captures/{cap_id}/stats")
    assert s["packets"] == len(ZOO) and s["bytes"] == sum(map(len, ZOO))
    assert s["duration_ms"] == (len(ZOO) - 1) * 250
    assert sum(p["packets"] for p in s["protocols"]) <= len(ZOO) and len(s["protocols"]) == 8
    assert s["protocols"][0] == {"name": "TCP", "packets": 9}
    assert s["talkers_by_packets"][0] == {"ip": "10.10.1.11", "packets": db.scalar(
        select(func.count()).select_from(PacketIndex).where(PacketIndex.src_ip == "10.10.1.11"))}
    assert {"port": 443, "packets": 4} in s["ports"]
    assert s["buckets"]["bucket_ms"] == 1000 and sum(r["packets"] for r in s["buckets"]["rows"]) == len(ZOO)
    assert sum(r["bytes"] for r in s["buckets"]["rows"]) == s["bytes"]
    assert {"DNS", "TLS", "HTTP", "ARP", "ICMP", "ICMPv6"} <= set(s["protocol_options"])


def test_stats_with_a_filter(client, cap):
    cap_id, h = cap
    s = get(client, h, f"/api/captures/{cap_id}/stats", proto="DNS")
    assert s["packets"] == 4 and [p["name"] for p in s["protocols"]] == ["DNS"]
    assert len(s["protocol_options"]) > 1                         # the chips still list every protocol
    empty = get(client, h, f"/api/captures/{cap_id}/stats", ip="192.168.99.99")
    assert (empty["packets"], empty["bytes"], empty["buckets"]["rows"], empty["duration_ms"]) == (0, 0, [], None)


def test_not_indexed_yet(client, users):
    body = upload(client, users["tier2"], make_pcap(packets=3)).json()
    cap_id, job_id = body["capture"]["id"], body["job"]["id"]
    err = assert_error(client.get(f"/api/captures/{cap_id}/packets", headers=users["tier2"]), 409, "not_indexed")
    assert err["details"] == {"job_id": job_id, "job_state": "queued"} and "queued" in err["message"]
    client.post(f"/api/jobs/{job_id}/cancel", headers=users["tier2"])
    assert_error(client.get(f"/api/captures/{cap_id}/stats", headers=users["tier2"]), 409, "not_indexed")


def test_failed_job_reason_is_shown(client, users, settings, db):
    body = upload(client, users["tier2"], make_pcap(packets=3)).json()
    for f in settings.capture_path.glob("*.pcap"):
        f.unlink()
    client.app.state.runner.run_once()
    err = assert_error(client.get(f"/api/captures/{body['capture']['id']}/packets", headers=users["tier2"]), 409, "not_indexed")
    assert "failed" in err["message"] and "missing" in err["message"]


def test_access(client, users, cap):
    cap_id, _ = cap
    for url in (f"/api/captures/{cap_id}/packets", f"/api/captures/{cap_id}/packets/1", f"/api/captures/{cap_id}/stats",
                f"/api/captures/{cap_id}/streams/x"):
        assert_error(client.get(url), 401, "unauthorized")
        err = assert_error(client.get(url, headers=users["tier1"]), 403, "forbidden")
        assert "Tier 2" in err["message"]
    assert client.get(f"/api/captures/{cap_id}/packets", headers=users["tier3"]).status_code == 200
    assert_error(client.get("/api/captures/999/packets", headers=users["tier2"]), 404, "not_found")
