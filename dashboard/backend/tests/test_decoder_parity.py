"""The Python decoder must show exactly what the dashboard's JavaScript decoder showed.

Both decoders read the same file; every packet is compared: number, time, lengths, Protocol column,
transport protocol, Info text, addresses, ports and conversation key.
  * always: a synthetic capture with one frame of every kind (pcap_samples.protocol_zoo)
  * when D:\\captures exists: real lab captures (the dashboard reads at most 200,000 packets)
Needs Node.js; skipped without it.
"""
import json
import shutil
import subprocess
from pathlib import Path

import pytest

from app.packets.decode import decode_frame, display_protocol, packet_key
from app.packets.reader import ReadInfo, iter_records
from pcap_samples import make_pcap, make_pcapng, protocol_zoo

NODE = shutil.which("node")
SCRIPT = Path(__file__).parent / "js" / "dashboard_decode.mjs"
LAB = Path("D:/captures")
JS_MAX_PACKETS = 200_000

pytestmark = pytest.mark.skipif(NODE is None, reason="Node.js is not installed")


def run_dashboard(path: Path) -> tuple[dict, list]:
    out = subprocess.run([NODE, str(SCRIPT), str(path)], capture_output=True, text=True, encoding="utf-8",
                         check=True, timeout=600).stdout.splitlines()
    return json.loads(out[0]), [json.loads(line) for line in out[1:]]


def run_backend(path: Path, limit: int | None = None) -> list:
    rows = []
    for no, ts, _off, cap, orig, frame in iter_records(path, ReadInfo()):
        if limit and no > limit:
            break
        p = decode_frame(frame)
        rows.append([no, ts * 1000, cap, orig, display_protocol(p), p["proto"], p["info"], p["src_ip"],
                     p["src_port"], p["dst_ip"], p["dst_port"], packet_key(p)])
    return rows


def assert_same(path: Path) -> int:
    summary, js = run_dashboard(path)
    py = run_backend(path, limit=JS_MAX_PACKETS)
    assert len(py) == len(js), f"{path.name}: {len(py)} packets in Python, {len(js)} in the dashboard"
    for a, b in zip(py, js):
        assert a[1] == pytest.approx(b[1], abs=0.001), f"{path.name} packet {a[0]}: time {a[1]} vs {b[1]}"
        a[1] = b[1] = None
        assert a == b, f"{path.name} packet {a[0]} differs:\n python    {a}\n dashboard {b}"
    return len(py)


def test_every_frame_kind_matches(tmp_path):
    zoo = protocol_zoo()
    path = tmp_path / "zoo.pcap"
    path.write_bytes(make_pcap(frame_list=zoo))
    assert assert_same(path) == len(zoo)


def test_snap_length_cut_frames_match(tmp_path):
    path = tmp_path / "snap.pcap"
    path.write_bytes(make_pcap(frame_list=protocol_zoo(), snap=54))     # headers only, like tcpdump -s 54
    assert_same(path)


@pytest.mark.parametrize("tsresol", [None, 9])
def test_pcapng_matches(tmp_path, tsresol):
    path = tmp_path / "zoo.pcapng"
    path.write_bytes(make_pcapng(frame_list=protocol_zoo(), tsresol=tsresol))
    assert_same(path)


LAB_FILES = ["sess_b01.pcap", "sess_b05.pcap", "sess_d01_ddos.pcap", "sess_f01_ssh_patator.pcap",
             "sess_hb01_heartbleed.pcap"]


@pytest.mark.skipif(not LAB.is_dir(), reason="lab captures (D:\\captures) not on this machine")
@pytest.mark.parametrize("name", LAB_FILES)
def test_lab_captures_match(name):
    path = LAB / name
    if not path.is_file():
        pytest.skip(f"{name} not present")
    assert assert_same(path) > 0
