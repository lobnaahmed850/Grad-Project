"""Every lab capture in D:\\captures, checked against the capinfos report written next to it in the lab:
packet count and earliest / latest packet time (UTC, to the microsecond) must be identical.
Skipped on machines without the lab captures."""
import re
from datetime import UTC, datetime
from pathlib import Path

import pytest

from app.packets.reader import ReadInfo, iter_records

LAB = Path("D:/captures")
PAIRS = sorted((p, p.with_suffix(".capinfos.txt")) for p in LAB.glob("*.pcap")
               if p.with_suffix(".capinfos.txt").is_file()) if LAB.is_dir() else []


def capinfos(path: Path) -> dict:
    text = path.read_text(encoding="utf-8", errors="replace")
    return {"packets": int(re.search(r"Number of packets = (\d+)", text).group(1)),
            "earliest": re.search(r"Earliest packet time:\s+(\S+ \S+)", text).group(1),
            "latest": re.search(r"Latest packet time:\s+(\S+ \S+)", text).group(1)}


def utc(ts: float) -> str:
    return datetime.fromtimestamp(round(ts, 6), UTC).strftime("%Y-%m-%d %H:%M:%S.%f")


@pytest.mark.skipif(not PAIRS, reason="lab captures (D:\\captures) not on this machine")
@pytest.mark.parametrize("pcap, report", PAIRS, ids=[p.name for p, _ in PAIRS])
def test_matches_capinfos(pcap, report):
    expected = capinfos(report)
    info = ReadInfo()
    count, first, last = 0, None, None
    for _no, ts, *_rest in iter_records(pcap, info):
        count += 1
        first = ts if first is None or ts < first else first
        last = ts if last is None or ts > last else last
    assert info.warnings == []
    assert (count, utc(first), utc(last)) == (expected["packets"], expected["earliest"], expected["latest"])
