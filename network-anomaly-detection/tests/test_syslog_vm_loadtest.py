import socket
import sys
import threading
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import syslog_vm_loadtest as vm  # noqa: E402

from netguard.service import syslog_loop  # noqa: E402
from netguard.storage import EventStore  # noqa: E402


def _record(offset=None, achieved=300.0, eps=300):
    return {"schema": "netguard-syslog-vmload-v1", "session": "s", "sender": {"clock_offset_ms": offset},
            "runs": [{"tag": "s-r1", "format": "linux", "sent": 1000, "target_eps": eps,
                      "achieved_send_eps": achieved}]}


def _measured(lost=0, quarantined=0, p99=5.0):
    return {"s-r1": {"expected": 1000, "stored": 1000 - lost, "quarantined": quarantined, "lost": lost,
                     "loss_pct": lost / 10, "latency_ms": {"p99": p99}}}


def test_sustained_run_passes_and_latency_skipped_without_clock_sync():
    report = vm.judge(_record(), _measured())
    assert report["passed"] and report["latency_judged"] is False
    assert report["runs"][0]["checks"]["p99_latency"] is None


@pytest.mark.parametrize("measured,record", [
    (_measured(lost=2), _record()),
    (_measured(quarantined=1), _record()),
    (_measured(), _record(achieved=200.0)),
])
def test_failures(measured, record):
    assert vm.judge(record, measured)["passed"] is False


def test_burst_limit_and_latency_with_synced_clocks():
    record = _record(offset=3.0, achieved=1500.0, eps=1500)
    assert vm.judge(record, _measured(lost=5), collector_offset_ms=-2.0)["passed"] is True
    assert vm.judge(record, _measured(lost=5, p99=2500.0), collector_offset_ms=-2.0)["passed"] is False


def test_matrix_parsing_and_public_target_refused():
    assert vm.parse_matrix("linux:300:600, nxlog:1500:60") == [("linux", 300, 600), ("nxlog", 1500, 60)]
    with pytest.raises(ValueError):
        vm.parse_matrix("bogus:1:1")
    with pytest.raises(ValueError):
        vm.check_target("8.8.8.8", allow_public=False)
    vm.check_target("192.168.177.10", allow_public=False)


def test_end_to_end_on_loopback(tmp_path):
    store = EventStore(tmp_path / "events.sqlite", max_events=10000)
    stop, ready, bound = threading.Event(), threading.Event(), {}
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    thread = threading.Thread(target=syslog_loop, args=(None, store, stop), daemon=True,
                              kwargs={"ready": lambda address: (bound.update(address=address), ready.set()),
                                      "bound_socket": sock})
    thread.start()
    assert ready.wait(5)
    record = vm.run_sender("127.0.0.1", bound["address"][1], [("linux", 200, 1), ("cisco", 200, 1)], 0.5, "t1")
    stop.set()
    thread.join(5)
    store.close()
    measured = {run["tag"]: vm.analyze(tmp_path / "events.sqlite", run["tag"], run["sent"]) for run in record["runs"]}
    report = vm.judge(record, measured)
    assert report["passed"], report
    assert [run["lost"] for run in report["runs"]] == [0, 0]
