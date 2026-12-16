"""Regression tests built from real events captured in the team's GNS3/Windows labs.

Fixtures are curated lines from the collector raw logs on the Lobna and Shahinda
branches. Every line used to be quarantined or misparsed by parser 2.0.0.
"""
import json
from pathlib import Path

import pytest

from netguard import syslog
from netguard.syslog import ConfigError, normalize, validate_config

FIXTURES = Path(__file__).parent / "fixtures" / "syslog" / "lab_capture_events.jsonl"
LAB_ZONES = '{"192.168.177.100": "Etc/GMT+7", "192.168.1.115": "Etc/GMT-3"}'


@pytest.fixture
def lab_env(monkeypatch):
    monkeypatch.setenv("NETGUARD_SOURCE_TIMEZONES", LAB_ZONES)
    monkeypatch.setenv("NETGUARD_ATTACK_ACLS", "log-attacks")
    monkeypatch.delenv("NETGUARD_DEVICE_NAMES", raising=False)
    monkeypatch.delenv("NETGUARD_DEVICE_TIMEZONE", raising=False)


def _events():
    rows = [json.loads(line) for line in FIXTURES.read_text(encoding="utf-8").splitlines() if line.strip()]
    return [(row, normalize(row["raw_payload"], row["source_ip"], row["received_at"])) for row in rows]


def _by_code(code):
    return [event for _, event in _events() if event["event"].get("code") == code]


def test_every_lab_capture_line_is_normalized(lab_env):
    events = _events()
    assert len(events) == 16
    assert all(event is not None for _, event in events)


def test_per_source_timezone_keeps_device_clock_close_to_ingestion(lab_env):
    windows = [event for _, event in _events() if event["host"].get("os", {}).get("family") == "windows"]
    assert len(windows) == 11
    for event in windows:
        assert abs(event["parser"]["clock_skew_seconds"]) < 600, event["event"]["original"][:80]
    nxlog = _by_code("4624")
    assert {event["parser"]["timezone"] for event in nxlog} == {"Etc/GMT+7", "Etc/GMT-3"}


@pytest.mark.parametrize("code,provider", [("7036", "Service Control Manager"), ("800", "Microsoft-Windows-TaskScheduler")])
def test_snare_accepts_non_security_providers(lab_env, code, provider):
    (event,) = _by_code(code)
    assert event["parser"]["name"] == "snare"
    assert event["event"]["provider"] == provider
    assert event["host"]["name"] == "WIN-3CQEUENQDJ9"
    assert not event["message"].startswith(("N/A", "Maintenance state has changed\t"))


@pytest.mark.parametrize("code,action,severity,user,group", [
    ("4720", "user-account-created", 3, "SysAdmin", None),
    ("4722", "user-account-enabled", 6, "SysAdmin", None),
    ("4728", "member-added-to-group", 2, "S-1-5-21-614154248-3464031764-2899765364-1004", "None"),
    ("4732", "member-added-to-local-group", 2, "S-1-5-21-614154248-3464031764-2899765364-1004", "Users"),
])
def test_snare_account_management_scenarios(lab_env, code, action, severity, user, group):
    (event,) = _by_code(code)
    assert event["event"]["category"] == ["iam"]
    assert event["event"]["action"] == action
    assert event["event"]["outcome"] == "success"
    assert event["event"]["severity"] == severity
    assert event["user"]["name"] == user
    assert (event.get("group") or {}).get("name") == group


def test_cisco_acl_log_extracts_flow_and_flags_attack_acl(lab_env):
    (icmp,) = _by_code("SEC-IPACCESSLOGDP")
    assert icmp["rule"] == {"name": "log-attacks"}
    assert icmp["network"] == {"transport": "icmp"}
    assert icmp["source"] == {"ip": "192.168.141.100", "packets": 500}
    assert icmp["destination"] == {"ip": "192.168.177.100"}
    assert icmp["event"]["category"] == ["network", "intrusion_detection"]
    assert icmp["event"]["severity"] == 2
    (tcp,) = _by_code("SEC-IPACCESSLOGP")
    assert tcp["source"]["port"] == 0 and tcp["destination"]["port"] == 0


def test_cisco_acl_without_attack_list_keeps_device_severity(lab_env, monkeypatch):
    monkeypatch.setenv("NETGUARD_ATTACK_ACLS", "")
    (icmp,) = _by_code("SEC-IPACCESSLOGDP")
    assert icmp["event"]["category"] == ["network"]
    assert icmp["event"]["severity"] == 6
    assert icmp["event"]["action"] == "acl-permitted"


@pytest.mark.parametrize("message,verdict,dst", [
    ("list 101 denied udp 10.0.0.1(53) -> 10.0.0.2(5353), 3 packets", "acl-denied", {"ip": "10.0.0.2", "port": 5353}),
    ("list 10 denied 10.0.0.9 1 packet", "acl-denied", None),
])
def test_cisco_acl_variants(message, verdict, dst):
    event = normalize(f"<180>9: R1: *Jan  2 03:04:05: %SEC-4-IPACCESSLOGS: {message}", "127.0.0.1", "2026-01-02T03:04:06Z")
    assert event["event"]["action"] == verdict
    assert event["event"]["type"][0] == "denied"
    assert event.get("destination") == dst


def test_noblock_is_kept_but_demoted(lab_env):
    (event,) = _by_code("SYS-NOBLOCK")
    assert event["tags"] == ["platform-noise"]
    assert event["event"]["severity"] == 6
    assert event["log"]["syslog"]["severity"]["code"] == 2


def test_untagged_ios_debug_is_not_quarantined(lab_env):
    (event,) = _by_code("SSH2")
    assert event["parser"]["name"] == "cisco_debug"
    assert event["event"]["dataset"] == "gns3.debug"
    assert event["event"]["sequence"] == 80


def test_nxlog_severity_opcode_and_missing_message(lab_env):
    (verbose,) = _by_code("231")
    assert verbose["event"]["severity"] == 7
    (console,) = _by_code("40961")
    assert console["event"]["type"] == ["start"]
    (wer,) = _by_code("1")
    assert wer["message"] == ""


def test_nxlog_logon_user_comes_from_new_logon_section(lab_env):
    event = next(event for event in _by_code("4624") if event["parser"]["name"] == "nxlog_json")
    assert event["user"]["name"] == "Mona"


def test_nxlog_target_user_name_wins_over_logging_account():
    payload = json.dumps({"EventTime": "2026-01-02 03:04:05", "Hostname": "WIN", "EventID": 4625,
                          "AccountName": "SYSTEM", "TargetUserName": "alice", "Severity": "INFO",
                          "SeverityValue": 2, "Message": "An account failed to log on."})
    event = normalize(payload, "127.0.0.1", "2026-01-02T03:04:06Z")
    assert event["user"]["name"] == "alice"
    assert event["event"]["severity"] == 4


def test_device_name_map_only_fills_missing_hostname(monkeypatch):
    monkeypatch.setenv("NETGUARD_DEVICE_NAMES", '{"192.168.100.44": "IOU1"}')
    unnamed = normalize("<141>42: *Sep 23 21:20:14.559: %LINEPROTO-5-UPDOWN: changed", "192.168.100.44",
                        "2026-09-23T21:20:15Z")
    named = normalize("<141>42: R7: *Sep 23 21:20:14.559: %LINEPROTO-5-UPDOWN: changed", "192.168.100.44",
                      "2026-09-23T21:20:15Z")
    assert unnamed["host"]["name"] == "IOU1"
    assert named["host"]["name"] == "R7"


@pytest.mark.parametrize("name,value", [
    ("NETGUARD_SOURCE_TIMEZONES", "not json"),
    ("NETGUARD_SOURCE_TIMEZONES", '{"not-an-ip": "UTC"}'),
    ("NETGUARD_SOURCE_TIMEZONES", '{"10.0.0.1": "Mars/Olympus"}'),
    ("NETGUARD_DEVICE_NAMES", '["IOU1"]'),
    ("NETGUARD_DEVICE_TIMEZONE", "Nowhere/Zone"),
])
def test_invalid_configuration_fails_loudly(monkeypatch, name, value):
    monkeypatch.setenv(name, value)
    with pytest.raises(ConfigError):
        validate_config()
    assert not issubclass(ConfigError, ValueError)


def test_parser_version_bumped():
    assert syslog.PARSER_VERSION == "2.1.0"
