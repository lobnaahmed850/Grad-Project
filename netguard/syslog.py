"""Conservative syslog normalization with explicit timestamp provenance."""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
from datetime import datetime, timezone
from functools import lru_cache
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

PARSER_VERSION = "2.1.0"
UTC = timezone.utc
CISCO_PATTERN = re.compile(
    r"^<(?P<pri>\d{1,3})>(?:(?P<seq>\d+):\s*)?(?:(?P<hostname>[\w.-]+):\s*)?"
    r"[*.]?(?P<timestamp>[A-Za-z]{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?)"
    r":\s*%(?P<facility>[A-Z0-9_]+)-(?P<severity>[0-7])-(?P<mnemonic>[A-Z0-9_]+):\s*(?P<message>.*)$",
    re.DOTALL,
)
CISCO_RIP_PATTERN = re.compile(
    r"^<(?P<pri>\d{1,3})>(?:(?P<seq>\d+):\s*)?(?:(?P<hostname>[\w.-]+):\s+)?"
    r"[*.]?(?P<timestamp>[A-Za-z]{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?)"
    r":\s*(?P<message>RIP:\s+.*)$",
)
WINDOWS_PATTERN = re.compile(
    r"^(?:<(?P<pri>\d{1,3})>)?(?P<timestamp>\d{4}-\d\d-\d\d[ T]\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)?)"
    r"\s+computer=(?P<computer>\S+)\s+event_id=(?P<event_id>\d+)\s+(?:user=(?P<user>\S+)\s+)?"
    r"message=(?P<message>.*)$", re.DOTALL,
)
LINUX_PATTERN = re.compile(
    r"^<(?P<pri>\d{1,3})>(?P<timestamp>[A-Za-z]{3}\s+\d{1,2}\s+\d\d:\d\d:\d\d)\s+"
    r"(?P<hostname>\S+)\s+(?P<process>[\w/.-]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<message>.*)$", re.DOTALL,
)
RFC5424 = re.compile(
    r"^<(?P<pri>\d{1,3})>1 (?P<timestamp>\S+) (?P<hostname>\S+) (?P<process>\S+) (?P<pid>\S+) "
    r"(?P<msgid>\S+) - (?P<message>.*)$", re.DOTALL,
)
CISCO_DEBUG_PATTERN = re.compile(
    r"^<(?P<pri>\d{1,3})>(?:(?P<seq>\d+):\s*)?(?:(?P<hostname>[\w.-]+):\s+)?"
    r"[*.]?(?P<timestamp>[A-Za-z]{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?)"
    r":\s*(?P<message>(?P<subsystem>[A-Za-z][A-Za-z0-9_-]*)(?:\s+\d+)?:\s+.*)$",
    re.DOTALL,
)
CISCO_ACL_PATTERN = re.compile(
    r"^list\s+(?P<acl>\S+)\s+(?P<verdict>permitted|denied)\s+(?P<proto>\S+)\s+"
    r"(?P<src>[0-9a-fA-F.:]+)(?:\((?P<sport>\d+)\))?(?:\s+\([^)]*\))?"
    r"(?:\s+->\s+(?P<dst>[0-9a-fA-F.:]+)(?:\((?P<dport>\d+)\))?(?:\s+\([^)]*\))?)?"
    r"(?:,\s+(?P<packets>\d+)\s+packets?)?"
)
SNARE_TIME_FORMAT = "%a %b %d %H:%M:%S %Y"
SNARE_EVENT_TYPES = {
    "information": 6, "verbose": 7, "warning": 4, "error": 3, "critical": 2,
    "success audit": 6, "failure audit": 4, "audit success": 6, "audit failure": 4,
}
NXLOG_SEVERITY_VALUES = {1: 7, 2: 6, 3: 4, 4: 3, 5: 2}
NXLOG_SEVERITY_NAMES = {"debug": 7, "info": 6, "warning": 4, "error": 3, "critical": 2}
WINDOWS_USER_SECTIONS = {
    "4624": "New Logon:", "4625": "Account For Which Logon Failed:", "4720": "New Account:",
    "4722": "Target Account:", "4728": "Member:", "4732": "Member:",
}
WINDOWS_ACTIONS = {
    "4624": ("logon-success", "success", None), "4625": ("logon-failed", "failure", 4),
    "4720": ("user-account-created", "success", 3), "4722": ("user-account-enabled", "success", None),
    "4728": ("member-added-to-group", "success", 2), "4732": ("member-added-to-local-group", "success", 2),
}
CISCO_EVENT_MAP = {
    "LINEPROTO-UPDOWN": (["network"], ["change"]),
    "SEC_LOGIN-LOGIN_FAILED": (["authentication"], ["denied"]),
}
WINDOWS_EVENT_MAP = {
    "4624": (["authentication"], ["start"]), "4625": (["authentication"], ["denied"]),
    "4634": (["authentication"], ["end"]), "4720": (["iam"], ["creation"]),
    "4722": (["iam"], ["change"]), "4728": (["iam"], ["group", "change"]),
    "4732": (["iam"], ["group", "change"]),
}
LINUX_EVENT_MAP = {
    "sudo": (["process"], ["change"]), "sshd": (["authentication"], ["info"]),
    "su": (["authentication"], ["change"]),
}


class ConfigError(RuntimeError):
    """Raised when collector configuration is invalid; never treated as a bad event."""


@lru_cache(maxsize=32)
def _json_map(name, raw):
    if not raw:
        return {}
    try:
        value = json.loads(raw)
    except ValueError as error:
        raise ConfigError(f"{name} must be a JSON object: {error}") from None
    if not isinstance(value, dict):
        raise ConfigError(f"{name} must be a JSON object mapping IP addresses to values")
    result = {}
    for key, item in value.items():
        try:
            address = str(ipaddress.ip_address(key))
        except ValueError:
            raise ConfigError(f"{name} key {key!r} is not an IP address") from None
        if not isinstance(item, str) or not item.strip():
            raise ConfigError(f"{name} value for {key} must be a non-empty string")
        result[address] = item.strip()
    return result


@lru_cache(maxsize=64)
def _zone(name):
    try:
        return ZoneInfo(name)
    except (ZoneInfoNotFoundError, ValueError) as error:
        raise ConfigError(f"Unknown time zone {name!r}: {error}") from None


def source_timezone(source_ip=None):
    """Return (zone name, ZoneInfo) for a sender: per-source map, then device default, then UTC."""
    zones = _json_map("NETGUARD_SOURCE_TIMEZONES", os.environ.get("NETGUARD_SOURCE_TIMEZONES", ""))
    name = None
    if source_ip is not None:
        try:
            name = zones.get(str(ipaddress.ip_address(source_ip)))
        except ValueError:
            name = None
    name = name or os.environ.get("NETGUARD_DEVICE_TIMEZONE") or "UTC"
    return name, _zone(name)


def device_name(source_ip):
    names = _json_map("NETGUARD_DEVICE_NAMES", os.environ.get("NETGUARD_DEVICE_NAMES", ""))
    try:
        return names.get(str(ipaddress.ip_address(source_ip)))
    except ValueError:
        return None


def attack_acls():
    return {item.strip() for item in os.environ.get("NETGUARD_ATTACK_ACLS", "").split(",") if item.strip()}


def validate_config():
    """Fail fast at startup instead of quarantining every event later."""
    source_timezone()
    for zone in _json_map("NETGUARD_SOURCE_TIMEZONES", os.environ.get("NETGUARD_SOURCE_TIMEZONES", "")).values():
        _zone(zone)
    _json_map("NETGUARD_DEVICE_NAMES", os.environ.get("NETGUARD_DEVICE_NAMES", ""))


def iso(value):
    return value.astimezone(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def map_severity(value):
    names = ("emergency", "alert", "critical", "error", "warning", "notice", "info", "debug")
    try:
        number = int(value)
    except (ValueError, TypeError):
        number = {"error": 3, "crit": 2, "failure": 3, "warn": 4, "warning": 4}.get(str(value).lower(), 6)
    number = number if 0 <= number <= 7 else 6
    return names[number], number


def parse_time(raw, received, yearless=False, source_ip=None):
    reference = datetime.fromisoformat(received.replace("Z", "+00:00"))
    if reference.tzinfo is None:
        raise ValueError("Ingestion timestamp requires an offset")
    device_zone = source_timezone(source_ip)[1]
    if yearless:
        pattern = "%Y %b %d %H:%M:%S.%f" if "." in raw else "%Y %b %d %H:%M:%S"
        choices = []
        for year in (reference.year - 1, reference.year, reference.year + 1):
            try:
                choices.append(datetime.strptime(f"{year} {raw}", pattern).replace(tzinfo=device_zone))
            except ValueError:
                continue
        if not choices:
            raise ValueError("Invalid device timestamp")
        timestamp = min(choices, key=lambda candidate: abs((candidate - reference).total_seconds()))
    else:
        timestamp = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        if timestamp.tzinfo is None:
            timestamp = timestamp.replace(tzinfo=device_zone)
    return iso(timestamp)


def normalize_cisco_timestamp(raw_ts):
    return parse_time(raw_ts, datetime.now(UTC).isoformat(), yearless=True)


def _base(raw, source, received, fields, parser, dataset, categories, types, severity):
    if not isinstance(raw, str) or not raw.strip() or len(raw) > 65507:
        raise ValueError("Empty or oversized syslog")
    ipaddress.ip_address(source)
    pri = int(fields.get("pri") or 14)
    if not 0 <= pri <= 191:
        raise ValueError("Invalid syslog PRI")
    timestamp = parse_time(fields["timestamp"], received, fields.get("yearless", False), source)
    level, severity = map_severity(severity)
    ingested = datetime.fromisoformat(received.replace("Z", "+00:00"))
    skew = (ingested - datetime.fromisoformat(timestamp.replace("Z", "+00:00"))).total_seconds()
    return {
        "@timestamp": timestamp, "ecs": {"version": "9.3.0"}, "log": {"level": level},
        "event": {"id": hashlib.sha256(raw.encode()).hexdigest()[:16], "kind": "event",
                  "category": categories, "type": types, "severity": severity, "created": timestamp,
                  "ingested": iso(ingested),
                  "dataset": dataset, "module": "python-udp-collector", "original": raw},
        "host": {"name": fields.get("hostname") or fields.get("computer") or device_name(source) or "unknown-device",
                 "ip": source},
        "source": {"ip": source}, "message": fields["message"],
        "parser": {"version": PARSER_VERSION, "name": parser,
                   "timezone": source_timezone(source)[0],
                   "year_inferred": fields.get("yearless", False),
                   "clock_skew_seconds": round(skew, 3)},
    }


def parse_gns3_event(raw_message, source_ip, iso_now):
    match = CISCO_PATTERN.fullmatch(raw_message)
    if not match:
        return parse_cisco_rip(raw_message, source_ip, iso_now)
    fields = match.groupdict()
    fields["yearless"] = True
    key = f"{fields['facility']}-{fields['mnemonic']}"
    categories, types = CISCO_EVENT_MAP.get(key, (["network"], ["info"]))
    try:
        event = _base(raw_message, source_ip, iso_now, fields, "cisco_ios", "gns3.syslog", categories, types, fields["severity"])
    except (ValueError, OverflowError):
        return None
    event["event"]["code"] = key
    if fields["seq"]:
        event["event"]["sequence"] = int(fields["seq"])
    if fields["mnemonic"].startswith("IPACCESSLOG"):
        _enrich_cisco_acl(event, fields["message"])
    if key == "SYS-NOBLOCK" or fields["mnemonic"] == "NOBLOCK":
        event["log"]["syslog"] = {"severity": {"code": int(fields["severity"])}}
        event["event"]["severity"] = 6
        event["log"]["level"] = "info"
        event["tags"] = ["platform-noise"]
    if key == "SEC_LOGIN-LOGIN_FAILED":
        details = re.search(r"\[user:\s*([^\]]+)\]\s*\[Source:\s*([^\]]+)\]", fields["message"])
        event["event"].update(action="logon-failed", outcome="failure")
        if details:
            event["user"] = {"name": details[1]}
            try:
                event["source"]["ip"] = str(ipaddress.ip_address(details[2]))
            except ValueError:
                pass
    return event


def _enrich_cisco_acl(event, message):
    match = CISCO_ACL_PATTERN.match(message)
    if not match:
        return
    permitted = match["verdict"] == "permitted"
    event["rule"] = {"name": match["acl"]}
    event["network"] = {"transport": match["proto"].lower()}
    event["event"]["action"] = "acl-permitted" if permitted else "acl-denied"
    event["event"]["type"] = ["allowed" if permitted else "denied", "connection"]
    try:
        event["source"]["ip"] = str(ipaddress.ip_address(match["src"]))
        if match["dst"]:
            event["destination"] = {"ip": str(ipaddress.ip_address(match["dst"]))}
    except ValueError:
        return
    if match["sport"]:
        event["source"]["port"] = int(match["sport"])
    if match["dport"] and "destination" in event:
        event["destination"]["port"] = int(match["dport"])
    if match["packets"]:
        event["source"]["packets"] = int(match["packets"])
    if match["acl"] in attack_acls():
        event["event"]["category"] = ["network", "intrusion_detection"]
        event["event"]["severity"] = 2
        event["log"]["level"] = "critical"


def parse_cisco_rip(raw_message, source_ip, iso_now):
    match = CISCO_RIP_PATTERN.fullmatch(raw_message)
    if not match:
        return parse_cisco_debug(raw_message, source_ip, iso_now)
    fields = match.groupdict()
    fields["yearless"] = True
    message = fields["message"]
    denied = "ignored v2 packet" in message.lower() and "invalid authentication" in message.lower()
    try:
        event = _base(raw_message, source_ip, iso_now, fields, "cisco_rip", "gns3.debug",
                      ["network", "intrusion_detection"] if denied else ["network"],
                      ["denied"] if denied else ["info"], 4 if denied else 6)
    except (ValueError, OverflowError):
        return None
    event["event"]["action"] = "routing-auth-failure" if denied else "routing-update"
    if fields["seq"]:
        event["event"]["sequence"] = int(fields["seq"])
    peer = re.search(r"\bfrom\s+([0-9.]+)(?=\s|:|$|[,;)])", message)
    if peer:
        try:
            event["source"]["ip"] = str(ipaddress.IPv4Address(peer[1]))
        except ValueError:
            pass
    return event


def parse_cisco_debug(raw_message, source_ip, iso_now):
    """Untagged IOS debug output (e.g. ``SSH2 0: ...``); kept as low-severity network info."""
    if "MSWinEventLog" in raw_message:
        return None
    match = CISCO_DEBUG_PATTERN.fullmatch(raw_message)
    if not match:
        return None
    fields = match.groupdict()
    fields["yearless"] = True
    try:
        event = _base(raw_message, source_ip, iso_now, fields, "cisco_debug", "gns3.debug",
                      ["network"], ["info"], int(fields["pri"]) % 8)
    except (ValueError, OverflowError):
        return None
    event["event"]["code"] = fields["subsystem"].upper()
    if fields["seq"]:
        event["event"]["sequence"] = int(fields["seq"])
    return event


def _snare_fields(raw):
    if "\t" not in raw:
        return None
    parts = raw.split("\t")
    header = re.match(r"^<(?P<pri>\d{1,3})>\w{3}\s+\d+\s+[\d:]+\s+(?P<computer>\S+)\s+MSWinEventLog\s*$", parts[0])
    if not header or len(parts) < 8 or not parts[5].strip().isdigit():
        return None
    try:
        timestamp = datetime.strptime(parts[4].strip(), SNARE_TIME_FORMAT).isoformat()
    except ValueError:
        return None
    type_index = next((index for index in range(7, len(parts))
                       if parts[index].strip().lower() in SNARE_EVENT_TYPES), None)
    if type_index is None:
        return None
    tail = parts[type_index + 1:]
    if len(tail) >= 4:
        computer, category, message = tail[0].strip(), tail[1].strip(), tail[3]
    else:
        computer, category, message = "", "", tail[-1] if tail else ""
    user = parts[7].strip() if type_index > 7 else None
    return {
        **header.groupdict(), "computer": computer if computer not in ("", "N/A") else header["computer"],
        "timestamp": timestamp, "event_id": parts[5].strip(), "message": message.strip(),
        "channel": parts[2].strip(), "provider": parts[6].strip(), "record": parts[3].strip(),
        "event_type": parts[type_index].strip(), "task": category if category not in ("", "N/A") else None,
        "account": user, "format": "snare",
    }


def _windows_fields(raw):
    if raw.lstrip().startswith("{"):
        try:
            payload = json.loads(raw)
        except (ValueError, TypeError):
            return None
        if not isinstance(payload, dict):
            return None
        lowered = {key.lower(): value for key, value in payload.items()}
        code = lowered.get("eventid", lowered.get("event_id"))
        host = lowered.get("hostname", lowered.get("computer"))
        timestamp = lowered.get("eventtime", lowered.get("timecreated", lowered.get("timestamp")))
        message = lowered.get("message", "")
        if not str(code).isdigit() or not isinstance(host, str) or not isinstance(timestamp, str) or not isinstance(message, str):
            return None
        def text(key):
            value = lowered.get(key)
            return value if isinstance(value, str) and value not in ("-", "N/A", "") else None
        return dict(event_id=str(code), computer=host, timestamp=timestamp, message=message, pri=14,
                    user=text("targetusername"), account=text("accountname") or text("subjectusername"),
                    severity_value=lowered.get("severityvalue"), severity_name=lowered.get("severity"),
                    opcode=lowered.get("opcode"), provider=lowered.get("sourcename"),
                    channel=lowered.get("channel"), format="nxlog_json")
    match = WINDOWS_PATTERN.fullmatch(raw)
    if match:
        fields = match.groupdict()
        message = fields["message"]
        if len(message) >= 2 and message[0] == message[-1] and message[0] in "\"'":
            fields["message"] = message[1:-1]
        return fields
    snare = _snare_fields(raw)
    if snare is not None:
        return snare
    match = re.match(r"^<(?P<pri>\d{1,3})>\w{3}\s+\d+\s+[\d:]+\s+(?P<computer>\S+)\s+MSWinEventLog\s+", raw)
    if not match:
        return None
    detail = re.search(r"\b(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)\s+(\w{3}\s+\d+\s+[\d:]+\s+\d{4})\s+(\d+)\s+Microsoft-Windows", raw)
    if not detail:
        return None
    try:
        timestamp = datetime.strptime(detail[1], "%b %d %H:%M:%S %Y").isoformat()
    except ValueError:
        return None
    return {**match.groupdict(), "timestamp": timestamp, "event_id": detail[2], "message": raw[detail.end():].strip()}


def _windows_severity(fields, code):
    severity = None
    value = fields.get("severity_value")
    if isinstance(value, int) and value in NXLOG_SEVERITY_VALUES:
        severity = NXLOG_SEVERITY_VALUES[value]
    elif isinstance(fields.get("severity_name"), str):
        severity = NXLOG_SEVERITY_NAMES.get(fields["severity_name"].lower())
    if severity is None and fields.get("event_type"):
        severity = SNARE_EVENT_TYPES.get(fields["event_type"].lower())
    if severity is None:
        severity = int(fields.get("pri") or 14) % 8
    override = WINDOWS_ACTIONS.get(code, (None, None, None))[2]
    return min(severity, override) if override is not None else severity


def _section_value(message, header, label):
    position = message.find(header)
    scope = message[position + len(header):] if position >= 0 else ""
    found = re.search(rf"{label}:\s+(\S+)", scope)
    return found[1] if found and found[1] not in ("-", "N/A") else None


def _windows_message_identity(message, code):
    flat = re.sub(r"\s+", " ", message.replace("\\r", " ").replace("\\n", " ").replace("\\t", " "))
    user = None
    if code in WINDOWS_USER_SECTIONS:
        header = WINDOWS_USER_SECTIONS[code]
        user = _section_value(flat, header, "Account Name")
        if user is None and code in ("4728", "4732"):
            user = _section_value(flat, header, "Security ID")
    if user is None:
        user = _section_value(flat, "Subject:", "Account Name")
    group = _section_value(flat, "Group:", "Group Name") if code in ("4728", "4732", "4799") else None
    return user, group


def parse_windows_event(raw_message, source_ip, iso_now):
    fields = _windows_fields(raw_message)
    if fields is None:
        return None
    code = fields["event_id"]
    categories, types = WINDOWS_EVENT_MAP.get(code, (["host"], ["info"]))
    if code not in WINDOWS_EVENT_MAP and isinstance(fields.get("opcode"), str):
        types = {"start": ["start"], "stop": ["end"]}.get(fields["opcode"].lower(), types)
    parser_name = fields.get("format") or ("snare" if "MSWinEventLog" in raw_message else "windows_powershell")
    try:
        event = _base(raw_message, source_ip, iso_now, fields, parser_name, "windows.security",
                      categories, types, _windows_severity(fields, code))
    except (ValueError, TypeError, OverflowError):
        return None
    event["host"]["os"] = {"family": "windows"}
    event["event"]["code"] = code
    if fields.get("provider"):
        event["event"]["provider"] = fields["provider"]
    if fields.get("channel"):
        event["winlog"] = {"channel": fields["channel"]}
        if fields.get("record", "").isdigit():
            event["winlog"]["record_id"] = int(fields["record"])
    if code in WINDOWS_ACTIONS:
        action, outcome, _ = WINDOWS_ACTIONS[code]
        event["event"].update(action=action, outcome=outcome)
    elif fields.get("event_type", "").lower() in ("failure audit", "audit failure"):
        event["event"]["outcome"] = "failure"
    elif fields.get("event_type", "").lower() in ("success audit", "audit success"):
        event["event"]["outcome"] = "success"
    user, group = _windows_message_identity(fields.get("message") or "", code)
    explicit = fields.get("user") if isinstance(fields.get("user"), str) else None
    if explicit in ("-", "N/A", ""):
        explicit = None
    name = explicit or user or (fields.get("account") if fields.get("account") not in (None, "", "N/A") else None)
    if name:
        event["user"] = {"name": name}
    if group:
        event["group"] = {"name": group}
    return event


def parse_linux_event(raw_message, source_ip, iso_now):
    match = LINUX_PATTERN.fullmatch(raw_message)
    yearless = match is not None
    if match is None:
        match = RFC5424.fullmatch(raw_message)
    if match is None or "MSWinEventLog" in raw_message:
        return None
    fields = match.groupdict()
    fields["yearless"] = yearless
    process = fields["process"]
    nested = re.match(r"^(sudo|sshd|su)(?:\[(\d+)\])?:\s*(.*)$", fields["message"], re.DOTALL)
    if nested and process not in LINUX_EVENT_MAP:
        process = fields["process"] = nested[1]
        fields["pid"], fields["message"] = nested[2], nested[3]
    categories, types = LINUX_EVENT_MAP.get(process, (["host"], ["info"]))
    try:
        event = _base(raw_message, source_ip, iso_now, fields, "linux_rsyslog", f"linux.{process}", categories, types, int(fields["pri"]) % 8)
    except (ValueError, OverflowError):
        return None
    event["host"]["os"] = {"family": "linux"}
    event["process"] = {"name": process}
    if str(fields.get("pid") or "").isdigit():
        event["process"]["pid"] = int(fields["pid"])
    if process == "sshd":
        failed = fields["message"].startswith(("Failed ", "Invalid user", "authentication failure"))
        accepted = fields["message"].startswith("Accepted ")
        if failed or accepted:
            event["event"].update(action="logon-failed" if failed else "logon-success",
                                  outcome="failure" if failed else "success", type=["denied"] if failed else ["start"])
    if process == "sudo":
        details = re.match(r"(\S+)\s+:.*?\bUSER=(\S+)\s*;\s*COMMAND=(.+)$", fields["message"])
        if details:
            event["user"] = {"name": details[1], "target": {"name": details[2]}}
            event["process"]["command_line"] = details[3]
            event["event"].update(action="privilege_elevation", outcome="success")
    return event


def normalize(raw_message, source_ip, iso_now):
    if not isinstance(raw_message, str) or not raw_message.strip() or len(raw_message) > 65507:
        return None
    for parser in (parse_gns3_event, parse_windows_event, parse_linux_event):
        event = parser(raw_message, source_ip, iso_now)
        if event is not None:
            return event
    return None
