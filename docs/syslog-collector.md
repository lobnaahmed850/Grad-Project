# Syslog collector

`python -m netguard.service` receives UDP syslog, normalizes each datagram with
`netguard.syslog` (parser **2.1.0**) and stores it through the same
`netguard-alert-v1` path as ML alerts. Lines that cannot be parsed safely are
**quarantined**, never stamped with the current time.

## Supported formats

| Parser name | Source | Notes |
|---|---|---|
| `cisco_ios` | IOS `%FAC-SEV-MNEMONIC` messages | `SEC_LOGIN` user and source; `IPACCESSLOG*` ACL hits; `SYS-NOBLOCK` demoted |
| `cisco_rip` | `RIP:` debug lines | Authentication failures are flagged |
| `cisco_debug` | Other untagged IOS debug output, such as `SSH2 0: ...` | Kept as `gns3.debug` at the device severity |
| `snare` | Snare/Windows `MSWinEventLog` tab-separated records | All providers, not just `Microsoft-Windows-*` |
| `nxlog_json` | NXLog `im_msvistalog` + `to_json()` | `Message` may be missing |
| `windows_powershell` | Project `computer=… event_id=… message=…` text | |
| `linux_rsyslog` | RFC 3164 and RFC 5424 | Process comes from the header, never from message text |

### Windows security events

| Event ID | `event.action` | Severity (max) | User taken from |
|---|---|---|---|
| 4624 | `logon-success` | – | "New Logon:" account |
| 4625 | `logon-failed` (failure) | 4 | "Account For Which Logon Failed:" |
| 4720 | `user-account-created` | 3 | "New Account:" |
| 4722 | `user-account-enabled` | – | "Target Account:" |
| 4728 | `member-added-to-group` | 2 | "Member:" (SID if the name is `-`) |
| 4732 | `member-added-to-local-group` | 2 | "Member:" (SID if the name is `-`) |

NXLog's `TargetUserName` wins when present. `AccountName` is only a last resort,
because it is usually the logging account (often `SYSTEM`). Severity comes from
NXLog `SeverityValue`/`Severity`, or from the Snare event type. Event IDs
without a mapping use NXLog `Opcode` (`Start` → `start`, `Stop` → `end`).

## Configuration

| Variable | Format | Default | Purpose |
|---|---|---|---|
| `NETGUARD_SOURCE_TIMEZONES` | JSON `{"<ip>": "<IANA zone>"}` | `{}` | Zone for senders whose timestamps carry no offset |
| `NETGUARD_DEVICE_TIMEZONE` | IANA zone | `UTC` | Fallback zone for every other sender |
| `NETGUARD_DEVICE_NAMES` | JSON `{"<ip>": "<name>"}` | `{}` | Host name used **only** when the message has none |
| `NETGUARD_ATTACK_ACLS` | Comma list | empty | ACL names whose hits become `intrusion_detection`, severity 2 |
| `NETGUARD_SYSLOG_RCVBUF` | Bytes | OS default | Requested `SO_RCVBUF`; Linux caps it at `net.core.rmem_max` |

The service validates this configuration at startup and exits with a clear
error, so a typo can't quietly quarantine every event. Each event records the
zone used (`parser.timezone`) and the difference between ingestion time and
device time (`parser.clock_skew_seconds`). A skew of hours usually means a
zone entry is missing.

Example for the team's GNS3 lab:

```bash
export NETGUARD_SOURCE_TIMEZONES='{"192.168.177.100": "Etc/GMT+7", "192.168.1.115": "Etc/GMT-3"}'
export NETGUARD_DEVICE_NAMES='{"192.168.100.44": "IOU1", "192.168.177.1": "IOU1", "10.0.0.2": "IOU1"}'
export NETGUARD_ATTACK_ACLS=log-attacks
```

`Etc/GMT+7` means UTC−7 (POSIX sign convention). Prefer a named zone such as
`America/Los_Angeles` when the host follows daylight saving time.

## Lab scenarios

Lobna's GNS3 scenarios ([siem/gns3-attack-scenarios.md](siem/gns3-attack-scenarios.md))
now normalize as follows. Curated real lines are regression fixtures in
`network-anomaly-detection/tests/test_syslog_lab_captures.py`.

| Scenario | Event | Result |
|---|---|---|
| Loopback restart | `LINEPROTO-5-UPDOWN` | network/change |
| Duplex mismatch | `CDP-4-DUPLEX_MISMATCH` | network/info, warning |
| `conf t` | `SYS-5-CONFIG_I` | network/info |
| ICMP flood | `SEC-6-IPACCESSLOGDP` | `acl-permitted`, source/destination/packets, intrusion_detection when the ACL is listed |
| SYN port scan | `SEC-6-IPACCESSLOGP` | as above, with ports |
| Telnet/SSH brute force | `SEC_LOGIN-4-LOGIN_FAILED` | `logon-failed`, user and attacker IP |
| SSH cipher mismatch | `SSH2 n:` debug | `cisco_debug` (was quarantined) |
| Windows account creation, enable, group add | 4720, 4722, 4728, 4732 | see the table above |
| Linux `sudo` | `sudo[pid]:` | `privilege_elevation`, target user and command |

Deliberately **not** ported from the branch-local parsers:
- the `privilege` (Lobna) and `system` (Shahinda) categories, which are not ECS 9 categories;
- hard-coded IP-to-host tables, replaced by `NETGUARD_DEVICE_NAMES`;
- dropping `SYS-NOBLOCK`. It is kept, tagged `platform-noise` and demoted to info, so that
  nothing disappears silently.

### Parity against the team's captured logs

To reproduce, feed each `raw_logs.json` line from the branches through `normalize()`
with the configuration above.

| Capture | Lines | Quarantined, parser 2.0.0 | Quarantined, parser 2.1.0 |
|---|---|---|---|
| Lobna `raw_logs.json` | 2,938 | 65 | 0 |
| Lobna `Enhanced_logic/raw_logs.json` | 120 | 0 | 0 |
| Shahinda `windows/raw_logs.json` | 540 | 1 | 0 |

## Load and loss

`network-anomaly-detection/tools/syslog_load.py` replaces the branch-local
Linux and Windows generators. It has no hard-coded addresses.

```bash
# In-process: real syslog_loop + EventStore on loopback
python network-anomaly-detection/tools/syslog_load.py selftest --rate 1500 --seconds 10 --format nxlog
# Against a running lab collector, then analyze its database
python network-anomaly-detection/tools/syslog_load.py send --host 127.0.0.1 --port 5514 --rate 300 --seconds 60 --tag run1
python network-anomaly-detection/tools/syslog_load.py analyze --database runtime/events.sqlite --tag run1 --expected 18000
```

Measured with `selftest`, 10 s per run, loopback, default 208 KiB `SO_RCVBUF`
(reports in `network-anomaly-detection/reports/syslog-load/`):

| Collector | Format | 300 EPS lost | 1,500 EPS lost | p99 at 1,500 EPS |
|---|---|---|---|---|
| Parser 2.0.0, single thread, one commit per event | linux | 0 / 3,000 | **7,698 / 15,000 (51.3%)** | 587 ms |
| Parser 2.1.0, receiver thread + batched writer | linux | 0 / 3,000 | 0 / 15,000 | 7.5 ms |
| Parser 2.1.0 | cisco | 0 / 3,000 | 0 / 15,000 | 7.7 ms |
| Parser 2.1.0 | nxlog | 0 / 3,000 | 0 / 15,000 | 7.8 ms |

An ad-hoc 3,000 EPS run on the same machine also lost 0 of 30,000 (p99 30 ms;
not saved as a report). The receiver thread only calls `recvfrom` and queues
datagrams, up to 50,000. A writer thread normalizes them and stores up to 64
per SQLite transaction. If the queue overflows, the datagram is dropped and
counted in the `syslog_queue_dropped` counter (`/api/summary`), never blocked
silently. Latency here is send-to-stored on one host, at millisecond resolution.
It doesn't include network transit or GNS3 router delay. UDP has no
acknowledgement, so compare sender and receiver counts in every real-network run.

The team's earlier GNS3 measurements of the branch-local collector are preserved in
[siem/load-generator-report-lobna.md](siem/load-generator-report-lobna.md).

To measure the collector across GNS3 routers or between VMs, follow
[siem/gns3-vm-load-test.md](siem/gns3-vm-load-test.md). It uses
`tools/syslog_vm_loadtest.py` and its acceptance criteria. That run is still
outstanding.
