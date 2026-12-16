# NetGuard Lab: Session Capture Pipeline

**Purpose:** Reproducible generation of labeled network-traffic sessions (pcaps) for the AI subteam's anomaly-detection model. This document covers the lab topology, problems solved, file modifications, run flow, deliverable format, and known gaps.

---

## Contents

1. [Lab Topology](#1-lab-topology)
2. [Problems Solved](#2-problems-solved)
3. [File Modifications](#3-file-modifications)
4. [Session Run Flow](#4-session-run-flow)
5. [Deliverable Format](#5-deliverable-format)
6. [Known Gaps and Future Work](#6-known-gaps-and-future-work)
7. [Reproduction Checklist](#7-reproduction-checklist)

---

## 1. Lab Topology

Three LANs are routed via OSPF (FRR) over a core network.

### Networks

| Segment | Subnet | Hosts |
|---|---|---|
| `lan_a` | 10.10.1.0/24 | attacker (10.10.1.11), client-a1, client-a2, client-a3 |
| `lan_b` | 10.10.3.0/24 | attacker-b (10.10.3.11), client-b1, client-b2 |
| `lan_c` | 10.10.4.0/24 | attacker-c (10.10.4.11), client-c1, client-c2 |
| Core | 10.10.2.0/24 | r1 (.2), r2 (.3), r3 (.4) |
| Servers | 10.10.10.0/24 | See below |

### Servers

| Server | Address | Services |
|---|---|---|
| web | 10.10.10.10 | nginx |
| files | 10.10.10.11 | vsftpd, Samba |
| db | 10.10.10.12 | Database |
| dns/ntp | 10.10.10.53 | DNS, NTP |
| victim-tls | 10.10.10.30 | OpenSSL 1.0.1e |

### Capture Point

The `capture` sidecar shares r1's network namespace. `tcpdump` runs on r1's servers-facing interface with this filter:

```
(tcp or udp) and net 10.10.10.0/24
```

Every TCP and UDP flow to or from the server segment is captured, regardless of source LAN.

### Container Startup Model

No manual per-container setup is needed. `docker compose up -d` builds and starts everything, and each service's entrypoint script runs automatically inside its container.

| Script | Role |
|---|---|
| `host_start.sh` | Sets the lab route (`ip route replace 10.10.0.0/16 via $GATEWAY`), then starts `sshd`, `dnsmasq` (split-horizon lab DNS), and `nginx` |
| `attacker_start.sh` | Equivalent startup for attacker containers |
| Router and sidecar entrypoints | FRR (OSPF), tcpdump tooling, etc. |

Starting the lab therefore means running `docker compose up -d` and verifying that OSPF and DNS came up.

> **Only manual step:** `set_link.sh` must run **after** boot, because it disables NIC offloads and applies the tc/netem profile.

---

## 2. Problems Solved

### Script Failures

| # | Problem | Root cause | Fix |
|---|---|---|---|
| 1 | `set_link.sh` failed: `iface: unbound variable` | awk quoting broke inside nested `docker compose exec -T sh -c "..."`; inner `\"` escaping didn't survive | Replaced awk pattern match with `grep ' <ip>/'` + `awk '{print $2}'`; added `[ -n "$iface" ]` guard |
| 2 | Benign scripts crashed: `attacker: unbound variable` | `start_capture` referenced `$attacker`, but benign scripts never call `pick_attacker` | Guarded the attacker-logging block with `[ -n "${attacker:-}" ]` |

### Labeling and Ground Truth

| # | Problem | Root cause | Fix |
|---|---|---|---|
| 3 | Mixed pcaps had no per-actor ground truth | Background benign clients were chosen at random and never recorded | `start_background` now writes `captures/<name>.actors.txt` with `<container> <ip> BENIGN <peer>` lines |
| 4 | Attacker identity only in console output | Not persisted anywhere | `start_capture` writes `<container> <ip> ATTACK` as the first actors-file line; `register_actor()` helper added |
| 5 | DDoS sessions had empty attacker field; flood-source IPs leaked into `benign_actors` | DDoS floods from the 3 attacker containers but never called `pick_attacker` | `DDoS.sh` now calls `register_actor ... ATTACK` for each source container |
| 6 | Link profile not recorded per session | `set_link.sh` applied tc/netem but nothing logged which profile was active during a capture | `record_link_profile()` dumps `tc qdisc show` from capture, r2-tools, and r3-tools into `captures/<name>.link.txt` at capture start |
| 7 | Duplicate background clients in one session | Random selection could pick the same client twice | `start_background` and both benign scripts now pick without replacement (shuffle, take N) |

### Output, Integrity, and Version Control

| # | Problem | Root cause | Fix |
|---|---|---|---|
| 8 | `dos_attacks.sh` filename confusion | Script takes `<prefix>` and produces `<prefix>_{slowloris,slowhttptest,hulk,goldeneye}.pcap`; passing `slowloris` as prefix created `slowloris_slowloris.pcap` etc. | Use session IDs as prefix (`sess_l01`, `sess_t01`); never rename afterward |
| 9 | Manifest required manual edits | Old-format actors files (no role column), no link files | `build_manifest.sh` regenerates the whole CSV from actors and link files; the role column (`ATTACK`/`BENIGN`) drives the split |
| 10 | Unexplained IP `10.10.3.21` in `sess_d01` | Investigated: a single NTPv4 packet to 10.10.10.53, the container's own clock sync (ambient OS noise) | Documented as a known artifact; not a labeling error |
| 11 | `SHA256SUMS.txt` verification failed | File contained `captures/`-prefixed paths but was verified from inside `captures/` | Regenerated with bare filenames inside `captures/`, so it is location-independent |
| 12 | `manifest.csv` silently ignored by git | Repo `.gitignore` had `*.csv` | Used `git add -f`; documented for future sessions |

---

## 3. File Modifications

### `attacks/lib_capture.sh`

Shared plumbing, sourced by all attack scripts.

| Function | Behavior |
|---|---|
| `start_capture <name>` | Creates `captures/<name>.actors.txt`, writes the `ATTACK` line (guarded by `[ -n "${attacker:-}" ]`), calls `record_link_profile`, then `start_background` once (a duplicate call was removed) |
| `start_background <name>` | Picks 3 **distinct** clients without replacement, launches `benign_traffic.sh` detached, logs `container ip BENIGN peer` |
| `register_actor <file> <container> <ROLE>` | Resolves the IP via `hostname -i` and appends a `container ip ROLE` line |
| `record_link_profile <name>` | Writes `tc qdisc show dev eth0` netem lines from capture, r2-tools, and r3-tools to `captures/<name>.link.txt` |

### `attacks/DDoS.sh`

After `start_capture`, loops over `clients=("${attackers[@]}")` and calls the following for each of the three flood sources:

```bash
register_actor "captures/${prefix}_ddos.actors.txt" "$c" ATTACK
```

### `benign/capture_benign.sh` and `benign/capture_benign_multi.sh`

- Now `source ../attacks/lib_capture.sh`, set `BACKGROUND=0`, and call `init_capture`, `start_capture`, and `stop_capture` (same plumbing as attacks).
- Each launched worker is registered via `register_actor ... BENIGN`.
- Client selection is deduplicated (picked without replacement).

### `entrypoints/set_link.sh`

- Interface lookup uses `grep ' <ip>/'` instead of fragile nested awk quoting.
- Guard added: `[ -n "$iface" ] || { echo "ERROR..."; continue; }`
- Shapes the **core-facing** interface of each router:

| Container | Core IP |
|---|---|
| capture (r1) | 10.10.2.2 |
| r2-tools | 10.10.2.3 |
| r3-tools | 10.10.2.4 |

This affects `lan_b` and `lan_c` transit traffic. `lan_a` is routed at r1 and is unaffected (by design).

### `sessions/build_manifest.sh` (new)

1. Walks `captures/sess_*.pcap`.
2. Derives the label from the filename suffix.
3. Reads attacker and benign actors from `.actors.txt` (role column).
4. Reads `link_profile` from `.link.txt`.
5. Writes `sessions/manifest.csv`.

---

## 4. Session Run Flow

### Rules

- Run sessions **strictly sequentially**. The capture sidecar's `tcpdump` is shared, so concurrent runs kill each other.
- Run `set_link.sh` **between batches only**.
- `BACKGROUND=1` produces a mixed session (3 random benign workers plus the attack in one pcap).
- `BACKGROUND=0` produces a pure attack session.
- `ATTACKER=` pins the source container. Omit it for random per-LAN selection.

### Pre-flight (once per capture day)

```bash
cd ~/Grad-Project/network-anomaly-detection/lab
docker compose up -d        # entrypoint scripts (host_start.sh etc.) run automatically
docker compose exec r1 vtysh -c "show ip ospf neighbor"   # expect Full/DR or Full/Backup
./entrypoints/set_link.sh 250us 100mbit                    # offload off + baseline profile
docker compose exec attacker nmap -p443 --script ssl-heartbleed 10.10.10.30 | grep -i "State: VULNERABLE"
```

### Batch 1: Fast LAN Profile (250us, 100mbit)

```bash
./entrypoints/set_link.sh 250us 100mbit
./benign/capture_benign.sh sess_b01 30 2
./benign/capture_benign.sh sess_b02 30 3
./benign/capture_benign.sh sess_b03 50 2
./benign/capture_benign_multi.sh sess_b04 50 1
BACKGROUND=1 ATTACKER=attacker   ./attacks/port_scan.sh sess_s01
BACKGROUND=0 ATTACKER=attacker-b ./attacks/port_scan.sh sess_s02
BACKGROUND=1 ATTACKER=attacker   ./attacks/brute_force.sh sess_f01   # produces _ftp_patator + _ssh_patator
BACKGROUND=0 ATTACKER=attacker-b ./attacks/brute_force.sh sess_f02
BACKGROUND=1 ATTACKER=attacker-c ./attacks/dos_attacks.sh sess_l01 30 20
```

### Batch 2: Medium Profile (2ms, 50mbit)

```bash
./entrypoints/set_link.sh 2ms 50mbit
./benign/capture_benign.sh sess_b05 100 1
BACKGROUND=1 ATTACKER=attacker-b ./attacks/dos_attacks.sh sess_t01 30 20
BACKGROUND=1 ./attacks/DDoS.sh sess_d01
BACKGROUND=0 ./attacks/DDoS.sh sess_d02
BACKGROUND=1 ATTACKER=attacker   ./attacks/heartbleed.sh sess_hb01
BACKGROUND=0 ATTACKER=attacker-b ./attacks/heartbleed.sh sess_hb02
BACKGROUND=1 ATTACKER=attacker-c ./attacks/heartbleed.sh sess_hb03
```

### Batch 3: Slow WAN Profile (10ms, 10mbit)

```bash
./entrypoints/set_link.sh 10ms 10mbit
./benign/capture_benign.sh sess_b06 30 3
BACKGROUND=0 ATTACKER=attacker-b ./attacks/dos_attacks.sh sess_l02 20 10
BACKGROUND=1 ATTACKER=attacker-c ./attacks/dos_attacks.sh sess_t02 30 20
BACKGROUND=1 ./attacks/DDoS.sh sess_d03
BACKGROUND=0 ./attacks/DDoS.sh sess_d04
BACKGROUND=1 ATTACKER=attacker-c ./attacks/heartbleed.sh sess_hb04
BACKGROUND=0 ATTACKER=attacker-b ./attacks/heartbleed.sh sess_hb05
BACKGROUND=1 ATTACKER=attacker   ./attacks/heartbleed.sh sess_hb06
```

### Post-run

```bash
./entrypoints/set_link.sh 250us 100mbit     # restore baseline
./sessions/build_manifest.sh                # regenerate sessions/manifest.csv
for f in captures/sess_*.pcap; do capinfos "$f" > "${f%.pcap}.capinfos.txt"; done
cd captures && sha256sum sess_*.pcap > SHA256SUMS.txt && cd ..
```

---

## 5. Deliverable Format

**Archive:** `netguard-sessions-v1.tar.gz` (~1.3 GB, 34 sessions)

```
captures/
  sess_<id>.pcap            # full-packet Ethernet capture
  sess_<id>.actors.txt      # per-actor ground truth: "<container> <ip> <ROLE> [peer]"
  sess_<id>.link.txt        # tc/netem profile active during capture
  sess_<id>.capinfos.txt    # capinfos evidence (counts, drops, duration)
  SHA256SUMS.txt            # integrity (run sha256sum -c inside captures/)
sessions/
  manifest.csv              # session_id,label,attacker,attacker_ip,benign_actors,timestamp,link_profile
  README.md / AI_TEAM_README.html
```

### Session Distribution

| Label | Count | Session IDs |
|---|---|---|
| BENIGN | 6 | b01–b06 |
| PORT_SCAN | 2 | s01, s02 |
| FTP_PATATOR | 2 | f01, f02 |
| SSH_PATATOR | 2 | f01, f02 (same runs, second pcap) |
| SLOWLORIS | 4 | l01, l02, t01, t02 |
| SLOWHTTPTEST | 4 | l01, l02, t01, t02 |
| HULK | 4 | l01, l02, t01, t02 |
| GOLDENEYE | 4 | l01, l02, t01, t02 |
| DDOS | 4 | d01–d04 |
| HEARTBLEED | 6 | hb01–hb06 |

> **To verify:** the rows above add up to **38** labeled pcaps, but this document states 34 sessions. Check the count against `manifest.csv` before release.

### Variation Axes

- **Attacker LAN:** a, b, or c
- **Background traffic:** `BACKGROUND` 0 or 1
- **Link profile:** 250us/100mbit, 2ms/50mbit, 10ms/10mbit
- **Load:** worker and duration counts

### Why This Distribution Benefits the AI Subteam

| Feature | Benefit |
|---|---|
| Per-actor labels (not just per-file) | Mixed pcaps carry an actors file mapping every actor's source IP to ATTACK or BENIGN, enabling flow-level supervised labeling that matches the mentor's `actor_labels` methodology |
| Rare-class oversampling | Heartbleed ×6 (small pcaps by nature) gives the model enough of the rarest class |
| Mixed sessions | `BACKGROUND=1` embeds benign flows in attack pcaps, so the model must separate attack flows from background, as in real traffic, instead of learning "this file = all attack" |
| Link-profile stratification | Three netem profiles help prevent the model from learning latency or rate as an attack signature |

---

## 6. Known Gaps and Future Work

| Gap | Detail |
|---|---|
| `lan_a` is never shaped | `set_link.sh` only touches core-facing interfaces, so `lan_a` → servers traffic always has LAN latency. If `lan_a` variation is needed, shape r1's `lan_a` interface too |
| Ambient noise is unlabeled | Container NTP syncs (e.g., one packet to 10.10.10.53) appear in pcaps but not in actors files. Documented, not removed, since real captures have ambient noise too |
| No simultaneous multi-attack sessions | `mixed.sh` exists, but the deliberate MIXED class (two attacks overlapping in one pcap) was not exercised. Current mixed sessions are attack + benign only |
| Benign class is thin | 6 benign vs. 28 attack sessions. More benign diversity (different activity mixes, Windows VM traffic from 10.10.50.10) would better approximate real base rates |
| Single capture point | r1 servers-facing only. A second capture point (e.g., LAN-side) would enable directionality features |
| DDoS sources never vary | Always the same 3 containers. Varying the flood source set (e.g., including compromised "clients") would improve realism |

### Comparison with the Mentor's Distribution

The mentor's set has 36 sessions, and this set (34) approximates it with the same session-based methodology, per-actor labels, and link variation. The remaining differences are that the mentor's set included dedicated MIXED sessions and a Windows-client benign source. Both are listed above as gaps.

---

## 7. Reproduction Checklist

- [ ] Run `docker compose up -d` and verify OSPF is Full on r1 (entrypoint scripts handle per-container setup; no manual service starts needed)
- [ ] Run `./entrypoints/set_link.sh <delay> <rate>` and verify 3 netem qdiscs
- [ ] Verify `victim-tls` reports VULNERABLE before any Heartbleed session
- [ ] Run sessions sequentially and never rename outputs afterward
- [ ] Run `./sessions/build_manifest.sh` and verify there are 0 rows with empty `link_profile` and 0 non-benign rows missing an attacker
- [ ] Run `sha256sum sess_*.pcap > SHA256SUMS.txt` from inside `captures/`
- [ ] Spot-check that every IP in each pcap is explained by its actors file (servers + ATTACK + BENIGN + documented ambient noise)
