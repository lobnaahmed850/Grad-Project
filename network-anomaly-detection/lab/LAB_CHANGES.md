# Lab traffic generation: what changed and where we stand

This document records the rework of the routed data-collection lab (`network-anomaly-detection/lab/`):
why it was needed, what each step changed, how to use the lab now, and what is still open.

> **Status (2026-12-14):** Steps 1–5 are implemented and verified with short live captures.
> The old captures and the 34-session `sessions/manifest.csv` were recorded before the fixes and
> should be **recaptured** with `./collect_sessions.sh`. Next: step 6 (a training-ready manifest with a split).

---

## Contents

1. [Why this work was needed](#1-why-this-work-was-needed)
2. [The goal](#2-the-goal)
3. [Lab at a glance](#3-lab-at-a-glance)
4. [Step-by-step changes](#4-step-by-step-changes)
5. [Labels](#5-labels)
6. [How to use the lab](#6-how-to-use-the-lab)
7. [Files a capture produces](#7-files-a-capture-produces)
8. [How it was verified](#8-how-it-was-verified)
9. [Where we stand and what is next](#9-where-we-stand-and-what-is-next)
10. [Troubleshooting](#10-troubleshooting)
11. [Script reference (old → new)](#11-script-reference-old--new)

---

## 1. Why this work was needed

The model's results on lab traffic were weak. Reviewing the lab showed that the traffic itself was
the main problem, not the model. The captures had problems of four kinds:

| Kind | Problem | Effect on the model |
|---|---|---|
| **Broken recording** | `tcpdump -s 128` cut every packet to 128 bytes; the flow decoder drops truncated packets | Large packets vanished, so packet-size features were wrong |
| | Benign and attack traffic were recorded at different points and in different ways | The model could tell "benign file" from "attack file" by how it was recorded |
| **Broken lab** | DNS records used invalid syntax, so Alpine clients could not resolve `*.corp.lab` | Most benign traffic silently failed |
| | lan_b and lan_c never reached the servers (OSPF interface order + Docker firewall) | All traffic came from one LAN |
| | The client image overwrote its SSH private key; servers refused root key login | Benign SSH always failed |
| **Shortcuts** | One attacker IP on one LAN; benign clients on other LANs | The model could learn "IP 10.10.1.11 = attack" instead of attack behaviour |
| | Labels came from the file name | A benign flow inside an attack file was labelled as an attack |
| **Too little variety** | One tool and one fixed setting per attack; benign was only simple web/SSH | The model learns one tool's fingerprint, which does not generalize |

## 2. The goal

We do **not** try to copy CICIDS2017. Copying one public dataset makes a model that fails on traffic
it has not seen. The goal is lab traffic that is:

- **Clean**: whole packets, correct labels, no leaks between captures.
- **Realistic**: real tools, real services, routed across shaped links, normal users present.
- **Varied**: many tools and settings per attack type, and benign traffic that sometimes looks
  suspicious, so the model learns the *behaviour* of an attack, not one tool.

## 3. Lab at a glance

```mermaid
flowchart LR
  subgraph lan_a["lan_a 10.10.1.0/24"]
    A1[attacker .11]
    CA[client-a1 .20 / a2 .21 / a3 .22]
  end
  subgraph lan_b["lan_b 10.10.3.0/24"]
    A2[attacker-b .11]
    CB[client-b1 .20 / b2 .21]
  end
  subgraph lan_c["lan_c 10.10.4.0/24"]
    A3[attacker-c .11]
    CC[client-c1 .20 / c2 .21]
  end
  R2((r2)) -- "core 10.10.2.0/24 shaped" --- R1((r1))
  R3((r3)) -- "shaped" --- R1
  lan_a --- R1
  lan_b --- R2
  lan_c --- R3
  R1 --- S
  subgraph S["servers 10.10.10.0/24"]
    W[web .10 HTTP/HTTPS/h2/API]
    F[files .11 FTP, SMB]
    D[db .12 Postgres]
    N[dns .53]
    T[victim-tls .30 Heartbleed]
  end
  CAP[[capture sidecar: tcpdump on r1's servers interface]] -.-> R1
```

- Every network is `internal`: nothing can reach the host LAN or the internet.
- **All** traffic (benign and attack) is recorded at one point: r1's interface facing the servers.
- Each LAN has one attacker and several benign clients, so the source LAN says nothing about the label.
- Clients are both Alpine and Debian, so the operating system says nothing about the label either.
- Every server also runs sshd and nginx.

## 4. Step-by-step changes

### Step 1: Define the problem

We analysed the attack scripts, the lab configuration and the captures, and listed the problems in
[section 1](#1-why-this-work-was-needed). No code changed in this step.

### Step 2: Fix how traffic is recorded

| File | Change |
|---|---|
| `attacks/lib_capture.sh` | `tcpdump -s0` (whole packets) instead of `-s 128` |
| `attacks/lib_capture.sh` | Refuses to capture if TSO/GSO/GRO offload is on (offload creates fake ~50 KB "packets"); tells you to run `entrypoints/set_link.sh` |
| `benign/capture_benign*.sh`, `attacks/heartbleed.sh` | Now record through `lib_capture.sh`, at the same point and with the same settings as every other capture (no host-side `sudo tcpdump`) |
| `images/client.Dockerfile` | Installs the SSH **public** key instead of overwriting the private key |
| `images/server.Dockerfile` | `PermitRootLogin prohibit-password` so key-based SSH works |
| `configs/dnsmasq.conf` | Valid `host-record=name,ip` syntax, so all clients resolve `*.corp.lab` |

### Step 3: Labels per actor

- Each capture writes `<name>.actors.txt`, one line per container, as `container ip ATTACK|BENIGN`.
  Flows are labelled by **source IP**, not by file name.
- Each capture writes `<name>.link.txt`: the real netem settings on each core link.
- `sessions/build_manifest.sh` builds `sessions/manifest.csv` from those files.

**Bugs fixed afterwards:**

| Bug | Fix |
|---|---|
| Benign captures stopped after ~3 s (clients started detached, so `wait` returned at once) and the clients kept running into the next capture | Clients run as background jobs that `wait` really waits for |
| `mixed.sh` used a `--body-only` flag no script has; it started a second capture and mislabelled actors | Replaced by `BACKGROUND=1` on any attack script (see step 4) |
| `.link.txt` read `eth0`, which is often the wrong interface | Finds the shaped interface by its IP address |
| A DDoS registered only 1 of its 3 sources | Every source is registered as ATTACK |
| Labels were parsed from file names, so names were inconsistent (`SCAN` vs `PORT_SCAN`) | Each script records its label in `<name>.params`; the manifest reads it, plus the seed |
| Background downloads kept running after a capture ended and leaked unlabelled traffic into the next one | `stop_background` also stops the transfers, then waits 2 s |

### Step 4: Remove shortcuts the model could learn

| Change | Where |
|---|---|
| Three attackers, one per LAN (`attacker`, `attacker-b`, `attacker-c`), one picked at random per run (`ATTACKER=` fixes it) | `docker-compose.yml`, `lib_capture.sh` |
| Debian clients added next to Alpine ones (`client-a3`, `client-b2`, `client-c2`) | `docker-compose.yml`, `images/client-debian.Dockerfile` |
| Benign traffic now also uses FTP, SMB and Postgres, sometimes with a wrong password first | `benign/benign_traffic.sh` |
| `BACKGROUND=1` adds three labelled benign clients to any attack capture | `lib_capture.sh` |
| Benign capture picks random clients and servers | `benign/capture_benign.sh` |

**Lab infrastructure fixed along the way:**

| Problem | Fix |
|---|---|
| OSPF `passive-interface` lines assumed an interface order Docker does not keep | Removed them; added static routes on r1/r2/r3 (`frr/r*/frr.conf`) |
| Docker's `DOCKER-INTERNAL` firewall drops traffic routed between the internal networks | `setup_host.sh` adds `DOCKER-USER` accept rules for `10.10.0.0/16` and OSPF multicast. **Rerun it after every WSL or Docker restart.** |

### Step 5: Variety

Every attack type now has several tools and random settings. Each run draws its settings from a
**seed**, which is printed and saved in `<name>.params`; `SEED=<n>` repeats a run exactly.

| Script | What is randomized |
|---|---|
| `attacks/port_scan.sh` | nmap (`-sS -sT -sA -sF -sN -sX -sU -sV`, timing T2–T5, port sets from top-20 to all ports) or masscan (100–10,000 pkt/s); one server or a sweep of the subnet |
| `attacks/brute_force.sh [service]` | Service ssh / ftp / postgres / smb; tool hydra / medusa / ncrack / patator / nmap NSE; one user or password spraying; 1–16 parallel tasks; half include the real password |
| `attacks/http_flood.sh [tool]` | Tool curl (new connections) / curl keep-alive / wrk / ab / siege / h2load; http or https; target server and path; 5–200 connections; 15–60 s; 1–3 sources (`SOURCES=3` = DDoS) |
| `attacks/slow_dos.sh [mode]` | slowhttptest mode H (slowloris) / B (slow body) / R (range) / X (slow read); 100–1000 connections; rate, interval and length |
| `attacks/l4_flood.sh [type]` | hping3 SYN or UDP flood; packet count, payload size, port and interval; no spoofed addresses |
| `attacks/heartbleed.sh` | Unchanged attack; now uses the shared capture and random attacker |

**Benign look-alikes**, added to `benign/benign_traffic.sh` so the model does not flag anything
busy, slow or failed:

| Activity | Looks a bit like |
|---|---|
| Bursts of API calls over a few connections | HTTP flood |
| Health check of several services on one server | Port scan |
| Throttled large download | Slow read |
| Long SSH session with little output | Slowloris |
| Wrong password followed by the right one | Brute force |

Benign pauses are now heavy-tailed (mostly short, sometimes long), and web traffic uses http or https at random.

**Supporting changes:**

- `configs/nginx.conf`: ports 80 and 443, HTTP/2, and `/api/` returning JSON.
- `images/attacker.Dockerfile`: adds hydra, medusa, ncrack, patator, masscan, hping3, siege and h2load.
- `run_profiles.sh <script> <prefix>`: runs a script at three link speeds.
- `collect_sessions.sh`: a balanced plan of about 57 sessions that rotates the link speeds, adds
  background benign traffic to every other session, and can resume where it stopped.

## 5. Labels

Labels describe **behaviour families**, not tools. The exact tool, mode and settings are kept in
`<name>.params`, so finer labels (such as `BRUTE_FORCE/ssh`) are possible later without recapturing.

| Label | Behaviour | Script |
|---|---|---|
| `BENIGN` | Normal use, including the look-alikes above | `benign/capture_benign.sh`, `benign/capture_benign_multi.sh` |
| `PORT_SCAN` | Probing many ports or hosts | `attacks/port_scan.sh` |
| `BRUTE_FORCE` | Many login attempts against one service | `attacks/brute_force.sh` |
| `HTTP_FLOOD` | Many complete web requests (layer 7), from 1–3 sources | `attacks/http_flood.sh` |
| `SLOW_DOS` | Few, very slow connections that hold server resources | `attacks/slow_dos.sh` |
| `L4_FLOOD` | Raw SYN or UDP packets with no request (layer 4): tiny, one-direction flows | `attacks/l4_flood.sh` |
| `HEARTBLEED` | TLS heartbeat exploit (rare class) | `attacks/heartbleed.sh` |

Only the attacker's flows carry the attack label. Background clients in the same capture stay `BENIGN`.

Old labels in the 34-session manifest map as follows: `SCAN` → `PORT_SCAN`;
`FTP_PATATOR`, `SSH_PATATOR` → `BRUTE_FORCE`; `HULK`, `GOLDENEYE`, `DDOS` → `HTTP_FLOOD`;
`SLOWLORIS`, `SLOWHTTPTEST` → `SLOW_DOS`.

## 6. How to use the lab

Run everything from `network-anomaly-detection/lab/`.

```bash
# 0. Generate the lab CA, web certificate and SSH key (once per checkout; never committed)
certs/generate.sh

# 1. Start the lab (rebuild after changing images/, configs/, entrypoints/ or benign/)
docker compose up -d --build

# 2. Host firewall rules: after every WSL or Docker restart
sudo ./setup_host.sh             # HOST_NIC=<nic> to override ens160

# 3. Turn off offload and shape the core links: after every `compose up`
entrypoints/set_link.sh          # default 250us 100mbit; e.g. set_link.sh 10ms 10mbit
```

**One capture:**

```bash
attacks/port_scan.sh run1                    # writes captures/run1_scan_*.pcap and friends
attacks/brute_force.sh run1 ssh              # service: ssh | ftp | postgres | smb
attacks/http_flood.sh run1 wrk               # tool optional; SOURCES=3 for DDoS
attacks/slow_dos.sh run1 H                   # H | B | R | X
attacks/l4_flood.sh run1 syn                 # syn | udp
attacks/heartbleed.sh run1
benign/capture_benign.sh b1 60 4             # name, activities per client, number of clients
benign/capture_benign_multi.sh bm1 40 1      # every client to every server
```

**Options for any script:**

| Variable | Effect |
|---|---|
| `BACKGROUND=1` | Add three labelled benign clients to an attack capture |
| `ATTACKER=attacker-b` | Fix the attacking container |
| `SEED=404` | Repeat a run with exactly the same settings |
| `SOURCES=3` | (`http_flood.sh`) flood from all three LANs |

**A full dataset:**

```bash
./collect_sessions.sh                         # ~57 sessions, about 1.5–2 hours, then builds the manifest
./run_profiles.sh attacks/port_scan.sh p1     # one script at lan, wan and slow speeds
sessions/build_manifest.sh                    # rebuild sessions/manifest.csv on its own
```

## 7. Files a capture produces

Captures go to `captures/` (gitignored; large files live on Drive).

| File | Content |
|---|---|
| `<name>.pcap` | Whole packets from r1's servers-facing interface |
| `<name>.actors.txt` | Ground truth: `attacker 10.10.1.11 ATTACK`, `client-b1 10.10.3.20 BENIGN`, … |
| `<name>.link.txt` | netem delay and rate on each core link during the capture |
| `<name>.params` | Label, seed, background flag, finish time and every randomized setting |

Example `.params`:

```
capture=verify3_slowdos_X
seed=404
background=0
finished=2026-12-14T16:23:35Z
label=SLOW_DOS
mode=X
target=http://10.10.10.11
connections=508
conn_rate=140
interval_s=30
length_s=38
```

`sessions/manifest.csv` has one row per capture:
`session_id,label,attacker,attacker_ip,benign_actors,timestamp,link_profile,seed`.

## 8. How it was verified


| Check | Result |
|---|---|
| Every client and attacker on all three LANs → web server | HTTPS 200, HTTP 200, API `{"ok":true}` |
| HTTP/2 | 20/20 requests over h2 |
| All 12 attack tools present in the attacker image | Yes |
| Packet size | Max 1514 bytes in every capture (whole packets, offload off) |
| Benign capture length | 143 s for 3 clients x 8 activities (was ~3 s) |
| Labels with background traffic | Attacker = ATTACK, 3 clients = BENIGN, all with correct IPs |
| DDoS (3 sources) | All three attackers registered as ATTACK |
| Leaks between captures | None: the next capture contains only its own attacker's traffic |
| Same seed twice | Same tool and same clients chosen |

To check a capture yourself:

```bash
capinfos -c -u captures/<name>.pcap                  # packet count and duration
cat captures/<name>.actors.txt captures/<name>.params
tcpdump -nn -r captures/<name>.pcap | awk '{print $3}' | cut -d. -f1-4 | sort | uniq -c | sort -rn
```

In Wireshark, filter with `ip.src==<attacker ip>` for the attack and `ip.src!=<attacker ip>` for the benign traffic.

## 9. Where we stand and what is next

| Step | Topic | Status |
|---|---|---|
| 1 | Define the problems | Done |
| 2 | Recording fixes | Done |
| 3 | Per-actor labels + manifest | Done (bugs fixed) |
| 4 | Remove shortcuts; fix routing/DNS/firewall | Done |
| 5 | Variety in attacks and benign | Done |
| 6 | Training-ready manifest with train/calibration/test split | **Next** |

**Still to do:**

- **Recapture.** Run `./collect_sessions.sh` 
- **Step 6.** Convert `manifest.csv` into the JSON that `src/sessions.py` reads
  (`actor_ips`, `server_ip`, `role`), and split sessions into train / calibration / test so that no
  capture is used both to choose thresholds and to report results.
- **Thin classes.** Heartbleed, and brute force per service, still have few sessions; add more in the plan.

## 10. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `curl` returns code 000 from a client | Host firewall rules missing. Run `sudo ./setup_host.sh`. |
| "offload is on … run set_link.sh first" | Run `entrypoints/set_link.sh`. Needed after every `compose up`. |
| Packets larger than ~1514 bytes in a capture | Offload is still on; rerun `set_link.sh`, then recapture. |
| Client cannot resolve `*.corp.lab` | `dns` container down, or `configs/dnsmasq.conf` reverted. Check `docker compose ps dns`. |
| lan_b / lan_c cannot reach the servers | Routing or firewall: check `docker compose exec r1 vtysh -c "show ip route"` and rerun `setup_host.sh`. |
| A capture mixes in traffic from an earlier run | Should not happen after the leak fix; if it does, confirm no stray `benign_traffic.sh` is running (`docker compose exec <client> ps`). |

## 11. Script reference (old → new)

Eight scripts that only forwarded to another script were removed. Each old command still works:

| Removed | Use instead |
|---|---|
| `attacks/ftp_patator.sh` | `attacks/brute_force.sh <prefix> ftp` |
| `attacks/ssh_patator.sh` | `attacks/brute_force.sh <prefix> ssh` |
| `attacks/hulk.sh` | `attacks/http_flood.sh <prefix> curl-new` |
| `attacks/goldeneye.sh` | `attacks/http_flood.sh <prefix> curl-keepalive` |
| `attacks/DDoS.sh` | `SOURCES=3 attacks/http_flood.sh <prefix>` |
| `attacks/mixed.sh` | `BACKGROUND=1 <any attack script> <prefix>` |
| `attacks/dos_attacks.sh` | `./collect_sessions.sh` (runs every DoS variant) |
| `benign/capture_profiles.sh` | `./run_profiles.sh benign/capture_benign.sh benign` |

Scripts that remain:

- **Attacks:** `port_scan.sh`, `brute_force.sh`, `http_flood.sh`, `slow_dos.sh`, `l4_flood.sh`, `heartbleed.sh`, and the shared `lib_capture.sh`.
- **Benign:** `benign_traffic.sh` (runs inside a client), `capture_benign.sh`, `capture_benign_multi.sh`.
- **Orchestration:** `collect_sessions.sh`, `run_profiles.sh`, `sessions/build_manifest.sh`, `entrypoints/set_link.sh`.
