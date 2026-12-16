# GNS3 / VM syslog load test

Purpose: measure collector loss and latency across a real network path (GNS3 routers or VMs). Earlier measurements were made on loopback only. The test is not complete until a report produced by this procedure is committed through a PR.

**Safety:** send only to the collector inside the isolated lab. `syslog_vm_loadtest.py send` refuses any address that is not private or loopback. Do not point it at a production SIEM.

## Roles

| Machine | Role | Needs |
|---|---|---|
| Collector host (Linux VM or the host attached to GNS3 `Cloud1`) | Runs `python -m netguard.service` | Repo checkout, Python 3.11, `pip install -r network-anomaly-detection/requirements.txt`, chrony |
| Sender VM (for example RedHat-newServer-1) | Runs the load generator | Python 3.11 with the standard library only: copy `tools/syslog_load.py` and `tools/syslog_vm_loadtest.py`. chrony |
| Path | Sender → R1 → IOU2 → collector, as in `docs/lab/gns3-topology.md` | UDP 5514 allowed through the routers' ACLs and the collector's firewall |

## 1. Prepare both machines

```bash
# Both machines: sync clocks so latency can be judged (|offset| must be ≤ 50 ms)
sudo systemctl enable --now chronyd   # or chrony
chronyc tracking | grep "System time"

# Collector: allow a larger receive buffer and open the port inside the lab
sudo sysctl -w net.core.rmem_max=8388608
sudo firewall-cmd --add-port=5514/udp   # RedHat; on Ubuntu: sudo ufw allow 5514/udp
```

## 2. Start the collector (collector host)

```bash
export NETGUARD_TOKEN="$(openssl rand -hex 24)"
export NETGUARD_SYSLOG_RCVBUF=8388608
python -m netguard.service --host 0.0.0.0 --syslog-port 5514 --database runtime/vmload.sqlite
```

Use a fresh database for each test session. Record the collector's commit (`git rev-parse HEAD`).

## 3. Run the load (sender VM)

```bash
python3 syslog_vm_loadtest.py --output vmload-sender.json send --host <collector-lab-ip> --port 5514
```

The default matrix runs linux, cisco and nxlog formats, each at 300 EPS for 600 s, then at 1,500 EPS for 60 s, with a 10 s pause between runs (about 35 minutes). Use `--matrix linux:300:60` for a quick check first. Copy `vmload-sender.json` to the collector host.

## 4. Evaluate (collector host)

```bash
python network-anomaly-detection/tools/syslog_vm_loadtest.py \
  --output network-anomaly-detection/reports/syslog-load/vm-<session>.json \
  evaluate --record vmload-sender.json --database runtime/vmload.sqlite
curl -s -H "Authorization: Bearer $NETGUARD_TOKEN" http://127.0.0.1:8090/api/summary   # note syslog_queue_dropped
```

The exit code is 0 only if every run passes. Commit the report, plus the sender record renamed to `vm-<session>-sender.json`, with a `test(syslog): …` PR that states the topology, VM sizes and the collector commit.

## Acceptance criteria

These criteria are proposed. The team lead confirms them in the PR before the result counts as release evidence.

| # | Check | Limit |
|---|---|---|
| L1 | Sender reached the target rate | achieved EPS ≥ 95% of target; otherwise the run is invalid, not a collector failure |
| L2 | Loss at sustained load (≤ 300 EPS, 600 s) | ≤ 0.1% for each format |
| L3 | Loss at burst (1,500 EPS, 60 s) | ≤ 1.0% for each format |
| L4 | Quarantined load events | 0 |
| L5 | Send-to-stored p99 latency | ≤ 1,000 ms. Judged only if both clock offsets are ≤ 50 ms; otherwise reported as not evaluated |
| L6 | Collector queue overflow | `syslog_queue_dropped` = 0 in `/api/summary` (checked manually) |

If a run fails L2 or L3, repeat it once to rule out sender-side problems. If it fails again, record both reports and open a `fix/` issue; do not raise the limits.

## Interpreting results

- Loss with `syslog_queue_dropped = 0` means packets were lost before the collector: router queues, socket buffer or the sender. Check `netstat -su` "receive buffer errors" on the collector.
- Large latency with synced clocks usually comes from GNS3 router emulation. Compare with a run where the sender is on the collector's own subnet.
