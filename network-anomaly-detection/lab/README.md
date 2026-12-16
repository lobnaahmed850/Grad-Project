# Isolated test lab

Three client LANs and a server farm, joined by three OSPF routers (FRRouting), running in Docker.
It follows the layout of the team's GNS3 lab, using open-source parts in place of the licensed
Cisco images. Each LAN has benign clients (Alpine and Debian) and one attacker, and every packet
is recorded at a single point: r1's interface facing the servers.

```
 lan_a 10.10.1.0/24        lan_b 10.10.3.0/24        lan_c 10.10.4.0/24
 attacker .11              attacker-b .11            attacker-c .11
 client-a1..a3 .20-.22     client-b1..b2 .20-.21     client-c1..c2 .20-.21
        |                         |                         |
        r1 ============= core 10.10.2.0/24 (shaped) ======= r2, r3
        |
 servers 10.10.10.0/24: server-a web .10, server-b files .11, server-c db .12,
                        victim-tls .30, dns .53
 capture sidecar: tcpdump on r1's servers interface
```

Every network is `internal`, so the lab has no route to your LAN or the internet. Attacks only
target the lab's own servers and are bounded by count or duration.

The full design, labelling rules, verification and troubleshooting are in
[`LAB_CHANGES.md`](LAB_CHANGES.md). The session capture pipeline is described in
[`docs/lab/session-capture-pipeline.md`](../../docs/lab/session-capture-pipeline.md).

## Use it

Run these from this folder:

```bash
certs/generate.sh                # once per checkout: lab CA, web certificate, SSH key (not committed)
docker compose up -d --build
sudo ./setup_host.sh             # firewall rules between lab subnets; HOST_NIC=<nic> overrides ens160
entrypoints/set_link.sh          # turn off offload and shape the core links, after every `compose up`
```

One capture of each kind:

```bash
attacks/port_scan.sh run1
attacks/brute_force.sh run1 ssh          # ssh | ftp | postgres | smb
attacks/http_flood.sh run1 wrk           # SOURCES=3 floods from all three LANs
attacks/slow_dos.sh run1 H               # H | B | R | X
attacks/l4_flood.sh run1 syn             # syn | udp
attacks/heartbleed.sh run1
benign/capture_benign.sh b1 60 4         # name, activities per client, number of clients
```

A full dataset: `./collect_sessions.sh`, then `sessions/build_manifest.sh` writes
`sessions/manifest.csv`. `./run_profiles.sh` repeats a capture at several link speeds.

Stop the lab with `docker compose down`.

`iptables-save` is a reference snapshot of the host firewall from a working lab host
(5 December 2026). Compare against it when `setup_host.sh` rules seem to be missing; bridge names
differ on every host.

## Private keys

Earlier commits on the `Net-Guard` and `Security` branches contained the lab CA key, the web
server key and the SSH key. Those keys are public now and must be treated as compromised: never
reuse them outside this lab. `certs/generate.sh` creates fresh keys per checkout, and
`certs/.gitignore` keeps them out of Git.

## Integration demo

`integration/compose.yml` runs the sensor, ingest service and traffic generator used by
`tools/demo_integration.py` and the CI integration job. It does not need the lab certificates.

## Limits

The lab's traffic is scripted and bounded, so detection and false-alarm figures from it show
direction, not real-world accuracy. Docker links have their own timing, and host operating
systems differ from the team's Red Hat and Windows VMs. Models meant for deployment need normal
and attack captures from a network that looks like production.
