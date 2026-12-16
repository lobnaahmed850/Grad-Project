# AI-NetGuard

AI-NetGuard combines network-flow ML verdicts and normalized device logs in one
local alert console. This branch implements an isolated, reproducible Docker
validation environment. It is not a production-validated IDS.

![Implemented topology](docs/network-topology.svg)

[Open the full-size topology](docs/network-topology.svg) ·
[Detailed packet-to-alert and model-release workflow](docs/network-workflow.svg)

## Quick start

Use Linux, Docker Engine, Compose supporting `interface_name`, and Python 3.11.
Docker capture requires Linux packet sockets. Rootless Docker and Docker Desktop
have not been validated.

```bash
python3.11 -m venv .venv
.venv/bin/pip install -r network-anomaly-detection/requirements.txt
export NETGUARD_TOKEN="$(openssl rand -hex 24)"
make lab-up
make demo PYTHON=.venv/bin/python
```

Open <http://127.0.0.1:8090> and enter the same token in the console. The token is
kept in browser memory. The dashboard shows both normal observations and alerts;
the source filter separates syslog and ML. The demonstration uses real local
traffic, captured features and the shipped model, followed by an ingestion outage
and sensor restart. It also sends Linux, Cisco and Windows-format syslog messages.
Those messages simulate device log formats; there are no Cisco or Windows VMs.

```bash
make test PYTHON=.venv/bin/python
make lab-stop
```

Stopping the lab preserves named volumes. Do not remove volumes or original
captures unless their loss is intentional.

## Implementation

| Component | Entry point | Responsibility |
|---|---|---|
| Live sensor | `python -m netguard.sensor` | Linux packet capture, bounded flow lifecycle, inference, durable delivery |
| Ingestion and console | `python -m netguard.service` | HTTP ML input, UDP syslog, normalization, SQLite, dashboard |
| Legacy collector | `python logic.py` | Compatible standalone JSONL syslog collector |
| Offline flow replay | `src.streaming.replay_capture` | Same feature engine as live capture |
| Release training | `network-anomaly-detection/tools/train_release.py` | Capture-role validation, calibration, selection, evaluation, export |
| Session collection | `network-anomaly-detection/tools/collect_sessions.py` | Independent, bounded traffic runs with PCAP provenance |

The default loader resolves `models/releases/current.json`, validates the release
manifest, implementation hashes and runtime compatibility, then loads the
serialized preprocessing and classifier once. Original public-dataset models
and research candidates are retained separately.

The shipped `lab-v3` model (`rf24-t32-d12-conf-0.5`: 24 features including causal
source flow rate, 32 trees, depth 12) covers **BENIGN, PORT_SCAN, HTTP_FLOOD and
SLOW_HTTP** under this lab's conditions. It does not replace validation of all
CICIDS2017 attack classes. On 12 held-out test sessions (49,016 flows) it had a
**0.18% false positive point estimate** (4 of 2,172 benign flows; descriptive 95%
Wilson interval **0.07–0.47%**), recall 0.9985, precision 0.9999, macro detection
0.9995 and single-flow latency p95 9.4 ms / p99 14.6 ms. HTTP floods are 94% of
the test flows, and flows within a run are correlated, so this is not a
production or independent-run confidence guarantee.
See the actual [evaluation](network-anomaly-detection/reports/lab-v3/evaluation.json)
and [selection](network-anomaly-detection/reports/lab-v3/selection.json).
`lab-v1` and `lab-v2` remain in `models/releases/` as earlier evaluated bundles.

## Isolation and persistence

- Traffic and management bridges are internal. Traffic generators reject targets
  outside `10.77.0.0/24`. Clients have no external route.
- Only ingestion joins a separate dashboard bridge, because current Docker
  does not publish a port from an internal-only bridge. Its published port binds
  to host loopback. This bridge can provide ingestion with outbound connectivity;
  it is not attached to traffic generators.
- Capture and sensor share the server namespace and observe its interfaces.
  This is a server observation point, not a routed enterprise topology.
- Capture uses `NET_RAW`. The sensor runs as UID 0 with only `NET_RAW` to obtain
  its raw socket; a short unprivileged initializer grants its persistent volume
  group write access. Temporary link initializers use `NET_ADMIN` only to turn
  off packet coalescing in the isolated namespaces.
- Resource limits, read-only root filesystems, bounded queues and durable SQLite
  volumes constrain service state. Graceful shutdown flushes active flows.
  A crash loses in-memory partial flows, while queued durable events survive.

## Further instructions and evidence

- [Documentation index](docs/README.md)
- [Architecture, features and methodology](docs/architecture-and-validation.md)
- [ML and laboratory commands](network-anomaly-detection/README.md)
- [Engineering progress](docs/engineering-progress.md)
- [Technical report](docs/technical-report.md)
- [Large files kept outside Git (Drive)](docs/large-files.md)
- [Status and roadmap](docs/project-status-and-roadmap.md)
- [Topology](docs/network-topology.svg)

Historical reports and research notebooks are retained for context. Their random
flow splits and old capture-wide source-rate numbers are not release evidence.

## Workflow rules at a glance

The full rules are in the
[ENG-SCM-001 v1.2 standard](docs/standards/ENG-SCM-001-branching-workflow-standard.md)
(also available as the approved
[DOCX](docs/standards/ENG-SCM-001_v1.2_Approved.docx)). The essentials:

![Change lifecycle: ticket, branch, commit, pull request, CI, review, merge, release, deploy](docs/standards/img/fig01.png)

- Every change to `main`, `develop` or `release/*` goes through a pull request.
- Every change is linked to an issue (`[GH-14]`-style suffix in the PR title).
- Required CI checks and an independent approval must pass. Nobody approves their own work.
- Never force-push or delete `main` or `develop`, and never bypass protection.
- Secrets are never committed. A committed secret is treated as leaked: rotate first.

**Branches.** Only `main` (production) and `develop` (integration) are permanent.
Task branches are temporary: `feature/*`, `fix/*`, `refactor/*`, `docs/*`,
`chore/*`, `release/*`, `hotfix/*`.

![Branch model over time](docs/standards/img/fig02.png)

**Allowed merges.**

![Allowed integration paths between branch types](docs/standards/img/fig03.png)

| From | To | How |
|---|---|---|
| task branch | `develop` | PR, squash merge |
| `develop` | `release/x.y.z` | cut a new branch, no PR |
| `release/x.y.z` | `main` | PR, merge commit, then back-merge PR into `develop` |
| `main` | `hotfix/*` | cut a new branch; PR back into `main`, then back-merge |

Never merge `develop` straight into `main`.

**Daily workflow.**

![Eight-step developer workflow](docs/standards/img/fig05.png)

**Commit titles** use Conventional Commits, for example `feat(api): add rate limit [GH-14]`.

![Commit message anatomy](docs/standards/img/fig04.png)

More diagrams (PR gates, releases, hotfix decision tree, versioning) are in the
[full standard](docs/standards/ENG-SCM-001-branching-workflow-standard.md).

## Contributing

This repository follows the [Branching Strategy & Development Workflow Standard (ENG-SCM-001 v1.2)](docs/standards/ENG-SCM-001-branching-workflow-standard.md).
Start with [CONTRIBUTING.md](CONTRIBUTING.md): branch from `develop`, open an issue first, use Conventional Commit
titles, and open a pull request. Existing branches and how to move them are in
[docs/standards/migration-from-legacy-branches.md](docs/standards/migration-from-legacy-branches.md).
