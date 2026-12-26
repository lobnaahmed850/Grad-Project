# NetGuard offline-analysis backend

A Python (FastAPI) server that turns uploaded `.pcap` / `.pcapng` files into flows, model
predictions and alerts for the dashboard. It listens on **127.0.0.1:8091**, so only this PC can
reach it and it doesn't clash with the existing NetGuard service on 8090.

The work is split into phases; see [docs/PHASES.md](docs/PHASES.md) for what each one adds and how it is checked.
For a short project summary (what is built, what is assumed, what comes next), see [Dashboard-Overview.md](Dashboard-Overview.md).

## First-time setup (Windows)

```
cd backend
python -m venv .venv
.venv\Scripts\python -m pip install -r requirements-dev.txt
copy .env.example .env        (then edit the paths in .env if needed)
```

## Create the first administrator (once)

```
.venv\Scripts\python -m app create-user <username> --name "Your Name" --tier 3 --admin
```

You type the password at a hidden prompt (at least 10 characters). Other accounts can then be created
from the API (`POST /api/users`) or the same command. Other commands:

```
.venv\Scripts\python -m app list-users
.venv\Scripts\python -m app reset-password <username>     (also ends their sessions)
```

## Who may do what

| | Tier 1 (triage) | Tier 2 (investigate) | Tier 3 (senior) |
|---|---|---|---|
| View Overview, Alerts, Traffic, Devices, Map, Jobs | ✔ | ✔ | ✔ |
| Acknowledge alerts, add notes | ✔ | ✔ | ✔ |
| Packet Analyzer, Analytics | | ✔ | ✔ |
| Close / reopen / assign alerts | | ✔ | ✔ |
| Upload captures, retry / cancel jobs | | ✔ | ✔ |
| Delete captures, change settings | | | ✔ |

**Administrator** is a separate switch on any account: it allows managing users (create, change tier,
disable, reset password, delete) and nothing else. There is always at least one active administrator.

Sign-in: `POST /api/auth/login` gives a token; send it as `Authorization: Bearer <token>`. A session ends
after 8 hours without use or 12 hours in total. Five wrong passwords lock that username for 15 minutes.
Passwords are stored as scrypt hashes and tokens as SHA-256 hashes, never in clear.

## Run

```
.venv\Scripts\python -m app
```

Then open <http://127.0.0.1:8091/health>. Interactive API docs: <http://127.0.0.1:8091/docs>.

On startup the server creates `data\` (database, captures, work folders) and `logs\`, and upgrades
the database to the latest schema automatically.

## Test

```
.venv\Scripts\python -m pytest
```

Tests use temporary folders; they never touch `data\netguard.db`.

## Layout

| Path | What it is |
|---|---|
| `app/config.py` | Settings from `.env` (prefix `NG_`) |
| `app/logging_setup.py` | Rotating `logs\backend.log` and `logs\errors.log` |
| `app/db.py`, `app/models.py` | SQLite through SQLAlchemy; all tables |
| `alembic/` | Database migrations |
| `app/security.py`, `app/permissions.py` | Password hashing, tokens; the tier → permission table |
| `app/services/accounts.py` | Users, sign-in, sessions, lockout |
| `app/errors.py` | One error format: `{"error": {"code", "message", "details"}}` |
| `app/packets/` | PCAP reader, decoder (port of the dashboard's), indexer |
| `app/results/` | Reading, checking and storing the AI pipeline's results |
| `app/services/stats.py`, `topology.py` | Overview / Analytics / Devices / map numbers; the lab topology |
| `app/data/lab_topology.json` | Copy of the dashboard's lab topology |
| `app/services/alerts.py`, `flows.py` | Alert grouping (dashboard-identical ids), flow / alert queries |
| `app/api/` | Endpoints, one file per page/area |
| `tools/make_sample_results.py` | Sample result files from a lab capture (not a model) |
| `tests/` | pytest suite |

## Uploading a capture

```
curl -H "Authorization: Bearer <token>" -F "file=@D:\captures\sess_b01.pcap" http://127.0.0.1:8091/api/captures/upload
```

Tier 2 or higher. The file must be an Ethernet `.pcap` or `.pcapng`, at most `NG_MAX_UPLOAD_MB` (2048 MB).
It is stored as `data\captures\<sha256>.pcap`; uploading the same bytes twice is refused.
`GET /api/captures/{id}/file` (Tier 2+) gives the file back; the dashboard's PCAP page uses it.

The dashboard can do all of this from the browser: see "How to upload captures to the backend" in the
dashboard's README ([Frontend/README.md](../Frontend/README.md)).

## Jobs

Every upload queues a job that the background worker runs: **queued → indexing → done** (or failed /
cancelled). Watch it, and control it (Tier 2+):

```
GET  /api/jobs                 list (filter ?state=failed, ?capture_id=1)
GET  /api/jobs/{id}            state, progress, error, last 50 lines of its log
POST /api/jobs/{id}/retry      run a failed / cancelled / finished job again
POST /api/jobs/{id}/cancel     stop it
```

Each job writes `data\work\job-<id>\job.log`.

## Packet Analyzer (Tier 2+)

Once a capture's job is done:

```
GET /api/captures/{id}/packets?proto=DNS&ip=10.10.1.11&port=53&q=query&limit=100
GET /api/captures/{id}/packets/{no}          one packet, decoded, with its bytes in hex
GET /api/captures/{id}/streams/{key}         one conversation (key URL-encoded)
GET /api/captures/{id}/stats                 protocols, top talkers, ports, packets over time
```

## Flows and alerts

The AI pipeline isn't connected yet. Its results (flows + labels) are loaded by hand; the format is in
[docs/RESULTS_FORMAT.md](docs/RESULTS_FORMAT.md):

```
.venv\Scripts\python -m app import-results 1 --flows flows.csv --predictions predictions.csv --meta meta.json
```

To try it without a model, `tools\make_sample_results.py` makes sample files from a lab capture, labelled from
its `.actors.txt` list (clearly marked as not a model):

```
.venv\Scripts\python tools\make_sample_results.py D:\captures\sess_d01_ddos.pcap --out D:\tmp\d01
```

```
GET   /api/alerts?status=open&label=DDoS&ip=10.10.1.11&from_ms=&to_ms=&sort=-last_seen     Tier 1+
GET   /api/alerts/{id}                 timeline (status changes, notes) and captures
PATCH /api/alerts/{id}                 {"status":"acknowledged"} Tier 1+; open / closed / assignee Tier 2+
POST  /api/alerts/{id}/notes           {"text":"..."}  Tier 1+
GET   /api/flows?status=malicious&capture_id=&run_id=&alert_id=&proto=&port=&q=&sort=-bytes Tier 1+
GET   /api/flows/{id}                  flow, run, capture, alerts
GET   /api/flows/{id}/packets          the flow's packets from the packet index             Tier 2+
GET   /api/runs?capture_id=            classification runs (the dashboard's "sessions")
```

Times in and out are epoch milliseconds (`ts_ms`, `first_seen_ms`, ...), as in the dashboard.

## Overview, Analytics, Devices, network map

The same numbers the dashboard computes in the browser, from the database. All take the top bar's filters:
`run_id`, `capture_id`, `range` (5m, 15m, 1h, 6h, 24h, counted back from the newest flow), `from_ms` / `to_ms`,
`src_ip`, `dst_ip` (part of the address), `proto`, `label`.

```
GET /api/overview?run_id=2&range=1h          KPIs, traffic over time, protocols, top lists, latest alerts   Tier 1+
GET /api/analytics?label=DDoS                label / protocol tables, talkers, ports, durations            Tier 2+
GET /api/analytics/compare?mode=window       a window against the same length before it (or mode=runs)     Tier 2+
GET /api/devices                             every lab device + other addresses seen                       Tier 1+
GET /api/devices/10.10.10.10                 one device: partners, alerts, timeline                        Tier 1+
GET /api/map                                 device status, communication between devices                  Tier 1+
GET /api/topology                            segments, devices, capture point                              Tier 1+
GET /api/filters/options                     runs, labels, protocols for the Filters menu                  Tier 1+
```

The lab topology is `app\data\lab_topology.json`, a copy of the dashboard's `Frontend\src\config\labTopology.js`
(change both when the lab changes; a test checks they are equal).

## Live updates (Server-Sent Events)

```
POST /api/stream/ticket                      {"ticket": "...", "expires_in_s": 60}   one use, Tier 1+
GET  /api/stream?ticket=...                  text/event-stream   (or with Authorization: Bearer <token>)
```

Events: `ready` (first), `job`, `capture`, `results`, `alert`, `settings`, `reset` (reload: missed events are
gone), `signed_out` (the stream ends), and a `: keep-alive` comment every 15 s. Each event has an id; a reconnect
with `Last-Event-ID` (EventSource sends it by itself) or `?last_event_id=N` resumes after it. Events are kept 24 h.

Watch it from PowerShell (curl.exe, not the PowerShell alias):

```
$tok = (Invoke-RestMethod -Method Post http://127.0.0.1:8091/api/auth/login -ContentType application/json `
        -Body '{"username":"lead","password":"..."}').token
curl.exe -N -H "Authorization: Bearer $tok" http://127.0.0.1:8091/api/stream
```

In a browser instead: open http://127.0.0.1:8091/docs, sign in with **POST /api/auth/login** (Try it out),
copy the `token`, click **Authorize** (top right), paste it and confirm. Every request from that page then sends
it, and the page remembers it after a reload until you click Logout in that box. To watch the stream there, press
F12 → Console and run:

```js
const tok = JSON.parse(localStorage.authorized).token.value;
const { ticket } = await (await fetch("/api/stream/ticket", { method: "POST", headers: { Authorization: "Bearer " + tok } })).json();
const es = new EventSource("/api/stream?ticket=" + ticket);
for (const k of ["ready", "job", "capture", "results", "alert", "settings", "reset", "signed_out"])
  es.addEventListener(k, e => console.log(e.lastEventId, k, JSON.parse(e.data)));
```

`es.close()` stops it.

## Changing the database

Edit `app/models.py`, then:

```
.venv\Scripts\alembic revision --autogenerate -m "what changed"
```

Review the new file in `alembic\versions\`. `tests/test_database.py::test_migration_matches_models`
fails if a model change has no migration.
