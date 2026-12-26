# NetGuard SOC Dashboard: Backend Overview

*Graduation project: what we built in the backend, what we assumed, and what comes next.*

---

## 1. The idea in one paragraph

NetGuard is a Security Operations Center (SOC) dashboard for our lab network. The backend is the server
behind it. An analyst uploads a network capture (`.pcap`). The backend stores it, reads every packet,
keeps the traffic flows and the attack labels our AI model gives them, groups attacks into **alerts**,
and sends every change to the dashboard **live**. Analysts of different levels (tiers) then investigate
and handle those alerts together.

```
Upload .pcap  →  Index packets  →  [Extract flows → Classify with AI]  →  Store results  →  Alerts  →  Live dashboard
                                    └──────── AI team's part (connected later) ───────┘
```

**Technologies:** Python, FastAPI (web API), SQLite + SQLAlchemy (database), Alembic (database
upgrades), Server-Sent Events (live updates), pytest (tests). The dashboard is React + Vite.

---

## 2. What we built ✅

### 2.1 Foundation
- Settings in one `.env` file, log files that rotate, and a database that upgrades itself on startup.
- A health check (`/health`) that says whether the server, the database and the AI pipeline settings are OK.
- The same clear error format on every request.

### 2.2 Accounts and permissions
- Sign in / sign out with username and password (passwords stored as secure hashes).
- Sessions end after **8 hours idle** or **12 hours total**.
- **Three SOC tiers + admin**, checked by the server on every request:

| Role | Can do |
|---|---|
| Tier 1 | View the dashboard, acknowledge alerts, add notes |
| Tier 2 | + view packets and analytics, upload captures, start / cancel jobs, close and assign alerts |
| Tier 3 | + delete captures, change shared settings |
| Admin | + create and manage user accounts (the first admin is created from the command line) |

### 2.3 Capture uploads
- Upload `.pcap` / `.pcapng` files up to **2 GB**.
- Each file is checked (real capture, Ethernet) and fingerprinted (SHA-256). **Duplicates are refused.**
- Captures can be listed, viewed, downloaded and deleted. Deleting is refused while the capture is being analysed.

### 2.4 Analysis jobs
- Every upload starts a background **job** automatically.
- A job goes **queued → indexing → done / failed / cancelled**, with a progress percentage.
- Jobs can be cancelled, retried, or run again. If the server stops in the middle, the job restarts by itself.

### 2.5 Packet indexing (Packet Analyzer)
- Every packet is decoded and saved: time, addresses, ports, protocol, size.
- Our Python decoder gives **the same result as the dashboard's own decoder**, checked packet by packet,
  and its counts match Wireshark's tools on all 34 lab captures.
- The Packet Analyzer can search packets, open one packet, and follow a whole conversation.
- Speed: a 370 MB capture (341,657 packets) is indexed in about **16 seconds**.

### 2.6 Flows and alerts
- The backend accepts the AI results (flows + labels) and **checks everything before saving**:
  one bad row means nothing is saved, and the error says which rows are wrong.
- Attack flows are grouped into **alerts**: same attack label + same source + same destination = one alert.
- Alert workflow: **open → acknowledged → closed**, with an assignee, notes and a full history.
- A closed alert **reopens automatically** when new attack traffic arrives.
- From any flow we can jump to **its exact packets** in the capture.

### 2.7 Dashboard numbers
- The backend computes the numbers of the Overview, Analytics, Devices, Network Map and Compare pages,
  with the same filters as the dashboard (time range, run, IP, protocol, label).
- Tested to give **exactly the same numbers** as the dashboard's own code, on more than 200,000 flows.
- The lab network layout (devices, segments) is loaded at startup to name devices on the map.

### 2.8 Live updates
- The dashboard receives changes **the moment they happen**, without refreshing: upload progress,
  job progress, new results, alert changes and settings changes.
- Updates arrive **in order**, none are lost when the connection drops, and a failed change is never announced.
- When an analyst's session ends, their live connection closes.

### 2.9 Connection to the dashboard
- New data source in the dashboard: **"Offline-analysis backend"**.
- Analysts sign in with their backend account, upload captures with a progress bar, and watch jobs live.
- Alert statuses are saved on the server, so the whole team sees the same thing.
- The PCAP page can open captures that were uploaded to the server.

### 2.10 Testing
- **325 automated tests**, including comparisons with the dashboard's own JavaScript.
- "Sabotage" checks: we broke the code on purpose to prove the tests catch the mistakes.
- Manual checks on real lab captures (up to 370 MB) and on a database with more than 200,000 flows.

---

## 3. Still in progress 🔄

| Item | Status |
|---|---|
| **AI pipeline connection** | The job steps *extracting → classifying → storing* are reserved in the job runner, and the settings for the AI scripts exist (`NG_PIPELINE_PYTHON`, `NG_PIPELINE_SCRIPT`, `NG_PIPELINE_DIR`, `NG_MODEL_PATH`). They are not used yet: we are waiting for the AI team's final scripts and output. |
| **Loading AI results** | Done **by hand** for now, with one command per capture: `python -m app import-results CAPTURE_ID --flows flows.csv --predictions predictions.csv --meta meta.json` |
| **Test data** | Until the real model is connected, we test with sample results made by `tools/make_sample_results.py`, which labels flows from the lab's attacker list. **These labels are not model predictions.** |

---

## 4. What we assumed until the other parts are connected 📌

These are our working agreements with the AI and extractor work. If one changes, only the "results
reader" part of the backend needs updating. The full contract is in [docs/RESULTS_FORMAT.md](docs/RESULTS_FORMAT.md).

**The flow extractor's output (`flows.csv`)**
- One row per flow, with the column names CICFlowMeter or our flow extractor already use
  (Source IP, Destination IP, ports, Protocol, start time, duration, packets, bytes).
- The start time has a **time zone** (or is an epoch number). A time with no zone is refused, because
  we can't place it on the timeline without guessing.

**The AI model's output (`predictions.csv`, optional)**
- One label per flow, matched by flow id (or by row order when there are no ids), with an optional confidence (0–1).
- Labels are kept **exactly as the model writes them**: never renamed or merged.
- `BENIGN` (any case) means normal traffic. **Every other label counts as an attack** and creates an alert.
- An empty label or `NeedManualLabel` means "not classified".

**Run details (`meta.json`, optional)**
- The extractor version, model name and model version, shown with each run.

**Other assumptions**
- All captures are **Ethernet** (the lab's capture format).
- **No severity** (critical / high / medium / low) for now: the model doesn't give one, so we don't invent one.
- Analysing a capture again **replaces** its earlier results.
- The lab network layout is a copy of the dashboard's `labTopology.js`, and a test checks the two stay equal.
- The server runs on one machine (`127.0.0.1:8091`) with a local SQLite database, which is enough for the lab.

---

## 5. Future steps ⏭️

**Next, when the AI team is ready**
1. **Connect the AI pipeline:** after indexing, the job runs the extractor and the model by itself,
   checks their output, and stores it. No more manual import.
2. **A reference test:** one known capture with known expected results, so any change to the model or
   extractor is checked automatically.

**Improvements we noted along the way**
3. **Severity levels:** if the team wants them, add a rule (for example by attack type or model confidence).
4. **Alert notes and assignee in the dashboard:** the server already supports them; the dashboard shows only the status buttons today.
5. **Hide pages by tier in the dashboard:** the server already blocks what a tier can't do, but the dashboard still shows every page.
6. **Large datasets:** the dashboard loads the newest 20,000 flows. It could use the server's own statistics so totals always cover everything.
7. **User management screen:** accounts are managed today from the command line or the API.
8. **Deployment:** decide where the server runs for the whole team (with HTTPS), and point the hosted dashboard at it.

---

## 6. Where to find more

| Document | What's inside |
|---|---|
| [README.md](README.md) | How to install, run and test the backend (Windows) |
| [docs/PHASES.md](docs/PHASES.md) | The 9 build phases, the decisions in each, and how each was tested |
| [docs/RESULTS_FORMAT.md](docs/RESULTS_FORMAT.md) | The exact format the AI pipeline must hand to the backend |
| `http://127.0.0.1:8091/docs` | Every API endpoint, interactive (when the server is running) |
