# Backend build phases

Each phase ends with automated tests plus a manual check you can repeat.

| # | Phase | Adds | Verified by |
|---|---|---|---|
| 1 | **Foundation** ✅ | Config (.env), rotating logs, SQLite + all tables via Alembic, FastAPI app on 127.0.0.1:8091, error format, `GET /health`, `GET/PUT /api/settings` | 27 pytest tests; server started and called with curl |
| 2 | **Authentication + tiers** ✅ | Users and sessions tables, `/api/auth/login·logout·me·password`, `/api/users` (admin), tier permissions on every endpoint, CLI `create-user` / `reset-password` / `list-users` | 64 pytest tests in total; live check with full-strength hashing |
| 3 | **Captures** ✅ | `POST /api/captures/upload` (streamed; signature, Ethernet check, size limit, SHA-256, duplicate check), `GET /api/captures`, `GET /api/captures/{id}`, `DELETE /api/captures/{id}`; a queued job per upload | 124 pytest tests in total; live upload of lab captures sess_b01 (18 MB) and sess_b04 (370 MB, 5.5 s), SHA-256 equal to D:\captures\SHA256SUMS.txt |
| 4 | **Job runner** ✅ | One worker thread; queued → indexing → done / failed / cancelled (extracting / classifying / storing ready for the pipeline later); `/api/jobs` list + detail with log, retry, cancel; `POST /api/captures/{id}/analyze`; restart recovery; event bus for SSE | 149 pytest tests in total; live on sess_b04 (370 MB): run, cancel, retry, server hard-killed mid-job and recovered |
| 5 | **PCAP indexer** ✅ | Python port of the dashboard's decoder (Ethernet / EN10MB); `packet_index` in the indexing stage; Packet Analyzer endpoints `/packets`, `/packets/{no}`, `/streams/{key}`, `/stats` (Tier 2+) | 227 pytest tests in total. Identical to the dashboard's JS decoder on every packet (32 frame kinds + 5 lab captures); counts and times equal capinfos on all 34 lab captures; sample packets equal tshark; sess_b04 (341,657 packets) indexed in 16 s |
| 6 | **Flows + alerts** ✅ | Results reader + checks (flows.csv / predictions.csv / meta.json, see RESULTS_FORMAT.md); storage of a run in one transaction; alerts by label + src + dst with the dashboard's own `ALR-` ids; reopen on new activity; `/api/alerts` (list, detail, status, assignee, notes), `/api/flows` (+ a flow's packets), `/api/runs`; CLI `import-results`; sample-result tool | 291 pytest tests in total. Alert ids equal the dashboard's JavaScript on 508 keys; live: 3 lab captures, alert flow counts = malicious flows in SQL (3,900), all 241 SSH flows map to exactly their own packets; tier rules; 200,000 flows replaced in ~20 s, list queries 0.05–0.4 s |
| 7 | **Stats & lookups** ✅ | `/api/overview`, `/api/analytics` (+ `/compare`), `/api/devices` (+ `/{ip}`), `/api/map`, `/api/topology`, `/api/filters/options`, all with the top bar's global filters; topology as a JSON copy of labTopology.js, checked at startup and copied into the segments / devices tables | 313 pytest tests in total. Every number equals what the dashboard's own JavaScript computes from the same flows (9 filter combinations + 5 device pages, and on the live database: all 204,190 flows and 3 filtered views); sabotage checks prove the comparison catches tie-order, label-order and time-limit mistakes; spot checks against direct SQL counts |
| 8 | **Real time** ✅ | `POST /api/stream/ticket` + `GET /api/stream` (Server-Sent Events): job, capture, results, alert and settings events; events stored in an `events` table in the same transaction as the change (migration 0005); resume with Last-Event-ID, `reset` when missed events were already deleted; `signed_out` when the session ends | 324 pytest tests in total, against a real server: commit order, no repeats, nothing for refused or rolled-back changes, events from the import command (another process) seen within ~1 s, resume, reset, sign-out, shutdown with streams open (sabotage checks: no polling, wrong order, no resume, no sign-out check, no cursor all caught). Live on the 204,190-flow database: upload → job → import → alert changes, resume after reconnect and after a server restart |
| 9 | **Frontend (minimal changes)** ✅ | Vite `/offline-api` proxy; third data source "Offline-analysis backend" (flows, alerts with stored status, PCAP files); sign-in against this backend when it is chosen; upload + jobs panel on Data sources with upload progress and live job progress; live reloads from the stream; `GET /api/captures/{id}/file`; index `ix_flows_ts` (migration 0006) | 325 pytest tests; ESLint clean, production build OK; the dashboard's own data-source code run in Node through the Vite proxy against the 204,431-flow database: sign-in (and wrong password), newest 20,000 flows in 3.5 s (23 s before the index), all 543 dashboard alerts matched to stored alerts, status change, capture download byte-identical, upload → job → done → delete received live in order. Clicking through the pages in a browser: the user's walkthrough |
| later | AI pipeline adapter | `run_pipeline.py` subprocess, output validation, reference test | When the AI team's contract is ready |

## Decisions taken (2026-12-21)

* Duplicate upload → rejected, naming the existing capture. Analysis starts automatically after upload.
* Deleting a capture: refused while its job runs; alerts left with no flows are deleted.
* Retry runs the whole job again. Re-analysing replaces the previous run. Jobs interrupted by a restart are re-queued.
* All captures are Ethernet (EN10MB), from the capture sidecar's tcpdump on r1's server-facing interface.
* No severity, no AI pipeline for now.
* A closed alert reopens when new flows arrive for it.
* Tiers: 3 SOC tiers + a separate admin flag. First admin is created from the command line. Sessions: 8 h idle, 12 h max.
* Frontend: minimal changes only.

## Phase 1 decisions

* **Times**: network times (packets, flows, alert first/last seen) are epoch seconds (REAL), as in PCAP files. The API will return milliseconds to match the dashboard's `tsMs`. Bookkeeping times are UTC datetimes.
* **Alerts** are keyed by `label|src_ip|dst_ip` (unique), exactly the dashboard's rule, so the same pair keeps one alert across captures.
* **Deleting a capture** cascades to its jobs, runs, flows, alert links and packet index. What happens to an alert left with no flows is decided in phase 6.
* **SQLite** runs with `foreign_keys=ON` (cascades work) and WAL (the API can read while the job worker writes).
* **Settings** keys are a fixed list (`analyst_name`, `refresh_interval_s`, `auto_analyze`, `default_page_size`); unknown keys are rejected with 422.

## Phase 2 decisions

* **Contract** matches `Frontend/src/api/auth.js`: `login` returns `{token, user: {username, name, tier, …}}`, `me` returns `{user}`, `logout` returns 204. `user.permissions` lists what the account may do, so the dashboard can hide what is not allowed.
* **Tier changes take effect immediately**: permissions are checked on every request, not stored in the token.
* **Passwords**: at least 10 characters, not the username. scrypt N=2^15, r=8, p=3 (about 1.1 s per sign-in on this PC).
* **Same answer** for an unknown user, a wrong password and a disabled account, with the same timing.
* **Changing your own password** keeps this browser signed in and ends your other sessions; an admin reset ends all of them.
* `/health` stays public, since the dashboard calls it before sign-in.

## Phase 3 decisions

* **Upload is streamed** straight into `data\captures\.incoming\<random>.part` while the SHA-256 and size are computed, so a 370 MB capture is written once and never held in memory. A wrong file is refused after its first 4 bytes, an oversized one as soon as it passes the limit (or before reading, from Content-Length).
* **The bytes decide the format**, not the file extension: classic PCAP (either byte order, µs or ns) and PCAPNG. Only link type 1 (Ethernet) is accepted; anything else gets `unsupported_link_type`.
* **Stored as `<sha256>.pcap` / `.pcapng`**: the uploaded name is only shown, never used as a path (`..\..\x.pcap` is stored as `x.pcap` for display).
* **Error codes**: `empty_file` 400, `corrupt_capture` 400, `no_file` 400, `not_a_capture` 415, `unsupported_media_type` 415, `unsupported_link_type` 422, `too_large` 413, `duplicate_capture` 409 (names the existing capture), `capture_busy` 409.
* **Delete** (Tier 3): refused while a job is indexing / extracting / classifying / storing; a queued job is deleted with it. The database is committed first, then the file and the job work folders are removed. Alerts whose flows all belonged to the capture are deleted; the others are recounted.
* **Unfinished uploads** (`.part` files) are removed at startup.
* `capture.uploaded_by` records the username (migration 0003).
* The sign-in check now commits its "last seen" update at once, so a long upload never holds SQLite's write lock.
* Tests copy a migrated template database instead of migrating per test (114 s → 41 s); `test_database.py` still runs the real migrations.

## Phase 4 decisions

* **One background thread** runs jobs one at a time, oldest first. It is woken immediately by an upload or a retry, and otherwise looks for queued jobs every 2 s (`NG_JOB_POLL_SECONDS`).
* **The indexing stage for now verifies the stored file**: present, same size, same SHA-256 as at upload. Phase 5 adds the packet indexer to this stage. The pipeline stages (extracting, classifying, storing) plug into the same list later; each stage has its own slice of the progress bar.
* **No partial data**: before a job runs, its earlier results are removed (re-analysis replaces them). After a failure, a cancel or a shutdown they are removed again.
* **Retry** is allowed for failed, cancelled and done jobs (done = analyse again). It increases `attempt` and runs the whole job from the start. Refused (409 `job_busy`) while queued or running.
* **Cancel**: a queued job is cancelled at once. A running job gets `cancel_requested`, and the runner stops at its next check (within about a quarter of a second), cleans up and marks it cancelled. A finished job gives 409 `job_finished`.
* **Errors**: a problem with the input (`JobError`) saves its plain message, for example "The capture file changed on disk since it was uploaded". An unexpected crash saves "Unexpected error during <stage>: <type>: <message>" and writes the full traceback to the job log.
* **Job log**: `data\work\job-<id>\job.log`, appended on every attempt. `GET /api/jobs/{id}` returns its last 50 lines.
* **Restart**: jobs found mid-run at startup have their partial results removed and are queued again (or marked cancelled, if a cancel had been asked). A clean shutdown re-queues the running job the same way.
* **Race safety**: claiming a job and deleting a capture are both conditional updates in SQLite's single-writer lock, so a capture can't be deleted while its job starts.
* **One job per capture**: `POST /api/captures/{id}/analyze` (Tier 2) creates it when auto_analyze was off; after that, use retry.
* **Event bus**: every job change is published (state, progress at most twice a second). Phase 8 sends these to the browser over SSE.

## Phase 5 decisions

* **Same output as the dashboard**: `app/packets/decode.py` is a line-by-line port of `decodeFrame()` in `Frontend/src/importers/pcap.js`, so the protocol column, the info text and the conversation key are exactly what the browser showed. `tests/test_decoder_parity.py` runs the dashboard's own JavaScript on the same files (with Node) and compares every packet.
* **Indexing** is part of the "indexing" state: file check (0–10 %), then the packet index (10–100 %). The file is memory-mapped and read once; rows are written 5,000 at a time in short transactions. About 38,000 packets/s of decoding; sess_b04 (370 MB, 341,657 packets) takes 16 s in total.
* **"Not indexed" until the end**: `captures.packet_count` is set only when indexing finishes. Until then, and if the job failed, the packet endpoints answer 409 `not_indexed` with the job's state or error.
* **Cut-off file** (ends inside the last packet, as when tcpdump is killed): the complete packets are kept, with a warning on the capture (`warnings`) and in the job log, as Wireshark does. **Damaged file** (impossible length mid-file, unknown interface, non-Ethernet interface, PCAPNG simple packet blocks without time): the job fails with the packet number and byte offset, and nothing is kept.
* **Packet bytes stay in the PCAP file**; one packet is read back by its byte offset and decoded on request, with its bytes as hex.
* **What's stored per packet**: number, byte offset, time, captured and on-the-wire length, Protocol column (application layer if recognised), addresses, ports, info (max 300 characters), conversation key. MAC addresses are not indexed (all lab traffic is IP); they appear in the single-packet view.
* **Filters** are the page's own: `ip` (part of either address), `port` (either port), `proto`, `q` (info text, case-insensitive), `stream` (conversation key). Stats use the same filters; time buckets follow `timeBuckets()` (80 buckets, same step list).
* Migration 0004 adds `captures.total_bytes`, `snap_length` and `index_warnings`.

## Phase 6 decisions

* **Without the AI pipeline**, everything after the model is built: check → store → alerts. Results come in through `python -m app import-results`; the adapter (later) will run the AI team's script and pass its files to the same code, in the job's "storing" state.
* **Input format** = the column names the dashboard's flow CSV import already reads (CICFlowMeter and `flow_extractor.py`), plus an optional predictions file and meta file. Written down for the AI team in `docs/RESULTS_FORMAT.md`.
* **All or nothing**: any broken row, missing or duplicate prediction, empty label or (with `NG_KNOWN_LABELS`) unknown label refuses the whole result, listing up to 20 problems with row numbers and the total. Times without a time zone are refused rather than guessed.
* **Alert grouping and ids are the dashboard's own** (`label|src|dst`, djb2 hash, `ALR-xxxxxx`), checked against the dashboard's JavaScript. No severity (decision 13).
* **Replacing a run keeps alert history**: old and new flows are swapped in one transaction, so an alert that gets flows again keeps id, status, assignee and notes. A closed alert reopens only on new activity (more flows, or flows later than its last seen), not on a re-import of the same data.
* **Re-analysis** (retry) of a job still removes its run before running, as decided in phase 4; once the pipeline is connected it stores the new run at the end. Note: an alert whose flows all came from that job is deleted with its notes at that moment.
* **Tier rules for alerts**: Tier 1 may acknowledge an open alert and add notes; closing, reopening, un-acknowledging and assigning need Tier 2. A refused request changes nothing. Every change and note is in the alert's timeline with the username.
* **A flow's packets** = the packet-index rows of its capture with the same conversation key, between its start and start + duration (±1 ms), so flows reusing the same addresses and ports over time stay apart.
* **Speed**: flows are written 5,000 at a time with ids given by the backend (reading them back made SQLite insert row by row), and SQLite's page cache is 64 MB (also speeds up the packet indexer).
* No new migration: the tables were created in phase 1.

## Phase 7 decisions

* **Same numbers as the dashboard**: each endpoint does in SQL what the page does in the browser over the filtered flows (OverviewPage, AnalyticsPage, ComparePeriods, deviceStats.js, DeviceDetailPage, buildGraph.js). `tests/test_stats_parity.py` runs the dashboard's own code (Node) on the flows the API returns and compares every number, including the order of top lists.
* **Ties** are broken the way the pages' stable sort does: equal counts keep the order in which the key first appeared in the flow list (oldest first).
* **Alerts under filters** are the stored alerts with at least one matching flow, with counts and first / last seen taken from those flows, because the dashboard groups the filtered flows. Status, assignee and notes are the stored ones.
* **Time ranges** count back from the newest flow of all, not from the clock (as the dashboard does), so an older capture still shows up. A from/to window wins over a range.
* **Topology** (decision 18): `app/data/lab_topology.json`, generated from `Frontend/src/config/labTopology.js`; a test fails if the two differ. Checked at startup (unknown types, segments or bad addresses stop the server with a clear message) and copied into the `segments` / `devices` tables. A router is found by any of its interface addresses; other addresses are "unknown devices", placed in a segment when their IPv4 subnet matches.
* **Not here**: colours, positions and chart series keys stay in the page; the backend returns the counts. Device logs and severities don't exist in this backend (no syslog, no severity, decision 13), so those columns are absent.
* **Speed**: a request computes its filtered flow list once into a temporary table, then runs the aggregates on it. Per capture (a few thousand flows) every endpoint answers in 0.1–0.4 s; over all 204,190 flows of the stress database without filters, 1.5–3.9 s. If that becomes a problem, results could be cached until the next import or alert change.
* No new migration (segments / devices tables exist since phase 1).

## Phase 8 decisions

* **Events are rows** (`events` table), written in the same transaction as the change they describe. A rolled-back change is never announced; SQLite's single writer makes event ids follow commit order; a browser that reconnects (it sends `Last-Event-ID` by itself) gets exactly what it missed, also across a server restart.
* **Other processes too**: `python -m app import-results` writes its `results` event to the table; open streams find it by looking every second. Changes made by the server itself wake the streams within 0.2 s.
* **Sign-in**: a browser's EventSource can't send the Authorization header, so it first gets a one-time ticket (`POST /api/stream/ticket`, valid 60 s) and opens `/api/stream?ticket=…`. curl and fetch may send the header instead. Every 30 s the stream checks the session is still valid (without counting as activity, so an open tab doesn't keep a session alive forever) and sends `signed_out` when it isn't.
* **Kept 24 h** (at most 50,000 events). A browser that was away longer gets `reset` and reloads its data.
* **Data in events** is what the matching GET endpoint returns (job JSON, alert JSON + `change`, settings), so the page can update without another request. `results` carries the import summary and up to 1,000 alert ids; the page reloads its lists after it.
* **Only real changes**: a refused request, a PATCH that changes nothing, or a progress value that didn't move sends no event.
* **Quiet connections**: a `: keep-alive` comment every 15 s. On shutdown the server waits at most 3 s for open streams.

## Phase 9 decisions

* **Minimal change, same pages**: the backend is a third data source next to "NetGuard service" and "Opened files". It hands the pages flows in the same shape as the other sources, so every page computes its numbers the way it already did (phase 7 proved those equal the backend's own). Nothing was redesigned.
* **Newest 20,000 flows** are loaded (the same limit as the live service), newest first, with the usual "showing the newest" banner when there are more. Choosing a session in Filters narrows the view.
* **Sessions** are named "Run N · file.pcap".
* **Sign-in follows the data source**: with the backend chosen, sign-in goes to `/offline-api/api/auth/login` and "continue without signing in" is not offered. A session belongs to one backend; switching source asks to sign in again. The sign-in page has a link to switch.
* **Live updates** come from the stream: results imported or a capture deleted → the flows reload quietly; an alert changed → statuses reload; job and capture events update the jobs panel. Pausing in the top bar stops them; resuming reloads what was missed. When the session ends the banner offers to sign in again.
* **Buttons follow the tier** (`user.permissions` from the backend): upload, cancel / retry / analyse need Tier 2, delete needs Tier 3. The backend checks again. Alert notes and assignee are not in the dashboard yet (it has only the status control); the API has them.
* **PCAP page** lists uploaded captures and downloads them through `GET /api/captures/{id}/file` (Tier 2+), then decodes them in the browser as before.
* **Index on flows.ts** (migration 0006): loading the newest flows read and sorted the whole table on every page of 1,000.
