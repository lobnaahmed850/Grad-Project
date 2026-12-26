# Results format: what the AI pipeline hands to the backend

The backend stores one *run* per analysis job: the flows the pipeline cut from the capture and the label the
model gave each flow. Results are checked as a whole first; a file that breaks any rule below is refused
with the reasons (row numbers count the header as row 1), and nothing is stored.

Until the pipeline is connected, results are loaded by hand:

```
python -m app import-results CAPTURE_ID --flows flows.csv [--predictions predictions.csv] [--meta meta.json]
```

The capture's latest job must be done. Importing again replaces that job's earlier run.

## flows.csv (required)

One row per flow. The column names are the ones the dashboard's flow CSV import already reads (CICFlowMeter
or `src/flow_extractor.py` names). Case and spaces around names don't matter. Other columns, like the model
features, are allowed and ignored.

| Meaning | Accepted names | Required | Notes |
|---|---|---|---|
| Flow id | `flow id`, `flow_id` | no | Kept as the flow's id if every row has a different one; otherwise rows are numbered |
| Source IP | `source ip`, `src ip` | **yes** | IPv4 or IPv6 |
| Source port | `source port`, `src port` | no | |
| Destination IP | `destination ip`, `dst ip` | **yes** | |
| Destination port | `destination port`, `dst port` | no | |
| Protocol | `protocol` | **yes** | Number (6, 17, 1, 58) or name (TCP, UDP, ICMP) |
| Start time | `flow start us` | **yes**, or `timestamp` | Epoch microseconds |
| Start time | `timestamp` | or `flow start us` | Epoch seconds, ms or µs, or ISO-8601 **with a time zone**. Text without a zone (CICFlowMeter's `21/12/2026 10:00:00 AM`) is refused: it can't be placed in time without guessing |
| Duration | `flow duration` | no | Microseconds |
| Packets | `total fwd packets` + `total backward packets` (or `tot fwd pkts`, `tot bwd pkts`) | no | Summed |
| Bytes | `total length of fwd packets` + `total length of bwd packets` (or `totlen fwd pkts`, `totlen bwd pkts`) | no | Summed |
| Label | `label` | only without predictions.csv | |
| Confidence | `confidence` | no | 0 to 1 |

CICFlowMeter's repeated header lines inside the file are skipped (and reported).

## predictions.csv (optional)

| Column | Required | Notes |
|---|---|---|
| `flow id` | recommended | Matches flows.csv's flow id. Without ids in both files, rows are matched in order, and the counts must be equal |
| `label` (or `prediction`) | **yes** | Exactly as the model writes it |
| `confidence` (or `probability`, `score`) | no | 0 to 1 |

Rules: every flow has exactly one prediction; no prediction for an unknown flow id; no empty label.
`NeedManualLabel` counts as no label.

## meta.json (optional)

```json
{"extractor_version": "flow_extractor 1.2", "model_name": "random-forest", "model_version": "2026-12-01"}
```

Shown with the run (`GET /api/runs`, a flow's detail).

## Labels

* `BENIGN` (any case) is benign. Every other label is malicious and goes into an alert.
* Labels are stored exactly as written, never renamed or merged (as in the dashboard).
* `NG_KNOWN_LABELS` in `.env` (comma-separated) restricts the labels the model may use; a result with any other
  label is refused. Empty = any label.

## What happens on import

1. The job's earlier run is removed and the new flows stored, in one transaction.
2. Malicious flows are grouped into alerts: same label + same source IP + same destination IP = one alert,
   with the dashboard's own id (`ALR-` + the same hash of `label|src|dst` as `Frontend/src/utils/alerts.js`).
   An alert can gather flows from several captures.
3. An alert keeps its id, status, assignee and notes when its flows are replaced. A **closed** alert reopens
   when new activity arrives: more flows than before, or flows later than its last-seen time; its timeline
   gets a "Reopened" entry.
4. Alerts left with no flows are deleted.
