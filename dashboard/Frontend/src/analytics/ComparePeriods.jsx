// Side-by-side comparison of two periods: two capture sessions, or a time window and the window
// of the same length just before it. Counts and sums only.
import { useMemo, useState } from "react";
import Panel from "../components/Panel";
import { useNetGuardData } from "../hooks/useNetGuardData";
import { timeWindow, useFilters } from "../hooks/useFilters";
import { countBy, sumBy, topEntries, uniqueCount } from "../utils/stats";
import { formatBytes, formatDateTime, formatDuration } from "../utils/format";
import { portLabel } from "../utils/network";

function summarize(flows) {
  const durations = flows
    .map((flow) => flow.durationMs)
    .filter((value) => value != null);
  return {
    flows: flows.length,
    packets: sumBy(flows, (flow) => flow.packets),
    bytes: sumBy(flows, (flow) => flow.bytes),
    malicious: flows.filter((flow) => flow.malicious).length,
    unclassified: flows.filter((flow) => flow.status === "unclassified").length,
    sources: uniqueCount(flows, (flow) => flow.srcIp),
    targets: uniqueCount(flows, (flow) => flow.dstIp),
    protocol:
      topEntries(
        countBy(flows, (flow) => flow.proto),
        1,
      )[0]?.[0] ?? null,
    port:
      topEntries(
        countBy(
          flows.filter((flow) => flow.dstPort != null),
          (flow) => flow.dstPort,
        ),
        1,
      )[0]?.[0] ?? null,
    duration: durations.length
      ? durations.reduce((a, b) => a + b, 0) / durations.length
      : null,
  };
}

const ROWS = [
  { key: "flows", text: "Flows" },
  { key: "packets", text: "Packets" },
  { key: "bytes", text: "Bytes", format: formatBytes },
  { key: "malicious", text: "Malicious flows", alarm: true },
  { key: "unclassified", text: "Unclassified flows" },
  { key: "sources", text: "Source addresses" },
  { key: "targets", text: "Destination addresses" },
  { key: "duration", text: "Mean flow duration", format: formatDuration },
  { key: "protocol", text: "Most common protocol", text_only: true },
  {
    key: "port",
    text: "Most common destination port",
    text_only: true,
    format: portLabel,
  },
];

function show(row, value) {
  if (value == null) return "–";
  if (row.format) return row.format(value);
  return typeof value === "number" ? value.toLocaleString() : String(value);
}

function change(row, a, b) {
  if (row.text_only || a == null || b == null) return null;
  if (b === 0)
    return a === 0
      ? { text: "no change", tone: "same" }
      : { text: "new", tone: row.alarm ? "up" : "same" };
  const pct = ((a - b) / b) * 100;
  if (Math.abs(pct) < 0.5) return { text: "no change", tone: "same" };
  return {
    text: `${pct > 0 ? "+" : ""}${pct.toFixed(pct > -10 && pct < 10 ? 1 : 0)}%`,
    tone: row.alarm ? (pct > 0 ? "up" : "down") : "same",
  };
}

export default function ComparePeriods() {
  const { flows, newestMs } = useNetGuardData();
  const { filters } = useFilters();
  const sessions = useMemo(
    () => [...new Set(flows.map((flow) => flow.session))].sort(),
    [flows],
  );
  const [mode, setMode] = useState("window");
  const [sessionA, setSessionA] = useState(null);
  const [sessionB, setSessionB] = useState(null);

  const result = useMemo(() => {
    if (mode === "sessions") {
      const a = sessionA ?? sessions.at(-1);
      const b = sessionB ?? sessions.at(-2) ?? sessions.at(-1);
      return {
        a: { title: a, flows: flows.filter((flow) => flow.session === a) },
        b: { title: b, flows: flows.filter((flow) => flow.session === b) },
      };
    }
    const timed = flows.filter(
      (flow) =>
        flow.tsMs != null &&
        (filters.session === "all" || flow.session === filters.session),
    );
    if (!timed.length) return null;
    const first = timed[0].tsMs;
    const last = newestMs ?? timed.at(-1).tsMs;
    const selected = timeWindow(filters, newestMs);
    // With no window chosen, compare the second half of the loaded time with the first half.
    const to = selected.toMs ?? last;
    const from = selected.fromMs ?? first + (last - first) / 2;
    const length = Math.max(1, to - from);
    const inRange = (start, end) =>
      timed.filter((flow) => flow.tsMs >= start && flow.tsMs <= end);
    return {
      a: {
        title: `${formatDateTime(from)} to ${formatDateTime(to)}`,
        flows: inRange(from, to),
      },
      b: {
        title: `${formatDateTime(from - length)} to ${formatDateTime(from)}`,
        flows: inRange(from - length, from - 1),
      },
    };
  }, [mode, flows, sessions, sessionA, sessionB, filters, newestMs]);

  const a = result ? summarize(result.a.flows) : null;
  const b = result ? summarize(result.b.flows) : null;

  return (
    <Panel
      title="Compare periods"
      note={
        mode === "window"
          ? "The time window (or the newer half of the data) against the same length just before it"
          : "Two capture sessions or flow files"
      }
      actions={
        <div className="segmented" role="group" aria-label="Compare">
          <button
            aria-pressed={mode === "window"}
            onClick={() => setMode("window")}
          >
            Time windows
          </button>
          <button
            aria-pressed={mode === "sessions"}
            onClick={() => setMode("sessions")}
            disabled={sessions.length < 2}
          >
            Sessions
          </button>
        </div>
      }
    >
      {mode === "sessions" && (
        <div className="filters" style={{ marginBottom: 10 }}>
          <label className="field">
            Period A
            <select
              className="select"
              value={sessionA ?? sessions.at(-1) ?? ""}
              onChange={(e) => setSessionA(e.target.value)}
            >
              {sessions.map((id) => (
                <option key={id} value={id}>
                  {id}
                </option>
              ))}
            </select>
          </label>
          <label className="field">
            Period B
            <select
              className="select"
              value={sessionB ?? sessions.at(-2) ?? sessions.at(-1) ?? ""}
              onChange={(e) => setSessionB(e.target.value)}
            >
              {sessions.map((id) => (
                <option key={id} value={id}>
                  {id}
                </option>
              ))}
            </select>
          </label>
        </div>
      )}
      {!result ? (
        <p className="muted">No timed flows to compare.</p>
      ) : (
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Measure</th>
                <th className="right">
                  A:{" "}
                  <span className="mono" style={{ fontSize: 11 }}>
                    {result.a.title}
                  </span>
                </th>
                <th className="right">
                  B:{" "}
                  <span className="mono" style={{ fontSize: 11 }}>
                    {result.b.title}
                  </span>
                </th>
                <th className="right">A against B</th>
              </tr>
            </thead>
            <tbody>
              {ROWS.map((row) => {
                const delta = change(row, a[row.key], b[row.key]);
                return (
                  <tr key={row.key}>
                    <td>{row.text}</td>
                    <td className="right num">{show(row, a[row.key])}</td>
                    <td className="right num">{show(row, b[row.key])}</td>
                    <td className="right">
                      {delta ? (
                        <span className={`delta ${delta.tone}`}>
                          {delta.text}
                        </span>
                      ) : (
                        <span className="faint">–</span>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </Panel>
  );
}
