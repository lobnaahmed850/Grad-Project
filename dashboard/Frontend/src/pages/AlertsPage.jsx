// Alerts, Security Onion style: flows the pipeline marked malicious, grouped by label, source and destination.
import { useMemo, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { AnimatePresence } from "framer-motion";
import Panel from "../components/Panel";
import DataTable from "../components/DataTable";
import Drawer from "../components/Drawer";
import IpCell from "../components/IpCell";
import {
  AlertStatusBadge,
  LabelBadge,
  SeverityBadge,
} from "../components/Badges";
import { EmptyState, SkeletonBlock } from "../components/States";
import AlertInvestigation from "../alerts/AlertInvestigation";
import { useFilteredData } from "../hooks/useFilters";
import { ALERT_SORTS, portsText } from "../utils/alerts";
import { labelText, orderLabels, SEVERITY_RANK } from "../utils/labels";
import { deviceName } from "../utils/devices";
import { formatBytes, formatDateTime } from "../utils/format";

export default function AlertsPage() {
  const { alerts, flows, freshIds, loadedOnce, status } = useFilteredData();
  const [params, setParams] = useSearchParams();
  const [severity, setSeverity] = useState("all");
  const [alertStatus, setAlertStatusFilter] = useState("active");
  const [label, setLabel] = useState("all");
  const [src, setSrc] = useState("");
  const [dst, setDst] = useState("");
  const [text, setText] = useState("");
  const [sortBy, setSortBy] = useState("newest");

  const selectedId = params.get("alert");
  const selected = alerts.find((alert) => alert.id === selectedId) ?? null;

  // Every filter except severity: the severity tabs count from this list.
  const beforeSeverity = useMemo(() => {
    const query = text.trim().toLowerCase();
    return alerts
      .filter(
        (alert) =>
          alertStatus === "all" ||
          (alertStatus === "active"
            ? alert.status !== "closed"
            : alert.status === alertStatus),
      )
      .filter((alert) => label === "all" || labelText(alert.label) === label)
      .filter((alert) => !src || alert.srcIp.includes(src.trim()))
      .filter((alert) => !dst || alert.dstIp?.includes(dst.trim()))
      .filter(
        (alert) =>
          !query ||
          [
            alert.id,
            alert.label,
            alert.srcIp,
            alert.dstIp,
            deviceName(alert.srcIp),
            deviceName(alert.dstIp),
            alert.ports.join(" "),
          ].some((value) => String(value).toLowerCase().includes(query)),
      );
  }, [alerts, alertStatus, label, src, dst, text]);

  const visible = useMemo(
    () =>
      beforeSeverity
        .filter(
          (alert) =>
            severity === "all" ||
            (severity === "none"
              ? alert.severity == null
              : alert.severity === severity),
        )
        .sort(ALERT_SORTS[sortBy]),
    [beforeSeverity, severity, sortBy],
  );

  const severityTabs = [
    { key: "all", text: "All", count: beforeSeverity.length },
    ...["critical", "high", "medium", "low"].map((key) => ({
      key,
      text: key[0].toUpperCase() + key.slice(1),
      count: beforeSeverity.filter((a) => a.severity === key).length,
    })),
    ...(alerts.some((a) => a.severity == null)
      ? [
          {
            key: "none",
            text: "No severity in source",
            count: beforeSeverity.filter((a) => a.severity == null).length,
          },
        ]
      : []),
  ];

  const isFresh = (alert) =>
    freshIds.size > 0 && alert.flows.some((flow) => freshIds.has(flow.id));
  const keyOf = (alert) =>
    isFresh(alert) ? `${alert.id}:${alert.flows.length}` : alert.id;

  const columns = [
    {
      key: "id",
      header: "Alert ID",
      render: (a) => <span className="mono">{a.id}</span>,
    },
    {
      key: "severity",
      header: "Severity",
      sortValue: (a) => SEVERITY_RANK[a.severity] ?? -1,
      render: (a) => <SeverityBadge severity={a.severity} />,
    },
    {
      key: "label",
      header: "Label",
      sortValue: (a) => labelText(a.label),
      render: (a) => <LabelBadge label={a.label} />,
    },
    { key: "srcIp", header: "Source", render: (a) => <IpCell ip={a.srcIp} /> },
    {
      key: "dstIp",
      header: "Destination",
      render: (a) => <IpCell ip={a.dstIp} />,
    },
    {
      key: "ports",
      header: "Dst port",
      sortValue: (a) => a.ports.length,
      render: (a) => <span className="mono">{portsText(a.ports)}</span>,
    },
    {
      key: "flows",
      header: "Flows",
      align: "right",
      sortValue: (a) => a.flows.length,
      render: (a) => (
        <span className="num">{a.flows.length.toLocaleString()}</span>
      ),
    },
    {
      key: "packets",
      header: "Packets",
      align: "right",
      render: (a) => (
        <span className="num">{a.packets?.toLocaleString() ?? "–"}</span>
      ),
    },
    {
      key: "firstSeenMs",
      header: "First seen",
      render: (a) => (
        <span className="mono">{formatDateTime(a.firstSeenMs)}</span>
      ),
    },
    {
      key: "lastSeenMs",
      header: "Last seen",
      render: (a) => (
        <span className="mono">{formatDateTime(a.lastSeenMs)}</span>
      ),
    },
    ...(alerts.some((a) => a.bytes != null)
      ? [
          {
            key: "bytes",
            header: "Bytes",
            align: "right",
            render: (a) => <span className="num">{formatBytes(a.bytes)}</span>,
          },
        ]
      : []),
    {
      key: "status",
      header: "Status",
      sortValue: (a) => ({ open: 0, acknowledged: 1, closed: 2 })[a.status],
      render: (a) => <AlertStatusBadge status={a.status} />,
    },
  ];

  function open(alert) {
    setParams(alert ? { alert: alert.id } : {});
  }

  const labels = orderLabels([...new Set(alerts.map((alert) => alert.label))]);

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <h1>Alerts</h1>
          <p>
            Flows the pipeline marked malicious, grouped by label, source and
            destination. {alerts.length.toLocaleString()} alert
            {alerts.length === 1 ? "" : "s"} from{" "}
            {alerts.reduce((n, a) => n + a.flows.length, 0).toLocaleString()}{" "}
            flows.
          </p>
        </div>
      </div>

      <div className="tabs" role="tablist" aria-label="Severity">
        {severityTabs.map((tab) => (
          <button
            key={tab.key}
            type="button"
            role="tab"
            className="tab"
            aria-selected={severity === tab.key}
            onClick={() => setSeverity(tab.key)}
          >
            {tab.key !== "all" && tab.key !== "none" && (
              <SeverityBadge severity={tab.key} />
            )}
            {(tab.key === "all" || tab.key === "none") && tab.text}
            <span className="count">{tab.count.toLocaleString()}</span>
          </button>
        ))}
      </div>

      <Panel>
        <div className="filters">
          <label className="field">
            Status
            <select
              className="select"
              value={alertStatus}
              onChange={(e) => setAlertStatusFilter(e.target.value)}
            >
              <option value="active">Open and acknowledged</option>
              <option value="open">Open</option>
              <option value="acknowledged">Acknowledged</option>
              <option value="closed">Closed</option>
              <option value="all">All</option>
            </select>
          </label>
          <label className="field">
            Label
            <select
              className="select"
              value={label}
              onChange={(e) => setLabel(e.target.value)}
            >
              <option value="all">All labels</option>
              {labels.map((item) => (
                <option key={labelText(item)} value={labelText(item)}>
                  {labelText(item)}
                </option>
              ))}
            </select>
          </label>
          <label className="field">
            Source IP
            <input
              className="input"
              value={src}
              onChange={(e) => setSrc(e.target.value)}
              placeholder="10.10.1.11"
              style={{ width: 130 }}
            />
          </label>
          <label className="field">
            Destination IP
            <input
              className="input"
              value={dst}
              onChange={(e) => setDst(e.target.value)}
              placeholder="10.10.10.10"
              style={{ width: 130 }}
            />
          </label>
          <label className="field">
            Search
            <input
              className="input"
              value={text}
              onChange={(e) => setText(e.target.value)}
              placeholder="ALR-, device or port"
              style={{ width: 170 }}
            />
          </label>
          <label className="field">
            Sort by
            <select
              className="select"
              value={sortBy}
              onChange={(e) => setSortBy(e.target.value)}
            >
              <option value="newest">Newest</option>
              <option value="severity">Severity</option>
              <option value="flows">Most flows</option>
            </select>
          </label>
          <span className="result-count">
            {visible.length} of {alerts.length} alerts
          </span>
        </div>
      </Panel>

      <Panel flush>
        <div style={{ padding: "4px 6px 10px" }}>
          {!loadedOnce ? (
            status === "loading" ? (
              <SkeletonBlock height={320} />
            ) : (
              <EmptyState title="No flows loaded" />
            )
          ) : (
            <DataTable
              key={sortBy}
              columns={columns}
              rows={visible}
              rowKey={keyOf}
              selectedKey={selected ? keyOf(selected) : null}
              onRowClick={open}
              rowClassName={(a) =>
                isFresh(a)
                  ? `fresh ${(SEVERITY_RANK[a.severity] ?? -1) >= SEVERITY_RANK.high ? "sev-row-high" : ""}`
                  : ""
              }
              emptyTitle={
                alerts.length ? "No alerts match these filters" : "No alerts"
              }
              emptyText={
                alerts.length
                  ? "Clear a filter to see more."
                  : "No flow in the current filters is marked malicious by the pipeline."
              }
            />
          )}
        </div>
      </Panel>

      <AnimatePresence>
        {selected && (
          <Drawer
            key={selected.id}
            title={
              <>
                <span className="mono">{selected.id}</span>{" "}
                <LabelBadge label={selected.label} />
              </>
            }
            subtitle={`${deviceName(selected.srcIp)} to ${deviceName(selected.dstIp)}`}
            onClose={() => open(null)}
          >
            <AlertInvestigation
              alert={selected}
              allFlows={flows}
              alerts={alerts}
            />
          </Drawer>
        )}
      </AnimatePresence>
    </div>
  );
}
