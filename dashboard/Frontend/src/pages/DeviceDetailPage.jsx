// One device: its network activity and its logs side by side, for correlation.
import { useMemo, useState } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'
import Panel from '../components/Panel'
import KpiCard from '../components/KpiCard'
import DataTable from '../components/DataTable'
import Icon from '../components/Icon'
import { LabelBadge, LabelDot, SeverityBadge } from '../components/Badges'
import { EmptyState } from '../components/States'
import { FlowsByLabelChart, Legend } from '../charts/Charts'
import { useFilteredData } from '../hooks/useFilters'
import { deviceInfo, deviceName, segmentName } from '../utils/devices'
import { labelsIn, labelSeries, sumBy, timeBuckets } from '../utils/stats'
import { labelColor } from '../utils/labels'
import { formatAgo, formatBytes, formatDateTime, formatTime } from '../utils/format'
import { portLabel } from '../utils/network'
import { CAPTURE, SEGMENTS } from '../config/labTopology'

const ICON = { router: 'router', server: 'server', dns: 'dns', client: 'client', windows: 'windows', attacker: 'attacker', unknown: 'unknown' }
const LOG_COLOR = { high: '#ff3b3b', critical: '#ff3b3b', medium: '#f69c51', low: '#8d9aa8', info: '#8d9aa8' }

export default function DeviceDetailPage() {
  const { ip } = useParams()
  const { flows, alerts, logs, newestMs, loadedOnce } = useFilteredData()
  const navigate = useNavigate()
  const [withBenign, setWithBenign] = useState(false)
  const device = deviceInfo(ip)
  const ips = useMemo(() => new Set([device.ip, ...Object.values(device.interfaces ?? {})]), [device.ip, device.interfaces])

  const view = useMemo(() => {
    const mine = flows.filter((flow) => ips.has(flow.srcIp) || ips.has(flow.dstIp))
    const malicious = mine.filter((flow) => flow.malicious)
    const myAlerts = alerts.filter((alert) => ips.has(alert.srcIp) || ips.has(alert.dstIp)).sort((a, b) => (b.lastSeenMs ?? 0) - (a.lastSeenMs ?? 0))
    const myLogs = logs.filter((log) => ips.has(log.hostIp) || ips.has(log.host))
    const partners = new Map()
    for (const flow of mine) {
      const outbound = ips.has(flow.srcIp)
      const peer = outbound ? flow.dstIp : flow.srcIp
      const row = partners.get(peer) ?? { ip: peer, out: 0, in: 0, malicious: 0, ports: new Map() }
      if (outbound) row.out += 1
      else row.in += 1
      if (flow.malicious) row.malicious += 1
      const port = flow.dstPort
      if (port != null) row.ports.set(port, (row.ports.get(port) ?? 0) + 1)
      partners.set(peer, row)
    }
    const timeline = [
      ...(withBenign ? mine : malicious).map((flow) => ({ kind: 'flow', tsMs: flow.tsMs, flow })),
      ...myLogs.map((log) => ({ kind: 'log', tsMs: log.tsMs, log })),
    ].sort((a, b) => (b.tsMs ?? 0) - (a.tsMs ?? 0)).slice(0, 60)
    const series = labelSeries(labelsIn(mine))
    return {
      mine, malicious, myAlerts, myLogs, timeline, series,
      benign: mine.filter((flow) => flow.status === 'benign').length,
      buckets: timeBuckets(mine, series).rows,
      packets: sumBy(mine, (flow) => flow.packets),
      bytes: sumBy(mine, (flow) => flow.bytes),
      partners: [...partners.values()].map((row) => ({ ...row, total: row.in + row.out, topPorts: [...row.ports.entries()].sort((a, b) => b[1] - a[1]).slice(0, 3).map(([port]) => portLabel(port)).join(', ') })),
      lastSeenMs: mine.reduce((max, flow) => (flow.tsMs != null && flow.tsMs > (max ?? -Infinity) ? flow.tsMs : max), null),
    }
  }, [flows, alerts, logs, ips, withBenign])

  const segment = SEGMENTS.find((item) => item.id === device.segment)

  return (
    <div className="page">
      <div className="page-head">
        <div className="device-head">
          <div className="device-icon"><Icon name={ICON[device.type] ?? 'unknown'} className="nav-icon" /></div>
          <div>
            <h1>{device.name}</h1>
            <p>
              <span className="mono">{[...ips].join(', ')}</span>. {device.typeText} in {segmentName(device.segment)}{segment ? ` (${segment.subnet})` : ''}.
              {device.note && ` ${device.note}.`}
            </p>
          </div>
        </div>
        <div className="page-head-actions">
          <Link className="btn" to="/devices">All devices</Link>
          <Link className="btn" to={`/hunt?ip=${device.ip}`}>Hunt this device</Link>
        </div>
      </div>

      {!device.known && <div className="note warn">This address is not in the lab topology file.</div>}
      {device.known && device.segment !== CAPTURE.segment && device.type !== 'router' && (
        <div className="note info">The lab captures on the server-farm network, so only this device&apos;s traffic to and from the server farm ({CAPTURE.subnet}) appears here.</div>
      )}

      <div className="kpis">
        <KpiCard label="Total flows" value={view.mine.length} sub={view.lastSeenMs ? `last ${formatAgo(view.lastSeenMs, newestMs)}` : 'no traffic in the filters'} color="#4db8f5" />
        <KpiCard label="Total packets" value={view.packets} sub={view.bytes != null ? formatBytes(view.bytes) : undefined} color="#4db8f5" />
        <KpiCard label="Benign flows" value={view.benign} color="#8d9aa8" />
        <KpiCard label="Malicious flows" value={view.malicious.length} color="#ff3b3b" danger={view.malicious.length > 0} />
        <KpiCard label="Alerts" value={view.myAlerts.length} color="#f69c51" />
      </div>

      {!loadedOnce ? <Panel><EmptyState title="No flows loaded" /></Panel> : (
        <>
          <Panel title="Activity" note="Flows involving this device, by label" actions={<Legend items={view.series.map((item) => ({ key: item.key, color: item.color, text: item.name }))} />}>
            {view.mine.length ? <FlowsByLabelChart rows={view.buckets} series={view.series} height={190} /> : <p className="muted">No flows in the current filters.</p>}
          </Panel>

          <div className="device-detail">
            <Panel title={`Alerts (${view.myAlerts.length})`}>
              <DataTable
                columns={[
                  { key: 'id', header: 'Alert', render: (a) => <span className="mono">{a.id}</span> },
                  { key: 'severity', header: 'Severity', render: (a) => <SeverityBadge severity={a.severity} /> },
                  { key: 'label', header: 'Label', render: (a) => <LabelBadge label={a.label} /> },
                  { key: 'role', header: 'Role', sortValue: (a) => (ips.has(a.srcIp) ? 0 : 1), render: (a) => (ips.has(a.srcIp) ? 'Source' : 'Target') },
                  { key: 'peer', header: 'Other side', sortable: false, render: (a) => { const peer = ips.has(a.srcIp) ? a.dstIp : a.srcIp; return <span>{deviceName(peer)} <span className="mono muted">{peer}</span></span> } },
                  { key: 'flows', header: 'Flows', align: 'right', sortValue: (a) => a.flows.length, render: (a) => a.flows.length },
                  { key: 'lastSeenMs', header: 'Last seen', render: (a) => <span className="mono">{formatTime(a.lastSeenMs)}</span> },
                ]}
                rows={view.myAlerts}
                rowKey={(a) => a.id}
                onRowClick={(a) => navigate(`/alerts?alert=${a.id}`)}
                emptyTitle="No alerts involve this device"
                pageSize={10}
              />
            </Panel>
            <Panel title="Communication partners">
              <DataTable
                columns={[
                  { key: 'ip', header: 'Device', render: (p) => <Link to={`/devices/${p.ip}`}>{deviceName(p.ip)} <span className="mono muted">{p.ip}</span></Link> },
                  { key: 'out', header: 'Out', align: 'right' },
                  { key: 'in', header: 'In', align: 'right' },
                  { key: 'malicious', header: 'Malicious', align: 'right', render: (p) => <span style={p.malicious ? { color: 'var(--high)' } : undefined}>{p.malicious}</span> },
                  { key: 'topPorts', header: 'Main ports', sortable: false, render: (p) => <span className="mono muted">{p.topPorts || '–'}</span> },
                ]}
                rows={view.partners}
                rowKey={(p) => p.ip}
                initialSort={{ key: 'out', dir: 'desc' }}
                emptyTitle="No communication in the current filters"
                pageSize={10}
              />
            </Panel>
          </div>

          <div className="device-detail">
            <Panel title="Recent activity" note="Network flows and device logs on one timeline, newest first"
              actions={<label className="field" style={{ flexDirection: 'row', alignItems: 'center', gap: 6 }}><input type="checkbox" checked={withBenign} onChange={(e) => setWithBenign(e.target.checked)} style={{ accentColor: 'var(--accent)' }} /> Include benign flows</label>}>
              {view.timeline.length === 0 ? <p className="muted">Nothing to show. {withBenign ? '' : 'Benign flows are hidden.'}</p> : (
                <div className="timeline" style={{ maxHeight: 520, overflowY: 'auto', paddingRight: 6 }}>
                  {view.timeline.map((item) => item.kind === 'flow' ? (
                    <div key={`f-${item.flow.id}`} className="timeline-item" style={{ cursor: 'pointer' }} onClick={() => navigate(`/hunt?flow=${encodeURIComponent(item.flow.id)}`)}>
                      <span className="timeline-time">{formatTime(item.tsMs)}</span>
                      <span className="timeline-dot" style={{ background: labelColor(item.flow.label) }} />
                      <span>
                        <span className="muted" style={{ fontSize: 11 }}>FLOW </span><LabelBadge label={item.flow.label} />{' '}
                        <span className="mono muted">{item.flow.srcIp} → {item.flow.dstIp}:{item.flow.dstPort}</span>
                      </span>
                    </div>
                  ) : (
                    <div key={`l-${item.log.id}`} className="timeline-item">
                      <span className="timeline-time">{formatTime(item.tsMs)}</span>
                      <span className="timeline-dot" style={{ background: LOG_COLOR[item.log.severity] ?? '#8d9aa8', borderRadius: 2 }} />
                      <span>
                        <span className="muted" style={{ fontSize: 11 }}>LOG </span><SeverityBadge severity={item.log.severity} />{' '}
                        {item.log.message}
                      </span>
                    </div>
                  ))}
                </div>
              )}
            </Panel>
            <Panel title={`Device logs (${view.myLogs.length})`} note="Syslog records normalized by the backend">
              {view.myLogs.length === 0 ? (
                <EmptyState title="No logs from this device">The backend stores syslog sent to its UDP listener (Linux, Cisco and Windows formats). This device has not sent any in the current filters.</EmptyState>
              ) : (
                <DataTable
                  columns={[
                    { key: 'tsMs', header: 'Time', render: (l) => <span className="mono">{formatDateTime(l.tsMs)}</span> },
                    { key: 'severity', header: 'Severity', render: (l) => <SeverityBadge severity={l.severity} /> },
                    { key: 'os', header: 'Source', render: (l) => <span className="mono muted">{l.parser ?? l.os ?? '–'}</span> },
                    { key: 'message', header: 'Message', sortable: false, render: (l) => <span title={l.message} style={{ display: 'inline-block', maxWidth: 260, overflow: 'hidden', textOverflow: 'ellipsis', verticalAlign: 'bottom' }}>{l.message}</span> },
                  ]}
                  rows={view.myLogs}
                  rowKey={(l) => l.id}
                  initialSort={{ key: 'tsMs', dir: 'desc' }}
                  pageSize={15}
                />
              )}
            </Panel>
          </div>
        </>
      )}
      <p className="faint" style={{ fontSize: 11 }}><LabelDot label="BENIGN" /> Timeline and tables follow the global filters in the top bar.</p>
    </div>
  )
}
