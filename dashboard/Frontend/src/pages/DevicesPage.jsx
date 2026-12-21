// Devices: every lab device plus any IP seen in the records that is not in the lab file.
import { useMemo, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import Panel from '../components/Panel'
import DataTable from '../components/DataTable'
import Icon from '../components/Icon'
import { SeverityBadge } from '../components/Badges'
import { useFilteredData } from '../hooks/useFilters'
import { CAPTURE, DEVICES } from '../config/labTopology'
import { segmentName } from '../utils/devices'
import { deviceRows } from '../utils/deviceStats'
import { SEVERITY_RANK } from '../utils/labels'
import { formatAgo, formatBytes } from '../utils/format'

const ICON = { router: 'router', server: 'server', dns: 'dns', client: 'client', windows: 'windows', attacker: 'attacker', unknown: 'unknown' }

// Tabs by device type, from the lab file. Addresses not in the lab file are "Outside the lab".
const KINDS = [
  { key: 'all', text: 'All', test: () => true },
  { key: 'servers', text: 'Servers', test: (d) => d.type === 'server' || d.type === 'dns' },
  { key: 'clients', text: 'Clients', test: (d) => d.type === 'client' || d.type === 'windows' },
  { key: 'attackers', text: 'Attackers', test: (d) => d.type === 'attacker' },
  { key: 'routers', text: 'Routers', test: (d) => d.type === 'router' },
  { key: 'outside', text: 'Outside the lab', test: (d) => d.type === 'unknown' },
]

export default function DevicesPage() {
  const { flows, alerts, logs, newestMs } = useFilteredData()
  const navigate = useNavigate()
  const rows = useMemo(() => deviceRows(flows, alerts, logs), [flows, alerts, logs])
  const [kind, setKind] = useState('all')
  const shown = useMemo(() => rows.filter(KINDS.find((item) => item.key === kind).test), [rows, kind])

  const columns = [
    { key: 'name', header: 'Device', render: (d) => (
      <span style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}>
        <span className="device-icon" style={{ width: 24, height: 24 }}><Icon name={ICON[d.type] ?? 'unknown'} className="nav-icon" /></span>
        <strong style={{ fontWeight: 600 }}>{d.name}</strong>
      </span>
    ) },
    { key: 'ip', header: 'IP address', render: (d) => <span className="mono">{d.type === 'router' ? [...d.ips].join(', ') : d.ip}</span> },
    { key: 'segment', header: 'Segment', sortValue: (d) => segmentName(d.segment), render: (d) => segmentName(d.segment) },
    { key: 'typeText', header: 'Type' },
    { key: 'flows', header: 'Flows', align: 'right', render: (d) => <span className="num">{d.flows.toLocaleString()}</span> },
    { key: 'malicious', header: 'Malicious', align: 'right', render: (d) => <span className="num" style={d.malicious ? { color: 'var(--high)' } : undefined}>{d.malicious.toLocaleString()}</span> },
    { key: 'alerts', header: 'Alerts', align: 'right', render: (d) => <span className="num">{d.alerts}</span> },
    { key: 'worst', header: 'Worst severity', sortValue: (d) => SEVERITY_RANK[d.worst] ?? -1, render: (d) => (d.worst ? <SeverityBadge severity={d.worst} /> : <span className="faint">–</span>) },
    { key: 'bytes', header: 'Bytes', align: 'right', render: (d) => <span className="num">{d.bytes != null ? formatBytes(d.bytes) : '–'}</span> },
    { key: 'logs', header: 'Logs', align: 'right', render: (d) => <span className="num">{d.logs}</span> },
    { key: 'lastSeenMs', header: 'Last seen', render: (d) => <span className="muted">{d.lastSeenMs ? formatAgo(d.lastSeenMs, newestMs) : 'not in the data'}</span> },
  ]

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <h1>Devices</h1>
          <p>
            {DEVICES.length} devices from the lab file{rows.length > DEVICES.length ? ` and ${rows.length - DEVICES.length} other addresses seen in the records` : ''}.
            Captures only hold traffic to or from the server farm ({CAPTURE.subnet}), so a client shows traffic only when it talks to a server.
          </p>
        </div>
      </div>
      <div className="tabs" role="tablist" aria-label="Device type">
        {KINDS.map((item) => {
          const count = rows.filter(item.test).length
          if (item.key === 'outside' && !count) return null
          return (
            <button key={item.key} type="button" role="tab" className="tab" aria-selected={kind === item.key} onClick={() => setKind(item.key)}>
              {item.text}<span className="count">{count}</span>
            </button>
          )
        })}
      </div>
      <Panel flush>
        <div style={{ padding: '4px 6px 10px' }}>
          <DataTable key={kind} columns={columns} rows={shown} rowKey={(d) => d.id} onRowClick={(d) => navigate(`/devices/${d.ip}`)} initialSort={{ key: 'flows', dir: 'desc' }} pageSize={100} />
        </div>
      </Panel>
    </div>
  )
}
