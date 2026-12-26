// Hunt: every flow, benign included, with filters and a detail panel.
import { useMemo, useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { AnimatePresence } from 'framer-motion'
import Panel from '../components/Panel'
import DataTable from '../components/DataTable'
import Drawer from '../components/Drawer'
import FlowDetails from '../components/FlowDetails'
import { LabelBadge } from '../components/Badges'
import { EmptyState, SkeletonBlock } from '../components/States'
import { flowColumns, flowIdText } from '../components/flowColumns'
import { useFilteredData } from '../hooks/useFilters'
import IpCell from '../components/IpCell'
import { labelText } from '../utils/labels'
import { labelsIn } from '../utils/stats'
import { deviceName } from '../utils/devices'
import { portLabel } from '../utils/network'
import { formatBytes, formatDateTime } from '../utils/format'
import { downloadCsv, FLOW_CSV_COLUMNS } from '../utils/csv'

// Group by, as in Security Onion's Hunt: one row per conversation, destination or service.
const GROUPINGS = [
  { key: 'none', text: 'None' },
  { key: 'conversation', text: 'Conversation', keyOf: (f) => `${f.srcIp}|${f.dstIp}` },
  { key: 'destination', text: 'Destination', keyOf: (f) => f.dstIp ?? '' },
  { key: 'service', text: 'Service', keyOf: (f) => `${f.proto ?? ''}|${f.dstPort ?? ''}` },
]

function groupFlows(flows, keyOf) {
  const groups = new Map()
  for (const flow of flows) {
    const key = keyOf(flow)
    let group = groups.get(key)
    if (!group) {
      group = { key, sample: flow, flows: 0, malicious: 0, packets: 0, sent: null, received: null, first: null, last: null }
      groups.set(key, group)
    }
    group.flows += 1
    if (flow.status === 'malicious') group.malicious += 1
    group.packets += flow.packets ?? 0
    if (flow.fwdBytes != null) group.sent = (group.sent ?? 0) + flow.fwdBytes
    if (flow.bwdBytes != null) group.received = (group.received ?? 0) + flow.bwdBytes
    if (flow.tsMs != null) {
      group.first = group.first == null ? flow.tsMs : Math.min(group.first, flow.tsMs)
      group.last = group.last == null ? flow.tsMs : Math.max(group.last, flow.tsMs)
    }
  }
  return [...groups.values()]
}

export default function TrafficPage() {
  const { flows, alerts, loadedOnce, status } = useFilteredData()
  const [params, setParams] = useSearchParams()
  const [ip, setIp] = useState(() => params.get('ip') ?? '')
  const [src, setSrc] = useState(() => params.get('src') ?? '')
  const [dst, setDst] = useState(() => params.get('dst') ?? '')
  const [port, setPort] = useState('')
  const [proto, setProto] = useState('all')
  const [label, setLabel] = useState(() => params.get('label') ?? 'all')
  const [flowStatus, setFlowStatus] = useState('all')
  const [grouping, setGrouping] = useState('none')
  const labels = useMemo(() => labelsIn(flows), [flows])
  const protocols = useMemo(() => [...new Set(flows.map((flow) => flow.proto).filter(Boolean))].sort(), [flows])
  const withBytes = useMemo(() => flows.some((flow) => flow.bytes != null), [flows])

  const flowId = params.get('flow')
  const selected = flowId ? flows.find((flow) => flow.id === flowId) ?? null : null

  const visible = useMemo(() => flows.filter((flow) =>
    (!ip || flow.srcIp?.includes(ip.trim()) || flow.dstIp?.includes(ip.trim()))
    && (!src || flow.srcIp?.includes(src.trim()))
    && (!dst || flow.dstIp?.includes(dst.trim()))
    && (!port || String(flow.dstPort) === port.trim() || String(flow.srcPort) === port.trim())
    && (proto === 'all' || flow.proto === proto)
    && (label === 'all' || labelText(flow.label) === label)
    && (flowStatus === 'all' || flow.status === flowStatus)), [flows, ip, src, dst, port, proto, label, flowStatus])

  const groupBy = GROUPINGS.find((item) => item.key === grouping)
  const groups = useMemo(() => (groupBy.keyOf ? groupFlows(visible, groupBy.keyOf) : []), [visible, groupBy])

  // Clicking a group narrows the flow list to it.
  function openGroup(group) {
    const f = group.sample
    if (grouping === 'conversation') { setSrc(f.srcIp ?? ''); setDst(f.dstIp ?? '') }
    if (grouping === 'destination') setDst(f.dstIp ?? '')
    if (grouping === 'service') { setPort(f.dstPort != null ? String(f.dstPort) : ''); setProto(f.proto ?? 'all') }
    setGrouping('none')
  }

  const groupColumns = [
    ...(grouping === 'conversation' ? [
      { key: 'src', header: 'Source', sortValue: (g) => g.sample.srcIp, render: (g) => <IpCell ip={g.sample.srcIp} /> },
      { key: 'dst', header: 'Destination', sortValue: (g) => g.sample.dstIp, render: (g) => <IpCell ip={g.sample.dstIp} /> },
    ] : []),
    ...(grouping === 'destination' ? [{ key: 'dst', header: 'Destination', sortValue: (g) => g.sample.dstIp, render: (g) => <IpCell ip={g.sample.dstIp} /> }] : []),
    ...(grouping === 'service' ? [
      { key: 'service', header: 'Service', sortValue: (g) => g.sample.dstPort ?? -1, render: (g) => <span className="mono">{g.sample.dstPort != null ? portLabel(g.sample.dstPort) : '–'}</span> },
      { key: 'proto', header: 'Proto', sortValue: (g) => g.sample.proto ?? '', render: (g) => <span className="mono">{g.sample.proto ?? '–'}</span> },
    ] : []),
    { key: 'flows', header: 'Flows', align: 'right', render: (g) => <span className="num">{g.flows.toLocaleString()}</span> },
    { key: 'malicious', header: 'Malicious', align: 'right', render: (g) => <span className="num" style={{ color: g.malicious ? 'var(--high)' : undefined }}>{g.malicious.toLocaleString()}</span> },
    { key: 'packets', header: 'Packets', align: 'right', render: (g) => <span className="num">{g.packets.toLocaleString()}</span> },
    ...(withBytes ? [
      { key: 'sent', header: 'Sent', align: 'right', render: (g) => <span className="num">{formatBytes(g.sent)}</span> },
      { key: 'received', header: 'Received', align: 'right', render: (g) => <span className="num">{formatBytes(g.received)}</span> },
    ] : []),
    { key: 'first', header: 'First seen', render: (g) => <span className="mono">{formatDateTime(g.first)}</span> },
    { key: 'last', header: 'Last seen', render: (g) => <span className="mono">{formatDateTime(g.last)}</span> },
  ]

  function exportCsv() {
    const stamp = new Date().toISOString().slice(0, 19).replace(/[:T]/g, '-')
    downloadCsv(`netguard-flows-${stamp}.csv`, FLOW_CSV_COLUMNS, visible)
  }

  function openFlow(flow) {
    const next = new URLSearchParams(params)
    if (flow) next.set('flow', flow.id)
    else next.delete('flow')
    setParams(next)
  }

  function clear() {
    setIp(''); setSrc(''); setDst(''); setPort(''); setProto('all'); setLabel('all'); setFlowStatus('all'); setGrouping('none')
    setParams({})
  }

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <h1>Hunt</h1>
          <p>Every extracted flow, benign included, with the label the pipeline gave it. Click a flow for its details and packets.</p>
        </div>
        <div className="page-head-actions">
          <button className="btn" onClick={exportCsv} disabled={!visible.length} title="Save the flows that match the filters as a CSV file">
            Export CSV
          </button>
        </div>
      </div>

      <Panel>
        <div className="filters">
          <label className="field">IP (either side)<input className="input" value={ip} onChange={(e) => setIp(e.target.value)} placeholder="10.10.10.11" style={{ width: 130 }} /></label>
          <label className="field">Source IP<input className="input" value={src} onChange={(e) => setSrc(e.target.value)} style={{ width: 120 }} /></label>
          <label className="field">Destination IP<input className="input" value={dst} onChange={(e) => setDst(e.target.value)} style={{ width: 120 }} /></label>
          <label className="field">Port<input className="input" value={port} onChange={(e) => setPort(e.target.value)} placeholder="443" style={{ width: 80 }} /></label>
          <label className="field">Protocol
            <select className="select" value={proto} onChange={(e) => setProto(e.target.value)}>
              <option value="all">All</option>
              {protocols.map((item) => <option key={item}>{item}</option>)}
            </select>
          </label>
          <label className="field">Label
            <select className="select" value={label} onChange={(e) => setLabel(e.target.value)} style={{ maxWidth: 180 }}>
              <option value="all">All labels</option>
              {labels.map((item) => <option key={labelText(item)} value={labelText(item)}>{labelText(item)}</option>)}
            </select>
          </label>
          <label className="field">Status
            <select className="select" value={flowStatus} onChange={(e) => setFlowStatus(e.target.value)}>
              <option value="all">All</option><option value="malicious">Malicious</option><option value="benign">Benign</option><option value="unclassified">Unclassified</option>
            </select>
          </label>
          <div className="field">Group by
            <div className="segmented" role="group" aria-label="Group by">
              {GROUPINGS.map((item) => <button key={item.key} type="button" aria-pressed={grouping === item.key} onClick={() => setGrouping(item.key)}>{item.text}</button>)}
            </div>
          </div>
          <button className="btn small" onClick={clear} style={{ marginBottom: 2 }}>Clear</button>
          <span className="result-count">{visible.length.toLocaleString()} of {flows.length.toLocaleString()} flows{groupBy.keyOf ? `, ${groups.length.toLocaleString()} groups` : ''}</span>
        </div>
      </Panel>

      <Panel flush>
        <div style={{ padding: '4px 6px 10px' }}>
          {!loadedOnce ? (status === 'loading' ? <SkeletonBlock height={420} /> : <EmptyState title="No flows loaded" />) : groupBy.keyOf ? (
            <DataTable
              key={grouping}
              columns={groupColumns}
              rows={groups}
              rowKey={(g) => g.key}
              onRowClick={openGroup}
              initialSort={{ key: 'flows', dir: 'desc' }}
              pageSize={50}
              emptyTitle="No flows match"
              emptyText="Clear a filter or widen the time range in the top bar."
            />
          ) : (
            <DataTable
              columns={flowColumns({ withBytes })}
              rows={visible}
              rowKey={(flow) => flow.id}
              selectedKey={selected?.id}
              onRowClick={openFlow}
              initialSort={{ key: 'tsMs', dir: 'desc' }}
              pageSize={50}
              emptyTitle="No flows match"
              emptyText="Clear a filter or widen the time range in the top bar."
            />
          )}
        </div>
      </Panel>

      <AnimatePresence>
        {selected && (
          <Drawer key={selected.id} title={<>Flow <span className="mono">{flowIdText(selected)}</span> <LabelBadge label={selected.label} /></>}
            subtitle={`${deviceName(selected.srcIp)} → ${deviceName(selected.dstIp)}`} onClose={() => openFlow(null)}>
            <FlowDetails flow={selected} allFlows={flows} alerts={alerts} onSelectFlow={openFlow} />
          </Drawer>
        )}
      </AnimatePresence>
    </div>
  )
}
