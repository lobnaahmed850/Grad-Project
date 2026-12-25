// Column sets for flow tables (Hunt, alert investigation, device page).
import { LabelBadge, StatusText } from './Badges'
import IpCell from './IpCell'
import { formatBytes, formatDateTime, formatDuration, formatTime } from '../utils/format'

export function flowIdText(flow) {
  if (flow.seq != null) return `#${flow.seq}`
  if (flow.origin === 'csv') return `row ${flow.row}`
  return flow.id.slice(0, 8)
}

export function flowColumns({ compact = false, withBytes = false } = {}) {
  const columns = [
    { key: 'tsMs', header: 'Time', render: (f) => <span className="mono">{compact ? formatTime(f.tsMs) : formatDateTime(f.tsMs)}</span> },
    { key: 'srcIp', header: 'Source', render: (f) => <IpCell ip={f.srcIp} port={f.srcPort} /> },
    { key: 'dstIp', header: 'Destination', render: (f) => <IpCell ip={f.dstIp} port={f.dstPort} /> },
    { key: 'proto', header: 'Proto', render: (f) => <span className="mono">{f.proto ?? '–'}</span> },
    { key: 'durationMs', header: 'Duration', align: 'right', render: (f) => <span className="num">{formatDuration(f.durationMs)}</span> },
    { key: 'packets', header: 'Pkts fwd / bwd', align: 'right', sortValue: (f) => f.packets, render: (f) => <span className="num">{f.fwdPackets ?? '–'} / {f.bwdPackets ?? '–'}</span> },
  ]
  if (withBytes) {
    columns.push(
      { key: 'fwdBytes', header: <span title="Bytes from the source to the destination">Sent</span>, align: 'right', render: (f) => <span className="num">{formatBytes(f.fwdBytes)}</span> },
      { key: 'bwdBytes', header: <span title="Bytes from the destination back to the source">Received</span>, align: 'right', render: (f) => <span className="num">{formatBytes(f.bwdBytes)}</span> },
    )
  }
  columns.push(
    { key: 'label', header: 'Label', sortValue: (f) => f.label ?? '', render: (f) => <LabelBadge label={f.label} /> },
    { key: 'status', header: 'Status', render: (f) => <StatusText status={f.status} /> },
  )
  if (!compact) {
    columns.unshift({ key: 'seq', header: 'Flow', render: (f) => <span className="mono muted" title={f.id}>{flowIdText(f)}</span>, sortValue: (f) => f.seq ?? f.tsMs })
    columns.push({ key: 'session', header: 'Session / file', render: (f) => <span className="mono muted" style={{ fontSize: 11.5 }}>{f.session}</span> })
  }
  return columns
}
