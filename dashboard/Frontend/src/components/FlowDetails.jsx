// Everything the source says about one flow. Fields the source does not have are shown as
// missing, never filled in. Label, decision and severity are the pipeline's, as written.
import { Link } from 'react-router-dom'
import { LabelBadge, SeverityBadge, StatusText } from './Badges'
import { deviceInfo, segmentName } from '../utils/devices'
import { formatBytes, formatDateTime, formatDuration, formatTime, orDash } from '../utils/format'
import { portLabel } from '../utils/network'
import { alertKey } from '../utils/alerts'
import { labelColor } from '../utils/labels'
import { splitLine } from '../importers/flowCsv'
import { packetsOfFlow, useImports } from '../hooks/useImports'

function Row({ k, v, missing }) {
  return (
    <>
      <div className="k">{k}</div>
      <div className={`v ${missing ? 'missing' : ''}`}>{missing ? 'Not in this source' : v}</div>
    </>
  )
}

function Endpoint({ ip, port, title }) {
  const device = deviceInfo(ip)
  return (
    <div className="panel" style={{ padding: 12, background: 'var(--bg-deep)' }}>
      <div className="muted" style={{ fontSize: 11 }}>{title}</div>
      <div style={{ fontWeight: 600, marginTop: 2 }}><Link to={`/devices/${ip}`}>{device.name}</Link></div>
      <div className="mono muted">{ip}{port != null ? `:${port}` : ''}</div>
      <div className="muted" style={{ fontSize: 11.5, marginTop: 4 }}>{device.typeText} in {segmentName(device.segment)}{port != null && `, port ${portLabel(port)}`}</div>
    </div>
  )
}

function sourceText(flow) {
  if (flow.origin === 'csv') return `${flow.fileName}, row ${flow.row}`
  const kind = flow.raw?.event_source === 'flow' ? `unclassified flow${flow.captureFile ? ` from ${flow.captureFile}` : ''}` : 'record from the sensor'
  return flow.origin === 'records-file' ? `NetGuard ${kind} (saved file)` : `NetGuard service, ${kind}`
}

export default function FlowDetails({ flow, allFlows, alerts, onSelectFlow }) {
  const { packetIndex, captures } = useImports()
  const related = allFlows
    .filter((item) => item.id !== flow.id && ((item.srcIp === flow.srcIp && item.dstIp === flow.dstIp) || (item.srcIp === flow.dstIp && item.dstIp === flow.srcIp)))
    .slice(-8)
    .reverse()
  const alert = flow.malicious ? alerts.find((item) => item.key === alertKey(flow)) : null
  const packets = packetsOfFlow(packetIndex, flow)
  const csvCells = flow.origin === 'csv' ? splitLine(flow.line) : null

  return (
    <>
      <div className="drawer-section">
        <div className="chip-row" style={{ alignItems: 'center' }}>
          <LabelBadge label={flow.label} />
          <StatusText status={flow.status} />
          {flow.severity && <SeverityBadge severity={flow.severity} />}
        </div>
        <p className="muted" style={{ marginTop: 8 }}>
          {flow.status === 'unclassified'
            ? 'No label: this flow was extracted from a capture and has not been classified. The dashboard does not classify traffic.'
            : `Label${flow.decision ? ', decision' : ''}${flow.severity ? ' and severity' : ''} as produced by the NetGuard pipeline. The dashboard does not classify traffic.`}
        </p>
      </div>

      <div className="grid grid-2">
        <Endpoint ip={flow.srcIp} port={flow.srcPort} title="Source" />
        <Endpoint ip={flow.dstIp} port={flow.dstPort} title="Destination" />
      </div>

      <div className="drawer-section">
        <h3>Classification from the pipeline</h3>
        <div className="kv">
          <Row k="Label" v={<span className="mono">{flow.label}</span>} missing={flow.label == null} />
          <Row k="Decision" v={flow.decision} missing={!flow.decision} />
          <Row k="Severity" v={<SeverityBadge severity={flow.severity} />} missing={!flow.severity} />
          <Row k="Pipeline note" v={flow.note} missing={!flow.note} />
          <Row k="Source" v={sourceText(flow)} />
        </div>
      </div>

      <div className="drawer-section">
        <h3>Flow</h3>
        <div className="kv">
          <Row k="Protocol" v={flow.proto} missing={!flow.proto} />
          <Row k={flow.origin === 'csv' ? 'Timestamp' : 'Flow end'} v={formatDateTime(flow.tsMs)} missing={flow.tsMs == null} />
          {flow.origin !== 'csv' && <Row k="Flow start" v={formatDateTime(flow.startMs)} missing={flow.startMs == null} />}
          <Row k="Duration" v={formatDuration(flow.durationMs)} missing={flow.durationMs == null} />
          <Row k="Forward / backward packets" v={`${flow.fwdPackets ?? '–'} / ${flow.bwdPackets ?? '–'}`} missing={flow.fwdPackets == null && flow.bwdPackets == null} />
          <Row k="Forward / backward bytes" v={`${formatBytes(flow.fwdBytes)} / ${formatBytes(flow.bwdBytes)}`} missing={flow.fwdBytes == null && flow.bwdBytes == null} />
          <Row k="Close reason" v={flow.closeReason} missing={!flow.closeReason} />
          <Row k="Session / file" v={<span className="mono">{flow.session}</span>} />
          {flow.flowId && <Row k="Flow ID" v={<span className="mono">{flow.flowId}</span>} />}
        </div>
      </div>

      <div className="drawer-section">
        <h3>Associated alert</h3>
        {alert ? (
          <div className="chip-row" style={{ alignItems: 'center' }}>
            <Link to={`/alerts?alert=${alert.id}`} className="mono">{alert.id}</Link>
            <span className="muted">{alert.flows.length} flows from {formatTime(alert.firstSeenMs)} to {formatTime(alert.lastSeenMs)}</span>
          </div>
        ) : <p className="muted">{flow.malicious ? 'Not in the current filters.' : 'None: the pipeline did not mark this flow as malicious.'}</p>}
      </div>

      <div className="drawer-section">
        <h3>Packets</h3>
        {captures.length === 0 ? (
          <p className="muted">No PCAP is open. Open the capture this flow came from in <Link to="/pcap">PCAP</Link> to see its packets.</p>
        ) : (
          <div className="chip-row" style={{ alignItems: 'center' }}>
            <span className="muted">{packets.length.toLocaleString()} packet{packets.length === 1 ? '' : 's'} with this address and port pair in the open captures.</span>
            {packets.length > 0 && <Link className="btn small" to={`/pcap?flow=${encodeURIComponent(flow.id)}`}>Show packets</Link>}
          </div>
        )}
      </div>

      <div className="drawer-section">
        <h3>Related flows (same pair of devices)</h3>
        {related.length ? (
          <div className="timeline">
            {related.map((item) => (
              <div key={item.id} className="timeline-item" style={{ cursor: 'pointer' }} onClick={() => onSelectFlow?.(item)}>
                <span className="timeline-time">{formatTime(item.tsMs)}</span>
                <span className="timeline-dot" style={{ background: labelColor(item.label) }} />
                <span>
                  <LabelBadge label={item.label} />{' '}
                  <span className="mono muted">{item.srcIp}:{orDash(item.srcPort)} → {item.dstIp}:{orDash(item.dstPort)}</span>
                </span>
              </div>
            ))}
          </div>
        ) : <p className="muted">No other flows between these two devices.</p>}
      </div>

      {csvCells ? (
        <details>
          <summary className="muted" style={{ cursor: 'pointer' }}>All {flow.columns.length} columns of this row</summary>
          <div className="kv" style={{ marginTop: 8 }}>
            {flow.columns.map((name, i) => (
              <Row key={`${name}-${i}`} k={name} v={<span className="mono">{orDash(csvCells[i])}</span>} />
            ))}
          </div>
        </details>
      ) : (
        <details>
          <summary className="muted" style={{ cursor: 'pointer' }}>Raw netguard-alert-v1 record</summary>
          <pre className="mono" style={{ whiteSpace: 'pre-wrap', overflowWrap: 'anywhere', background: 'var(--bg-deep)', padding: 10, borderRadius: 6, marginTop: 8 }}>
            {JSON.stringify(flow.raw, null, 2)}
          </pre>
        </details>
      )}
    </>
  )
}
