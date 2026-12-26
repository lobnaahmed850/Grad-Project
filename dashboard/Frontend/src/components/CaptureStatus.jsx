// Capture and sensor status, from what the service reports (/health, /api/summary, /api/captures)
// or, in file mode, from the files that are open. Nothing here is estimated.
import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import Panel from './Panel'
import { useNetGuardData } from '../hooks/useNetGuardData'
import { useImports } from '../hooks/useImports'
import { formatAgo, formatBytes, formatDuration } from '../utils/format'

const SOURCE_TEXT = { ml: 'classified by the sensor', flow: 'unclassified flows', syslog: 'syslog events' }

function useServerCaptures() {
  const { source, mode, status } = useNetGuardData()
  const [state, setState] = useState({ state: 'idle' })
  useEffect(() => {
    if (mode === 'files' || status !== 'connected' || !source.captures) return undefined
    let cancelled = false
    source.captures()
      .then((result) => { if (!cancelled) setState({ state: 'done', ...result }) })
      .catch((error) => { if (!cancelled) setState({ state: 'error', reason: error.message }) })
    return () => { cancelled = true }
  }, [source, mode, status])
  return state
}

function Row({ k, children }) {
  return (
    <>
      <div className="k">{k}</div>
      <div className="v">{children}</div>
    </>
  )
}

export default function CaptureStatus() {
  const data = useNetGuardData()
  const imports = useImports()
  const captures = useServerCaptures()
  // Ages are measured against the moment the summary was fetched.
  const now = data.lastUpdated

  if (data.mode === 'files') {
    return (
      <Panel title="Capture status" note="From the files open in this browser">
        <div className="kv">
          <Row k="Flow files">{imports.flowSets.length ? imports.flowSets.map((set) => <div key={set.name} className="file-name-line" title={set.name}>{set.name}</div>) : <span className="muted">None open</span>}</Row>
          <Row k="Captures">{imports.captures.length ? `${imports.captures.length} open, ${imports.captures.reduce((n, c) => n + c.packets.length, 0).toLocaleString()} packets` : <span className="muted">None open</span>}</Row>
          <Row k="Sensor">The live sensor reports only to the service. Switch to the service in <Link to="/sources">Data sources</Link> to see it.</Row>
        </div>
      </Panel>
    )
  }

  if (data.mode === 'offline') {
    const stored = data.summary?.offline
    return (
      <Panel title="Capture status" note="As reported by the offline-analysis backend">
        <div className="kv">
          <Row k="Backend">
            {data.health ? <span style={{ color: data.health.ok ? 'var(--ok)' : 'var(--warn)' }}>{data.health.status}</span> : <span className="muted">Not reached</span>}
          </Row>
          <Row k="Classified flows">{stored ? `${stored.flows.toLocaleString()} in ${stored.runs} run${stored.runs === 1 ? '' : 's'}` : '–'}</Row>
          <Row k="Uploaded captures">
            {captures.state === 'done' && (captures.captures.length
              ? <>{captures.captures.length} files, newest <span className="mono">{captures.captures[0].name}</span> ({formatBytes(captures.captures[0].size)}). <Link to="/sources">Uploads and jobs</Link></>
              : <span className="muted">None yet. <Link to="/sources">Upload a capture</Link></span>)}
            {captures.state === 'error' && <span className="muted">{captures.reason}</span>}
            {captures.state === 'idle' && <span className="muted">–</span>}
          </Row>
        </div>
      </Panel>
    )
  }

  const counts = data.summary?.counts ?? []
  const stored = counts.reduce((n, row) => n + row.count, 0)
  const bySource = new Map()
  for (const row of counts) bySource.set(row.source, (bySource.get(row.source) ?? 0) + row.count)
  const sensors = Object.entries(data.summary?.sensors ?? {})

  return (
    <Panel title="Capture and sensor status" note="As reported by the NetGuard service">
      <div className="kv">
        <Row k="Service">
          {data.health ? <span style={{ color: data.health.ok ? 'var(--ok)' : 'var(--warn)' }}>{data.health.status}{data.health.reason ? `: ${data.health.reason}` : ''}</span> : <span className="muted">Not reached</span>}
        </Row>
        <Row k="Records stored">
          {data.summary ? (
            <>
              {stored.toLocaleString()}
              {[...bySource.entries()].map(([source, count]) => <div key={source} className="muted" style={{ fontSize: 11.5 }}>{count.toLocaleString()} {SOURCE_TEXT[source] ?? source}</div>)}
            </>
          ) : '–'}
        </Row>
        <Row k="Sensors">
          {sensors.length === 0 ? <span className="muted">No sensor has reported to this service.</span> : sensors.map(([name, sensor]) => (
            <div key={name} style={{ marginBottom: 4 }}>
              <span className="mono">{name}</span>{' '}
              <span style={{ color: sensor.status === 'capturing' ? 'var(--ok)' : 'var(--warn)' }}>{sensor.status ?? 'unknown'}</span>
              <div className="muted" style={{ fontSize: 11.5 }}>
                Last report {formatAgo(sensor.updated_unix * 1000, now)}
                {sensor.uptime_seconds != null && `, up ${formatDuration(sensor.uptime_seconds * 1000)}`}
                {sensor.verdicts != null && `, ${Number(sensor.verdicts).toLocaleString()} flows processed`}
                {sensor.queue_depth != null && `, queue ${sensor.queue_depth}`}
                {sensor.outbox_depth != null && `, outbox ${sensor.outbox_depth}`}
              </div>
            </div>
          ))}
        </Row>
        <Row k="Server captures">
          {captures.state === 'done' && captures.available && (
            captures.captures.length
              ? <>{captures.captures.length} files, newest <span className="mono">{captures.captures[0].name}</span> ({formatBytes(captures.captures[0].size)}). <Link to="/pcap">Open in PCAP</Link></>
              : <span className="muted">The captures folder is empty.</span>
          )}
          {captures.state === 'done' && !captures.available && <span className="muted">{captures.reason}</span>}
          {captures.state === 'error' && <span className="muted">{captures.reason}</span>}
          {captures.state === 'idle' && <span className="muted">–</span>}
        </Row>
      </div>
    </Panel>
  )
}
