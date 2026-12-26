// Data sources: where the dashboard reads from. Either the NetGuard service (live), or files the
// pipeline already produced: flow CSVs extracted from PCAPs, saved service records, and PCAPs.
import { useRef, useState } from 'react'
import { Link } from 'react-router-dom'
import Panel from '../components/Panel'
import Icon from '../components/Icon'
import { LabelBadge } from '../components/Badges'
import { useSettings } from '../hooks/useSettings'
import { ACCEPT, useImports } from '../hooks/useImports'
import { labelsIn } from '../utils/stats'
import { labelText } from '../utils/labels'
import { formatBytes, formatDateTime } from '../utils/format'
import OfflineUploads from '../components/OfflineUploads'

function DropZone() {
  const { addFiles, busy } = useImports()
  const input = useRef(null)
  const [over, setOver] = useState(false)
  return (
    <div className={`drop-zone ${over ? 'over' : ''}`}
      onDragOver={(e) => { e.preventDefault(); setOver(true) }}
      onDragLeave={() => setOver(false)}
      onDrop={(e) => { e.preventDefault(); setOver(false); addFiles(e.dataTransfer.files) }}>
      <input ref={input} type="file" accept={ACCEPT} multiple hidden onChange={(e) => { addFiles(e.target.files); e.target.value = '' }} />
      <div style={{ fontWeight: 600 }}>Drop files here</div>
      <p className="muted" style={{ margin: '4px 0 12px' }}>Flow CSVs, NetGuard records (.json or .jsonl) and captures (.pcap or .pcapng)</p>
      <button className="btn" onClick={() => input.current?.click()}><Icon name="upload" className="nav-icon" /> Choose files</button>
      {busy.length > 0 && <p className="muted" style={{ marginTop: 10 }}>Reading {busy.join(', ')}…</p>}
      <p className="faint" style={{ marginTop: 10, fontSize: 11.5 }}>Files are read in this browser and nothing is uploaded. They stay here after a reload (up to 300 MB each) until you close them.</p>
    </div>
  )
}

function FlowFile({ set, onRemove }) {
  const labels = labelsIn(set.flows)
  const counts = new Map()
  for (const flow of set.flows) counts.set(labelText(flow.label), (counts.get(labelText(flow.label)) ?? 0) + 1)
  return (
    <div className="file-row">
      <Icon name="file" className="nav-icon" />
      <div style={{ minWidth: 0 }}>
        <div className="mono" style={{ overflowWrap: 'anywhere' }}>{set.name}</div>
        <div className="muted" style={{ fontSize: 11.5 }}>
          {set.kind === 'csv' ? 'Flow CSV' : 'NetGuard records'}, {formatBytes(set.size)}, {set.flows.length.toLocaleString()} flows
          {set.logs?.length ? `, ${set.logs.length.toLocaleString()} syslog events` : ''}
        </div>
        <div className="chip-row" style={{ marginTop: 6 }}>
          {labels.slice(0, 10).map((label) => (
            <span key={labelText(label)} className="chip"><LabelBadge label={label} /> <span className="num muted">{counts.get(labelText(label)).toLocaleString()}</span></span>
          ))}
        </div>
        {set.kind === 'csv' && set.missing.length > 0 && (
          <div className="faint" style={{ fontSize: 11, marginTop: 6 }}>Not in this file: {set.missing.join(', ')}</div>
        )}
        {set.warnings.map((warning) => <div key={warning} style={{ fontSize: 11.5, color: 'var(--warn)', marginTop: 4 }}>{warning}</div>)}
      </div>
      <button className="btn small ghost" onClick={onRemove} title="Close this file"><Icon name="trash" className="nav-icon" /></button>
    </div>
  )
}

export default function DataSourcesPage() {
  const { settings, update } = useSettings()
  const { flowSets, captures, errors, removeFlowSet, removeCapture, dismissError } = useImports()

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <h1>Data sources</h1>
          <p>The dashboard displays what the NetGuard capture pipeline already produced. It does not classify, score or relabel traffic.</p>
        </div>
      </div>

      {settings.mode === 'offline' && (
        <Panel title="Uploads and analysis jobs" note="Offline-analysis backend">
          <OfflineUploads />
        </Panel>
      )}

      <div className="settings-grid">
        <Panel title="Flows and alerts come from">
          <div className="stack">
            <label className={`radio-card ${settings.mode === 'live' ? 'selected' : ''}`}>
              <input type="radio" name="mode" checked={settings.mode === 'live'} onChange={() => update({ mode: 'live' })} />
              <div>
                <strong>NetGuard service (live)</strong>
                <p className="muted">Records stored by <span className="mono">netguard/service.py</span>: flows the sensor classified, unclassified flows sent with <span className="mono">netguard.flow_import</span>, and syslog events. Polled for new ones; token and interval are in <Link to="/settings">Settings</Link>.</p>
              </div>
            </label>
            <label className={`radio-card ${settings.mode === 'offline' ? 'selected' : ''}`}>
              <input type="radio" name="mode" checked={settings.mode === 'offline'} onChange={() => update({ mode: 'offline' })} />
              <div>
                <strong>Offline-analysis backend (uploads)</strong>
                <p className="muted">Upload captures to the backend in <span className="mono">backend/</span> (<span className="mono">python -m app serve</span>, port 8091). It indexes them and stores the classified flows; job progress and new results arrive live. Needs an account on that backend: you’ll be asked to sign in.</p>
              </div>
            </label>
            <label className={`radio-card ${settings.mode === 'files' ? 'selected' : ''}`}>
              <input type="radio" name="mode" checked={settings.mode === 'files'} onChange={() => update({ mode: 'files' })} />
              <div>
                <strong>Opened files</strong>
                <p className="muted">Flow CSVs extracted from the lab PCAPs, and saved NetGuard records. Labels are shown exactly as written in the files.</p>
              </div>
            </label>
            <p className="muted" style={{ fontSize: 11.5 }}>PCAP files work in both modes: they feed the PCAP page and the packet links on flows.</p>
          </div>
        </Panel>

        <Panel title="Open files">
          <DropZone />
          {errors.map((error) => (
            <div key={error.id} className="note warn" style={{ display: 'flex', gap: 10, alignItems: 'center', marginTop: 8 }}>
              <span style={{ flex: 1 }}>{error.message}</span>
              <button className="btn small ghost" onClick={() => dismissError(error.id)}>Dismiss</button>
            </div>
          ))}
        </Panel>

        <Panel title={`Flow files (${flowSets.length})`} note={settings.mode === 'files' ? 'Shown on every page now' : 'Used when "Opened files" is selected'}>
          {flowSets.length === 0 ? <p className="muted">None open.</p> : flowSets.map((set) => <FlowFile key={set.id} set={set} onRemove={() => removeFlowSet(set.id)} />)}
        </Panel>

        <Panel title={`Captures (${captures.length})`} actions={captures.length > 0 && <Link className="btn small" to="/pcap">Open in PCAP</Link>}>
          {captures.length === 0 ? <p className="muted">None open.</p> : captures.map((capture) => (
            <div key={capture.id} className="file-row">
              <Icon name="packets" className="nav-icon" />
              <div style={{ minWidth: 0 }}>
                <div className="mono" style={{ overflowWrap: 'anywhere' }}>{capture.name}</div>
                <div className="muted" style={{ fontSize: 11.5 }}>
                  {capture.format}, {formatBytes(capture.size)}, {capture.packets.length.toLocaleString()} packets from {formatDateTime(capture.firstMs)} to {formatDateTime(capture.lastMs)}
                </div>
                {capture.warnings.map((warning) => <div key={warning} style={{ fontSize: 11.5, color: 'var(--warn)', marginTop: 4 }}>{warning}</div>)}
              </div>
              <button className="btn small ghost" onClick={() => removeCapture(capture.id)} title="Close this capture"><Icon name="trash" className="nav-icon" /></button>
            </div>
          ))}
        </Panel>
      </div>

      <Panel title="Where these files come from">
        <div className="kv">
          <div className="k">Flow CSV (CICFlowMeter)</div>
          <div className="v"><span className="mono">*.pcap_Flow.csv</span>, for example in <span className="mono">network-anomaly-detection/localdata/</span>. Columns such as Src IP, Dst Port, Timestamp, Tot Fwd Pkts, TotLen Fwd Pkts and Label.</div>
          <div className="k">Flow CSV (repo extractor)</div>
          <div className="v"><span className="mono">python src/flow_extractor.py capture.pcap flows.csv</span>. These files have no Label column, so their flows show as unclassified.</div>
          <div className="k">Captures into the service</div>
          <div className="v"><span className="mono">python3 -m netguard.flow_import network-anomaly-detection/lab/captures/benign_lan.pcap</span> sends the flows of a capture to the service as unclassified records (run from the repository folder, with NETGUARD_TOKEN set if the service uses one).</div>
          <div className="k">Captures from the service</div>
          <div className="v">Start the service with <span className="mono">--captures-dir network-anomaly-detection/lab/captures</span> and the PCAP page can load them.</div>
          <div className="k">NetGuard records</div>
          <div className="v"><span className="mono">curl -H &quot;Authorization: Bearer $NETGUARD_TOKEN&quot; &quot;http://127.0.0.1:8090/api/events?limit=1000&quot; &gt; events.json</span></div>
          <div className="k">PCAP</div>
          <div className="v"><span className="mono">lab/captures/*.pcap</span> written by the capture scripts (tcpdump).</div>
        </div>
      </Panel>
    </div>
  )
}
