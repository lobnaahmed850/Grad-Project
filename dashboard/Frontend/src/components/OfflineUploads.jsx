// Upload captures to the offline-analysis backend and follow their analysis jobs live.
// The list comes from GET /api/captures; job and capture events from the stream keep it current.
// Buttons appear only for what the signed-in tier may do (the backend checks again).
import { useCallback, useEffect, useRef, useState } from 'react'
import { Link } from 'react-router-dom'
import Icon from './Icon'
import { useNetGuardData } from '../hooks/useNetGuardData'
import { useAuth } from '../hooks/useAuth'
import { utc } from '../api/offline'
import { formatBytes, formatDateTime } from '../utils/format'

const RUNNING = new Set(['queued', 'indexing', 'extracting', 'classifying', 'storing'])
const STATE_TEXT = {
  queued: 'Waiting to start',
  indexing: 'Indexing packets',
  extracting: 'Extracting flows',
  classifying: 'Classifying',
  storing: 'Storing results',
  done: 'Analysed',
  failed: 'Failed',
  cancelled: 'Cancelled',
}
const STATE_COLOR = { done: 'var(--ok)', failed: 'var(--high)', cancelled: 'var(--muted)' }

function JobLine({ job }) {
  if (!job) return <div className="muted" style={{ fontSize: 11.5 }}>Not analysed yet.</div>
  const running = RUNNING.has(job.state)
  return (
    <div style={{ marginTop: 4 }}>
      <div style={{ fontSize: 12, color: STATE_COLOR[job.state] ?? 'var(--accent)' }}>
        Job {job.id}: {STATE_TEXT[job.state] ?? job.state}
        {running && job.state !== 'queued' ? ` · ${job.progress} %` : ''}
        {job.cancel_requested && running ? ' · stopping…' : ''}
        {job.attempt > 1 ? <span className="muted"> · attempt {job.attempt}</span> : null}
      </div>
      {running && (
        <div className="upload-track" role="progressbar" aria-label={`Job ${job.id}`} aria-valuemin={0} aria-valuemax={100} aria-valuenow={job.progress}>
          <div className={`upload-fill ${job.state === 'queued' ? 'waiting' : ''}`} style={{ width: `${job.state === 'queued' ? 100 : Math.max(2, job.progress)}%` }} />
        </div>
      )}
      {job.error && <div style={{ fontSize: 11.5, color: 'var(--high)', marginTop: 4 }}>{job.error}</div>}
    </div>
  )
}

export default function OfflineUploads() {
  const { source, subscribe, status, streamState } = useNetGuardData()
  const { user } = useAuth()
  const may = (permission) => Boolean(user?.permissions?.includes(permission))
  const [captures, setCaptures] = useState(null)
  const [uploads, setUploads] = useState([])
  const [message, setMessage] = useState(null)
  const [busyId, setBusyId] = useState(null)
  const [over, setOver] = useState(false)
  const input = useRef(null)

  const reload = useCallback(() => {
    source.listCaptures()
      .then(setCaptures)
      .catch((error) => setMessage({ tone: 'warn', text: error.message }))
  }, [source])

  useEffect(() => {
    if (status === 'connected') reload()
  }, [status, reload])

  // Live: a job event updates its capture's row; capture events reload the list.
  useEffect(() => subscribe((kind, data) => {
    if (kind === 'capture') reload()
    if (kind === 'job' && data) {
      setCaptures((list) => list?.map((capture) => (
        capture.id === data.capture_id && (!capture.latest_job || data.id >= capture.latest_job.id)
          ? { ...capture, latest_job: data }
          : capture
      )) ?? list)
    }
  }), [subscribe, reload])

  async function uploadFiles(files) {
    for (const file of [...files]) {
      const entry = { key: `${file.name}|${Date.now()}`, name: file.name, size: file.size, fraction: 0 }
      setUploads((list) => [...list, entry])
      try {
        await source.upload(file, (fraction) => setUploads((list) => list.map((item) => (item.key === entry.key ? { ...item, fraction } : item))))
        setMessage({ tone: 'ok', text: `${file.name} uploaded. Analysis starts by itself.` })
      } catch (error) {
        setMessage({ tone: 'warn', text: `${file.name}: ${error.message}` })
      } finally {
        setUploads((list) => list.filter((item) => item.key !== entry.key))
      }
    }
    reload()
  }

  async function act(capture, action) {
    if (action === 'delete' && !window.confirm(`Delete ${capture.file_name}, its packets, flows and the alerts that only it produced?`)) return
    setBusyId(capture.id)
    setMessage(null)
    try {
      if (action === 'delete') await source.deleteCapture(capture.id)
      else if (action === 'analyze') await source.analyze(capture.id)
      else await source.jobAction(capture.latest_job.id, action)
      reload()
    } catch (error) {
      setMessage({ tone: 'warn', text: error.message })
    } finally {
      setBusyId(null)
    }
  }

  const canUpload = may('captures.upload')
  return (
    <div className="stack">
      {canUpload ? (
        <div className={`drop-zone ${over ? 'over' : ''}`}
          onDragOver={(e) => { e.preventDefault(); setOver(true) }}
          onDragLeave={() => setOver(false)}
          onDrop={(e) => { e.preventDefault(); setOver(false); uploadFiles(e.dataTransfer.files) }}>
          <input ref={input} type="file" accept=".pcap,.pcapng,.cap" multiple hidden onChange={(e) => { uploadFiles(e.target.files); e.target.value = '' }} />
          <div style={{ fontWeight: 600 }}>Drop captures here</div>
          <p className="muted" style={{ margin: '4px 0 12px' }}>.pcap or .pcapng (Ethernet). They are stored on the backend and analysed there.</p>
          <button className="btn" onClick={() => input.current?.click()}><Icon name="upload" className="nav-icon" /> Choose captures</button>
        </div>
      ) : (
        <p className="note">Your account (Tier {user?.tier ?? '?'}) can follow jobs here. Uploading needs Tier 2 or 3.</p>
      )}

      {uploads.map((item) => (
        <div key={item.key}>
          <div style={{ fontSize: 12 }}>Uploading <span className="mono">{item.name}</span> ({formatBytes(item.size)}) · {Math.round(item.fraction * 100)} %</div>
          <div className="upload-track" role="progressbar" aria-label={`Upload of ${item.name}`} aria-valuemin={0} aria-valuemax={100} aria-valuenow={Math.round(item.fraction * 100)}>
            <div className="upload-fill" style={{ width: `${Math.max(2, item.fraction * 100)}%` }} />
          </div>
        </div>
      ))}

      {message && (
        <div className={`note ${message.tone === 'warn' ? 'warn' : ''}`} role="status" style={{ display: 'flex', gap: 10, alignItems: 'center' }}>
          <span style={{ flex: 1 }}>{message.text}</span>
          <button className="btn small ghost" onClick={() => setMessage(null)}>Dismiss</button>
        </div>
      )}

      <div className="muted" style={{ fontSize: 11.5 }}>
        {streamState === 'open' ? 'Live: job progress updates by itself.' : streamState === 'paused' ? 'Live updates paused (top bar).' : 'Connecting live updates…'}
      </div>

      {captures == null ? <p className="muted">Loading captures…</p> : captures.length === 0 ? <p className="muted">No captures uploaded yet.</p> : captures.map((capture) => {
        const job = capture.latest_job
        const running = job && RUNNING.has(job.state)
        const busy = busyId === capture.id
        return (
          <div key={capture.id} className="file-row">
            <Icon name="capture" className="nav-icon" />
            <div style={{ minWidth: 0 }}>
              <div className="mono" style={{ overflowWrap: 'anywhere' }}>{capture.file_name}</div>
              <div className="muted" style={{ fontSize: 11.5 }}>
                {capture.format}, {formatBytes(capture.size_bytes)}
                {capture.packet_count != null ? `, ${capture.packet_count.toLocaleString()} packets` : ''}
                , uploaded {formatDateTime(Date.parse(utc(capture.uploaded_at)))}{capture.uploaded_by ? ` by ${capture.uploaded_by}` : ''}
              </div>
              <JobLine job={job} />
              {capture.warnings?.map((warning) => <div key={warning} style={{ fontSize: 11.5, color: 'var(--warn)', marginTop: 4 }}>{warning}</div>)}
            </div>
            <div className="chip-row" style={{ justifyContent: 'flex-end' }}>
              {running && may('jobs.control') && !job.cancel_requested && <button className="btn small" disabled={busy} onClick={() => act(capture, 'cancel')}>Cancel</button>}
              {job && !running && may('jobs.control') && <button className="btn small" disabled={busy} onClick={() => act(capture, 'retry')}>{job.state === 'done' ? 'Analyse again' : 'Retry'}</button>}
              {!job && may('jobs.control') && <button className="btn small" disabled={busy} onClick={() => act(capture, 'analyze')}>Analyse</button>}
              {job?.state === 'done' && capture.packet_count != null && may('packets.view') && <Link className="btn small" to="/pcap">PCAP</Link>}
              {may('captures.delete') && !running && (
                <button className="btn small ghost" disabled={busy} onClick={() => act(capture, 'delete')} title={`Delete ${capture.file_name}`} aria-label={`Delete ${capture.file_name}`}>
                  <Icon name="trash" className="nav-icon" />
                </button>
              )}
            </div>
          </div>
        )
      })}
    </div>
  )
}
