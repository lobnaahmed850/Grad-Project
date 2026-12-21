import { isUnclassified, labelInfo } from '../utils/labels'

const SEVERITY_STEPS = { critical: 4, high: 3, medium: 2, low: 1, info: 0 }
const SEVERITY_TEXT = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', info: 'Info' }

// Severity exactly as the record has it, as a step glyph and a word (colour is never the only cue).
// Flow CSVs have none: shown as a dash.
export function SeverityBadge({ severity }) {
  if (severity == null) return <span className="muted" title="This source carries no severity">–</span>
  const steps = SEVERITY_STEPS[severity]
  return (
    <span className="sev">
      <span className={`sg s${steps ?? 0}`} aria-hidden="true"><i /><i /><i /><i /></span>
      {SEVERITY_TEXT[severity] ?? String(severity)}
    </span>
  )
}

// The label text exactly as the pipeline wrote it.
export function LabelBadge({ label }) {
  const info = labelInfo(label)
  if (isUnclassified(label) && (label == null || label === '')) return <span className="badge label-badge unclassified">Unclassified</span>
  return <span className="badge label-badge">{info.text}</span>
}

const ALERT_STATUS_TEXT = { open: 'Open', acknowledged: 'Acknowledged', closed: 'Closed' }

export function AlertStatusBadge({ status }) {
  return <span className={`badge status-badge ${status}`}>{ALERT_STATUS_TEXT[status] ?? status}</span>
}

export function LabelDot({ label }) {
  return <span className="label-dot" style={{ background: labelInfo(label).color }} />
}

const STATUS_TEXT = { malicious: 'Malicious', benign: 'Benign', unclassified: 'Unclassified' }

export function StatusText({ status }) {
  return <span className={`flow-status ${status}`}>{STATUS_TEXT[status] ?? status}</span>
}
