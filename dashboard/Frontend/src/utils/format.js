// Turning raw values into short readable text. Missing values show as an en dash.

const DASH = '–'

export function formatTime(ms) {
  if (ms == null || Number.isNaN(ms)) return DASH
  return new Date(ms).toLocaleTimeString([], { hour12: false })
}

export function formatDateTime(ms) {
  if (ms == null || Number.isNaN(ms)) return DASH
  const date = new Date(ms)
  return `${date.toLocaleDateString([], { month: 'short', day: 'numeric' })} ${date.toLocaleTimeString([], { hour12: false })}`
}

// Packet times keep the microseconds.
export function formatPacketTime(ms) {
  if (ms == null || Number.isNaN(ms)) return DASH
  const date = new Date(ms)
  const micro = String(Math.floor((ms % 1000) * 1000)).padStart(6, '0')
  return `${date.toLocaleTimeString([], { hour12: false })}.${micro}`
}

export function formatClockMinute(ms) {
  return new Date(ms).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', hour12: false })
}

// Tick labels that fit the time span of a chart: seconds, minutes, or dates.
export function timeTickFormatter(rows) {
  const span = rows.length > 1 ? rows.at(-1).t - rows[0].t : 0
  const step = rows.length > 1 ? rows[1].t - rows[0].t : 60000
  if (span >= 300 * 86400000) return (ms) => new Date(ms).toLocaleDateString([], { month: 'short', year: 'numeric' })
  if (span >= 2 * 86400000) {
    return (ms) => new Date(ms).toLocaleString([], step >= 86400000
      ? { month: 'short', day: 'numeric' }
      : { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', hour12: false })
  }
  if (step < 60000) return (ms) => new Date(ms).toLocaleTimeString([], { hour12: false })
  return formatClockMinute
}

export function formatBytes(value) {
  if (value == null || Number.isNaN(value)) return DASH
  if (value < 1024) return `${Math.round(value)} B`
  if (value < 1024 ** 2) return `${(value / 1024).toFixed(1)} KB`
  if (value < 1024 ** 3) return `${(value / 1024 ** 2).toFixed(1)} MB`
  return `${(value / 1024 ** 3).toFixed(2)} GB`
}

export function formatNumber(value) {
  if (value == null || Number.isNaN(value)) return DASH
  return Math.round(value).toLocaleString()
}

export function formatPercent(fraction, digits = 0) {
  if (fraction == null || Number.isNaN(fraction)) return DASH
  return `${(fraction * 100).toFixed(digits)}%`
}

export function formatDuration(ms) {
  if (ms == null || Number.isNaN(ms)) return DASH
  if (ms < 1) return '<1 ms'
  if (ms < 1000) return `${Math.round(ms)} ms`
  if (ms < 59950) return `${(ms / 1000).toFixed(1)} s`
  const seconds = Math.round(ms / 1000)
  if (seconds < 3600) return `${Math.floor(seconds / 60)} min ${seconds % 60} s`
  return `${Math.floor(seconds / 3600)} h ${Math.floor((seconds % 3600) / 60)} min`
}

export function formatRate(value) {
  if (value == null || Number.isNaN(value)) return DASH
  return `${value.toFixed(1)}/s`
}

export function formatAgo(ms, nowMs = Date.now()) {
  if (ms == null) return DASH
  const seconds = Math.max(0, Math.round((nowMs - ms) / 1000))
  if (seconds < 60) return `${seconds}s ago`
  if (seconds < 3600) return `${Math.floor(seconds / 60)}m ago`
  if (seconds < 86400) return `${Math.floor(seconds / 3600)}h ago`
  return `${Math.floor(seconds / 86400)}d ago`
}

export function orDash(value) {
  return value == null || value === '' ? DASH : value
}

// Short axis numbers: 950, 1.2K, 3.4M.
export function compactNumber(value) {
  if (value == null || Number.isNaN(value)) return ''
  const abs = Math.abs(value)
  if (abs >= 1e9) return `${+(value / 1e9).toFixed(1)}G`
  if (abs >= 1e6) return `${+(value / 1e6).toFixed(1)}M`
  if (abs >= 1e4) return `${+(value / 1e3).toFixed(0)}K`
  if (abs >= 1e3) return `${+(value / 1e3).toFixed(1)}K`
  return String(value)
}
