import { useCountUp } from '../hooks/useCountUp'

// One cell of the KPI strip. format() turns the animated value into text.
// Colour is used only when the number itself is a warning (danger) or a state (tone).
const TONES = { danger: 'var(--high)', ok: 'var(--ok)', live: 'var(--neon)', muted: 'var(--muted)' }

export default function KpiCard({ label, value, format = (v) => Math.round(v).toLocaleString(), sub, danger = false, tone }) {
  const shown = useCountUp(value ?? 0)
  const color = danger ? TONES.danger : TONES[tone]
  return (
    <div className="kpi" style={color ? { '--kpi-color': color } : undefined}>
      <div className="kpi-label">{label}</div>
      <div className="kpi-value">{value == null ? '–' : format(shown)}</div>
      {sub && <div className="kpi-sub" title={typeof sub === 'string' ? sub : undefined}>{sub}</div>}
    </div>
  )
}

export function KpiSkeleton() {
  return (
    <div className="kpi">
      <div className="skeleton" style={{ height: 12, width: '50%' }} />
      <div className="skeleton" style={{ height: 24, width: '70%', marginTop: 6 }} />
    </div>
  )
}
