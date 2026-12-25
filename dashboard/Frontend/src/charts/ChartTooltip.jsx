import { formatDateTime } from '../utils/format'

// Dark tooltip used by every Recharts chart.
export default function ChartTooltip({ active, payload, label, timeAxis = true, unit = '' }) {
  if (!active || !payload?.length) return null
  const rows = payload.filter((item) => item.value !== 0 || payload.length === 1)
  return (
    <div className="chart-tooltip">
      <div className="t">{timeAxis && typeof label === 'number' ? formatDateTime(label) : label}</div>
      {rows.map((item) => (
        <div key={item.dataKey ?? item.name} className="row">
          <span className="label-dot" style={{ background: item.color ?? item.payload?.fill }} />
          <span>{item.name}</span>
          <strong className="num" style={{ marginLeft: 'auto', paddingLeft: 10 }}>{Number(item.value).toLocaleString()}{unit}</strong>
        </div>
      ))}
    </div>
  )
}
