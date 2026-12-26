// Ranked list with a thin bar per row. rows: [{ key, name, sub?, value, color? }].
export default function BarList({ rows, unit = '', onSelect, emptyText = 'Nothing yet' }) {
  if (!rows.length) return <p className="muted">{emptyText}</p>
  const max = Math.max(...rows.map((row) => row.value), 1)
  return (
    <div className="bar-list">
      {rows.map((row) => (
        <div key={row.key} className={`bar-row ${onSelect ? 'clickable' : ''}`} onClick={onSelect ? () => onSelect(row) : undefined}>
          <span className="bar-name">
            {row.name} {row.sub && <span className="mono muted">{row.sub}</span>}
          </span>
          <span className="bar-value">{row.value.toLocaleString()}{unit && ` ${unit}`}</span>
          <div className="bar-track">
            <div className="bar-fill" style={{ width: `${(row.value / max) * 100}%`, background: row.color ?? 'var(--accent)' }} />
          </div>
        </div>
      ))}
    </div>
  )
}
