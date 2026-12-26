export default function Panel({ title, note, actions, flush = false, className = '', style, children }) {
  return (
    <section className={`panel ${flush ? 'flush' : ''} ${className}`} style={style}>
      {(title || actions || note) && (
        <div className="panel-head">
          <div>
            {title && <h2>{title}</h2>}
            {note && <div className="panel-note">{note}</div>}
          </div>
          {actions}
        </div>
      )}
      {children}
    </section>
  )
}
