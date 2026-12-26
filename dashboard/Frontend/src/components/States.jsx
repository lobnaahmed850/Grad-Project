import Icon from './Icon'

export function EmptyState({ title, children, action }) {
  return (
    <div className="empty">
      <div className="empty-title">{title}</div>
      {children && <div>{children}</div>}
      {action}
    </div>
  )
}

// Shown where a page needs a backend endpoint that does not exist yet.
export function UnavailableState({ title, reason, endpoints = [], children }) {
  return (
    <div className="unavailable">
      <div className="unavailable-head">
        <div className="unavailable-icon"><Icon name="plug" /></div>
        <div>
          <div className="empty-title">{title}</div>
          <p className="muted" style={{ marginTop: 4 }}>{reason}</p>
        </div>
      </div>
      {endpoints.length > 0 && (
        <div>
          <div className="muted" style={{ fontSize: 11.5, marginBottom: 6 }}>Endpoints the backend would need:</div>
          <div className="endpoint-list">
            {endpoints.map((endpoint) => (
              <div key={endpoint.path} className="endpoint">
                <span className="method">{endpoint.method}</span>
                <span className="path">{endpoint.path}</span>
                <span className="purpose">{endpoint.purpose}</span>
              </div>
            ))}
          </div>
        </div>
      )}
      {children}
    </div>
  )
}

export function SkeletonBlock({ height = 200 }) {
  return <div className="skeleton" style={{ height }} />
}
