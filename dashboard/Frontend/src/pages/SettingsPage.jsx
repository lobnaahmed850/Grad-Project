// Settings: backend token, polling, analyst name, and what the NetGuard service offers.
import { useState } from 'react'
import { Link } from 'react-router-dom'
import Panel from '../components/Panel'
import { useSettings } from '../hooks/useSettings'
import { useAuth } from '../hooks/useAuth'
import { useNetGuardData } from '../hooks/useNetGuardData'
import { BACKEND, EXISTING_ENDPOINTS, GAPS } from '../api'
import { formatDateTime } from '../utils/format'

export default function SettingsPage() {
  const auth = useAuth()
  const { settings, update, reset } = useSettings()
  const data = useNetGuardData()
  const [token, setToken] = useState(settings.token)
  const [analyst, setAnalyst] = useState(settings.analyst)

  return (
    <div className="page">
      <div className="page-head"><div><h1>Settings</h1><p>Stored in this browser only. Choose live data or files in <Link to="/sources">Data sources</Link>.</p></div></div>
      <div className="settings-grid">
        <Panel title="NetGuard service">
          <div className="stack">
            <label className="field">Bearer token (same as NETGUARD_TOKEN on the service; empty if none)
              <div style={{ display: 'flex', gap: 8 }}>
                <input className="input" type="password" value={token} onChange={(e) => setToken(e.target.value)} style={{ flex: 1 }} autoComplete="off" />
                <button className="btn" onClick={() => update({ token })}>Save token</button>
              </div>
            </label>
            <label className="field">Check for new records every
              <select className="select" value={settings.pollSeconds} onChange={(e) => update({ pollSeconds: Number(e.target.value) })} style={{ width: 160 }}>
                {[2, 3, 5, 10, 30].map((s) => <option key={s} value={s}>{s} seconds</option>)}
              </select>
            </label>
            <p className="muted" style={{ fontSize: 11.5 }}>The dev server forwards <span className="mono">/api</span> and <span className="mono">/health</span> to the service (NETGUARD_BACKEND_URL in .env, default http://127.0.0.1:8090).</p>
          </div>
        </Panel>

        <Panel title="Connection">
          <div className="kv">
            <div className="k">Source</div><div className="v">{data.mode === 'files' ? 'Opened files' : data.mode === 'offline' ? 'Offline-analysis backend (/offline-api)' : 'NetGuard service'}</div>
            <div className="k">Status</div><div className="v">{data.status}{data.error ? `: ${data.error}` : ''}</div>
            {data.mode !== 'files' && <><div className="k">Health</div><div className="v">{data.health ? `${data.health.status}${data.health.reason ? `: ${data.health.reason}` : ''}` : '–'}</div></>}
            <div className="k">Last update</div><div className="v">{data.lastUpdated ? formatDateTime(data.lastUpdated) : '–'}</div>
            <div className="k">Loaded</div><div className="v">{data.flows.length.toLocaleString()} flows and {data.logs.length.toLocaleString()} logs{data.mode === 'live' ? ` (highest sequence ${data.maxSeq})` : ''}</div>
            {data.mode === 'offline' && <><div className="k">Live updates</div><div className="v">{data.streamState}</div></>}
            <div className="k">Record schema</div><div className="v mono">{BACKEND.schema}</div>
          </div>
          <div style={{ marginTop: 12, display: 'flex', gap: 8 }}>
            <button className="btn" onClick={data.retry}>Reload data</button>
          </div>
        </Panel>

        <Panel title="Analyst">
          <p className="muted" style={{ marginBottom: 10 }}>
            {auth.signedIn ? `Signed in as ${auth.user.name || auth.user.username}. Your name comes from your account.` : 'Not signed in. Until the service has accounts, this name is shown in the top bar and saved with alert status changes.'}
          </p>
          <label className="field">Name used when not signed in
            <div style={{ display: 'flex', gap: 8 }}>
              <input className="input" value={analyst} onChange={(e) => setAnalyst(e.target.value)} style={{ flex: 1 }} />
              <button className="btn" onClick={() => update({ analyst: analyst.trim() || 'SOC Analyst' })}>Save</button>
            </div>
          </label>
          <p className="muted" style={{ marginTop: 10 }}>Animations follow the system setting for reduced motion.</p>
          <button className="btn" style={{ marginTop: 10 }} onClick={reset}>Reset all settings</button>
        </Panel>

        <Panel title="What the backend provides" note={BACKEND.service}>
          <div className="endpoint-list" style={{ marginBottom: 12 }}>
            {EXISTING_ENDPOINTS.map((endpoint) => (
              <div key={endpoint.path} className="endpoint">
                <span className="method">{endpoint.method}</span><span className="path">{endpoint.path}</span>
                <span className="purpose">{endpoint.purpose}</span>
              </div>
            ))}
          </div>
          <div className="muted" style={{ fontSize: 11.5, marginBottom: 6 }}>Not available today (reported, not worked around):</div>
          <div className="stack" style={{ gap: 6 }}>
            {Object.entries(GAPS).map(([key, gap]) => (
              <div key={key} className="note"><strong style={{ color: 'var(--text)' }}>{gap.title}.</strong> {gap.text}</div>
            ))}
          </div>
        </Panel>
      </div>
    </div>
  )
}
