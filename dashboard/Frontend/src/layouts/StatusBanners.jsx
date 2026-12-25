import { Link } from 'react-router-dom'
import { useNetGuardData } from '../hooks/useNetGuardData'
import { useSettings } from '../hooks/useSettings'
import { useImports } from '../hooks/useImports'
import { HISTORY_LIMIT } from '../api/netguard'
import { useAuth } from '../hooks/useAuth'

// Explains, on every page, what is wrong with the connection or what is missing.
export default function StatusBanners() {
  const data = useNetGuardData()
  const { update } = useSettings()
  const { restoring } = useImports()
  const { signOut } = useAuth()

  if (data.mode === 'files') {
    if (data.flows.length || data.logs.length) return null
    if (restoring) return <div className="banner info" role="status"><span>Opening the files kept in this browser…</span></div>
    return (
      <div className="banner info" role="note">
        <strong>No flow file is open.</strong>
        <span>Open the flow CSVs extracted from the lab captures, or NetGuard records saved from the service.</span>
        <div className="banner-actions"><Link className="btn small" to="/sources">Open files</Link></div>
      </div>
    )
  }
  if (data.mode === 'offline' && data.status === 'unauthorized') {
    return (
      <div className="banner error" role="alert">
        <strong>Your session has ended.</strong>
        <span>{data.error ?? 'Sign in to the offline-analysis backend again.'}</span>
        <div className="banner-actions"><button className="btn small" onClick={signOut}>Sign in again</button></div>
      </div>
    )
  }
  if (data.mode === 'offline' && data.status === 'disconnected') {
    return (
      <div className="banner error" role="alert">
        <strong>{data.loadedOnce ? 'Connection lost.' : 'Cannot reach the offline-analysis backend.'}</strong>
        <span>
          {data.loadedOnce ? 'Showing the last data received. ' : ''}
          {data.error} Start it in <span className="mono">backend\</span> with <span className="mono">.venv\Scripts\python -m app serve</span>.
        </span>
        <div className="banner-actions">
          <button className="btn small" onClick={data.retry}>Retry</button>
          <button className="btn small" onClick={() => update({ mode: 'files' })}>Work from files instead</button>
        </div>
      </div>
    )
  }
  if (data.status === 'unauthorized') {
    return (
      <div className="banner error" role="alert">
        <strong>Token rejected.</strong>
        <span>The NetGuard service needs the bearer token set in NETGUARD_TOKEN.</span>
        <div className="banner-actions"><Link className="btn small" to="/settings">Enter token</Link></div>
      </div>
    )
  }
  if (data.status === 'disconnected') {
    return (
      <div className="banner error" role="alert">
        <strong>{data.loadedOnce ? 'Connection lost.' : 'Cannot reach the NetGuard backend.'}</strong>
        <span>
          {data.loadedOnce ? 'Showing the last records received. ' : ''}
          {data.error} Start it in Ubuntu with <span className="mono">python3 -m netguard.service --port 8090</span>.
        </span>
        <div className="banner-actions">
          <button className="btn small" onClick={data.retry}>Retry</button>
          <button className="btn small" onClick={() => update({ mode: 'files' })}>Work from files instead</button>
        </div>
      </div>
    )
  }
  if (data.status === 'connected' && data.historyComplete === false) {
    return (
      <div className="banner warn" role="status">
        <span>Showing the newest {HISTORY_LIMIT.toLocaleString()} {data.mode === 'offline' ? 'flows' : 'records'}. The {data.mode === 'offline' ? 'backend' : 'service'} holds more; choose a session to narrow the view.</span>
      </div>
    )
  }
  if (data.health && !data.health.ok) {
    return (
      <div className="banner warn" role="status">
        <strong>Backend degraded:</strong>
        <span>{data.health.reason ?? data.health.status}</span>
      </div>
    )
  }
  return null
}
