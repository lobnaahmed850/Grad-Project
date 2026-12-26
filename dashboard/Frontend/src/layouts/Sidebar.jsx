import { NavLink } from 'react-router-dom'
import Icon from '../components/Icon'
import { LogoMark } from '../components/Logo'
import { useFilteredData } from '../hooks/useFilters'
import { useImports } from '../hooks/useImports'
import { SEVERITY_RANK } from '../utils/labels'

// Grouped the way Security Onion groups its pages: see what is happening, then dig in, then report.
const GROUPS = [
  { title: null, pages: [{ to: '/', label: 'Overview', icon: 'overview', end: true }] },
  { title: 'Monitor', pages: [
    { to: '/alerts', label: 'Alerts', icon: 'alerts', count: 'alerts' },
    { to: '/hunt', label: 'Hunt', icon: 'search' },
  ] },
  { title: 'Investigate', pages: [
    { to: '/pcap', label: 'PCAP', icon: 'packets' },
    { to: '/map', label: 'Network map', icon: 'map' },
    { to: '/devices', label: 'Devices', icon: 'devices' },
  ] },
  { title: 'Report', pages: [{ to: '/analytics', label: 'Analytics', icon: 'analytics' }] },
]

const ACTIVE_WINDOW_MS = 10 * 60000

export default function Sidebar() {
  const { alerts, newestMs, mode } = useFilteredData()
  const { flowSets, captures } = useImports()
  // Highlighted while an alert with high or critical severity (from the records) was seen in the last 10 minutes.
  const activeHigh = alerts.some((alert) => (SEVERITY_RANK[alert.severity] ?? -1) >= SEVERITY_RANK.high
    && newestMs != null && alert.lastSeenMs >= newestMs - ACTIVE_WINDOW_MS)

  return (
    <nav className="sidebar" aria-label="Main">
      <NavLink to="/" className="brand" aria-label="NetGuard, overview">
        <LogoMark size={26} />
        <span className="brand-text">
          <span className="brand-name">NetGuard</span>
          <span className="brand-sub">Network security monitoring</span>
        </span>
      </NavLink>
      {GROUPS.map((group) => (
        <div key={group.title ?? 'top'} className="nav-group">
          {group.title && <div className="nav-section">{group.title}</div>}
          {group.pages.map((page) => (
            <SideLink key={page.to} page={page} count={page.count === 'alerts' ? alerts.length : null} hot={page.count === 'alerts' && activeHigh} />
          ))}
        </div>
      ))}
      <div className="nav-spacer" />
      <SideLink page={{ to: '/sources', label: 'Data sources', icon: 'upload' }} />
      <SideLink page={{ to: '/settings', label: 'Settings', icon: 'settings' }} />
      <div className="sidebar-foot">
        <span>Reading from <strong>{mode === 'files' ? 'opened files' : mode === 'offline' ? 'the offline-analysis backend' : 'the NetGuard service'}</strong></span>
        <span>{flowSets.length} flow file{flowSets.length === 1 ? '' : 's'} and {captures.length} capture{captures.length === 1 ? '' : 's'} open</span>
        <span>Sensor view: server-farm link</span>
      </div>
    </nav>
  )
}

function SideLink({ page, count, hot }) {
  return (
    <NavLink to={page.to} end={page.end} className="nav-link" title={page.label}>
      <Icon name={page.icon} />
      <span className="nav-label">{page.label}</span>
      {count > 0 && <span className={`nav-count ${hot ? 'hot' : ''}`} title={hot ? 'A high or critical alert in the last 10 minutes' : 'Alerts in the current filters'}>{count}</span>}
    </NavLink>
  )
}
