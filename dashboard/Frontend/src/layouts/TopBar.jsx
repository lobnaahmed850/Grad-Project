import { useEffect, useMemo, useRef, useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { AnimatePresence, motion } from 'framer-motion'
import Icon from '../components/Icon'
import { LabelDot } from '../components/Badges'
import { TIME_RANGES, useFilters, useFilteredData } from '../hooks/useFilters'
import { useSettings } from '../hooks/useSettings'
import { useAuth } from '../hooks/useAuth'
import { useNetGuardData } from '../hooks/useNetGuardData'
import { useImports } from '../hooks/useImports'
import { labelText } from '../utils/labels'
import { labelsIn } from '../utils/stats'
import { deviceName } from '../utils/devices'
import { DEVICES } from '../config/labTopology'
import { alertIdFromKey } from '../utils/alerts'
import { formatAgo, formatTime } from '../utils/format'

function useOutside(ref, onOutside) {
  useEffect(() => {
    const handler = (event) => { if (ref.current && !ref.current.contains(event.target)) onOutside() }
    document.addEventListener('mousedown', handler)
    return () => document.removeEventListener('mousedown', handler)
  }, [ref, onOutside])
}

function useNow(intervalMs = 1000) {
  const [now, setNow] = useState(() => Date.now())
  useEffect(() => {
    const timer = setInterval(() => setNow(Date.now()), intervalMs)
    return () => clearInterval(timer)
  }, [intervalMs])
  return now
}

// Says exactly what the dashboard is showing: live service state, paused, files, or nothing.
function SourceStatus({ data, flowFiles }) {
  const now = useNow()
  let tone
  let text
  if (data.mode === 'files') {
    tone = flowFiles ? 'files' : 'empty'
    text = flowFiles ? `Files: ${flowFiles} flow file${flowFiles === 1 ? '' : 's'}` : 'No files open'
    return <Link to="/sources" className={`source-pill ${tone}`} role="status" title="Open or close files"><span className="dot" />{text}</Link>
  }
  if (data.status === 'loading') { tone = 'empty'; text = data.mode === 'offline' ? 'Connecting to the offline backend…' : 'Connecting to the service…' }
  else if (data.status === 'unauthorized') { tone = 'down'; text = data.mode === 'offline' ? 'Signed out' : 'Token rejected' }
  else if (data.status === 'disconnected') { tone = 'down'; text = data.loadedOnce ? `Disconnected, last update ${formatAgo(data.lastUpdated, now)}` : 'Disconnected' }
  else if (!data.live) { tone = 'paused'; text = `Paused, last update ${formatAgo(data.lastUpdated, now)}` }
  else if (data.mode === 'offline' && data.streamState === 'reconnecting') { tone = 'paused'; text = 'Live updates reconnecting…' }
  else if (!data.flows.length && !data.logs.length) { tone = 'connected'; text = 'Connected, no records yet' }
  else { tone = 'connected streaming'; text = `Connected, updated ${formatAgo(data.lastUpdated, now)}` }
  return <span className={`source-pill ${tone}`} role="status"><span className="dot" />{text}</span>
}

// One Filters button on the left. Its panel holds everything that narrows what every page shows,
// plus a device search. Active filters show as chips beside it, each with its own remove button.
function FilterMenu({ sessions }) {
  const { filters, setFilter, clearFilters } = useFilters()
  const { flows } = useNetGuardData()
  const navigate = useNavigate()
  const labels = useMemo(() => labelsIn(flows), [flows])
  const protocols = useMemo(() => [...new Set(flows.map((flow) => flow.proto).filter(Boolean))].sort(), [flows])
  const knownIps = useMemo(() => [...new Set([...DEVICES.map((d) => d.ip), ...flows.slice(-2000).flatMap((f) => [f.srcIp, f.dstIp])])].filter(Boolean), [flows])
  const [open, setOpen] = useState(false)
  const [query, setQuery] = useState('')
  const ref = useRef(null)
  useOutside(ref, () => setOpen(false))

  const chips = [
    filters.session !== 'all' && { key: 'session', text: `Capture: ${filters.session}`, clear: () => setFilter('session', 'all') },
    filters.range !== 'all' && { key: 'range', text: `Last ${TIME_RANGES.find((r) => r.id === filters.range)?.text}`, clear: () => setFilter('range', 'all') },
    filters.srcIp && { key: 'srcIp', text: `Source: ${filters.srcIp}`, clear: () => setFilter('srcIp', '') },
    filters.dstIp && { key: 'dstIp', text: `Destination: ${filters.dstIp}`, clear: () => setFilter('dstIp', '') },
    filters.proto !== 'all' && { key: 'proto', text: `Protocol: ${filters.proto}`, clear: () => setFilter('proto', 'all') },
    filters.label !== 'all' && { key: 'label', text: `Label: ${filters.label}`, clear: () => setFilter('label', 'all') },
  ].filter(Boolean)

  function findDevice(event) {
    event.preventDefault()
    const text = query.trim()
    if (!text) return
    const byName = DEVICES.find((device) => device.name.toLowerCase() === text.toLowerCase())
    navigate(`/devices/${byName ? byName.ip : text}`)
    setQuery('')
    setOpen(false)
  }

  return (
    <div className="filter-menu" ref={ref} onKeyDown={(e) => { if (e.key === 'Escape') setOpen(false) }}>
      <button className="btn" onClick={() => setOpen((v) => !v)} aria-expanded={open} aria-haspopup="dialog">
        <Icon name="filter" className="nav-icon" /> Filters{chips.length ? ` (${chips.length})` : ''}
      </button>
      <div className="filter-chips">
        {chips.map((chip) => (
          <span key={chip.key} className="chip on">{chip.text}
            <button type="button" className="chip-x" onClick={chip.clear} aria-label={`Remove ${chip.text}`}><Icon name="close" /></button>
          </span>
        ))}
      </div>
      <AnimatePresence>
        {open && (
          <motion.div className="popover filter-panel" role="dialog" aria-label="Filters" initial={{ opacity: 0, y: -4 }} animate={{ opacity: 1, y: 0 }} exit={{ opacity: 0, y: -4 }} transition={{ duration: 0.15 }}>
            <form className="filter-find" onSubmit={findDevice} role="search">
              <label className="field">Find a device
                <span className="filter-find-row">
                  <input className="input" list="known-ips" value={query} onChange={(e) => setQuery(e.target.value)} placeholder="IP address or device name" />
                  <button className="btn small" type="submit" disabled={!query.trim()}>Open</button>
                </span>
              </label>
              <datalist id="known-ips">
                {DEVICES.map((device) => <option key={device.id} value={device.name}>{device.ip}</option>)}
                {knownIps.map((ip) => <option key={ip} value={ip} />)}
              </datalist>
            </form>
            <div className="filter-grid">
              <label className="field" style={{ gridColumn: '1 / -1' }}>Capture session
                <select className="select" value={filters.session} onChange={(e) => setFilter('session', e.target.value)} title="Run id of service records, or the flow file name">
                  <option value="all">All sessions</option>
                  {sessions.map((id) => <option key={id} value={id}>{id}</option>)}
                </select>
              </label>
              <div className="field" style={{ gridColumn: '1 / -1' }}>Time, counted back from the newest record
                <div className="segmented" role="group" aria-label="Time range">
                  {TIME_RANGES.map((range) => <button key={range.id} type="button" aria-pressed={filters.range === range.id} onClick={() => setFilter('range', range.id)}>{range.text}</button>)}
                </div>
              </div>
              <label className="field">Source IP<input className="input" value={filters.srcIp} onChange={(e) => setFilter('srcIp', e.target.value)} placeholder="10.10.1.11" /></label>
              <label className="field">Destination IP<input className="input" value={filters.dstIp} onChange={(e) => setFilter('dstIp', e.target.value)} placeholder="10.10.10.10" /></label>
              <label className="field">Protocol
                <select className="select" value={filters.proto} onChange={(e) => setFilter('proto', e.target.value)}>
                  <option value="all">All protocols</option>
                  {protocols.map((proto) => <option key={proto}>{proto}</option>)}
                </select>
              </label>
              <label className="field">Label
                <select className="select" value={filters.label} onChange={(e) => setFilter('label', e.target.value)}>
                  <option value="all">All labels</option>
                  {labels.map((label) => <option key={labelText(label)} value={labelText(label)}>{labelText(label)}</option>)}
                </select>
              </label>
            </div>
            <div className="filter-foot">
              <span className="muted">Applied on every page.</span>
              <button type="button" className="btn small ghost" onClick={clearFilters} disabled={!chips.length}>Clear all</button>
            </div>
          </motion.div>
        )}
      </AnimatePresence>
    </div>
  )
}

function NotificationCenter({ notifications, onRead }) {
  const [open, setOpen] = useState(false)
  const ref = useRef(null)
  const navigate = useNavigate()
  useOutside(ref, () => setOpen(false))
  const unread = notifications.filter((item) => !item.read).length
  return (
    <div style={{ position: 'relative' }} ref={ref}>
      <button className="icon-button" onClick={() => setOpen((v) => !v)} aria-label={`Notifications, ${unread} unread`}>
        <Icon name="bell" />
        {unread > 0 && <span className="dot-count">{unread}</span>}
      </button>
      <AnimatePresence>
        {open && (
          <motion.div className="popover" initial={{ opacity: 0, y: -4 }} animate={{ opacity: 1, y: 0 }} exit={{ opacity: 0, y: -4 }} transition={{ duration: 0.15 }}>
            <div className="popover-head">
              <strong>New alert activity</strong>
              <button className="btn small ghost" onClick={onRead} disabled={!unread}>Mark all read</button>
            </div>
            {notifications.length === 0 && <p className="muted" style={{ padding: '8px 0' }}>Nothing new since this page opened.</p>}
            <div style={{ maxHeight: 360, overflowY: 'auto' }}>
              {notifications.map((item) => (
                <div key={item.id} className={`notification ${item.read ? '' : 'unread'}`}
                  onClick={() => { setOpen(false); navigate(`/alerts?alert=${alertIdFromKey(item.key)}`) }}>
                  <LabelDot label={item.label} />
                  <div style={{ minWidth: 0 }}>
                    <div><strong>{labelText(item.label)}</strong> <span className="muted">{item.count} new flow{item.count > 1 ? 's' : ''}</span></div>
                    <div className="muted" style={{ fontSize: 11.5 }}>{deviceName(item.srcIp)} to {deviceName(item.dstIp)}, {formatTime(item.tsMs)}</div>
                  </div>
                </div>
              ))}
            </div>
          </motion.div>
        )}
      </AnimatePresence>
    </div>
  )
}

// The user menu: who is signed in, Settings, Sign out.
function UserMenu() {
  const auth = useAuth()
  const { settings } = useSettings()
  const navigate = useNavigate()
  const [open, setOpen] = useState(false)
  const ref = useRef(null)
  useOutside(ref, () => setOpen(false))
  const name = auth.user?.name || auth.user?.username || settings.analyst
  const role = auth.signedIn ? (auth.user?.tier != null ? `Tier ${auth.user.tier}` : 'Signed in') : 'Not signed in'
  const initials = name.split(/\s+/).map((word) => word[0]).join('').slice(0, 2).toUpperCase()

  async function signOut() {
    setOpen(false)
    await auth.signOut()
    navigate('/signed-out', { replace: true })
  }

  return (
    <div style={{ position: 'relative' }} ref={ref} onKeyDown={(e) => { if (e.key === 'Escape') setOpen(false) }}>
      <button type="button" className="user-button" aria-haspopup="menu" aria-expanded={open} onClick={() => setOpen((v) => !v)}>
        <span className="avatar">{initials}</span>
        <span className="user-name"><span>{name}</span><span className="user-role">{role}</span></span>
        <Icon name="chevronDown" className="nav-icon" />
      </button>
      <AnimatePresence>
        {open && (
          <motion.div className="popover user-menu" role="menu" aria-label="User menu" initial={{ opacity: 0, y: -4 }} animate={{ opacity: 1, y: 0 }} exit={{ opacity: 0, y: -4 }} transition={{ duration: 0.15 }}>
            <div className="user-menu-head">
              {auth.signedIn
                ? <><span>Signed in as {name}</span><span className="mono muted" style={{ fontSize: 12 }}>{auth.user.username}</span></>
                : <><span>Not signed in</span><span className="muted" style={{ fontSize: 12 }}>Sign-in comes with the backend step. The name {name} is set in Settings.</span></>}
            </div>
            <Link role="menuitem" className="user-menu-item" to="/settings" onClick={() => setOpen(false)}><Icon name="settings" />Settings</Link>
            <button role="menuitem" type="button" className="user-menu-item" onClick={signOut}><Icon name="logout" />Sign out</button>
          </motion.div>
        )}
      </AnimatePresence>
    </div>
  )
}

export default function TopBar() {
  const data = useFilteredData()
  const imports = useImports()

  return (
    <header className="topbar">
      <FilterMenu sessions={data.sessions} />
      <div className="topbar-spacer" />
      <div className="topbar-group">
        <SourceStatus data={data} flowFiles={imports.flowSets.length} />
        {data.mode !== 'files' && (
          <button className="live-toggle" onClick={() => data.setLive(!data.live)} aria-pressed={!data.live}
            aria-label={data.live ? 'Pause updates' : 'Resume updates'} title={data.live ? 'Pause updates' : 'Resume updates'}>
            <Icon name={data.live ? 'pause' : 'play'} className="" />
          </button>
        )}
      </div>
      <NotificationCenter notifications={data.notifications} onRead={data.markNotificationsRead} />
      <UserMenu />
    </header>
  )
}
