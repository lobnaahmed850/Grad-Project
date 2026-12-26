// Global filters: capture session, time range, source/destination IP, protocol, label.
// Set from the Filters button in the top bar; they apply on every page. Time ranges count back
// from the newest record, so an older capture or flow file still shows up.
import { createContext, useContext, useMemo, useState } from 'react'
import { useNetGuardData } from './useNetGuardData'
import { groupAlerts } from '../utils/alerts'
import { labelText } from '../utils/labels'

export const TIME_RANGES = [
  { id: 'all', text: 'All', ms: null },
  { id: '5m', text: '5 min', ms: 5 * 60000 },
  { id: '15m', text: '15 min', ms: 15 * 60000 },
  { id: '1h', text: '1 hour', ms: 3600000 },
  { id: '6h', text: '6 hours', ms: 6 * 3600000 },
  { id: '24h', text: '24 hours', ms: 24 * 3600000 },
]

const EMPTY = { session: 'all', range: 'all', window: null, srcIp: '', dstIp: '', proto: 'all', label: 'all' }

const FiltersContext = createContext(null)

export function FiltersProvider({ children }) {
  const [filters, setFilters] = useState(EMPTY)
  const value = useMemo(() => ({
    filters,
    setFilter: (key, val) => setFilters((current) => ({
      ...current,
      [key]: val,
      // Picking a preset clears a brushed window, and the other way round.
      ...(key === 'range' ? { window: null } : {}),
      ...(key === 'window' && val ? { range: 'all' } : {}),
    })),
    clearFilters: () => setFilters(EMPTY),
    activeCount: ['srcIp', 'dstIp'].filter((key) => filters[key]).length
      + ['proto', 'label', 'session', 'range'].filter((key) => filters[key] !== 'all').length,
  }), [filters])
  return <FiltersContext.Provider value={value}>{children}</FiltersContext.Provider>
}

export function useFilters() {
  return useContext(FiltersContext)
}

// The time window the filters select: { fromMs, toMs } with nulls for open ends.
export function timeWindow(filters, newestMs) {
  if (filters.window) return filters.window
  const range = TIME_RANGES.find((item) => item.id === filters.range)
  return { fromMs: range?.ms != null && newestMs != null ? newestMs - range.ms : null, toMs: null }
}

function inWindow(tsMs, { fromMs, toMs }) {
  if (fromMs == null && toMs == null) return true
  if (tsMs == null || Number.isNaN(tsMs)) return false
  return (fromMs == null || tsMs >= fromMs) && (toMs == null || tsMs <= toMs)
}

function matches(flow, filters, window) {
  if (filters.session !== 'all' && flow.session !== filters.session) return false
  if (!inWindow(flow.tsMs, window)) return false
  if (filters.srcIp && !flow.srcIp?.includes(filters.srcIp.trim())) return false
  if (filters.dstIp && !flow.dstIp?.includes(filters.dstIp.trim())) return false
  if (filters.proto !== 'all' && flow.proto !== filters.proto) return false
  if (filters.label !== 'all' && labelText(flow.label) !== filters.label) return false
  return true
}

// The data every page reads: records after the global filters, plus grouped alerts with the
// analyst status the service stored for them (open when there is none).
export function useFilteredData() {
  const data = useNetGuardData()
  const { filters } = useFilters()
  return useMemo(() => {
    const window = timeWindow(filters, data.newestMs)
    const flows = data.flows.filter((flow) => matches(flow, filters, window))
    const logs = data.logs.filter((log) => (filters.session === 'all' || log.session === filters.session) && inWindow(log.tsMs, window))
    const sessions = [...new Set([...data.flows, ...data.logs].map((item) => item.session))].sort()
    const statuses = data.alertStatus.map
    const alerts = groupAlerts(flows).map((alert) => {
      const stored = statuses.get(alert.key)
      return { ...alert, status: stored?.status ?? 'open', statusBy: stored?.analyst ?? null, statusAt: stored?.updated ?? null }
    })
    return { ...data, flows, logs, alerts, sessions, window, fromMs: window.fromMs }
  }, [data, filters])
}
