// Runs the dashboard's own page calculations on flows from the backend API and prints the results as JSON.
// tests/test_stats_parity.py compares them with /api/overview, /api/analytics, /api/devices, /api/map.
//
// Imported as they are: Frontend/src/utils/stats.js, alerts.js, deviceStats.js, devices.js, labels.js, network.js and
// Frontend/src/network-map/buildGraph.js. The parts that live inside React components (the useMemo blocks of
// OverviewPage, AnalyticsPage, DeviceDetailPage, summarize() of ComparePeriods, and matches()/timeWindow() of
// useFilters.jsx) can't be imported without React, so they are copied below unchanged. Keep them in step.
//
// stdin: {"flows": [API flow JSON, oldest first], "statuses": {alert key: status}, "filters": {...}, "device": ip}
import { readFileSync } from 'node:fs'
import { fileURLToPath, pathToFileURL } from 'node:url'
import path from 'node:path'
import { registerHooks } from 'node:module'

registerHooks({
  resolve(specifier, context, next) {
    // buildGraph.js needs only MarkerType from React Flow; the frontend's node_modules may not be installed.
    if (specifier === '@xyflow/react') return { url: 'data:text/javascript,export const MarkerType = { ArrowClosed: "arrowclosed" }', shortCircuit: true }
    try {
      return next(specifier, context)
    } catch (error) {
      if (error.code === 'ERR_MODULE_NOT_FOUND' && specifier.startsWith('.')) return next(`${specifier}.js`, context)
      throw error
    }
  },
})

const here = path.dirname(fileURLToPath(import.meta.url))
const src = (file) => import(pathToFileURL(path.resolve(here, '../../../Frontend/src', file)).href)
const { countBy, histogram, labelsIn, labelSeries, sumBy, sumByKey, timeBuckets, topEntries, uniqueCount } = await src('utils/stats.js')
const { groupAlerts } = await src('utils/alerts.js')
const { labelText } = await src('utils/labels.js')
const { deviceRows } = await src('utils/deviceStats.js')
const { deviceInfo } = await src('utils/devices.js')
const { buildGraph } = await src('network-map/buildGraph.js')

const input = JSON.parse(readFileSync(0, 'utf8'))

// API flow -> the dashboard's flow shape (what phase 9 will do in the browser).
const allFlows = input.flows.map((f) => ({
  id: f.id, session: f.run_id, tsMs: f.ts_ms, srcIp: f.src_ip, srcPort: f.src_port, dstIp: f.dst_ip, dstPort: f.dst_port,
  proto: f.protocol, durationMs: f.duration_ms, packets: f.packets, bytes: f.bytes, label: f.label, status: f.status,
  malicious: f.status === 'malicious', severity: null,
}))
let newestMs = null
for (const item of allFlows) if (item.tsMs != null) newestMs = newestMs == null ? item.tsMs : Math.max(newestMs, item.tsMs)

// ---- copied from Frontend/src/hooks/useFilters.jsx -------------------------------------------------------------
const TIME_RANGES = [
  { id: 'all', text: 'All', ms: null }, { id: '5m', text: '5 min', ms: 5 * 60000 }, { id: '15m', text: '15 min', ms: 15 * 60000 },
  { id: '1h', text: '1 hour', ms: 3600000 }, { id: '6h', text: '6 hours', ms: 6 * 3600000 }, { id: '24h', text: '24 hours', ms: 24 * 3600000 },
]
function timeWindow(filters, newestMs) {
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
const filters = { session: 'all', range: 'all', window: null, srcIp: '', dstIp: '', proto: 'all', label: 'all', ...input.filters }
const window = timeWindow(filters, newestMs)
const flows = allFlows.filter((flow) => matches(flow, filters, window))
const alerts = groupAlerts(flows).map((alert) => ({ ...alert, status: input.statuses[alert.key] ?? 'open' }))

// ---- copied from OverviewPage.jsx (useMemo) ------------------------------------------------------------
function overview() {
  const malicious = flows.filter((flow) => flow.malicious)
  const series = labelSeries(labelsIn(flows))
  const lastSeenByIp = new Map()
  for (const flow of flows) {
    for (const ip of [flow.srcIp, flow.dstIp]) {
      if (ip && flow.tsMs != null) lastSeenByIp.set(ip, Math.max(lastSeenByIp.get(ip) ?? 0, flow.tsMs))
    }
  }
  const bytesByProto = new Map()   // ProtocolTable
  for (const flow of flows) if (flow.bytes != null) bytesByProto.set(flow.proto, (bytesByProto.get(flow.proto) ?? 0) + flow.bytes)
  return {
    flows: flows.length,
    malicious: malicious.length,
    series: series.map((s) => s.name),
    buckets: timeBuckets(flows, series).rows,
    packets: sumBy(flows, (flow) => flow.packets),
    bytes: sumBy(flows, (flow) => flow.bytes),
    withBytes: flows.filter((flow) => flow.bytes != null).length,
    maliciousShare: flows.length ? malicious.length / flows.length : null,
    openAlerts: alerts.filter((alert) => alert.status !== 'closed').length,
    alerts: alerts.length,
    sources: uniqueCount(flows, (flow) => flow.srcIp),
    targets: uniqueCount(flows, (flow) => flow.dstIp),
    topSources: topEntries(countBy(flows, (flow) => flow.srcIp), 6),
    topTargets: topEntries(countBy(flows, (flow) => flow.dstIp), 6),
    topPorts: topEntries(countBy(flows.filter((flow) => flow.dstPort != null), (flow) => flow.dstPort), 6),
    protocols: topEntries(countBy(flows, (flow) => flow.proto ?? 'Other'), 6).map(([p, n]) => [p, n, bytesByProto.get(p) ?? null]),
    latestAlerts: [...alerts].sort((a, b) => (b.lastSeenMs ?? 0) - (a.lastSeenMs ?? 0)).slice(0, 6).map((a) => [a.id, a.flows.length, a.lastSeenMs]),
    latestSuspicious: malicious.slice(-8).reverse().map((f) => f.id),
    activeDevices: [...lastSeenByIp.entries()].sort((a, b) => b[1] - a[1]).slice(0, 8),
  }
}

// ---- copied from AnalyticsPage.jsx (useMemo) -----------------------------------------------------------
const DURATION_EDGES = [0, 1, 10, 100, 1000, 10000, 60000, Infinity]
function analytics() {
  const malicious = flows.filter((flow) => flow.malicious)
  const attackSeries = labelSeries(labelsIn(malicious))
  const byLabel = countBy(malicious, (flow) => labelText(flow.label))
  const buckets = timeBuckets(flows, attackSeries).rows
  const protocols = new Map()
  for (const flow of flows) {
    const key = flow.proto ?? 'Other'
    const row = protocols.get(key) ?? { proto: key, flows: 0, packets: 0, bytes: null, malicious: 0 }
    row.flows += 1
    row.packets += flow.packets ?? 0
    if (flow.bytes != null) row.bytes = (row.bytes ?? 0) + flow.bytes
    if (flow.malicious) row.malicious += 1
    protocols.set(key, row)
  }
  const labels = new Map()
  for (const flow of flows) {
    const key = labelText(flow.label)
    const row = labels.get(key) ?? { key, label: flow.label, status: flow.status, flows: 0, packets: 0, bytes: null, sources: new Set(), targets: new Set(), first: null, last: null }
    row.flows += 1
    row.packets += flow.packets ?? 0
    if (flow.bytes != null) row.bytes = (row.bytes ?? 0) + flow.bytes
    row.sources.add(flow.srcIp)
    row.targets.add(flow.dstIp)
    if (flow.tsMs != null) {
      row.first = row.first == null ? flow.tsMs : Math.min(row.first, flow.tsMs)
      row.last = row.last == null ? flow.tsMs : Math.max(row.last, flow.tsMs)
    }
    labels.set(key, row)
  }
  const durations = histogram(flows.map((flow) => flow.durationMs), DURATION_EDGES)
  return {
    attackSeries: attackSeries.map((s) => s.name),
    buckets,
    distribution: attackSeries.map((item) => [item.name, byLabel.get(item.name) ?? 0]),
    packets: sumBy(flows, (flow) => flow.packets),
    bytes: sumBy(flows, (flow) => flow.bytes),
    labelCount: labels.size,
    topAttackers: topEntries(countBy(malicious, (flow) => flow.srcIp), 6),
    talkersBytes: topEntries(sumByKey(flows, (flow) => flow.srcIp, (flow) => flow.bytes), 6),
    talkersPackets: topEntries(sumByKey(flows, (flow) => flow.srcIp, (flow) => flow.packets), 6),
    destinations: topEntries(countBy(flows, (flow) => flow.dstIp), 6),
    ports: topEntries(countBy(flows.filter((flow) => flow.dstPort != null), (flow) => flow.dstPort), 6),
    targetPorts: topEntries(countBy(malicious, (flow) => flow.dstPort), 6),
    durations: durations.map((row) => row.count),
    hasDurations: flows.some((flow) => flow.durationMs != null),
    protocols: [...protocols.values()],
    labels: [...labels.values()].map((row) => ({ ...row, sources: row.sources.size, targets: row.targets.size })),
    sourcesCount: uniqueCount(flows, (flow) => flow.srcIp),
  }
}

// ---- copied from analytics/ComparePeriods.jsx (summarize) ----------------------------------------------
function summarize(list) {
  const durations = list.map((flow) => flow.durationMs).filter((value) => value != null)
  return {
    flows: list.length, packets: sumBy(list, (flow) => flow.packets), bytes: sumBy(list, (flow) => flow.bytes),
    malicious: list.filter((flow) => flow.malicious).length, sources: uniqueCount(list, (flow) => flow.srcIp),
    targets: uniqueCount(list, (flow) => flow.dstIp),
    protocol: topEntries(countBy(list, (flow) => flow.proto), 1)[0]?.[0] ?? null,
    port: topEntries(countBy(list.filter((flow) => flow.dstPort != null), (flow) => flow.dstPort), 1)[0]?.[0] ?? null,
    duration: durations.length ? durations.reduce((a, b) => a + b, 0) / durations.length : null,
  }
}
function compareWindow() {   // the "Time windows" mode of ComparePeriods
  const timed = allFlows.filter((flow) => flow.tsMs != null && (filters.session === 'all' || flow.session === filters.session))
  if (!timed.length) return null
  const first = timed[0].tsMs
  const last = newestMs ?? timed.at(-1).tsMs
  const selected = timeWindow(filters, newestMs)
  const to = selected.toMs ?? last
  const from = selected.fromMs ?? first + (last - first) / 2
  const length = Math.max(1, to - from)
  const inRange = (start, end) => timed.filter((flow) => flow.tsMs >= start && flow.tsMs <= end)
  return { a: summarize(inRange(from, to)), b: summarize(inRange(from - length, from - 1)) }
}

// ---- copied from DeviceDetailPage.jsx (useMemo, without logs) ------------------------------------------
function deviceDetail(ip, withBenign) {
  const device = deviceInfo(ip)
  const ips = new Set([device.ip, ...Object.values(device.interfaces ?? {})])
  const mine = flows.filter((flow) => ips.has(flow.srcIp) || ips.has(flow.dstIp))
  const malicious = mine.filter((flow) => flow.malicious)
  const myAlerts = alerts.filter((alert) => ips.has(alert.srcIp) || ips.has(alert.dstIp)).sort((a, b) => (b.lastSeenMs ?? 0) - (a.lastSeenMs ?? 0))
  const partners = new Map()
  for (const flow of mine) {
    const outbound = ips.has(flow.srcIp)
    const peer = outbound ? flow.dstIp : flow.srcIp
    const row = partners.get(peer) ?? { ip: peer, out: 0, in: 0, malicious: 0, ports: new Map() }
    if (outbound) row.out += 1
    else row.in += 1
    if (flow.malicious) row.malicious += 1
    const port = flow.dstPort
    if (port != null) row.ports.set(port, (row.ports.get(port) ?? 0) + 1)
    partners.set(peer, row)
  }
  const timeline = (withBenign ? mine : malicious).map((flow) => ({ kind: 'flow', tsMs: flow.tsMs, flow }))
    .sort((a, b) => (b.tsMs ?? 0) - (a.tsMs ?? 0)).slice(0, 60)
  const series = labelSeries(labelsIn(mine))
  return {
    flows: mine.length, malicious: malicious.length, alerts: myAlerts.map((a) => a.id),
    benign: mine.filter((flow) => flow.status === 'benign').length,
    buckets: timeBuckets(mine, series).rows, series: series.map((s) => s.name),
    packets: sumBy(mine, (flow) => flow.packets), bytes: sumBy(mine, (flow) => flow.bytes),
    partners: [...partners.values()].map((row) => ({ ip: row.ip, out: row.out, in: row.in, total: row.in + row.out, malicious: row.malicious, topPorts: [...row.ports.entries()].sort((a, b) => b[1] - a[1]).slice(0, 3).map(([port]) => port) })),
    lastSeenMs: mine.reduce((max, flow) => (flow.tsMs != null && flow.tsMs > (max ?? -Infinity) ? flow.tsMs : max), null),
    timeline: timeline.map((item) => item.flow.id),
  }
}

// ---- imported as is ------------------------------------------------------------------------------------
const devices = deviceRows(flows, alerts, []).map((d) => ({
  id: d.id, ip: d.ip, type: d.type, segment: d.segment, known: d.known, ips: [...d.ips], flows: d.flows,
  malicious: d.malicious, packets: d.packets, bytes: d.bytes, alerts: d.alerts, lastSeenMs: d.lastSeenMs,
}))
const graph = buildGraph({ flows, alerts, newestMs, showBenign: true, streaming: false })
const mapOut = {
  devices: graph.nodes.filter((n) => n.type === 'device').map((n) => ({ id: n.data.id, status: n.data.status, alert: n.data.severity != null })),
  links: graph.edges.filter((e) => e.id.startsWith('c-')).map((e) => ({ id: e.id, label: e.label ?? null, animated: Boolean(e.animated), malicious: Boolean(e.markerEnd) })),
  outside: graph.outside,
}

console.log(JSON.stringify({
  newestMs, overview: overview(), analytics: analytics(), compare: compareWindow(), devices, map: mapOut,
  device: input.device ? deviceDetail(input.device, Boolean(input.withBenign)) : null,
}))
