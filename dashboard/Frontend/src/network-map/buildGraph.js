// Turns the lab topology plus the current flows and alerts into React Flow nodes and edges.
import { MarkerType } from '@xyflow/react'
import { CAPTURE, DEVICES, SEGMENTS } from '../config/labTopology'
import { labelColor, labelText, worseSeverity } from '../utils/labels'

const ACTIVE_MS = 10 * 60000
const RECENT_MS = 5 * 60000

// Where each segment box sits, and its size. Devices stack inside their segment.
const SEGMENT_BOX = {
  lan_a: { x: 0, y: 0, w: 236, h: 456 },
  servers: { x: 600, y: 0, w: 236, h: 456 },
  lan_b: { x: 150, y: 600, w: 236, h: 296 },
  lan_c: { x: 450, y: 600, w: 236, h: 296 },
}
const ROUTER_POS = { r1: { x: 338, y: 160 }, r2: { x: 188, y: 480 }, r3: { x: 488, y: 480 } }
const CORE_POS = { x: 288, y: 348 }

export function deviceNodeId(ip) {
  const device = DEVICES.find((item) => item.ip === ip || Object.values(item.interfaces ?? {}).includes(ip))
  return device ? `dev-${device.id}` : null
}

// streaming: true only while new data can arrive. Without it nothing animates, because
// historical files or a disconnected service must not look like live activity.
export function buildGraph({ flows, alerts, newestMs, showBenign, streaming }) {
  const now = newestMs ?? Date.now()
  const nodes = []
  const absolute = new Map()

  // Status per device from alerts seen in the last 10 minutes of data. Severity is the
  // records' own; alerts from flow CSVs have none and show as "alert" (amber).
  const severityByIp = new Map()
  const attackingIps = new Set()
  const targetedIps = new Set()
  for (const alert of alerts) {
    if (alert.lastSeenMs == null || alert.lastSeenMs < now - ACTIVE_MS) continue
    for (const ip of [alert.srcIp, alert.dstIp]) {
      severityByIp.set(ip, worseSeverity(severityByIp.get(ip) === 'alert' ? null : severityByIp.get(ip), alert.severity) ?? 'alert')
    }
    attackingIps.add(alert.srcIp)
    targetedIps.add(alert.dstIp)
  }
  const lastSeen = new Map()
  for (const flow of flows) {
    if (flow.tsMs == null) continue
    for (const ip of [flow.srcIp, flow.dstIp]) lastSeen.set(ip, Math.max(lastSeen.get(ip) ?? 0, flow.tsMs))
  }

  for (const segment of SEGMENTS) {
    const box = SEGMENT_BOX[segment.id]
    if (!box) continue
    nodes.push({
      id: `seg-${segment.id}`, type: 'segment', position: { x: box.x, y: box.y },
      data: { ...segment, monitored: segment.id === CAPTURE.segment }, style: { width: box.w, height: box.h }, draggable: false, selectable: false, zIndex: 0,
    })
  }
  nodes.push({ id: 'core', type: 'core', position: CORE_POS, data: { text: 'Core 10.10.2.0/24, static routes' }, draggable: false, selectable: false })
  absolute.set('core', { x: CORE_POS.x + 130, y: CORE_POS.y + 20 })

  const counters = {}
  for (const device of DEVICES) {
    const ips = [device.ip, ...Object.values(device.interfaces ?? {})]
    const found = ips.map((ip) => severityByIp.get(ip)).filter(Boolean)
    const severity = found.reduce((worst, value) => (value === 'alert' ? worst ?? 'alert' : worseSeverity(worst === 'alert' ? null : worst, value)), null)
    const seen = Math.max(0, ...ips.map((ip) => lastSeen.get(ip) ?? 0))
    let status = seen ? (seen >= now - RECENT_MS ? 'Active' : 'Idle') : device.type === 'router' ? 'Router' : 'No traffic in the data'
    if (ips.some((ip) => attackingIps.has(ip))) status = 'Source of an active alert'
    if (ips.some((ip) => targetedIps.has(ip))) status = 'Target of an active alert'
    const data = {
      ...device,
      severity,
      status,
      activeAttack: severity != null && streaming,
      unseen: !seen,
      ipText: device.type === 'router' ? Object.values(device.interfaces).join(', ') : device.ip,
    }
    if (device.type === 'router') {
      const pos = ROUTER_POS[device.id]
      nodes.push({ id: `dev-${device.id}`, type: 'device', position: pos, data, zIndex: 2 })
      absolute.set(`dev-${device.id}`, { x: pos.x + 80, y: pos.y + 28 })
      continue
    }
    const box = SEGMENT_BOX[device.segment]
    const index = counters[device.segment] ?? 0
    counters[device.segment] = index + 1
    const pos = { x: 20, y: 50 + index * 80 }
    nodes.push({ id: `dev-${device.id}`, type: 'device', parentId: `seg-${device.segment}`, extent: 'parent', position: pos, data, zIndex: 2 })
    absolute.set(`dev-${device.id}`, { x: box.x + pos.x + 98, y: box.y + pos.y + 28 })
  }

  const link = (id, source, target, sourceHandle, targetHandle, monitored = false) => ({
    id, source, target, sourceHandle, targetHandle, type: 'straight', selectable: false,
    style: monitored ? { stroke: '#3a8fc4', strokeWidth: 2.5 } : { stroke: '#474e55', strokeWidth: 2 }, zIndex: 1,
  })
  const edges = [
    link('l-lana-r1', 'seg-lan_a', 'dev-r1', 'r', 'l'),
    link('l-r1-servers', 'dev-r1', 'seg-servers', 'r', 'l', true),
    link('l-r1-core', 'dev-r1', 'core', 'b', 't'),
    link('l-core-r2', 'core', 'dev-r2', 'b', 't'),
    link('l-core-r3', 'core', 'dev-r3', 'b', 't'),
    link('l-r2-lanb', 'dev-r2', 'seg-lan_b', 'b', 't'),
    link('l-r3-lanc', 'dev-r3', 'seg-lan_c', 'b', 't'),
  ]

  // Who talked to whom, aggregated per device pair.
  const pairs = new Map()
  const outside = new Set()
  for (const flow of flows) {
    const source = deviceNodeId(flow.srcIp)
    const target = deviceNodeId(flow.dstIp)
    if (!source) outside.add(flow.srcIp)
    if (!target) outside.add(flow.dstIp)
    if (!source || !target || source === target) continue
    const key = `${source}>${target}`
    const pair = pairs.get(key) ?? { source, target, total: 0, malicious: 0, labels: new Map(), lastMaliciousMs: 0 }
    pair.total += 1
    if (flow.malicious) {
      pair.malicious += 1
      pair.labels.set(labelText(flow.label), { label: flow.label, count: (pair.labels.get(labelText(flow.label))?.count ?? 0) + 1 })
      if (flow.tsMs != null) pair.lastMaliciousMs = Math.max(pair.lastMaliciousMs, flow.tsMs)
    }
    pairs.set(key, pair)
  }
  for (const [key, pair] of pairs) {
    const from = absolute.get(pair.source)
    const to = absolute.get(pair.target)
    if (!from || !to) continue
    const forward = from.x <= to.x
    if (pair.malicious) {
      const { label } = [...pair.labels.values()].sort((a, b) => b.count - a.count)[0]
      const color = labelColor(label)
      const recent = pair.lastMaliciousMs >= now - ACTIVE_MS
      edges.push({
        id: `c-${key}`, source: pair.source, target: pair.target, sourceHandle: forward ? 'r' : 'l', targetHandle: forward ? 'l' : 'r',
        animated: recent && streaming, label: `${labelText(label)} (${pair.malicious})`, zIndex: 3,
        style: { stroke: color, strokeWidth: recent ? 2.4 : 1.6, opacity: recent ? 1 : 0.6 },
        markerEnd: { type: MarkerType.ArrowClosed, color, width: 16, height: 16 },
        labelStyle: { fill: color }, labelBgPadding: [4, 2], labelBgBorderRadius: 4,
      })
    } else if (showBenign) {
      edges.push({
        id: `c-${key}`, source: pair.source, target: pair.target, sourceHandle: forward ? 'r' : 'l', targetHandle: forward ? 'l' : 'r',
        zIndex: 1, style: { stroke: '#4db8f5', strokeWidth: 1, opacity: 0.28, strokeDasharray: '4 4' },
      })
    }
  }
  return { nodes, edges, outside: [...outside].filter(Boolean) }
}
