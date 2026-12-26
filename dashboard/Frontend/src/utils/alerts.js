// Groups malicious flows into alerts the way Security Onion groups events by rule:
// same label (as the pipeline wrote it), same source and same destination = one alert.
// Severity is the worst severity found on the grouped records; flow CSVs carry none.
import { labelText, SEVERITY_RANK, worseSeverity } from './labels'

function shortHash(text) {
  let hash = 5381
  for (let i = 0; i < text.length; i += 1) hash = ((hash << 5) + hash + text.charCodeAt(i)) >>> 0
  return hash.toString(36).toUpperCase().padStart(6, '0').slice(-6)
}

export function alertIdFromKey(key) {
  return `ALR-${shortHash(key)}`
}

export function alertKey(flow) {
  return `${labelText(flow.label)}|${flow.srcIp}|${flow.dstIp}`
}

export function groupAlerts(flows) {
  const groups = new Map()
  for (const flow of flows) {
    if (!flow.malicious) continue
    const key = alertKey(flow)
    let group = groups.get(key)
    if (!group) {
      group = {
        id: alertIdFromKey(key),
        key,
        label: flow.label,
        severity: null,
        srcIp: flow.srcIp,
        dstIp: flow.dstIp,
        ports: new Set(),
        flows: [],
        packets: null,
        bytes: null,
        firstSeenMs: null,
        lastSeenMs: null,
        sessions: new Set(),
      }
      groups.set(key, group)
    }
    group.flows.push(flow)
    group.severity = worseSeverity(group.severity, flow.severity)
    if (flow.dstPort != null) group.ports.add(flow.dstPort)
    if (flow.packets != null) group.packets = (group.packets ?? 0) + flow.packets
    if (flow.bytes != null) group.bytes = (group.bytes ?? 0) + flow.bytes
    if (flow.tsMs != null && !Number.isNaN(flow.tsMs)) {
      group.firstSeenMs = group.firstSeenMs == null ? flow.tsMs : Math.min(group.firstSeenMs, flow.tsMs)
      group.lastSeenMs = group.lastSeenMs == null ? flow.tsMs : Math.max(group.lastSeenMs, flow.tsMs)
    }
    group.sessions.add(flow.session)
  }
  return [...groups.values()].map((group) => ({
    ...group,
    ports: [...group.ports].sort((a, b) => a - b),
    sessions: [...group.sessions],
  }))
}

export function portsText(ports) {
  if (!ports.length) return '–'
  if (ports.length === 1) return String(ports[0])
  if (ports.length <= 3) return ports.join(', ')
  return `${ports.length} ports`
}

export const ALERT_SORTS = {
  newest: (a, b) => (b.lastSeenMs ?? 0) - (a.lastSeenMs ?? 0),
  severity: (a, b) => ((SEVERITY_RANK[b.severity] ?? -1) - (SEVERITY_RANK[a.severity] ?? -1)) || ((b.lastSeenMs ?? 0) - (a.lastSeenMs ?? 0)),
  flows: (a, b) => b.flows.length - a.flows.length,
}
