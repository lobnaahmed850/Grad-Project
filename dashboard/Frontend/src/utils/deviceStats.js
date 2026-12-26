// Per-device totals for the Devices page.
import { DEVICES } from '../config/labTopology'
import { deviceInfo } from './devices'
import { worseSeverity } from './labels'

export function deviceRows(flows, alerts, logs) {
  const rows = new Map()
  const ensure = (ip) => {
    const info = deviceInfo(ip)
    const key = info.known ? info.id : ip
    if (!rows.has(key)) rows.set(key, { ...info, ips: new Set([info.ip, ...Object.values(info.interfaces ?? {})]), flows: 0, malicious: 0, packets: 0, bytes: null, alerts: 0, worst: null, lastSeenMs: null, logs: 0 })
    return rows.get(key)
  }
  for (const device of DEVICES) ensure(device.ip)
  for (const flow of flows) {
    for (const ip of [flow.srcIp, flow.dstIp]) {
      if (!ip) continue
      const row = ensure(ip)
      row.flows += 1
      row.packets += flow.packets ?? 0
      if (flow.malicious) row.malicious += 1
      if (flow.tsMs != null) row.lastSeenMs = Math.max(row.lastSeenMs ?? 0, flow.tsMs)
      if (flow.bytes != null) row.bytes = (row.bytes ?? 0) + flow.bytes
    }
  }
  for (const alert of alerts) {
    for (const ip of new Set([alert.srcIp, alert.dstIp])) {
      const row = ensure(ip)
      row.alerts += 1
      row.worst = worseSeverity(row.worst, alert.severity)
    }
  }
  for (const log of logs) {
    if (log.hostIp) ensure(log.hostIp).logs += 1
  }
  return [...rows.values()]
}
