// NetGuard service records (netguard-alert-v1) -> the flow and log shapes the pages use.
// event_source "ml" = flows the sensor classified; "flow" = flows extracted from a capture and
// never classified (decision "unclassified"); "syslog" = device logs.
// Every value is copied from the record. Nothing is computed that the pipeline did not produce,
// apart from sums (fwd + bwd packets) and unit changes (microseconds -> milliseconds).
import { isBenignLabel, isUnclassified } from './labels'
import { protocolName } from './network'

export function num(value) {
  return typeof value === 'number' && Number.isFinite(value) ? value : null
}

function sum(a, b) {
  return a != null || b != null ? (a ?? 0) + (b ?? 0) : null
}

// benign | malicious | unclassified, from the pipeline's decision or the label it wrote.
export function flowStatus({ decision, label }) {
  if (decision === 'alert') return 'malicious'
  if (decision === 'benign') return 'benign'
  if (decision === 'unclassified') return 'unclassified'
  if (isUnclassified(label)) return 'unclassified'
  return isBenignLabel(label) ? 'benign' : 'malicious'
}

export const NO_SESSION = '(no run id)'

export function recordToFlow(event, origin = 'service') {
  const ev = event.evidence ?? {}
  const startUs = num(ev.flow_start_us)
  const endUs = num(ev.flow_end_us)
  const tsMs = Date.parse(event.timestamp)
  const fwd = num(ev.forward_packets)
  const bwd = num(ev.backward_packets)
  const label = ev.attack_type ?? null
  const status = flowStatus({ decision: event.decision, label })
  return {
    id: event.alert_id,
    seq: event.sequence ?? null,
    origin,
    session: event.run_id ?? NO_SESSION,
    tsMs,
    startMs: startUs != null ? startUs / 1000 : null,
    srcIp: event.source_ip,
    srcPort: num(ev.source_port),
    dstIp: event.destination_ip,
    dstPort: num(ev.destination_port),
    protoNum: num(ev.protocol),
    proto: protocolName(ev.protocol),
    durationMs: startUs != null && endUs != null ? (endUs - startUs) / 1000 : null,
    fwdPackets: fwd,
    bwdPackets: bwd,
    packets: sum(fwd, bwd),
    fwdBytes: num(ev.forward_bytes),
    bwdBytes: num(ev.backward_bytes),
    bytes: sum(num(ev.forward_bytes), num(ev.backward_bytes)),
    captureFile: ev.capture_file ?? null,
    label,
    status,
    malicious: status === 'malicious',
    severity: event.severity ?? null,
    decision: event.decision ?? null,
    note: event.explanation ?? '',
    closeReason: ev.close_reason ?? null,
    raw: event,
  }
}

export function recordToLog(event) {
  const ev = event.evidence ?? {}
  const parser = ev.parser?.name ?? null
  return {
    id: event.alert_id,
    seq: event.sequence ?? null,
    session: event.run_id ?? NO_SESSION,
    tsMs: Date.parse(event.timestamp),
    host: event.source_ip,
    // The device that sent the log (source_ip can be a login source instead).
    hostIp: ev.host?.ip ?? event.source_ip,
    hostName: ev.host?.name ?? null,
    dstIp: event.destination_ip,
    severity: event.severity,
    category: event.category,
    decision: event.decision,
    message: event.explanation ?? ev.message ?? '',
    os: ev.host?.os?.family ?? (parser === 'cisco_ios' ? 'cisco' : null),
    parser,
    dataset: ev.event?.dataset ?? null,
    code: ev.event?.code ?? null,
    action: ev.event?.action ?? null,
    outcome: ev.event?.outcome ?? null,
    user: ev.user?.name ?? null,
    process: ev.process?.name ?? null,
    raw: event,
  }
}

// Splits service records by source; each list sorted oldest first.
export function splitRecords(events, origin = 'service') {
  const flows = []
  const logs = []
  for (const event of events) {
    if (event.event_source === 'ml' || event.event_source === 'flow') flows.push(recordToFlow(event, origin))
    else if (event.event_source === 'syslog') logs.push(recordToLog(event))
  }
  flows.sort((a, b) => a.tsMs - b.tsMs)
  logs.sort((a, b) => a.tsMs - b.tsMs)
  return { flows, logs }
}

export function maxSequence(events, current = 0) {
  return events.reduce((max, event) => Math.max(max, event.sequence ?? 0), current)
}
