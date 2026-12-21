// Reads flow CSV files that the NetGuard pipeline already produced from PCAPs:
//  - CICFlowMeter output (*.pcap_Flow.csv): "Src IP", "Dst Port", "Timestamp", ..., "Label"
//  - src/flow_extractor.py output: "source ip", "destination port", "flow start us", ...
//  - CIC-IDS style files with spaces around the names (" Source IP", " Label").
// Values are copied as they are. A column the file does not have stays empty; nothing is filled in.
import { flowStatus } from '../utils/normalize'
import { protocolName } from '../utils/network'

const COLUMNS = {
  flowId: ['flow id'],
  srcIp: ['src ip', 'source ip'],
  srcPort: ['src port', 'source port'],
  dstIp: ['dst ip', 'destination ip'],
  dstPort: ['dst port', 'destination port'],
  protocol: ['protocol'],
  timestamp: ['timestamp'],
  startUs: ['flow start us'],
  durationUs: ['flow duration'],
  fwdPackets: ['tot fwd pkts', 'total fwd packets'],
  bwdPackets: ['tot bwd pkts', 'total backward packets', 'total bwd packets'],
  fwdBytes: ['totlen fwd pkts', 'total length of fwd packets'],
  bwdBytes: ['totlen bwd pkts', 'total length of bwd packets'],
  label: ['label'],
  session: ['session_id'],
}

export const REQUIRED = ['srcIp', 'dstIp']

export function splitLine(line) {
  if (!line.includes('"')) return line.split(',')
  const out = []
  let field = ''
  let quoted = false
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i]
    if (quoted) {
      if (ch === '"' && line[i + 1] === '"') { field += '"'; i += 1 }
      else if (ch === '"') quoted = false
      else field += ch
    } else if (ch === '"') quoted = true
    else if (ch === ',') { out.push(field); field = '' }
    else field += ch
  }
  out.push(field)
  return out
}

function toNumber(text) {
  if (text == null) return null
  const trimmed = text.trim()
  if (trimmed === '' || /^(nan|inf|-inf|infinity)$/i.test(trimmed)) return null
  const value = Number(trimmed)
  return Number.isFinite(value) ? value : null
}

// CICFlowMeter writes "27/10/2026 12:54:29 PM" (day first, local time, no time zone).
// CIC-IDS 2017 files use "7/7/2017 3:30" (month first). ISO text is also accepted.
function parseTimestamp(text) {
  if (!text) return null
  const value = text.trim()
  const dmy = value.match(/^(\d{1,2})\/(\d{1,2})\/(\d{4})[ T](\d{1,2}):(\d{2})(?::(\d{2}))?(?:\.(\d+))?\s*(AM|PM)?$/i)
  if (dmy) {
    let [, a, b, year, hour, minute, second = '0', fraction = '0', meridiem] = dmy
    let day = Number(a)
    let month = Number(b)
    if (month > 12 && day <= 12) [day, month] = [month, day]
    let h = Number(hour)
    if (meridiem) {
      if (meridiem.toUpperCase() === 'PM' && h < 12) h += 12
      if (meridiem.toUpperCase() === 'AM' && h === 12) h = 0
    }
    const ms = Number(`0.${fraction}`) * 1000
    return new Date(Number(year), month - 1, day, h, Number(minute), Number(second), ms).getTime()
  }
  // Only ISO-style dates; Date.parse would read "0" or "12" as a year.
  if (!/^\d{4}-\d{2}-\d{2}/.test(value)) return null
  const parsed = Date.parse(value.replace(' ', 'T'))
  return Number.isNaN(parsed) ? null : parsed
}

const IPV4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/

function isIp(text) {
  if (!text) return false
  const v4 = text.match(IPV4)
  if (v4) return v4.slice(1).every((part) => Number(part) <= 255)
  return /^[0-9a-f:]+$/i.test(text) && text.includes(':')
}

function findColumns(header) {
  const names = header.map((name) => name.trim().toLowerCase())
  const index = {}
  for (const [key, aliases] of Object.entries(COLUMNS)) {
    const position = names.findIndex((name) => aliases.includes(name))
    if (position >= 0) index[key] = position
  }
  return index
}

// Returns { flows, columns, found, missing, warnings }.
export function parseFlowCsv(text, fileName) {
  const lines = text.split(/\r?\n/)
  const header = splitLine(lines[0] ?? '').map((name) => name.trim())
  const index = findColumns(header)
  const missingRequired = REQUIRED.filter((key) => !(key in index))
  if (missingRequired.length) {
    throw new Error(`${fileName}: not a flow CSV. It has no ${missingRequired.map((key) => COLUMNS[key][0]).join(' / ')} column.`)
  }
  // Column names the file lacks, as people know them. Timestamp and flow start are alternatives.
  const missing = Object.keys(COLUMNS)
    .filter((key) => !(key in index) && !['session', 'flowId', 'timestamp', 'startUs'].includes(key))
    .map((key) => COLUMNS[key][0])
  if (!('timestamp' in index) && !('startUs' in index)) missing.push('timestamp')
  const warnings = []
  const flows = []
  let badRows = 0
  let badIps = 0
  let noTime = 0
  for (let row = 1; row < lines.length; row += 1) {
    const line = lines[row]
    if (!line) continue
    const cells = splitLine(line)
    if (cells.length < header.length - 1) { badRows += 1; continue }
    const get = (key) => (key in index ? cells[index[key]]?.trim() : undefined)
    // Repeated header lines and broken rows (seen in some CICFlowMeter output) are skipped and counted.
    if (!isIp(get('srcIp')) || !isIp(get('dstIp'))) { badIps += 1; continue }
    const startUs = toNumber(get('startUs'))
    const tsMs = startUs != null ? startUs / 1000 : parseTimestamp(get('timestamp'))
    if (tsMs == null) noTime += 1
    const durationUs = toNumber(get('durationUs'))
    const fwdPackets = toNumber(get('fwdPackets'))
    const bwdPackets = toNumber(get('bwdPackets'))
    const fwdBytes = toNumber(get('fwdBytes'))
    const bwdBytes = toNumber(get('bwdBytes'))
    const protoNum = toNumber(get('protocol'))
    const label = 'label' in index ? (get('label') ?? null) : null
    const status = flowStatus({ decision: null, label })
    flows.push({
      id: `${fileName}:${row}`,
      seq: null,
      origin: 'csv',
      session: get('session') || fileName,
      fileName,
      row,
      flowId: get('flowId') ?? null,
      tsMs,
      startMs: tsMs,
      srcIp: get('srcIp'),
      srcPort: toNumber(get('srcPort')),
      dstIp: get('dstIp'),
      dstPort: toNumber(get('dstPort')),
      protoNum,
      proto: protocolName(protoNum),
      durationMs: durationUs != null ? durationUs / 1000 : null,
      fwdPackets,
      bwdPackets,
      packets: fwdPackets != null || bwdPackets != null ? (fwdPackets ?? 0) + (bwdPackets ?? 0) : null,
      fwdBytes,
      bwdBytes,
      bytes: fwdBytes != null || bwdBytes != null ? (fwdBytes ?? 0) + (bwdBytes ?? 0) : null,
      label: label === '' ? null : label,
      status,
      malicious: status === 'malicious',
      severity: null,
      decision: null,
      note: '',
      closeReason: null,
      // The original row, split again only when someone opens the flow.
      line,
      columns: header,
    })
  }
  if (!('label' in index)) warnings.push('No Label column: flows show "Unclassified" and are not counted as benign or malicious.')
  if (!('timestamp' in index) && !('startUs' in index)) warnings.push('No Timestamp column: time charts and time ranges cannot place these flows.')
  else if (noTime) warnings.push(`${noTime === 1 ? '1 row has' : `${noTime.toLocaleString()} rows have`} a timestamp that could not be read.`)
  if ('timestamp' in index && !('startUs' in index)) warnings.push('Timestamps in this file have no time zone; they are shown as written.')
  const rows = (n) => (n === 1 ? '1 row was' : `${n.toLocaleString()} rows were`)
  if (badRows) warnings.push(`${rows(badRows)} skipped because it had fewer cells than the header.`.replace('it had', badRows === 1 ? 'it had' : 'they had'))
  if (badIps) warnings.push(`${rows(badIps)} skipped because Src IP or Dst IP is not an IP address (broken or repeated header rows).`)
  flows.sort((a, b) => (a.tsMs ?? 0) - (b.tsMs ?? 0))
  return { flows, columns: header, found: Object.keys(index), missing, warnings }
}
