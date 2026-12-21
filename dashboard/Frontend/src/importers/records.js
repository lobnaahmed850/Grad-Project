// Reads netguard-alert-v1 records saved from the NetGuard service, for example:
//   curl -H "Authorization: Bearer $NETGUARD_TOKEN" "http://127.0.0.1:8090/api/events?limit=1000" > events.json
// Accepts the /api/events answer ({ "events": [...] }), a plain JSON array, or one record per line (JSONL).
import { maxSequence, splitRecords } from '../utils/normalize'

const SCHEMA = 'netguard-alert-v1'

function readJson(text, fileName) {
  const trimmed = text.trim()
  if (!trimmed) return []
  if (trimmed.startsWith('[') || trimmed.startsWith('{')) {
    let value
    let parsed = true
    try {
      value = JSON.parse(trimmed)
    } catch (error) {
      // Not one JSON value: maybe one record per line (below).
      if (!trimmed.includes('\n')) throw new Error(`${fileName}: ${error.message}`, { cause: error })
      parsed = false
    }
    if (parsed) {
      if (Array.isArray(value)) return value
      if (Array.isArray(value?.events)) return value.events
      if (value?.schema_version) return [value]
      throw new Error(`${fileName}: JSON with no "events" list.`)
    }
  }
  return trimmed.split(/\r?\n/).filter(Boolean).map((line, i) => {
    try {
      return JSON.parse(line)
    } catch {
      throw new Error(`${fileName}: line ${i + 1} is not JSON.`)
    }
  })
}

// Returns { flows, logs, warnings }.
export function parseRecordsFile(text, fileName) {
  const items = readJson(text, fileName)
  const records = items.filter((item) => item && item.schema_version === SCHEMA && (item.event_source === 'ml' || item.event_source === 'syslog'))
  const warnings = []
  const skipped = items.length - records.length
  if (!records.length) throw new Error(`${fileName}: no ${SCHEMA} records found.`)
  if (skipped) warnings.push(`${skipped.toLocaleString()} items were skipped: not ${SCHEMA} records.`)
  const { flows, logs } = splitRecords(records, 'records-file')
  return { flows, logs, warnings, maxSeq: maxSequence(records) }
}
