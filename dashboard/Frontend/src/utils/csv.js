// Saves rows that are already on screen as a CSV file. Values are written as they are; empty stays empty.
function cell(value) {
  if (value == null) return ''
  const text = String(value)
  // Quote anything with a comma, quote or line break; a leading = + - @ is prefixed so a spreadsheet does not run it.
  const safe = /^[=+\-@]/.test(text) ? `'${text}` : text
  return /[",\n\r]/.test(safe) ? `"${safe.replace(/"/g, '""')}"` : safe
}

export function toCsv(columns, rows) {
  const head = columns.map((column) => cell(column.header)).join(',')
  const body = rows.map((row) => columns.map((column) => cell(column.value(row))).join(','))
  return [head, ...body].join('\r\n')
}

export function downloadCsv(fileName, columns, rows) {
  const blob = new Blob([toCsv(columns, rows)], { type: 'text/csv;charset=utf-8' })
  const url = URL.createObjectURL(blob)
  const link = document.createElement('a')
  link.href = url
  link.download = fileName
  document.body.append(link)
  link.click()
  link.remove()
  setTimeout(() => URL.revokeObjectURL(url), 1000)
}

export const FLOW_CSV_COLUMNS = [
  { header: 'Time', value: (f) => (f.tsMs != null ? new Date(f.tsMs).toISOString() : null) },
  { header: 'Source IP', value: (f) => f.srcIp },
  { header: 'Source port', value: (f) => f.srcPort },
  { header: 'Destination IP', value: (f) => f.dstIp },
  { header: 'Destination port', value: (f) => f.dstPort },
  { header: 'Protocol', value: (f) => f.proto },
  { header: 'Duration ms', value: (f) => f.durationMs },
  { header: 'Packets forward', value: (f) => f.fwdPackets },
  { header: 'Packets backward', value: (f) => f.bwdPackets },
  { header: 'Bytes sent', value: (f) => f.fwdBytes },
  { header: 'Bytes received', value: (f) => f.bwdBytes },
  { header: 'Label', value: (f) => f.label },
  { header: 'Status', value: (f) => f.status },
  { header: 'Session or file', value: (f) => f.session },
]
