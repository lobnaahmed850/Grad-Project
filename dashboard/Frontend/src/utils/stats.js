// Counting helpers shared by the Overview, Analytics and Devices pages. Plain counts and sums
// over the flows that were loaded; no scores or predictions.
import { attackShade, isBenignLabel, isUnclassified, labelColor, labelText, orderLabels } from './labels'

export function countBy(items, keyOf) {
  const counts = new Map()
  for (const item of items) {
    const key = keyOf(item)
    if (key == null) continue
    counts.set(key, (counts.get(key) ?? 0) + 1)
  }
  return counts
}

export function sumByKey(items, keyOf, valueOf) {
  const sums = new Map()
  for (const item of items) {
    const key = keyOf(item)
    const value = valueOf(item)
    if (key == null || value == null) continue
    sums.set(key, (sums.get(key) ?? 0) + value)
  }
  return sums
}

export function topEntries(counts, limit = 5) {
  return [...counts.entries()].sort((a, b) => b[1] - a[1]).slice(0, limit)
}

export function uniqueCount(items, keyOf) {
  return new Set(items.map(keyOf).filter((value) => value != null)).size
}

export function sumBy(items, valueOf) {
  let total = 0
  let any = false
  for (const item of items) {
    const value = valueOf(item)
    if (value == null) continue
    total += value
    any = true
  }
  return any ? total : null
}

// The labels present in a list of flows, benign first.
export function labelsIn(flows) {
  return orderLabels([...new Set(flows.map((flow) => flow.label ?? null))])
}

// Chart series for a set of labels. Keys are l0, l1, ... because label text can contain dots.
export function labelSeries(labels) {
  let attack = 0
  return labels.map((label, i) => {
    const isAttack = !isBenignLabel(label) && !isUnclassified(label)
    return { key: `l${i}`, label, name: labelText(label), color: isAttack ? attackShade(attack++) : labelColor(label) }
  })
}

const STEPS = [1000, 5000, 10000, 30000, 60000, 300000, 900000, 1800000, 3600000, 3 * 3600000, 6 * 3600000, 12 * 3600000, 86400000]

// Buckets flows over time with a bucket size that gives at most ~target bars.
// rows: { t, total, malicious, benign, unclassified, packets, bytes, l0.. } ; empty buckets are kept as zero.
export function timeBuckets(flows, series = [], target = 90) {
  const timed = flows.filter((flow) => flow.tsMs != null && !Number.isNaN(flow.tsMs))
  if (!timed.length) return { rows: [], bucketMs: null }
  let min = Infinity
  let max = -Infinity
  for (const flow of timed) {
    if (flow.tsMs < min) min = flow.tsMs
    if (flow.tsMs > max) max = flow.tsMs
  }
  const span = Math.max(1, max - min)
  const bucketMs = STEPS.find((step) => span / step <= target) ?? Math.ceil(span / target / 86400000) * 86400000
  const keyOf = new Map(series.map((item) => [labelText(item.label), item.key]))
  const empty = (t) => {
    const row = { t, total: 0, malicious: 0, benign: 0, unclassified: 0, packets: 0, bytes: 0 }
    for (const item of series) row[item.key] = 0
    return row
  }
  const start = Math.floor(min / bucketMs) * bucketMs
  const rows = []
  for (let t = start; t <= max; t += bucketMs) rows.push(empty(t))
  for (const flow of timed) {
    const row = rows[Math.floor((flow.tsMs - start) / bucketMs)]
    row.total += 1
    row[flow.status] += 1
    row.packets += flow.packets ?? 0
    row.bytes += flow.bytes ?? 0
    const key = keyOf.get(labelText(flow.label))
    if (key) row[key] += 1
  }
  return { rows, bucketMs }
}

export function histogram(values, edges) {
  const rows = edges.slice(0, -1).map((from, i) => ({ from, to: edges[i + 1], count: 0 }))
  for (const value of values) {
    if (value == null) continue
    const index = rows.findIndex((row) => value >= row.from && value < row.to)
    if (index >= 0) rows[index].count += 1
    else if (value >= edges.at(-1)) rows.at(-1).count += 1
  }
  return rows
}
