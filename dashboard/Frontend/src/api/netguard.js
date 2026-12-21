// Live data source: the NetGuard service. Only endpoints that exist are called; optional ones
// (captures, alert status) are detected by asking, and reported as unavailable on 404.
import { ApiError, request, requestBuffer } from './client'
import { maxSequence, splitRecords } from '../utils/normalize'

const PAGE = 1000
// How far back the dashboard reads on load. The service keeps at most 100,000 records.
export const HISTORY_LIMIT = 20000

export function createLiveSource({ token }) {
  async function events(params) {
    const query = new URLSearchParams({ limit: String(PAGE) })
    for (const [key, value] of Object.entries(params)) if (value != null) query.set(key, String(value))
    const { ok, status, body } = await request(`/api/events?${query}`, { token })
    if (!ok || !Array.isArray(body?.events)) throw new ApiError('http', `GET /api/events answered HTTP ${status}.`, status)
    return body.events
  }

  async function summary() {
    const { ok, status, body } = await request('/api/summary', { token })
    if (!ok) throw new ApiError('http', `GET /api/summary answered HTTP ${status}.`, status)
    return body
  }

  // Newest first, page by page with ?before=<lowest sequence so far>.
  async function history() {
    const records = []
    let before = null
    while (records.length < HISTORY_LIMIT) {
      const page = await events({ before })
      records.push(...page)
      if (page.length < PAGE) return { records, complete: true }
      before = Math.min(...page.map((event) => event.sequence))
    }
    return { records, complete: false }
  }

  return {
    mode: 'live',
    polls: true,
    async load() {
      const health = await request('/health', { token })
      const [summaryBody, { records, complete }] = await Promise.all([summary(), history()])
      return {
        health: { status: health.body?.status ?? 'unknown', reason: health.body?.reason ?? null, ok: health.ok },
        summary: summaryBody,
        historyComplete: complete,
        ...splitRecords(records),
        maxSeq: maxSequence(records),
      }
    },
    // New records since the highest sequence number already loaded.
    async poll(afterSeq) {
      const [summaryBody, records] = await Promise.all([summary(), events({ after: afterSeq ?? 0 })])
      return { summary: summaryBody, ...splitRecords(records), maxSeq: maxSequence(records, afterSeq ?? 0) }
    },

    // Capture files the service was started with (--captures-dir).
    async captures() {
      const { ok, status, body } = await request('/api/captures', { token })
      if (status === 404) return { available: false, reason: body?.error ?? 'This service has no captures endpoint.' }
      if (!ok) throw new ApiError('http', `GET /api/captures answered HTTP ${status}.`, status)
      return { available: true, captures: body.captures ?? [] }
    },
    captureBytes(name) {
      return requestBuffer(`/api/captures/${encodeURIComponent(name)}`, { token })
    },

    // Analyst triage state (open / acknowledged / closed), stored apart from the records.
    async alertStatuses() {
      const { ok, status, body } = await request('/api/alert-status', { token })
      if (status === 404) return { available: false, statuses: [] }
      if (!ok) throw new ApiError('http', `GET /api/alert-status answered HTTP ${status}.`, status)
      return { available: true, statuses: body.statuses ?? [] }
    },
    async setAlertStatus(alertKey, status, analyst) {
      const result = await request('/api/alert-status', { token, method: 'POST', body: { alert_key: alertKey, status, analyst } })
      if (!result.ok) throw new ApiError('http', result.body?.error ?? `POST /api/alert-status answered HTTP ${result.status}.`, result.status)
      return result.body.status
    },
  }
}
