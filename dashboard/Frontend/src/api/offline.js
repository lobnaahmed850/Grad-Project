// Offline-analysis data source: the Python backend in backend/ (python -m app serve, port 8091),
// reached through the dev server's /offline-api proxy. Captures are uploaded there, analysed by its job
// runner, and their classified flows come back here in the same shape as the other sources, so every
// page works unchanged. Alert status is stored by the backend; live changes arrive over /api/stream.
import { ApiError, request, requestBuffer } from './client'

export const OFFLINE_BASE = '/offline-api'
const PAGE = 1000
// Same ceiling as the live service: the pages compute everything in the browser.
export const OFFLINE_HISTORY_LIMIT = 20000

// The backend writes UTC times without a zone ("2026-12-23T15:04:05"); mark them as UTC.
export function utc(text) {
  return typeof text === 'string' && !/(Z|[+-]\d\d:?\d\d)$/.test(text) ? `${text}Z` : text
}

function errorText(body, fallback) {
  return body?.error?.message ?? fallback
}

async function get(path, token, fallback) {
  const { ok, status, body } = await request(`${OFFLINE_BASE}${path}`, { token, timeoutMs: 30000 })
  if (!ok) throw new ApiError(status === 404 ? 'missing' : 'http', errorText(body, fallback ?? `GET ${path} answered HTTP ${status}.`), status)
  return body
}

// Every page of a list endpoint ({items, total}), up to `max` rows.
async function all(path, token, max = Infinity) {
  const items = []
  let total = 0
  for (let offset = 0; items.length < max; offset += PAGE) {
    const join = path.includes('?') ? '&' : '?'
    const body = await get(`${path}${join}limit=${PAGE}&offset=${offset}`, token)
    items.push(...body.items)
    total = body.total
    if (body.items.length < PAGE || items.length >= total) break
  }
  return { items, total }
}

// "Run 3 · sess_b04.pcap": what the Filters menu lists as a session.
function sessionName(run) {
  return run ? `Run ${run.id} · ${run.capture_file_name ?? `capture ${run.capture_id}`}` : '(no run)'
}

export function apiFlowToFlow(flow, run) {
  const status = flow.status === 'malicious' || flow.status === 'benign' ? flow.status : 'unclassified'
  return {
    id: `F${flow.id}`,
    backendId: flow.id,
    seq: flow.id,
    origin: 'offline',
    session: sessionName(run),
    tsMs: flow.ts_ms,
    startMs: flow.ts_ms,
    srcIp: flow.src_ip,
    srcPort: flow.src_port,
    dstIp: flow.dst_ip,
    dstPort: flow.dst_port,
    protoNum: null,
    proto: flow.protocol,
    durationMs: flow.duration_ms,
    fwdPackets: null,
    bwdPackets: null,
    packets: flow.packets,
    fwdBytes: null,
    bwdBytes: null,
    bytes: flow.bytes,
    captureFile: run?.capture_file_name ?? null,
    label: flow.label,
    status,
    malicious: status === 'malicious',
    severity: null,
    decision: null,
    note: flow.confidence != null ? `Model confidence ${(flow.confidence * 100).toFixed(1)} %` : '',
    closeReason: null,
    raw: flow,
  }
}

export function createOfflineSource({ token }) {
  // Alert ids by alert key, from the last alertStatuses() call (PATCH needs the id).
  let alertIds = new Map()
  // Capture ids by the name the PCAP page shows.
  let captureIds = new Map()

  return {
    mode: 'offline',
    polls: false,
    streams: true,
    base: OFFLINE_BASE,
    token,

    async load() {
      const health = await request(`${OFFLINE_BASE}/health`, { token })
      const runs = (await all('/api/runs', token)).items
      const runById = new Map(runs.map((run) => [run.id, run]))
      // Newest first, then turned around: the pages expect oldest first.
      const { items, total } = await all('/api/flows?sort=-ts', token, OFFLINE_HISTORY_LIMIT)
      const flows = items.map((flow) => apiFlowToFlow(flow, runById.get(flow.run_id))).reverse()
      return {
        health: { status: health.body?.status ?? 'unknown', reason: health.body?.status === 'ok' ? null : 'see GET /health', ok: health.body?.status === 'ok' },
        summary: { offline: { flows: total, runs: runs.length } },
        historyComplete: items.length >= total,
        flows,
        logs: [],
        maxSeq: 0,
      }
    },
    async poll() {
      return { flows: [], logs: [], maxSeq: 0 }
    },

    // Opens the live stream. Calls on(kind, data, id) for every event; reconnects by itself with
    // the last id it saw (one-time tickets, so a new one each time). Returns a function that closes it.
    connect(on) {
      let es = null
      let lastId = null
      let closed = false
      let timer = null
      const kinds = ['ready', 'job', 'capture', 'results', 'alert', 'settings', 'reset', 'signed_out']

      async function open() {
        if (closed) return
        let ticket
        try {
          const answer = await request(`${OFFLINE_BASE}/api/stream/ticket`, { token, method: 'POST' })
          if (!answer.ok) throw new ApiError('http', errorText(answer.body, 'No stream ticket.'), answer.status)
          ticket = answer.body.ticket
        } catch (error) {
          if (error instanceof ApiError && error.kind === 'unauthorized') { on('signed_out', { reason: 'Your session has ended.' }, null); return }
          on('disconnected', { reason: error.message }, null)
          timer = setTimeout(open, 5000)
          return
        }
        if (closed) return
        const query = new URLSearchParams({ ticket })
        if (lastId != null) query.set('last_event_id', String(lastId))
        es = new EventSource(`${OFFLINE_BASE}/api/stream?${query}`)
        for (const kind of kinds) {
          es.addEventListener(kind, (event) => {
            if (event.lastEventId) lastId = Number(event.lastEventId)
            let data = null
            try { data = JSON.parse(event.data) } catch { /* keep null */ }
            on(kind, data, lastId)
            if (kind === 'signed_out') stop()
          })
        }
        // A ticket works once, so the browser's own reconnect can't succeed: close and open a new one.
        es.onerror = () => {
          if (closed) return
          es.close()
          on('disconnected', { reason: 'The live update stream was interrupted.' }, null)
          timer = setTimeout(open, 3000)
        }
      }

      function stop() {
        closed = true
        clearTimeout(timer)
        es?.close()
      }

      open()
      return stop
    },

    // --- captures and jobs (Data sources page, PCAP page) ---------------------------------------------
    async listCaptures() {
      return (await all('/api/captures?sort=-uploaded_at', token)).items
    },
    async captures() {
      const items = await this.listCaptures()
      captureIds = new Map()
      const list = items.map((capture) => {
        const name = captureIds.has(capture.file_name) ? `${capture.file_name} (#${capture.id})` : capture.file_name
        captureIds.set(name, capture.id)
        return { name, size: capture.size_bytes, modified: utc(capture.uploaded_at) }
      })
      return { available: true, captures: list }
    },
    captureBytes(name) {
      const id = captureIds.get(name)
      if (id == null) return Promise.reject(new ApiError('missing', `${name} is no longer on the server.`, 404))
      return requestBuffer(`${OFFLINE_BASE}/api/captures/${id}/file`, { token })
    },

    // Upload with progress (fetch can't report upload progress). onProgress(fraction).
    upload(file, onProgress) {
      return new Promise((resolve, reject) => {
        const xhr = new XMLHttpRequest()
        xhr.open('POST', `${OFFLINE_BASE}/api/captures/upload`)
        if (token) xhr.setRequestHeader('Authorization', `Bearer ${token}`)
        xhr.upload.onprogress = (event) => { if (event.lengthComputable) onProgress?.(event.loaded / event.total) }
        xhr.onload = () => {
          let body = null
          try { body = JSON.parse(xhr.responseText) } catch { /* not JSON */ }
          if (xhr.status === 201) resolve(body)
          else reject(new ApiError(xhr.status === 401 ? 'unauthorized' : 'http', errorText(body, `Upload answered HTTP ${xhr.status}.`), xhr.status))
        }
        xhr.onerror = () => reject(new ApiError('unreachable', 'The offline-analysis backend did not answer.'))
        const form = new FormData()
        form.append('file', file)
        xhr.send(form)
      })
    },
    async jobAction(jobId, action) {
      const { ok, status, body } = await request(`${OFFLINE_BASE}/api/jobs/${jobId}/${action}`, { token, method: 'POST' })
      if (!ok) throw new ApiError('http', errorText(body, `${action} answered HTTP ${status}.`), status)
      return body
    },
    async analyze(captureId) {
      const { ok, status, body } = await request(`${OFFLINE_BASE}/api/captures/${captureId}/analyze`, { token, method: 'POST' })
      if (!ok) throw new ApiError('http', errorText(body, `Analyze answered HTTP ${status}.`), status)
      return body
    },
    async deleteCapture(captureId) {
      const { ok, status, body } = await request(`${OFFLINE_BASE}/api/captures/${captureId}`, { token, method: 'DELETE' })
      if (!ok) throw new ApiError('http', errorText(body, `Delete answered HTTP ${status}.`), status)
    },
    async job(jobId) {
      return get(`/api/jobs/${jobId}`, token)
    },

    // --- alert status, stored by the backend ------------------------------------------------------------
    async alertStatuses() {
      const { items } = await all('/api/alerts', token)
      alertIds = new Map(items.map((alert) => [alert.key, alert.id]))
      return {
        available: true,
        statuses: items.map((alert) => ({ alert_key: alert.key, status: alert.status, analyst: alert.assignee, updated: utc(alert.updated_at) })),
      }
    },
    async setAlertStatus(alertKey, status) {
      const id = alertIds.get(alertKey)
      if (!id) throw new ApiError('missing', 'The backend has no alert for these flows yet. Reload the data.', 404)
      const result = await request(`${OFFLINE_BASE}/api/alerts/${encodeURIComponent(id)}`, { token, method: 'PATCH', body: { status } })
      if (!result.ok) throw new ApiError('http', errorText(result.body, `PATCH answered HTTP ${result.status}.`), result.status)
      return { alert_key: alertKey, status: result.body.status, analyst: result.body.assignee, updated: utc(result.body.updated_at) }
    },
  }
}
