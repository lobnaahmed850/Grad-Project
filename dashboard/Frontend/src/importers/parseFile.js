// Runs the file readers in a Web Worker, or on the main thread where workers are unavailable.
import { parseFlowCsv } from './flowCsv'
import { parseRecordsFile } from './records'
import { parsePcap } from './pcap'

let worker = null
let nextRequest = 0
const pending = new Map()

function getWorker() {
  if (worker || typeof Worker === 'undefined') return worker
  try {
    worker = new Worker(new URL('./parse.worker.js', import.meta.url), { type: 'module' })
    worker.onmessage = ({ data }) => {
      const job = pending.get(data.id)
      if (!job) return
      pending.delete(data.id)
      if (!data.ok) {
        job.reject(new Error(data.message))
        return
      }
      if (data.buffer) {
        for (const packet of data.result.packets) packet.bytes = new Uint8Array(data.buffer, packet.offset, packet.capLen)
      }
      job.resolve(data.result)
    }
    worker.onerror = (event) => {
      for (const job of pending.values()) job.reject(new Error(event.message || 'The file reader stopped.'))
      pending.clear()
      worker = null
    }
  } catch {
    worker = null
  }
  return worker
}

function parseHere(kind, name, buffer, captureId) {
  if (kind === 'pcap') return parsePcap(buffer, name, captureId)
  const text = new TextDecoder().decode(buffer)
  return kind === 'csv' ? parseFlowCsv(text, name) : parseRecordsFile(text, name)
}

export function parseFile(kind, name, buffer, captureId) {
  const target = getWorker()
  if (!target) return Promise.resolve().then(() => parseHere(kind, name, buffer, captureId))
  nextRequest += 1
  const id = nextRequest
  return new Promise((resolve, reject) => {
    pending.set(id, { resolve, reject })
    target.postMessage({ id, kind, name, buffer, captureId }, [buffer])
  })
}
