// Files the analyst opened: flow CSVs, saved NetGuard records, and PCAP captures (from the
// computer or downloaded from the service). Parsed in a worker; files from the computer are
// also kept in this browser (IndexedDB) so they come back after a reload.
import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react'
import { conversationKey } from '../importers/pcap'
import { parseFile } from '../importers/parseFile'
import { deleteFile, loadFiles, MAX_STORED_BYTES, saveFile } from '../importers/fileStore'

const ImportsContext = createContext(null)

let counter = 0
function nextId(prefix) {
  counter += 1
  return `${prefix}-${Date.now().toString(36)}-${counter}`
}

function kindOf(name) {
  const lower = name.toLowerCase()
  if (/\.(pcap|pcapng|cap|dmp)$/.test(lower)) return 'pcap'
  if (lower.endsWith('.csv')) return 'csv'
  if (/\.(json|jsonl|ndjson)$/.test(lower)) return 'records'
  return null
}

export const ACCEPT = '.csv,.json,.jsonl,.ndjson,.pcap,.pcapng,.cap'

export function ImportsProvider({ children }) {
  const [flowSets, setFlowSets] = useState([])
  const [captures, setCaptures] = useState([])
  const [busy, setBusy] = useState([])
  const [errors, setErrors] = useState([])
  const [restoring, setRestoring] = useState(true)
  const restored = useRef(false)

  // Parses one file and adds it. origin: 'local' (kept in the browser), 'server' (from the service).
  const addOne = useCallback(async ({ id, name, kind, blob, buffer, size, origin }) => {
    setBusy((current) => [...current, name])
    try {
      if (!kind) throw new Error(`${name}: unsupported file type. Use .csv (flows), .json / .jsonl (NetGuard records) or .pcap / .pcapng.`)
      const data = buffer ?? await blob.arrayBuffer()
      const result = await parseFile(kind, name, data, id)
      const entry = { id, name, size, origin, loadedAt: Date.now(), ...result }
      if (kind === 'pcap') setCaptures((current) => [...current.filter((item) => item.id !== id), { ...entry, kind }])
      else setFlowSets((current) => [...current.filter((item) => item.id !== id), { logs: [], ...entry, kind }])
      return true
    } catch (error) {
      setErrors((current) => [...current, { id: nextId('err'), name, message: error.message }])
      return false
    } finally {
      setBusy((current) => {
        const index = current.indexOf(name)
        return index < 0 ? current : [...current.slice(0, index), ...current.slice(index + 1)]
      })
    }
  }, [])

  // Files kept from earlier visits.
  useEffect(() => {
    if (restored.current) return
    restored.current = true
    loadFiles()
      .then(async (rows) => {
        for (const row of rows) await addOne({ ...row, size: row.blob.size, origin: 'local' })
      })
      .catch(() => {})
      .finally(() => setRestoring(false))
  }, [addOne])

  const addFiles = useCallback(async (fileList) => {
    for (const file of [...fileList]) {
      const kind = kindOf(file.name)
      const prefix = kind === 'pcap' ? 'cap' : kind === 'csv' ? 'csv' : 'rec'
      const id = nextId(prefix)
      const ok = await addOne({ id, name: file.name, kind, blob: file, size: file.size, origin: 'local' })
      if (ok && file.size <= MAX_STORED_BYTES) {
        saveFile({ id, name: file.name, kind, blob: file, addedAt: Date.now() }).catch(() => {})
      }
    }
  }, [addOne])

  const addServerCapture = useCallback((name, buffer) => (
    addOne({ id: nextId('srv'), name, kind: 'pcap', buffer, size: buffer.byteLength, origin: 'server' })
  ), [addOne])

  const remove = useCallback((id) => {
    setFlowSets((current) => current.filter((set) => set.id !== id))
    setCaptures((current) => current.filter((capture) => capture.id !== id))
    deleteFile(id).catch(() => {})
  }, [])

  // Packets of every opened capture, by conversation (both directions share a key).
  const packetIndex = useMemo(() => {
    const index = new Map()
    for (const capture of captures) {
      for (const packet of capture.packets) {
        if (!packet.srcIp) continue
        const key = conversationKey(packet.proto, packet.srcIp, packet.srcPort, packet.dstIp, packet.dstPort)
        const list = index.get(key)
        if (list) list.push(packet)
        else index.set(key, [packet])
      }
    }
    return index
  }, [captures])

  const value = useMemo(() => ({
    flowSets,
    captures,
    packetIndex,
    busy,
    errors,
    restoring,
    addFiles,
    addServerCapture,
    removeFlowSet: remove,
    removeCapture: remove,
    dismissError: (id) => setErrors((current) => current.filter((error) => error.id !== id)),
    // Changes whenever the set of flow files changes, so the data layer reloads.
    flowKey: flowSets.map((set) => set.id).sort().join(','),
  }), [flowSets, captures, packetIndex, busy, errors, restoring, addFiles, addServerCapture, remove])

  return <ImportsContext.Provider value={value}>{children}</ImportsContext.Provider>
}

export function useImports() {
  return useContext(ImportsContext)
}

// Packets in the opened captures that belong to the same conversation as a flow.
export function packetsOfFlow(packetIndex, flow) {
  if (!flow?.proto || !flow.srcIp || !flow.dstIp) return []
  return packetIndex.get(conversationKey(flow.proto, flow.srcIp, flow.srcPort, flow.dstIp, flow.dstPort)) ?? []
}
