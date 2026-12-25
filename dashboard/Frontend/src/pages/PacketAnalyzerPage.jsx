// PCAP: packets from PCAP files the lab already captured (lab/captures/*.pcap), opened
// from this computer or downloaded from the service (GET /api/captures/<name>), and decoded in the
// browser. Flows link here by their address and port pair.
import { useEffect, useMemo, useRef, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { AnimatePresence } from 'framer-motion'
import Panel from '../components/Panel'
import DataTable from '../components/DataTable'
import Drawer from '../components/Drawer'
import IpCell from '../components/IpCell'
import BarList from '../components/BarList'
import Icon from '../components/Icon'
import { EmptyState } from '../components/States'
import { StackedSeriesChart } from '../charts/Charts'
import PacketDetail from '../packet-analyzer/PacketDetail'
import { useNetGuardData } from '../hooks/useNetGuardData'
import { packetsOfFlow, useImports } from '../hooks/useImports'
import { conversationKey } from '../importers/pcap'
import { GAPS } from '../api'
import { countBy, sumByKey, timeBuckets, topEntries } from '../utils/stats'
import { deviceName } from '../utils/devices'
import { formatBytes, formatDateTime, formatDuration, formatPacketTime } from '../utils/format'

const PROTO_COLORS = { TCP: '#4db8f5', UDP: '#3a8fc4', ICMP: '#ead070', ICMPv6: '#ead070', ARP: '#8d9aa8', DNS: '#7fd1c7', HTTP: '#f69c51', TLS: '#c9a2f5' }

function keyOfPacket(packet) {
  return packet.srcIp ? conversationKey(packet.proto, packet.srcIp, packet.srcPort, packet.dstIp, packet.dstPort) : null
}

// Captures the service offers when it runs with --captures-dir.
function ServerCaptures() {
  const { source, status } = useNetGuardData()
  const { addServerCapture, captures } = useImports()
  const [list, setList] = useState({ state: 'loading' })
  const [opening, setOpening] = useState(null)
  const [error, setError] = useState(null)

  useEffect(() => {
    if (status !== 'connected') return undefined
    let cancelled = false
    source.captures()
      .then((result) => { if (!cancelled) setList({ state: 'done', ...result }) })
      .catch((failure) => { if (!cancelled) setList({ state: 'error', reason: failure.message }) })
    return () => { cancelled = true }
  }, [source, status])

  async function open(name) {
    setOpening(name)
    setError(null)
    try {
      await addServerCapture(name, await source.captureBytes(name))
    } catch (failure) {
      setError(`${name}: ${failure.message}`)
    } finally {
      setOpening(null)
    }
  }

  if (status !== 'connected') return <p className="muted" style={{ fontSize: 11.5 }}>Server captures appear when the service is connected.</p>
  if (list.state === 'loading') return <p className="muted" style={{ fontSize: 11.5 }}>Asking the service for captures…</p>
  if (list.state === 'error') return <p className="note warn">{list.reason}</p>
  if (!list.available) return <p className="note">{list.reason}</p>
  if (!list.captures.length) return <p className="muted" style={{ fontSize: 11.5 }}>The service's captures folder is empty.</p>
  const openNames = new Set(captures.filter((capture) => capture.origin === 'server').map((capture) => capture.name))
  return (
    <div className="stack" style={{ gap: 6 }}>
      {list.captures.map((item) => (
        <div key={item.name} className="file-row" style={{ gridTemplateColumns: 'minmax(0, 1fr) auto', padding: '6px 0' }}>
          <div style={{ minWidth: 0 }}>
            <div className="mono" style={{ fontSize: 11.5, overflowWrap: 'anywhere' }}>{item.name}</div>
            <div className="faint" style={{ fontSize: 11 }}>{formatBytes(item.size)}, changed {formatDateTime(Date.parse(item.modified))}</div>
          </div>
          <button className="btn small" onClick={() => open(item.name)} disabled={opening != null || openNames.has(item.name)}>
            {openNames.has(item.name) ? 'Open' : opening === item.name ? 'Loading…' : 'Load'}
          </button>
        </div>
      ))}
      {error && <p className="note warn">{error}</p>}
    </div>
  )
}

function OpenButton({ label = 'Open PCAP' }) {
  const { addFiles } = useImports()
  const input = useRef(null)
  return (
    <>
      <input ref={input} type="file" accept=".pcap,.pcapng,.cap" multiple hidden
        onChange={(e) => { addFiles(e.target.files); e.target.value = '' }} />
      <button className="btn" onClick={() => input.current?.click()}><Icon name="upload" className="nav-icon" /> {label}</button>
    </>
  )
}

export default function PacketAnalyzerPage() {
  const { captures, packetIndex, removeCapture, busy, errors, dismissError } = useImports()
  const { flows, mode } = useNetGuardData()
  const [params, setParams] = useSearchParams()
  const [captureId, setCaptureId] = useState('all')
  const [ip, setIp] = useState('')
  const [port, setPort] = useState('')
  const [proto, setProto] = useState('all')
  const [text, setText] = useState('')
  const [streamKey, setStreamKey] = useState(null)
  const [selectedId, setSelectedId] = useState(null)

  // A flow opened from the Traffic page: show its packets across all open captures.
  const flowId = params.get('flow')
  const focusFlow = flowId ? flows.find((flow) => flow.id === flowId) ?? null : null
  const focusPackets = useMemo(() => (focusFlow ? packetsOfFlow(packetIndex, focusFlow) : null), [focusFlow, packetIndex])

  const flowsByKey = useMemo(() => {
    const map = new Map()
    for (const flow of flows) {
      if (!flow.proto || !flow.srcIp) continue
      const key = conversationKey(flow.proto, flow.srcIp, flow.srcPort, flow.dstIp, flow.dstPort)
      const list = map.get(key)
      if (list) list.push(flow)
      else map.set(key, [flow])
    }
    return map
  }, [flows])

  const scope = useMemo(() => {
    if (focusPackets) return focusPackets
    if (captureId === 'all') return captures.length === 1 ? captures[0].packets : captures.flatMap((capture) => capture.packets)
    return captures.find((capture) => capture.id === captureId)?.packets ?? []
  }, [captures, captureId, focusPackets])

  const protocols = useMemo(() => [...new Set(scope.map((p) => p.app ?? p.proto))].sort(), [scope])

  const visible = useMemo(() => {
    const query = text.trim().toLowerCase()
    return scope.filter((p) =>
      (!streamKey || keyOfPacket(p) === streamKey)
      && (!ip || p.srcIp?.includes(ip.trim()) || p.dstIp?.includes(ip.trim()))
      && (!port || String(p.srcPort) === port.trim() || String(p.dstPort) === port.trim())
      && (proto === 'all' || (p.app ?? p.proto) === proto)
      && (!query || p.info.toLowerCase().includes(query)))
  }, [scope, streamKey, ip, port, proto, text])

  const stats = useMemo(() => {
    let bytes = 0
    let first = null
    let last = null
    for (const p of visible) {
      bytes += p.origLen
      if (p.tsMs == null) continue
      first = first == null ? p.tsMs : Math.min(first, p.tsMs)
      last = last == null ? p.tsMs : Math.max(last, p.tsMs)
    }
    const timed = visible.map((p) => ({ tsMs: p.tsMs, status: 'benign', packets: 1, bytes: p.origLen }))
    return {
      bytes,
      durationMs: first != null ? last - first : null,
      protocols: topEntries(countBy(visible, (p) => p.app ?? p.proto), 8),
      talkersByPackets: topEntries(countBy(visible, (p) => p.srcIp), 6),
      talkersByBytes: topEntries(sumByKey(visible, (p) => p.srcIp, (p) => p.origLen), 6),
      ports: topEntries(countBy(visible.filter((p) => p.dstPort != null), (p) => p.dstPort), 6),
      buckets: timeBuckets(timed, [], 80).rows,
    }
  }, [visible])

  const selected = selectedId ? scope.find((p) => p.id === selectedId) ?? null : null
  const captureOf = (id) => captures.find((capture) => capture.id === id)

  const columns = [
    { key: 'no', header: 'No.', render: (p) => <span className="mono muted">{p.no}</span> },
    { key: 'tsMs', header: 'Time', render: (p) => <span className="mono">{formatPacketTime(p.tsMs)}</span> },
    { key: 'srcIp', header: 'Source', render: (p) => (p.srcIp ? <IpCell ip={p.srcIp} port={p.srcPort} /> : <span className="mono muted">{p.ethSrc ?? '–'}</span>) },
    { key: 'dstIp', header: 'Destination', render: (p) => (p.dstIp ? <IpCell ip={p.dstIp} port={p.dstPort} /> : <span className="mono muted">{p.ethDst ?? '–'}</span>) },
    { key: 'proto', header: 'Protocol', sortValue: (p) => p.app ?? p.proto, render: (p) => <span className="mono" style={{ color: PROTO_COLORS[p.app ?? p.proto] }}>{p.app ?? p.proto}</span> },
    { key: 'origLen', header: 'Length', align: 'right', render: (p) => <span className="num">{p.origLen}</span> },
    { key: 'info', header: 'Info', sortable: false, render: (p) => <span className="mono muted packet-info">{p.info}</span> },
  ]
  if (captureId === 'all' && captures.length > 1) {
    columns.splice(1, 0, { key: 'captureId', header: 'File', render: (p) => <span className="mono faint" style={{ fontSize: 11 }}>{captureOf(p.captureId)?.name}</span> })
  }

  function clearFocus() {
    setParams({})
    setStreamKey(null)
  }

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <h1>PCAP</h1>
          <p>Packets from the lab's capture files, decoded in this browser. Open a file from this computer{mode === 'live' ? ' or load one the service offers' : mode === 'offline' ? ' or load one uploaded to the offline-analysis backend' : ''}.</p>
        </div>
        <div className="page-head-actions"><OpenButton /></div>
      </div>

      {busy.length > 0 && <div className="note">Reading {busy.join(', ')}…</div>}
      {errors.map((error) => (
        <div key={error.id} className="note warn" style={{ display: 'flex', gap: 10, alignItems: 'center' }}>
          <span style={{ flex: 1 }}>{error.message}</span>
          <button className="btn small ghost" onClick={() => dismissError(error.id)}>Dismiss</button>
        </div>
      ))}

      {mode === 'live' && (
        <Panel title="Captures on the service" note="From the folder the service was started with (--captures-dir)">
          <ServerCaptures />
        </Panel>
      )}
      {mode === 'offline' && (
        <Panel title="Uploaded captures" note="Stored by the offline-analysis backend (Tier 2 and up)">
          <ServerCaptures />
        </Panel>
      )}

      {captures.length === 0 ? (
        <Panel>
          <EmptyState title="Open a capture to inspect its packets" action={<OpenButton label="Open a PCAP file" />}>
            <p style={{ maxWidth: 620, margin: '6px auto 12px' }}>
              Use a file from <span className="mono">lab/captures/</span>, such as the ones written by
              {' '}<span className="mono">capture_benign.sh</span> or the attack scripts. {GAPS.captures.text}
            </p>
          </EmptyState>
          {focusFlow && (
            <div className="note" style={{ marginTop: 10 }}>
              To find flow <span className="mono">{focusFlow.srcIp}:{focusFlow.srcPort} → {focusFlow.dstIp}:{focusFlow.dstPort}</span>, open the capture it came from.
              With tcpdump: <span className="mono">{`tcpdump -nn -r capture.pcap '${(focusFlow.proto ?? 'tcp').toLowerCase()} and host ${focusFlow.srcIp} and host ${focusFlow.dstIp}${focusFlow.srcPort != null ? ` and port ${focusFlow.srcPort} and port ${focusFlow.dstPort}` : ''}'`}</span>
            </div>
          )}
        </Panel>
      ) : (
        <div className="packet-layout">
          <Panel title="Captures">
            <div className="session-list">
              {captures.length > 1 && (
                <div className={`session ${captureId === 'all' && !focusFlow ? 'selected' : ''}`} onClick={() => { clearFocus(); setCaptureId('all'); setSelectedId(null) }}>
                  <span style={{ fontWeight: 600 }}>All open captures</span>
                  <span className="faint" style={{ fontSize: 11 }}>{captures.reduce((n, c) => n + c.packets.length, 0).toLocaleString()} packets</span>
                </div>
              )}
              {captures.map((capture) => (
                <div key={capture.id} className={`session ${(captureId === capture.id || captures.length === 1) && !focusFlow ? 'selected' : ''}`}
                  onClick={() => { clearFocus(); setCaptureId(capture.id); setSelectedId(null) }}>
                  <span className="mono" style={{ fontSize: 11.5, overflowWrap: 'anywhere' }}>{capture.name}</span>
                  <span className="muted" style={{ fontSize: 11.5 }}>{formatDateTime(capture.firstMs)}, {formatDuration(capture.lastMs != null ? capture.lastMs - capture.firstMs : null)} long</span>
                  <span className="faint" style={{ fontSize: 11 }}>
                    {capture.packets.length.toLocaleString()} packets, {formatBytes(capture.bytes)}, {capture.format}, {capture.linkNames.join(', ')}{capture.snapLength ? `, snap length ${capture.snapLength}` : ''}{capture.origin === 'server' ? ', from the service' : ''}
                  </span>
                  {capture.warnings.map((warning) => <span key={warning} className="faint" style={{ fontSize: 11, color: 'var(--warn)' }}>{warning}</span>)}
                  <button className="btn small ghost" style={{ alignSelf: 'flex-start', marginTop: 2 }} onClick={(e) => { e.stopPropagation(); removeCapture(capture.id); setCaptureId('all') }}>Close</button>
                </div>
              ))}
            </div>
          </Panel>

          <div className="stack" style={{ gap: 14, minWidth: 0 }}>
            {focusFlow && (
              <div className="note" style={{ display: 'flex', gap: 10, alignItems: 'center' }}>
                <span style={{ flex: 1 }}>
                  Packets of flow <span className="mono">{focusFlow.srcIp}:{focusFlow.srcPort ?? '–'} → {focusFlow.dstIp}:{focusFlow.dstPort ?? '–'} ({focusFlow.proto})</span>, both directions, in all open captures: {focusPackets.length.toLocaleString()} found.
                  {focusPackets.length === 0 && ' Open the capture this flow was extracted from.'}
                </span>
                <Link className="btn small" to={`/hunt?flow=${encodeURIComponent(focusFlow.id)}`}>Back to the flow</Link>
                <button className="btn small ghost" onClick={clearFocus}>Show all packets</button>
              </div>
            )}
            <Panel>
              <div className="filters">
                <label className="field">IP<input className="input" value={ip} onChange={(e) => setIp(e.target.value)} placeholder="10.10.1.11" style={{ width: 130 }} /></label>
                <label className="field">Port<input className="input" value={port} onChange={(e) => setPort(e.target.value)} placeholder="443" style={{ width: 80 }} /></label>
                <div className="field">Protocol
                  <div className="chip-row" role="group" aria-label="Protocol" style={{ minHeight: 32, alignItems: 'center' }}>
                    {['all', ...protocols].map((item) => (
                      <button key={item} type="button" className={`chip ${proto === item ? 'on' : ''}`} aria-pressed={proto === item} onClick={() => setProto(item)}>
                        {item === 'all' ? 'All' : item}
                      </button>
                    ))}
                  </div>
                </div>
                <label className="field">Info contains<input className="input" value={text} onChange={(e) => setText(e.target.value)} placeholder="SYN, GET, query" style={{ width: 160 }} /></label>
                {streamKey && <button className="btn small" onClick={() => setStreamKey(null)} style={{ marginBottom: 2 }}>Following one stream. Show all</button>}
                <span className="result-count">
                  {visible.length.toLocaleString()} of {scope.length.toLocaleString()} packets, {formatBytes(stats.bytes)}, {formatDuration(stats.durationMs)}
                </span>
              </div>
            </Panel>
            <Panel flush>
              <div style={{ padding: '4px 6px 10px' }}>
                <DataTable columns={columns} rows={visible} rowKey={(p) => p.id} selectedKey={selectedId} onRowClick={(p) => setSelectedId(p.id)}
                  initialSort={{ key: 'tsMs', dir: 'asc' }} pageSize={100} maxHeight={620} emptyTitle="No packets match" emptyText="Clear a filter or pick another capture." />
              </div>
            </Panel>
          </div>
        </div>
      )}

      {captures.length > 0 && visible.length > 0 && (
        <>
          <Panel title="Packets over time" note="Packets shown above, per interval">
            <StackedSeriesChart rows={stats.buckets} series={[{ key: 'packets', name: 'Packets', color: '#3a8fc4' }]} height={170} />
          </Panel>
          <div className="overview-row">
            <Panel title="Protocols" note="Highest decoded layer">
              <BarList rows={stats.protocols.map(([name, value]) => ({ key: name, name, value, color: PROTO_COLORS[name] ?? '#8d9aa8' }))} />
            </Panel>
            <Panel title="Top talkers" note="Packets sent">
              <BarList rows={stats.talkersByPackets.map(([addr, value]) => ({ key: addr, name: deviceName(addr), sub: addr, value, color: '#4db8f5' }))} emptyText="No IP packets" />
            </Panel>
            <Panel title="Top talkers by bytes" note="Bytes on the wire sent">
              <BarList rows={stats.talkersByBytes.map(([addr, value]) => ({ key: addr, name: `${deviceName(addr)} (${formatBytes(value)})`, sub: addr, value, color: '#8d9aa8' }))} emptyText="No IP packets" />
            </Panel>
          </div>
        </>
      )}

      <AnimatePresence>
        {selected && (
          <Drawer key={selected.id} title={<>Packet <span className="mono">#{selected.no}</span> <span className="mono muted" style={{ fontSize: 12 }}>{selected.app ?? selected.proto}</span></>}
            subtitle={selected.srcIp ? `${selected.srcIp}${selected.srcPort != null ? `:${selected.srcPort}` : ''} → ${selected.dstIp}${selected.dstPort != null ? `:${selected.dstPort}` : ''}` : selected.info}
            onClose={() => setSelectedId(null)}>
            <PacketDetail
              packet={selected}
              captureName={captureOf(selected.captureId)?.name}
              snapLength={captureOf(selected.captureId)?.snapLength}
              matchingFlows={flowsByKey.get(keyOfPacket(selected)) ?? []}
              onFollow={() => { setStreamKey(keyOfPacket(selected)); setSelectedId(null) }}
            />
          </Drawer>
        )}
      </AnimatePresence>
    </div>
  )
}
