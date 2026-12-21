// One packet, decoded layer by layer from the captured bytes, plus a hex view.
import { useState } from 'react'
import { Link } from 'react-router-dom'
import { formatDateTime, formatPacketTime } from '../utils/format'
import { portLabel } from '../utils/network'
import { tcpFlagText } from '../importers/pcap'

function Section({ title, rows }) {
  const shown = rows.filter(([, v]) => v != null && v !== '')
  if (!shown.length) return null
  return (
    <div className="drawer-section">
      <h3>{title}</h3>
      <div className="kv">
        {shown.map(([k, v]) => (
          <div key={k} style={{ display: 'contents' }}>
            <div className="k">{k}</div>
            <div className="v mono">{v}</div>
          </div>
        ))}
      </div>
    </div>
  )
}

function HexDump({ bytes, limit = 512 }) {
  const lines = []
  const shown = bytes.subarray(0, limit)
  for (let offset = 0; offset < shown.length; offset += 16) {
    const chunk = shown.subarray(offset, offset + 16)
    const hex = Array.from(chunk, (b) => b.toString(16).padStart(2, '0')).join(' ')
    const ascii = Array.from(chunk, (b) => (b >= 32 && b < 127 ? String.fromCharCode(b) : '.')).join('')
    lines.push(`${offset.toString(16).padStart(4, '0')}  ${hex.padEnd(47, ' ')}  ${ascii}`)
  }
  return (
    <pre className="mono hexdump">
      {lines.join('\n')}
      {bytes.length > limit ? `\n… ${bytes.length - limit} more bytes` : ''}
    </pre>
  )
}

// A filter for this packet's conversation, in tcpdump syntax (it also works in Wireshark's capture filter).
function filterFor(packet) {
  const parts = []
  const proto = (packet.proto ?? '').toLowerCase()
  if (proto === 'tcp' || proto === 'udp' || proto === 'icmp') parts.push(proto)
  if (packet.srcIp && packet.dstIp) parts.push(`host ${packet.srcIp} and host ${packet.dstIp}`)
  if (packet.srcPort != null && packet.dstPort != null) parts.push(`port ${packet.srcPort} and port ${packet.dstPort}`)
  return parts.join(' and ')
}

export default function PacketDetail({ packet, captureName, snapLength, matchingFlows, onFollow }) {
  const isTcp = packet.proto === 'TCP'
  const isUdp = packet.proto === 'UDP'
  const truncated = packet.capLen < packet.origLen
  const filter = filterFor(packet)
  const [copy, setCopy] = useState('idle')

  async function copyFilter() {
    try {
      await navigator.clipboard.writeText(filter)
      setCopy('copied')
      setTimeout(() => setCopy('idle'), 1600)
    } catch {
      // The browser refused the clipboard: show the text so it can be selected by hand.
      setCopy('show')
    }
  }
  return (
    <>
      <div className="chip-row">
        {packet.srcPort != null && <button className="btn small" onClick={onFollow}>Follow stream</button>}
        {filter && <button className="btn small" onClick={copyFilter} title={filter}>{copy === 'copied' ? 'Filter copied' : 'Copy as filter'}</button>}
        {matchingFlows.length === 1 && <Link className="btn small" to={`/hunt?flow=${encodeURIComponent(matchingFlows[0].id)}`}>Open its flow record</Link>}
        {matchingFlows.length > 1 && <Link className="btn small" to={`/hunt?src=${packet.srcIp}&dst=${packet.dstIp}`}>{matchingFlows.length} flow records match</Link>}
        {matchingFlows.length === 0 && <span className="muted" style={{ fontSize: 11.5 }}>No loaded flow record has this address and port pair.</span>}
      </div>
      {copy === 'show' && <p className="note">Copy this filter: <span className="mono" style={{ userSelect: 'all' }}>{filter}</span></p>}
      <Section title="Frame" rows={[
        ['Number', packet.no],
        ['Arrival time', packet.tsMs != null ? `${formatDateTime(packet.tsMs)} (${formatPacketTime(packet.tsMs)})` : 'No timestamp in file'],
        ['Capture file', captureName],
        ['Length on wire', `${packet.origLen} bytes`],
        ['Captured length', `${packet.capLen} bytes${truncated ? ` (cut by snap length ${snapLength ?? ''})` : ''}`],
      ]} />
      <Section title="Link layer" rows={[
        ['Source MAC', packet.ethSrc],
        ['Destination MAC', packet.ethDst],
        ['VLAN', packet.vlan],
        ['EtherType', packet.etherType != null ? `0x${packet.etherType.toString(16).padStart(4, '0')}` : null],
      ]} />
      {packet.ipVersion && (
        <Section title={`IPv${packet.ipVersion}`} rows={[
          ['Source', packet.srcIp],
          ['Destination', packet.dstIp],
          [packet.ipVersion === 4 ? 'TTL' : 'Hop limit', packet.ttl],
          ['Total length', packet.ipLength],
          ['Identification', packet.ipId != null ? `0x${packet.ipId.toString(16).padStart(4, '0')} (${packet.ipId})` : null],
          ["Don't fragment", packet.ipVersion === 4 ? (packet.dontFragment ? 'set' : 'not set') : null],
          ['Fragment offset', packet.fragmentOffset ? packet.fragmentOffset * 8 : null],
        ]} />
      )}
      {(isTcp || isUdp) && (
        <Section title={packet.proto} rows={[
          ['Source port', portLabel(packet.srcPort)],
          ['Destination port', portLabel(packet.dstPort)],
          ['Flags', isTcp && packet.tcpFlags != null ? `0x${packet.tcpFlags.toString(16).padStart(3, '0')} (${tcpFlagText(packet.tcpFlags) || 'none'})` : null],
          ['Sequence number', isTcp ? packet.seq : null],
          ['Acknowledgment number', isTcp ? packet.ack : null],
          ['Window', isTcp ? packet.window : null],
          ['Payload length', packet.payloadLen != null ? `${packet.payloadLen} bytes` : null],
        ]} />
      )}
      {packet.icmpType != null && (
        <Section title={packet.proto} rows={[['Type', packet.icmpType], ['Code', packet.icmpCode], ['Meaning', packet.info]]} />
      )}
      {packet.app && <Section title={packet.app} rows={[['Summary', packet.info]]} />}
      {packet.proto === 'ARP' && <Section title="ARP" rows={[['Summary', packet.info]]} />}
      <div className="drawer-section">
        <h3>Bytes ({packet.capLen} captured)</h3>
        <HexDump bytes={packet.bytes} />
        {truncated && <p className="note" style={{ marginTop: 6 }}>The capture kept {packet.capLen} of {packet.origLen} bytes, so the payload is partly or fully missing.</p>}
      </div>
    </>
  )
}
