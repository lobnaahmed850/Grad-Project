// Reads PCAP and PCAPNG files (as written by tcpdump in the lab) in the browser and decodes the
// packet headers for display: Ethernet / Linux cooked, VLAN, IPv4, IPv6, ARP, TCP, UDP, ICMP,
// plus the first line of DNS, HTTP and TLS when the captured bytes include it.
// Nothing is classified here: these are the packets as captured.

export const MAX_PACKETS = 200000

const TCP_FLAG_NAMES = [[2, 'SYN'], [16, 'ACK'], [1, 'FIN'], [4, 'RST'], [8, 'PSH'], [32, 'URG'], [64, 'ECE'], [128, 'CWR']]
const DNS_TYPES = { 1: 'A', 2: 'NS', 5: 'CNAME', 6: 'SOA', 12: 'PTR', 15: 'MX', 16: 'TXT', 28: 'AAAA', 33: 'SRV', 65: 'HTTPS', 255: 'ANY' }
const ICMP_TYPES = { 0: 'Echo reply', 3: 'Destination unreachable', 5: 'Redirect', 8: 'Echo request', 11: 'Time exceeded' }
const ICMP6_TYPES = { 1: 'Destination unreachable', 3: 'Time exceeded', 128: 'Echo request', 129: 'Echo reply', 133: 'Router solicitation', 134: 'Router advertisement', 135: 'Neighbor solicitation', 136: 'Neighbor advertisement' }
const LINK_NAMES = { 0: 'BSD loopback', 1: 'Ethernet', 12: 'Raw IP', 101: 'Raw IP', 113: 'Linux cooked (SLL)', 228: 'Raw IPv4', 229: 'Raw IPv6', 276: 'Linux cooked v2 (SLL2)' }

export function tcpFlagText(flags) {
  return TCP_FLAG_NAMES.filter(([bit]) => flags & bit).map(([, name]) => name).join(', ')
}

function mac(b, o) {
  return Array.from(b.subarray(o, o + 6), (x) => x.toString(16).padStart(2, '0')).join(':')
}

function ipv4(b, o) {
  return `${b[o]}.${b[o + 1]}.${b[o + 2]}.${b[o + 3]}`
}

function ipv6(b, o) {
  const parts = []
  for (let i = 0; i < 16; i += 2) parts.push(((b[o + i] << 8) | b[o + i + 1]).toString(16))
  // Compress the longest run of zero groups.
  let best = [-1, 0]
  for (let i = 0; i < 8;) {
    if (parts[i] !== '0') { i += 1; continue }
    let j = i
    while (j < 8 && parts[j] === '0') j += 1
    if (j - i > best[1]) best = [i, j - i]
    i = j
  }
  if (best[1] < 2) return parts.join(':')
  const head = parts.slice(0, best[0]).join(':')
  const tail = parts.slice(best[0] + best[1]).join(':')
  return `${head}::${tail}`
}

function u16(b, o) {
  return (b[o] << 8) | b[o + 1]
}

function u32(b, o) {
  return ((b[o] << 24) >>> 0) + (b[o + 1] << 16) + (b[o + 2] << 8) + b[o + 3]
}

function printableLine(b, o) {
  let text = ''
  for (let i = o; i < b.length && i < o + 120; i += 1) {
    const c = b[i]
    if (c === 13 || c === 10) break
    if (c < 32 || c > 126) return null
    text += String.fromCharCode(c)
  }
  return text
}

function dnsName(b, o) {
  const labels = []
  let i = o
  for (let guard = 0; guard < 64 && i < b.length; guard += 1) {
    const len = b[i]
    if (len === 0) return { name: labels.join('.') || '<Root>', end: i + 1 }
    if ((len & 0xc0) === 0xc0) return { name: labels.join('.'), end: i + 2 }
    if (i + 1 + len > b.length) return null
    labels.push(String.fromCharCode(...b.subarray(i + 1, i + 1 + len)))
    i += 1 + len
  }
  return null
}

function dnsInfo(b, o) {
  if (o + 12 > b.length) return null
  const id = u16(b, o)
  const response = (b[o + 2] & 0x80) !== 0
  const rcode = b[o + 3] & 0x0f
  const questions = u16(b, o + 4)
  let text = `${response ? 'Standard query response' : 'Standard query'} 0x${id.toString(16).padStart(4, '0')}`
  if (questions > 0) {
    const name = dnsName(b, o + 12)
    if (name && name.end + 2 <= b.length) text += ` ${DNS_TYPES[u16(b, name.end)] ?? `type ${u16(b, name.end)}`} ${name.name}`
    else if (name) text += ` ${name.name}`
  }
  if (response && rcode === 3) text += ' (No such name)'
  return text
}

const HTTP_START = /^(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|CONNECT|TRACE) \S+|^HTTP\/\d\.\d \d{3}/

function decodeTransport(p, b, off, length, proto) {
  p.protoNum = proto
  if (p.fragmentOffset > 0) {
    p.proto = 'IP fragment'
    p.info = `Fragment of protocol ${proto}, offset ${p.fragmentOffset * 8}`
    return
  }
  if (proto === 6) {
    p.proto = 'TCP'
    if (off + 4 > b.length) { p.info = 'TCP header not captured'; return }
    p.srcPort = u16(b, off)
    p.dstPort = u16(b, off + 2)
    if (off + 14 > b.length) { p.info = `${p.srcPort} → ${p.dstPort} (header cut by snap length)`; return }
    p.seq = u32(b, off + 4)
    p.ack = u32(b, off + 8)
    const dataOffset = (b[off + 12] >> 4) * 4
    p.tcpFlags = b[off + 13] | ((b[off + 12] & 1) << 8)
    p.flagText = tcpFlagText(p.tcpFlags)
    p.window = off + 16 <= b.length ? u16(b, off + 14) : null
    p.payloadLen = length != null ? Math.max(0, length - dataOffset) : null
    p.info = `${p.srcPort} → ${p.dstPort} [${p.flagText}]${p.window != null ? ` Win=${p.window}` : ''}${p.payloadLen != null ? ` Len=${p.payloadLen}` : ''}`
    const data = off + dataOffset
    if (p.payloadLen > 0 && data < b.length) {
      const first = printableLine(b, data)
      if (first && HTTP_START.test(first)) { p.app = 'HTTP'; p.info = first }
      else if (b[data] === 0x16 && b[data + 1] === 3) { p.app = 'TLS'; p.info = `${p.srcPort} → ${p.dstPort} TLS handshake${b[data + 5] === 1 ? ' (Client Hello)' : b[data + 5] === 2 ? ' (Server Hello)' : ''}` }
      else if (b[data] === 0x17 && b[data + 1] === 3) { p.app = 'TLS'; p.info = `${p.srcPort} → ${p.dstPort} TLS application data` }
    }
  } else if (proto === 17) {
    p.proto = 'UDP'
    if (off + 4 > b.length) { p.info = 'UDP header not captured'; return }
    p.srcPort = u16(b, off)
    p.dstPort = u16(b, off + 2)
    p.payloadLen = off + 6 <= b.length ? Math.max(0, u16(b, off + 4) - 8) : null
    p.info = `${p.srcPort} → ${p.dstPort}${p.payloadLen != null ? ` Len=${p.payloadLen}` : ''}`
    if (p.srcPort === 53 || p.dstPort === 53 || p.srcPort === 5353 || p.dstPort === 5353) {
      const dns = dnsInfo(b, off + 8)
      if (dns) { p.app = 'DNS'; p.info = dns }
    }
  } else if (proto === 1 || proto === 58) {
    p.proto = proto === 1 ? 'ICMP' : 'ICMPv6'
    if (off + 2 > b.length) { p.info = `${p.proto} header not captured`; return }
    p.icmpType = b[off]
    p.icmpCode = b[off + 1]
    const name = (proto === 1 ? ICMP_TYPES : ICMP6_TYPES)[p.icmpType]
    p.info = `${name ?? `Type ${p.icmpType}`}${p.icmpCode ? ` (code ${p.icmpCode})` : ''}`
  } else {
    p.proto = `IP proto ${proto}`
    p.info = `Protocol ${proto}`
  }
}

function decodeIp(p, b, off, etherType) {
  if (etherType === 0x0800) {
    if (off + 20 > b.length) { p.proto = 'IPv4'; p.info = 'IPv4 header not captured'; return }
    const ihl = (b[off] & 0x0f) * 4
    p.ipVersion = 4
    p.ipLength = u16(b, off + 2)
    p.ipId = u16(b, off + 4)
    const flagsFrag = u16(b, off + 6)
    p.dontFragment = (flagsFrag & 0x4000) !== 0
    p.fragmentOffset = flagsFrag & 0x1fff
    p.ttl = b[off + 8]
    p.srcIp = ipv4(b, off + 12)
    p.dstIp = ipv4(b, off + 16)
    decodeTransport(p, b, off + ihl, p.ipLength - ihl, b[off + 9])
  } else if (etherType === 0x86dd) {
    if (off + 40 > b.length) { p.proto = 'IPv6'; p.info = 'IPv6 header not captured'; return }
    p.ipVersion = 6
    p.ttl = b[off + 7]
    p.srcIp = ipv6(b, off + 8)
    p.dstIp = ipv6(b, off + 24)
    let next = b[off + 6]
    let pos = off + 40
    let remaining = u16(b, off + 4)
    p.fragmentOffset = 0
    for (let guard = 0; guard < 6 && [0, 43, 60, 44].includes(next) && pos + 8 <= b.length; guard += 1) {
      const size = next === 44 ? 8 : (b[pos + 1] + 1) * 8
      if (next === 44) p.fragmentOffset = u16(b, pos + 2) >> 3
      next = b[pos]
      pos += size
      remaining -= size
    }
    decodeTransport(p, b, pos, remaining, next)
  }
}

function decodeFrame(p, b, linkType) {
  let off = 0
  let etherType
  switch (linkType) {
    case 1:
      if (b.length < 14) { p.proto = 'Ethernet'; p.info = 'Frame shorter than an Ethernet header'; return }
      p.ethDst = mac(b, 0)
      p.ethSrc = mac(b, 6)
      etherType = u16(b, 12)
      off = 14
      while ((etherType === 0x8100 || etherType === 0x88a8) && off + 4 <= b.length) {
        p.vlan = u16(b, off) & 0x0fff
        etherType = u16(b, off + 2)
        off += 4
      }
      break
    case 113:
      if (b.length < 16) return
      etherType = u16(b, 14)
      off = 16
      break
    case 276:
      if (b.length < 20) return
      etherType = u16(b, 0)
      off = 20
      break
    case 0: {
      if (b.length < 4) return
      const family = b[0] || b[3]
      etherType = family === 2 ? 0x0800 : [24, 28, 30].includes(family) ? 0x86dd : null
      off = 4
      break
    }
    case 12: case 101: case 228: case 229:
      etherType = (b[0] >> 4) === 6 ? 0x86dd : 0x0800
      break
    default:
      p.proto = LINK_NAMES[linkType] ?? `Link type ${linkType}`
      p.info = 'This link type is not decoded'
      return
  }
  p.etherType = etherType
  if (etherType === 0x0800 || etherType === 0x86dd) decodeIp(p, b, off, etherType)
  else if (etherType === 0x0806) {
    p.proto = 'ARP'
    if (off + 28 <= b.length) {
      const op = u16(b, off + 6)
      p.srcIp = ipv4(b, off + 14)
      p.dstIp = ipv4(b, off + 24)
      p.info = op === 1 ? `Who has ${p.dstIp}? Tell ${p.srcIp}` : op === 2 ? `${p.srcIp} is at ${mac(b, off + 8)}` : `ARP opcode ${op}`
    }
  } else if (etherType != null) {
    p.proto = `0x${etherType.toString(16).padStart(4, '0')}`
    p.info = `EtherType 0x${etherType.toString(16).padStart(4, '0')}`
  }
}

function makePacket(no, tsUs, bytes, origLen, linkType, captureId) {
  const p = {
    id: `${captureId}:${no}`, captureId, no, tsUs, tsMs: tsUs / 1000, capLen: bytes.length, origLen, linkType, bytes,
    proto: 'Unknown', app: null, info: '', srcIp: null, dstIp: null, srcPort: null, dstPort: null,
  }
  decodeFrame(p, bytes, linkType)
  return p
}

function parseClassic(buffer, view, captureId) {
  const magic = view.getUint32(0, false)
  const little = magic === 0xd4c3b2a1 || magic === 0x4d3cb2a1
  const nano = magic === 0xa1b23c4d || magic === 0x4d3cb2a1
  const snapLength = view.getUint32(16, little)
  const linkType = view.getUint32(20, little) & 0x0fffffff
  const packets = []
  const warnings = []
  let offset = 24
  while (offset + 16 <= buffer.byteLength) {
    const seconds = view.getUint32(offset, little)
    const fraction = view.getUint32(offset + 4, little)
    const capLen = view.getUint32(offset + 8, little)
    const origLen = view.getUint32(offset + 12, little)
    offset += 16
    if (offset + capLen > buffer.byteLength) { warnings.push('The file ends in the middle of a packet (capture cut off).'); break }
    const tsUs = seconds * 1e6 + (nano ? fraction / 1000 : fraction)
    packets.push(makePacket(packets.length + 1, tsUs, new Uint8Array(buffer, offset, capLen), origLen, linkType, captureId))
    offset += capLen
    if (packets.length >= MAX_PACKETS) { warnings.push(`Only the first ${MAX_PACKETS.toLocaleString()} packets were read.`); break }
  }
  return { format: nano ? 'pcap (nanosecond)' : 'pcap', snapLength, linkTypes: [linkType], packets, warnings }
}

function tsResolution(view, start, end, little) {
  let pos = start
  while (pos + 4 <= end) {
    const code = view.getUint16(pos, little)
    const length = view.getUint16(pos + 2, little)
    if (code === 0) break
    if (code === 9 && length >= 1) {
      const value = view.getUint8(pos + 4)
      return value & 0x80 ? { base: 2, exp: value & 0x7f } : { base: 10, exp: value }
    }
    pos += 4 + Math.ceil(length / 4) * 4
  }
  return { base: 10, exp: 6 }
}

function toMicroseconds(high, low, res) {
  if (res.base === 10) {
    const units = (BigInt(high) << 32n) + BigInt(low)
    return res.exp >= 6 ? Number(units / 10n ** BigInt(res.exp - 6)) : Number(units) * 10 ** (6 - res.exp)
  }
  return ((high * 4294967296 + low) / 2 ** res.exp) * 1e6
}

function parseNg(buffer, view, captureId) {
  const packets = []
  const warnings = []
  const interfaces = []
  let little = true
  let offset = 0
  let snapLength = null
  while (offset + 12 <= buffer.byteLength) {
    const type = view.getUint32(offset, little)
    if (type === 0x0a0d0d0a) little = view.getUint32(offset + 8, true) === 0x1a2b3c4d
    const length = view.getUint32(offset + 4, little)
    if (length < 12 || length % 4 !== 0 || offset + length > buffer.byteLength) {
      warnings.push('The file ends in the middle of a block (capture cut off).')
      break
    }
    if (type === 0x0a0d0d0a) interfaces.length = 0
    else if (type === 1) {
      const linkType = view.getUint16(offset + 8, little)
      snapLength = view.getUint32(offset + 12, little)
      interfaces.push({ linkType, res: tsResolution(view, offset + 16, offset + length - 4, little) })
    } else if (type === 6 || type === 2) {
      const iface = interfaces[type === 6 ? view.getUint32(offset + 8, little) : view.getUint16(offset + 8, little)] ?? { linkType: 1, res: { base: 10, exp: 6 } }
      const high = view.getUint32(offset + 12, little)
      const low = view.getUint32(offset + 16, little)
      const capLen = view.getUint32(offset + 20, little)
      const origLen = view.getUint32(offset + 24, little)
      const start = offset + 28
      const bytes = new Uint8Array(buffer, start, Math.min(capLen, offset + length - 4 - start))
      packets.push(makePacket(packets.length + 1, toMicroseconds(high, low, iface.res), bytes, origLen, iface.linkType, captureId))
    } else if (type === 3) {
      const iface = interfaces[0] ?? { linkType: 1 }
      const origLen = view.getUint32(offset + 8, little)
      const start = offset + 12
      const bytes = new Uint8Array(buffer, start, Math.min(origLen, offset + length - 4 - start))
      packets.push(makePacket(packets.length + 1, null, bytes, origLen, iface.linkType, captureId))
    }
    offset += length
    if (packets.length >= MAX_PACKETS) { warnings.push(`Only the first ${MAX_PACKETS.toLocaleString()} packets were read.`); break }
  }
  if (packets.some((p) => p.tsUs == null)) warnings.push('Some packets are Simple Packet Blocks and have no timestamp.')
  return { format: 'pcapng', snapLength, linkTypes: [...new Set(interfaces.map((i) => i.linkType))], packets, warnings }
}

// Returns { format, snapLength, linkTypes, linkNames, packets, warnings, firstMs, lastMs, bytes }.
export function parsePcap(buffer, fileName, captureId) {
  if (buffer.byteLength < 24) throw new Error(`${fileName}: too short to be a capture file.`)
  const view = new DataView(buffer)
  const magic = view.getUint32(0, false)
  let result
  if (magic === 0x0a0d0d0a) result = parseNg(buffer, view, captureId)
  else if ([0xa1b2c3d4, 0xd4c3b2a1, 0xa1b23c4d, 0x4d3cb2a1].includes(magic)) result = parseClassic(buffer, view, captureId)
  else throw new Error(`${fileName}: not a pcap or pcapng file.`)
  let firstMs = null
  let lastMs = null
  let bytes = 0
  for (const p of result.packets) {
    bytes += p.origLen
    if (p.tsMs == null) continue
    firstMs = firstMs == null ? p.tsMs : Math.min(firstMs, p.tsMs)
    lastMs = lastMs == null ? p.tsMs : Math.max(lastMs, p.tsMs)
  }
  if (!result.packets.length) result.warnings.push('The file has no packets.')
  return { ...result, linkNames: result.linkTypes.map((t) => LINK_NAMES[t] ?? `Link type ${t}`), firstMs, lastMs, bytes }
}

// Same key for both directions of a conversation, so a flow finds its packets either way.
export function conversationKey(proto, ipA, portA, ipB, portB) {
  const a = `${ipA}:${portA ?? ''}`
  const b = `${ipB}:${portB ?? ''}`
  return `${proto}|${a < b ? a : b}|${a < b ? b : a}`
}
