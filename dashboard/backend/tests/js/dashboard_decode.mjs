// Runs the dashboard's own packet decoder (Frontend/src/importers/pcap.js) on a capture file and prints one JSON
// line per packet. tests/test_decoder_parity.py compares this with the backend's Python port.
//   node dashboard_decode.mjs <capture file>
import { readFileSync } from 'node:fs'
import { fileURLToPath, pathToFileURL } from 'node:url'
import path from 'node:path'

const here = path.dirname(fileURLToPath(import.meta.url))
const decoder = pathToFileURL(path.resolve(here, '../../../Frontend/src/importers/pcap.js')).href
const { parsePcap, conversationKey } = await import(decoder)

const file = readFileSync(process.argv[2])
const buffer = file.buffer.slice(file.byteOffset, file.byteOffset + file.byteLength)
const result = parsePcap(buffer, path.basename(process.argv[2]), 'c')
const out = []
out.push(JSON.stringify({ packets: result.packets.length, firstMs: result.firstMs, lastMs: result.lastMs, bytes: result.bytes, snapLength: result.snapLength, warnings: result.warnings }))
for (const p of result.packets) {
  const key = p.srcIp ? conversationKey(p.proto, p.srcIp, p.srcPort, p.dstIp, p.dstPort) : null
  out.push(JSON.stringify([p.no, p.tsMs, p.capLen, p.origLen, p.app ?? p.proto, p.proto, p.info, p.srcIp, p.srcPort ?? null, p.dstIp, p.dstPort ?? null, key]))
}
process.stdout.write(out.join('\n') + '\n')
