// Parses opened files off the main thread so a large capture does not freeze the page.
import { parseFlowCsv } from './flowCsv'
import { parseRecordsFile } from './records'
import { parsePcap } from './pcap'

self.onmessage = ({ data }) => {
  const { id, kind, name, buffer, captureId } = data
  try {
    if (kind === 'pcap') {
      const result = parsePcap(buffer, name, captureId)
      // Byte views cannot cross threads; send their offsets and rebuild them from the buffer.
      const packets = result.packets.map(({ bytes, ...rest }) => ({ ...rest, offset: bytes.byteOffset }))
      self.postMessage({ id, ok: true, result: { ...result, packets }, buffer }, [buffer])
      return
    }
    const text = new TextDecoder().decode(buffer)
    const result = kind === 'csv' ? parseFlowCsv(text, name) : parseRecordsFile(text, name)
    self.postMessage({ id, ok: true, result })
  } catch (error) {
    self.postMessage({ id, ok: false, message: error.message })
  }
}
