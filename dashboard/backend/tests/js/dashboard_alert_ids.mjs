// Runs the dashboard's own alert id rule (alertIdFromKey in Frontend/src/utils/alerts.js) on keys read from stdin
// (a JSON list) and prints the ids as a JSON list. tests/test_results.py compares them with the backend's.
import { readFileSync } from 'node:fs'
import { fileURLToPath, pathToFileURL } from 'node:url'
import path from 'node:path'
import { registerHooks } from 'node:module'

// The dashboard imports './labels' without the extension (Vite adds it); do the same here.
registerHooks({
  resolve(specifier, context, next) {
    try {
      return next(specifier, context)
    } catch (error) {
      if (error.code === 'ERR_MODULE_NOT_FOUND' && specifier.startsWith('.')) return next(`${specifier}.js`, context)
      throw error
    }
  },
})

const here = path.dirname(fileURLToPath(import.meta.url))
const { alertIdFromKey, alertKey } = await import(pathToFileURL(path.resolve(here, '../../../Frontend/src/utils/alerts.js')).href)

const input = JSON.parse(readFileSync(0, 'utf8'))
console.log(JSON.stringify({
  ids: input.keys.map(alertIdFromKey),
  keys: input.flows.map((f) => alertKey({ label: f.label, srcIp: f.src_ip, dstIp: f.dst_ip })),
}))
