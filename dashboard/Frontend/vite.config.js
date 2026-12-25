import process from 'node:process'
import { defineConfig, loadEnv } from 'vite'
import react from '@vitejs/plugin-react'

// The NetGuard service (python -m netguard.service) has no CORS headers, so during
// development the dashboard reaches it through this proxy, on the same origin.
// The offline-analysis backend (backend/, python -m app serve) is reached under /offline-api the same way:
// /offline-api/api/flows -> http://127.0.0.1:8091/api/flows.
export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), '')
  const target = env.NETGUARD_BACKEND_URL || 'http://127.0.0.1:8090'
  const offline = {
    target: env.NETGUARD_OFFLINE_URL || 'http://127.0.0.1:8091',
    changeOrigin: true,
    rewrite: (path) => path.replace(/^\/offline-api/, ''),
  }
  return {
    plugins: [react()],
    base: './',
    build: { chunkSizeWarningLimit: 1600 },
    server: {
      proxy: {
        '/offline-api': offline,
        '/api': { target, changeOrigin: true },
        '/health': { target, changeOrigin: true },
      },
    },
    preview: {
      proxy: {
        '/offline-api': offline,
        '/api': { target, changeOrigin: true },
        '/health': { target, changeOrigin: true },
      },
    },
  }
})
