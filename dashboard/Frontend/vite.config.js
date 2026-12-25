import process from 'node:process'
import { defineConfig, loadEnv } from 'vite'
import react from '@vitejs/plugin-react'

// The NetGuard service (python -m netguard.service) has no CORS headers, so during
// development the dashboard reaches it through this proxy, on the same origin.
export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), '')
  const target = env.NETGUARD_BACKEND_URL || 'http://127.0.0.1:8090'
  return {
    plugins: [react()],
    base: './',
    build: { chunkSizeWarningLimit: 1600 },
    server: {
      proxy: {
        '/api': { target, changeOrigin: true },
        '/health': { target, changeOrigin: true },
      },
    },
    preview: {
      proxy: {
        '/api': { target, changeOrigin: true },
        '/health': { target, changeOrigin: true },
      },
    },
  }
})
