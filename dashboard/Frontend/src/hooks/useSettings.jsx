// Analyst settings: data source, token, polling interval. Kept in the browser (localStorage).
import { createContext, useContext, useMemo, useState } from 'react'

const KEY = 'netguard.settings.v1'
// live = NetGuard service, files = opened files, offline = offline-analysis backend (uploads)
const MODES = ['live', 'files', 'offline']

function defaults() {
  return {
    mode: MODES.includes(import.meta.env.VITE_DATA_MODE) ? import.meta.env.VITE_DATA_MODE : 'live',
    token: import.meta.env.VITE_NETGUARD_TOKEN ?? '',
    pollSeconds: 3,
    analyst: 'SOC Analyst',
  }
}

function load() {
  try {
    const saved = JSON.parse(localStorage.getItem(KEY) ?? 'null')
    if (!saved) return defaults()
    const merged = { ...defaults(), ...saved }
    // Older versions had a generated "mock" mode; it no longer exists.
    if (!MODES.includes(merged.mode)) merged.mode = defaults().mode
    return merged
  } catch {
    return defaults()
  }
}

const SettingsContext = createContext(null)

export function SettingsProvider({ children }) {
  const [settings, setSettings] = useState(load)

  const value = useMemo(() => ({
    settings,
    update(patch) {
      setSettings((current) => {
        const next = { ...current, ...patch }
        try {
          localStorage.setItem(KEY, JSON.stringify(next))
        } catch {
          // Storage can be unavailable (private window); settings then last until reload.
        }
        return next
      })
    },
    reset() {
      try {
        localStorage.removeItem(KEY)
      } catch {
        // ignore
      }
      setSettings(defaults())
    },
  }), [settings])

  return <SettingsContext.Provider value={value}>{children}</SettingsContext.Provider>
}

export function useSettings() {
  return useContext(SettingsContext)
}
