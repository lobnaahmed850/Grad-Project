// Who is using the dashboard. A session is either a signed-in user (token from the service)
// or "continued without signing in", which is allowed only while the service has no sign-in
// and VITE_AUTH_REQUIRED is not "true". Kept in sessionStorage, so closing the tab ends it.
// Tiers (what each user may open) are decided by the backend and read from user.tier later.
// A session belongs to one backend: the NetGuard service, or the offline-analysis backend when that
// data source is chosen (it always needs an account). Switching between them asks to sign in again.
import { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react'
import { probeAuth, signInRequest, signOutRequest } from '../api/auth'
import { OFFLINE_BASE } from '../api/offline'
import { useSettings } from './useSettings'

const SESSION_KEY = 'netguard.session.v1'
export const AUTH_REQUIRED = import.meta.env.VITE_AUTH_REQUIRED === 'true'

const AuthContext = createContext(null)

function readSession() {
  try {
    const value = JSON.parse(sessionStorage.getItem(SESSION_KEY) ?? 'null')
    if (value?.kind === 'user' && value.token && value.user) return value
    if (value?.kind === 'guest' && !AUTH_REQUIRED && !value.base) return value
  } catch {
    // Storage unavailable or damaged: start signed out.
  }
  return null
}

function writeSession(value) {
  try {
    if (value) sessionStorage.setItem(SESSION_KEY, JSON.stringify(value))
    else sessionStorage.removeItem(SESSION_KEY)
  } catch {
    // Without storage the session lasts until the page reloads.
  }
}

export function AuthProvider({ children }) {
  const { settings } = useSettings()
  const base = settings.mode === 'offline' ? OFFLINE_BASE : ''
  const [stored, setSession] = useState(readSession)
  // A session from the other backend doesn't count here.
  const session = stored && (stored.base ?? '') === base ? stored : null
  const [service, setService] = useState({ checked: false, available: false, reason: null })

  const checkService = useCallback(async () => {
    const result = await probeAuth(base)
    setService({ checked: true, available: result.available, reason: result.reason ?? null })
    return result
  }, [base])

  useEffect(() => {
    let alive = true
    probeAuth(base).then((result) => { if (alive) setService({ checked: true, available: result.available, reason: result.reason ?? null }) })
    return () => { alive = false }
  }, [base])

  const signIn = useCallback(async (username, password) => {
    const result = await signInRequest(username, password, base)
    if (result.ok) {
      const next = { kind: 'user', token: result.token, user: result.user, base }
      writeSession(next)
      setSession(next)
    }
    return result
  }, [base])

  const continueWithoutSignIn = useCallback(() => {
    if (AUTH_REQUIRED || base) return
    const next = { kind: 'guest' }
    writeSession(next)
    setSession(next)
  }, [base])

  const signOut = useCallback(async () => {
    const current = session
    writeSession(null)
    setSession(null)
    if (current?.kind === 'user') await signOutRequest(current.token, current.base ?? '')
  }, [session])

  const value = useMemo(() => ({
    session,
    user: session?.kind === 'user' ? session.user : null,
    token: session?.kind === 'user' ? session.token : null,
    signedIn: session?.kind === 'user',
    guest: session?.kind === 'guest',
    service,
    required: AUTH_REQUIRED || Boolean(base),
    base,
    checkService,
    signIn,
    signOut,
    continueWithoutSignIn,
  }), [session, service, checkService, signIn, signOut, continueWithoutSignIn, base])

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>
}

export function useAuth() {
  const value = useContext(AuthContext)
  if (!value) throw new Error('useAuth must be used inside AuthProvider')
  return value
}
