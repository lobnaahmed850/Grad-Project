// Sign in and sign out against the NetGuard service.
//
// The service does not have accounts yet: they come with the backend step. These are the endpoints
// this file expects, so the backend can add them without the dashboard changing:
//
//   POST /api/auth/login   {"username", "password"}  -> 200 {"token", "user": {"username", "name", "tier"}}
//                                                       401 when the username or password is wrong
//   POST /api/auth/logout  (Bearer token)             -> 204, ends that session on the server
//   GET  /api/auth/me      (Bearer token)             -> 200 {"user": {...}} or 401 without a valid session
//
// The password is checked by the service only. The dashboard never stores it.
import { ApiError, request } from './client'

export const AUTH_PATHS = { login: '/api/auth/login', logout: '/api/auth/logout', me: '/api/auth/me' }

// Is sign-in set up on the service? 404 means the endpoint does not exist yet.
export async function probeAuth() {
  try {
    const answer = await request(AUTH_PATHS.me, { timeoutMs: 5000 })
    if (answer.status === 404) return { available: false, reason: 'missing' }
    return { available: true }
  } catch (error) {
    if (error instanceof ApiError && error.kind === 'unauthorized') return { available: true }
    if (error instanceof ApiError && error.status === 404) return { available: false, reason: 'missing' }
    return { available: false, reason: 'unreachable' }
  }
}

export async function signInRequest(username, password) {
  let answer
  try {
    answer = await request(AUTH_PATHS.login, { method: 'POST', body: { username, password }, timeoutMs: 10000 })
  } catch (error) {
    if (error instanceof ApiError && error.kind === 'unauthorized') return { ok: false, reason: 'wrong' }
    if (error instanceof ApiError && error.status === 404) return { ok: false, reason: 'missing' }
    return { ok: false, reason: 'unreachable' }
  }
  if (answer.status === 404) return { ok: false, reason: 'missing' }
  if (!answer.ok || !answer.body?.token || !answer.body?.user) return { ok: false, reason: 'invalid' }
  return { ok: true, token: answer.body.token, user: answer.body.user }
}

export async function signOutRequest(token) {
  try {
    await request(AUTH_PATHS.logout, { method: 'POST', token, timeoutMs: 5000 })
  } catch {
    // The session ends in this browser either way.
  }
}
