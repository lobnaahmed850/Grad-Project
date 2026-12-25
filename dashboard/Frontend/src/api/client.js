// One fetch wrapper for every backend call, so errors look the same everywhere.

export class ApiError extends Error {
  constructor(kind, message, status = null) {
    super(message)
    this.kind = kind // 'unreachable' | 'unauthorized' | 'http' | 'invalid' | 'missing'
    this.status = status
  }
}

async function send(path, { token, timeoutMs = 8000, method = 'GET', body } = {}) {
  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(), timeoutMs)
  const headers = {}
  if (token) headers.Authorization = `Bearer ${token}`
  if (body !== undefined) headers['Content-Type'] = 'application/json'
  try {
    return await fetch(path, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
      signal: controller.signal,
    })
  } catch {
    throw new ApiError('unreachable', 'The NetGuard service did not answer.')
  } finally {
    clearTimeout(timer)
  }
}

export async function request(path, options = {}) {
  const response = await send(path, options)
  if (response.status === 401) throw new ApiError('unauthorized', 'The service needs a valid bearer token.', 401)
  if (response.status === 204) return { status: 204, ok: true, body: null }
  let body
  try {
    body = await response.json()
  } catch {
    // The dev proxy answers with HTML or plain text when the service is down.
    if (response.status >= 500) throw new ApiError('unreachable', `The NetGuard service did not answer (HTTP ${response.status} from the dev-server proxy on ${path}).`, response.status)
    throw new ApiError('invalid', `Unexpected answer from ${path} (HTTP ${response.status}, not JSON).`, response.status)
  }
  return { status: response.status, ok: response.ok, body }
}

// Raw bytes, for capture files.
export async function requestBuffer(path, options = {}) {
  const response = await send(path, { timeoutMs: 120000, ...options })
  if (response.status === 401) throw new ApiError('unauthorized', 'The service needs a valid bearer token.', 401)
  if (!response.ok) throw new ApiError(response.status === 404 ? 'missing' : 'http', `GET ${path} answered HTTP ${response.status}.`, response.status)
  return response.arrayBuffer()
}
