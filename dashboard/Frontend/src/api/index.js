// The only door between the pages and their data.
// live  -> the NetGuard service API
// files -> flow CSVs and saved NetGuard records opened in the browser
// offline -> the offline-analysis backend (backend/, uploads + job runner), through /offline-api
import { createLiveSource } from './netguard'
import { createFileSource } from './files'
import { createOfflineSource } from './offline'

export function createSource({ mode, token, flowSets }) {
  if (mode === 'files') return createFileSource({ flowSets })
  if (mode === 'offline') return createOfflineSource({ token })
  return createLiveSource({ token })
}

export { ApiError } from './client'
export { EXISTING_ENDPOINTS, GAPS, BACKEND } from './capabilities'
