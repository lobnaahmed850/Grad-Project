// The only door between the pages and their data.
// live  -> the NetGuard service API
// files -> flow CSVs and saved NetGuard records opened in the browser
import { createLiveSource } from './netguard'
import { createFileSource } from './files'

export function createSource({ mode, token, flowSets }) {
  return mode === 'files' ? createFileSource({ flowSets }) : createLiveSource({ token })
}

export { ApiError } from './client'
export { EXISTING_ENDPOINTS, GAPS, BACKEND } from './capabilities'
