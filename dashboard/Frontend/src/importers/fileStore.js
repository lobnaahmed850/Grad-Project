// Keeps opened files in the browser (IndexedDB) so they survive a page reload.
// Only this browser on this computer can read them. Anything that fails here is not fatal:
// the dashboard then keeps files for the open tab only.
const DB_NAME = 'netguard-files'
const STORE = 'files'
export const MAX_STORED_BYTES = 300 * 1024 * 1024

function open() {
  return new Promise((resolve, reject) => {
    if (typeof indexedDB === 'undefined') {
      reject(new Error('IndexedDB is not available'))
      return
    }
    const request = indexedDB.open(DB_NAME, 1)
    request.onupgradeneeded = () => request.result.createObjectStore(STORE, { keyPath: 'id' })
    request.onsuccess = () => resolve(request.result)
    request.onerror = () => reject(request.error)
  })
}

async function run(mode, action) {
  const db = await open()
  try {
    return await new Promise((resolve, reject) => {
      const tx = db.transaction(STORE, mode)
      const result = action(tx.objectStore(STORE))
      tx.oncomplete = () => resolve(result?.result)
      tx.onerror = () => reject(tx.error)
      tx.onabort = () => reject(tx.error)
    })
  } finally {
    db.close()
  }
}

export function saveFile(entry) {
  return run('readwrite', (store) => store.put(entry))
}

export function deleteFile(id) {
  return run('readwrite', (store) => store.delete(id))
}

export async function loadFiles() {
  const rows = await run('readonly', (store) => store.getAll())
  return (rows ?? []).sort((a, b) => a.addedAt - b.addedAt)
}
