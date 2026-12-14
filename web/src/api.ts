let csrf = ''
export const setCsrf = (t: string) => { csrf = t }
export class ApiError extends Error { constructor(public status: number, msg: string, public data?: Record<string, unknown>) { super(msg) } }

export async function api<T>(method: string, path: string, body?: unknown): Promise<T> {
  const r = await fetch(path, {
    method, credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json', ...(method !== 'GET' ? { 'X-CSRF-Token': csrf } : {}) },
    body: body === undefined ? undefined : JSON.stringify(body),
  })
  const data = await r.json().catch(() => ({}))
  if (!r.ok) throw new ApiError(r.status, data.error ?? r.statusText, data)
  return data as T
}

export type Confirm = { password: string; totp?: string }
export const op = <T,>(node: string, name: string, args?: unknown, c?: Confirm) =>
  api<T>('POST', `/api/nodes/${node}/op`, { op: name, args: args ?? {}, ...(c ?? {}) })

export async function upload(node: string, path: string, file: File, overwrite: boolean) {
  const r = await fetch(`/api/nodes/${node}/upload?path=${encodeURIComponent(path)}${overwrite ? '&overwrite=1' : ''}`, {
    method: 'POST', credentials: 'same-origin', headers: { 'X-CSRF-Token': csrf, 'Content-Type': 'application/octet-stream' }, body: file,
  })
  const d = await r.json().catch(() => ({}))
  if (!r.ok) throw new ApiError(r.status, d.error ?? r.statusText)
}

/** Opens an authenticated stream (terminal, logs, …) via a one-time ticket. */
export async function openStream(node: string, name: string, args: unknown, c?: Confirm): Promise<WebSocket> {
  const { ticket } = await api<{ ticket: string }>('POST', '/api/ws-ticket', { node, op: name, args, ...(c ?? {}) })
  const ws = new WebSocket(`${location.protocol === 'https:' ? 'wss' : 'ws'}://${location.host}/api/ws?ticket=${ticket}`)
  ws.binaryType = 'arraybuffer'
  return ws
}

export type Metrics = { ts: string; cpu: number; mem_used: number; mem_total: number; swap_used: number; swap_total: number; disk_used: number; disk_total: number; net_rx: number; net_tx: number; load1: number; uptime: number; max_temp_c?: number }
export type Node = {
  id: string; hostname: string; fingerprint: string; cert_not_after: string; os: string; arch: string; agent_version: string; last_seen: string | null; approved_by: string
  online: boolean; latency_ms?: number; encryption?: string; hello?: { platform: string; kernel: string; capabilities: string[]; agent_version: string }; metrics?: Metrics
  docker?: { running: number; total: number; unhealthy: number }; updates?: { total: number; security: number }; perms: string[]
}
export type Overview = { total: number; online: number; offline: number; pending_enrolments: number; active_alerts: number; nodes: Node[] }
export type Me = { id: number; username: string; role: string; csrf: string; totp: boolean; passkeys: number; recovery_codes: number }

const hex = (b: ArrayBuffer) => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, '0')).join('')

/** Resumable upload in 8 MiB chunks. The upload id is derived from the
 *  destination and the file's size and date, so retrying (even after a page
 *  reload) continues from what already reached the device. Each chunk's
 *  SHA-256 is checked by the controller and again by the device. */
export async function resumableUpload(node: string, path: string, file: File, overwrite: boolean, progress: (done: number) => void, signal?: AbortSignal) {
  const id = hex(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(`${node}|${path}|${file.size}|${file.lastModified}`))).slice(0, 24)
  const q = `node=${encodeURIComponent(node)}&path=${encodeURIComponent(path)}&id=${id}`
  let off = (await api<{ size: number }>('GET', `/api/files/upload?${q}`)).size
  if (off > file.size) { await api('POST', `/api/files/upload?${q}`, { abort: true }); off = 0 }
  const CH = 8 << 20
  while (off < file.size) {
    if (signal?.aborted) throw new Error('Upload paused; start it again to resume')
    const buf = await file.slice(off, Math.min(off + CH, file.size)).arrayBuffer()
    const r = await fetch(`/api/files/upload?${q}&offset=${off}`, { method: 'PUT', credentials: 'same-origin', signal,
      headers: { 'X-CSRF-Token': csrf, 'Content-Type': 'application/octet-stream', 'X-Chunk-SHA256': hex(await crypto.subtle.digest('SHA-256', buf)) }, body: buf })
    const d = await r.json().catch(() => ({}))
    if (!r.ok) {
      const m = /partial file has (\d+) bytes/.exec(d.error ?? '')
      if (m) { off = Number(m[1]); continue } // resync after a concurrent or lost response
      throw new ApiError(r.status, d.error ?? r.statusText)
    }
    off = d.size; progress(off)
  }
  return api<{ path: string; size: number; sha256: string }>('POST', `/api/files/upload?${q}`, { size: file.size, overwrite })
}
