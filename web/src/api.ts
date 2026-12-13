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
