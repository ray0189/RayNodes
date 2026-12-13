import { createContext, useCallback, useContext, useEffect, useRef, useState, type ReactNode } from 'react'
import { api, type Confirm, type Me, type Node } from './api'

export const fmtBytes = (b: number) => { const u = ['B', 'KB', 'MB', 'GB', 'TB']; let i = 0; while (b >= 1024 && i < 4) { b /= 1024; i++ } return `${b.toFixed(i ? 1 : 0)} ${u[i]}` }
export const pct = (a: number, b: number) => (b ? (a / b) * 100 : 0)
export const fmtUptime = (s: number) => { const d = Math.floor(s / 86400), h = Math.floor((s % 86400) / 3600); return d ? `${d}d ${h}h` : `${h}h ${Math.floor((s % 3600) / 60)}m` }
export const fmtTime = (t: number | string | null | undefined) => t == null ? '—' : new Date(typeof t === 'number' ? t * 1000 : t).toLocaleString()

export function usePoll<T>(path: string | null, ms = 5000) {
  const [d, setD] = useState<T | null>(null)
  const [err, setErr] = useState('')
  const load = useCallback(() => { if (path) api<T>('GET', path).then(x => { setD(x); setErr('') }).catch(e => setErr(e.message)) }, [path])
  useEffect(() => { setD(null); load(); if (!ms) return; const t = setInterval(load, ms); return () => clearInterval(t) }, [load, ms])
  return [d, load, err] as const
}

export function Bar({ v }: { v: number }) {
  return <div className="bar"><div className={v > 90 ? 'hot' : v > 75 ? 'warm' : ''} ref={el => { if (el) el.style.width = `${Math.min(100, Math.max(0, v))}%` }} /></div>
}

export function Modal({ title, onClose, wide, children }: { title: string; onClose: () => void; wide?: boolean; children: ReactNode }) {
  return <div className="modal" onMouseDown={e => { if (e.target === e.currentTarget) onClose() }}>
    <div className={`dialog ${wide ? 'wide' : ''}`}><div className="row"><h3>{title}</h3><button onClick={onClose}>Close</button></div>{children}</div>
  </div>
}

export const MeCtx = createContext<Me | null>(null)
export const useMe = () => useContext(MeCtx)!

type ConfirmReq = { title: string; message: ReactNode; danger?: boolean; resolve: (c: Confirm | null) => void }
const ConfirmCtx = createContext<(title: string, message: ReactNode, danger?: boolean) => Promise<Confirm | null>>(async () => null)
export const useConfirm = () => useContext(ConfirmCtx)

/** Sensitive actions re-verify the administrator (password + TOTP if enrolled). */
export function ConfirmProvider({ children }: { children: ReactNode }) {
  const me = useContext(MeCtx)
  const [req, setReq] = useState<ConfirmReq | null>(null)
  const [pw, setPw] = useState(''), [code, setCode] = useState('')
  const ask = useCallback((title: string, message: ReactNode, danger?: boolean) => new Promise<Confirm | null>(resolve => { setPw(''); setCode(''); setReq({ title, message, danger, resolve }) }), [])
  const done = (c: Confirm | null) => { req?.resolve(c); setReq(null) }
  return <ConfirmCtx.Provider value={ask}>{children}
    {req && <div className="modal"><form className={`dialog ${req.danger ? 'danger-border' : ''}`} onSubmit={e => { e.preventDefault(); done({ password: pw, totp: code || undefined }) }}>
      <h3>{req.title}</h3><div>{req.message}</div>
      <input type="password" placeholder="Your password" autoComplete="current-password" value={pw} onChange={e => setPw(e.target.value)} autoFocus />
      {me?.totp && <input inputMode="numeric" placeholder="Authenticator code" autoComplete="one-time-code" value={code} onChange={e => setCode(e.target.value)} />}
      <div className="row"><button type="button" onClick={() => done(null)}>Cancel</button><button className={req.danger ? 'danger' : 'primary'}>Confirm</button></div>
    </form></div>}
  </ConfirmCtx.Provider>
}

const ToastCtx = createContext<(msg: string, bad?: boolean) => void>(() => {})
export const useToast = () => useContext(ToastCtx)
export function ToastProvider({ children }: { children: ReactNode }) {
  const [t, setT] = useState<{ msg: string; bad?: boolean } | null>(null)
  const timer = useRef<number>(0)
  const show = useCallback((msg: string, bad?: boolean) => { setT({ msg, bad }); clearTimeout(timer.current); timer.current = window.setTimeout(() => setT(null), 4500) }, [])
  return <ToastCtx.Provider value={show}>{children}{t && <div className={`toast ${t.bad ? 'bad' : ''}`}>{t.msg}</div>}</ToastCtx.Provider>
}

/** Runs an async action, reporting errors as a toast. */
export function useAction() {
  const toast = useToast()
  return useCallback(async <T,>(f: () => Promise<T>, ok?: string): Promise<T | undefined> => {
    try { const r = await f(); if (ok) toast(ok); return r } catch (e) { toast((e as Error).message, true); return undefined }
  }, [toast])
}

export function NodePicker({ cap, value, onChange }: { cap: string; value: string; onChange: (id: string) => void }) {
  const [nodes] = usePoll<Node[]>('/api/nodes', 15000)
  const usable = (nodes ?? []).filter(n => n.perms.includes(cap))
  useEffect(() => { if (!value && usable.length) onChange((usable.find(n => n.online) ?? usable[0]).id) }, [usable.length, value]) // eslint-disable-line
  if (nodes && !usable.length) return <p className="muted">No devices where you have <b>{cap}</b> permission.</p>
  const n = usable.find(x => x.id === value)
  const enabled = n?.hello?.capabilities?.includes(cap)
  return <div className="picker">
    <select value={value} onChange={e => onChange(e.target.value)}>{usable.map(n => <option key={n.id} value={n.id}>{n.hostname}{n.online ? '' : ' (offline)'}</option>)}</select>
    {n && !n.online && <span className="err">offline</span>}
    {n?.online && !enabled && <span className="warn-text">“{cap}” is disabled in this node's local policy (/etc/raynodes/agent.json)</span>}
  </div>
}

export function NodeSelectMulti({ cap, value, onChange }: { cap: string; value: string[]; onChange: (v: string[]) => void }) {
  const [nodes] = usePoll<Node[]>('/api/nodes', 15000)
  return <div className="chips">{(nodes ?? []).filter(n => n.perms.includes(cap)).map(n =>
    <label key={n.id} className={`chip ${value.includes(n.id) ? 'on' : ''}`}><input type="checkbox" checked={value.includes(n.id)} onChange={e => onChange(e.target.checked ? [...value, n.id] : value.filter(x => x !== n.id))} />{n.hostname}{!n.online && ' ○'}</label>)}
  </div>
}

/** Plain-text output of a stream op (logs, upgrades, compose). */
export function StreamOutput({ ws, onEnd }: { ws: WebSocket | null; onEnd?: () => void }) {
  const ref = useRef<HTMLPreElement>(null)
  const [text, setText] = useState('')
  useEffect(() => {
    if (!ws) return
    setText('')
    const dec = new TextDecoder()
    ws.onmessage = e => setText(t => (t + (typeof e.data === 'string' ? e.data : dec.decode(e.data, { stream: true }))).slice(-400_000))
    ws.onclose = () => { setText(t => t + '\n— stream closed —'); onEnd?.() }
    return () => ws.close()
  }, [ws]) // eslint-disable-line
  useEffect(() => { const el = ref.current; if (el && el.scrollHeight - el.scrollTop - el.clientHeight < 80) el.scrollTop = el.scrollHeight }, [text])
  return <pre className="console" ref={ref}>{text || 'Connecting…'}</pre>
}

export const Empty = ({ children }: { children: ReactNode }) => <p className="muted">{children}</p>
