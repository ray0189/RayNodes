import { Fragment, useState } from 'react'
import { api, type Node } from '../api'
import { Empty, fmtTime, Modal, NodeSelectMulti, useAction, useMe, usePoll } from '../ui'

type R = { ts: number; up: boolean; ms: number; detail: string; cert_days?: number; source?: string; loss?: number; jitter?: number }
type Cfg = { json_path?: string; json_expect?: string; dns_type?: string; dns_server?: string; dns_expect?: string; count?: number; max_loss_pct?: number; db_kind?: string; metrics?: string[]; metric_rule?: string; grace_sec?: number; cron?: string; depends_on?: string }
type Loc = { source: string; hostname: string; last: R | null; uptime_24h: number | null; avg_ms: number }
type SLO = { target: number; uptime_30d: number | null; budget_left_pct: number | null; burn_1h: number | null; checks_30d: number }
type M = { id: number; name: string; kind: string; target: string; interval_sec: number; timeout_sec: number; expect_status: number; keyword: string; enabled: boolean
  config: Cfg; sources: string[]; slo: number; public_name: string
  up?: boolean | null; last?: R | null; uptime_24h?: number | null; uptime_7d?: number | null; avg_ms?: number; recent?: R[]; locations?: Loc[]; slo_status?: SLO; push_url?: string; has_auth?: boolean; auth?: { bearer?: string; username?: string; password?: string }; clear_auth?: boolean }
type Hop = { ttl: number; addr?: string; ms?: number }
type SP = { id: number; slug: string; title: string; monitors: number[]; enabled: boolean }

const KINDS: [string, string][] = [['http', 'HTTP(S): status code'], ['keyword', 'HTTP(S): page contains text'], ['json', 'HTTP(S): JSON value'], ['tcp', 'TCP port open'],
  ['ping', 'Ping (loss, latency, jitter)'], ['dns', 'DNS record'], ['websocket', 'WebSocket handshake'], ['db', 'Database answers handshake'], ['metrics', 'App integration (Prometheus/OpenMetrics endpoint)'], ['push', 'Heartbeat (cron job, backup)']]
const kindLabel = (k: string) => ({ http: '', keyword: 'keyword · ', json: 'json · ', tcp: 'tcp · ', ping: 'ping · ', dns: 'dns · ', websocket: 'ws · ', db: 'db · ', push: 'heartbeat' }[k] ?? '')
const blank: M = { id: 0, name: '', kind: 'http', target: 'https://', interval_sec: 60, timeout_sec: 10, expect_status: 0, keyword: '', enabled: true, config: {}, sources: [], slo: 0, public_name: '' }
const pct = (v?: number | null) => v == null ? '—' : `${v >= 99.995 ? '100' : v.toFixed(2)}%`
const placeholder: Record<string, string> = { http: 'https://example.com/health', keyword: 'https://example.com', json: 'https://api.example.com/status', tcp: 'db.example.com:5432',
  ping: 'router.lan or 192.168.1.1', dns: 'example.com', websocket: 'wss://example.com/socket', db: 'db.example.com:5432' }
const every = (s: number) => s % 86400 === 0 ? `${s / 86400} d` : s % 3600 === 0 ? `${s / 3600} h` : s % 60 === 0 ? `${s / 60} min` : `${s} s`

function Budget({ s }: { s?: SLO }) {
  if (!s) return <span className="muted">—</span>
  if (s.budget_left_pct == null) return <span className="muted">{s.target}% · no data</span>
  const left = s.budget_left_pct, cls = left <= 0 ? 'err' : left < 25 ? 'warn-text' : 'ok'
  return <span title={`30-day uptime ${pct(s.uptime_30d)} from ${s.checks_30d} checks${s.burn_1h != null ? ` · burning ${s.burn_1h.toFixed(1)}× the sustainable rate over the last hour` : ''}`}>
    <span className={cls}>{left <= 0 ? 'exhausted' : `${left.toFixed(0)}% left`}</span><div className="muted small">target {s.target}%</div></span>
}

export function UptimePage() {
  const me = useMe(), admin = me.role === 'admin'
  const [ms, reload] = usePoll<M[]>('/api/monitors', 15000)
  const [edit, setEdit] = useState<M | null>(null), [test, setTest] = useState<R[] | null>(null), [pushURL, setPushURL] = useState<{ name: string; url: string } | null>(null)
  const [open, setOpen] = useState<number | null>(null), [trace, setTrace] = useState<{ from: string; target: string; hops: Hop[] | null } | null>(null)
  const hostOf = (m: M) => { try { return ['http', 'keyword', 'json', 'websocket', 'metrics'].includes(m.kind) ? new URL(m.target).hostname.replace(/^\[|\]$/g, '') : ['tcp', 'db'].includes(m.kind) ? m.target.replace(/:\d+$/, '').replace(/^\[|\]$/g, '') : m.target } catch { return m.target } }
  const runTrace = async (m: M, l: Loc) => {
    setTrace({ from: l.hostname, target: hostOf(m), hops: null })
    const r = await act(() => api<{ hops: Hop[]; target: string }>('POST', `/api/nodes/${l.source}/op`, { op: 'net.trace', args: { target: hostOf(m) } }))
    if (r) setTrace({ from: l.hostname, target: r.target, hops: r.hops }); else setTrace(null)
  }
  const act = useAction()
  const save = async (m: M, extra: object = {}) => {
    const r = await act(() => api<M>('POST', '/api/monitors', { ...m, ...extra }), 'Saved')
    if (r) { setEdit(null); if (r.push_url) setPushURL({ name: r.name, url: r.push_url }); reload() }
  }
  const del = async (m: M) => { if (window.confirm(`Delete monitor “${m.name}” and its history?`) && await act(() => api('POST', '/api/monitors', { id: m.id, delete: true }), 'Deleted')) reload() }
  const down = (ms ?? []).filter(m => m.enabled && m.up === false).length
  const set = (p: Partial<M>) => setEdit({ ...edit!, ...p }), setC = (p: Partial<Cfg>) => setEdit({ ...edit!, config: { ...edit!.config, ...p } })
  return <>
    <div className="row"><h2>Uptime</h2>{admin && <button className="primary" onClick={() => { setTest(null); setEdit({ ...blank }) }}>Add monitor</button>}</div>
    <p className="muted small">Checks run from the controller and, optionally, from your devices. A location is marked down after two failures in a row; notifications go to your channels (Alerts page). Heartbeat monitors go down when a job stops checking in.</p>
    {ms && ms.length > 0 && <div className="cards">
      <div className="card ok"><div className="v">{ms.filter(m => m.enabled && m.up).length}</div><div className="l">Up</div></div>
      <div className={`card ${down ? 'bad' : ''}`}><div className="v">{down}</div><div className="l">Down</div></div>
    </div>}
    {!ms?.length ? <Empty>No monitors yet. Add a website, API, port, DNS record or heartbeat to watch.</Empty> :
      <table><thead><tr><th>Monitor</th><th>Status</th><th>Last 60 checks</th><th>24 h</th><th>7 days</th><th>Error budget (30 d)</th><th>Avg</th><th>Cert</th><th /></tr></thead><tbody>
        {ms.map(m => <Fragment key={m.id}>
          <tr>
            <td><b>{m.name}</b><div className="muted small mono trunc" title={m.target}>{kindLabel(m.kind)}{m.kind === 'push' ? ` · ${m.config.cron ? `cron ${m.config.cron}` : `every ${every(m.interval_sec)}`}` : m.target}</div>
              {(m.locations?.length ?? 0) > 1 && <button className="link small" onClick={() => setOpen(open === m.id ? null : m.id)}>{open === m.id ? 'Hide' : 'Show'} {m.locations!.length} locations</button>}</td>
            <td>{!m.enabled ? <span className="badge">paused</span> : m.up == null ? <span className="muted">pending</span> : <span className={m.up ? 'ok' : 'err'} title={m.last?.detail}>● {m.up ? 'Up' : 'Down'}</span>}
              {m.last && <div className="muted small">{m.last.detail} · {fmtTime(m.last.ts)}</div>}</td>
            <td><div className="beats">{(m.recent ?? []).map(r => <span key={r.ts} className={r.up ? 'b up' : 'b down'} title={`${new Date(r.ts * 1000).toLocaleString()} · ${r.detail} · ${r.ms} ms`} />)}</div></td>
            <td>{pct(m.uptime_24h)}</td><td>{pct(m.uptime_7d)}</td><td><Budget s={m.slo_status} /></td><td>{m.avg_ms ? `${m.avg_ms} ms` : '—'}</td>
            <td className={m.last?.cert_days != null && m.last.cert_days <= 14 ? 'warn-text' : ''}>{m.last?.cert_days != null ? `${m.last.cert_days} d` : '—'}</td>
            <td className="actions">{admin && <><button className="small" onClick={() => save({ ...m, enabled: !m.enabled })}>{m.enabled ? 'Pause' : 'Resume'}</button>
              <button className="small" onClick={() => { setTest(null); setEdit({ ...m }) }}>Edit</button><button className="small danger" onClick={() => del(m)}>Delete</button></>}</td></tr>
          {open === m.id && <tr className="sub"><td colSpan={9}><table className="inner"><thead><tr><th>Location</th><th>Status</th><th>Latency</th><th>Loss</th><th>Jitter</th><th>24 h</th><th /></tr></thead><tbody>
            {m.locations!.map(l => <tr key={l.source}><td>{l.hostname}{l.source === '' && <span className="muted small"> (controller)</span>}</td>
              <td>{l.last ? <span className={l.last.up ? 'ok' : 'err'} title={l.last.detail}>● {l.last.up ? 'Up' : 'Down'}</span> : <span className="muted">no result (offline?)</span>}{l.last && <div className="muted small">{l.last.detail}</div>}</td>
              <td>{l.last ? `${l.last.ms} ms` : '—'}</td><td>{l.last?.loss != null ? `${l.last.loss.toFixed(0)}%` : '—'}</td><td>{l.last?.jitter != null ? `${l.last.jitter.toFixed(1)} ms` : '—'}</td><td>{pct(l.uptime_24h)}</td><td>{l.source && m.kind !== 'dns' && <button className="small" onClick={() => runTrace(m, l)}>Trace path</button>}</td></tr>)}
          </tbody></table></td></tr>}
        </Fragment>)}
      </tbody></table>}
    <StatusPages monitors={ms ?? []} admin={admin} />
    {trace && <Modal title={`Path from ${trace.from} to ${trace.target}`} onClose={() => setTrace(null)}>
      {!trace.hops ? <p className="muted">Tracing… (up to 30 hops, 1 s each)</p> : <>
        <table><thead><tr><th>Hop</th><th>Address</th><th>Round trip</th></tr></thead><tbody>
          {trace.hops.map(h => <tr key={h.ttl}><td>{h.ttl}</td><td className="mono">{h.addr ?? <span className="muted">no reply</span>}</td><td>{h.ms != null ? `${h.ms.toFixed(1)} ms` : '—'}</td></tr>)}
        </tbody></table>
        <p className="muted small">Measured from the device with UDP probes and rising TTL (like tracepath). Routers that do not answer appear as “no reply”; the trace stops after five silent hops.</p></>}
    </Modal>}
    {pushURL && <Modal title={`Heartbeat URL for ${pushURL.name}`} onClose={() => setPushURL(null)}>
      <p>Call this URL when the job finishes. It is shown <b>only once</b>; store it like a password. Rotate it from Edit if it leaks.</p>
      <pre className="mono small wrap">{pushURL.url}</pre>
      <p className="muted small">Examples: <code>curl -fsS -m 10 {pushURL.url}</code> on success, or add <code>?status=down&amp;msg=…</code> to report a failure. Secrets in <code>msg</code> are redacted.</p>
      <button onClick={() => navigator.clipboard.writeText(pushURL.url)}>Copy</button>
    </Modal>}
    {edit && <Modal title={edit.id ? 'Edit monitor' : 'Add monitor'} onClose={() => setEdit(null)}>
      <div className="form-col">
        <label>Name <input value={edit.name} onChange={e => set({ name: e.target.value })} placeholder="Company website" /></label>
        <label>Type <select value={edit.kind} onChange={e => { const k = e.target.value; set({ kind: k, target: ['http', 'keyword', 'json'].includes(k) && /^https?:/.test(edit.target) ? edit.target : k === 'websocket' ? 'wss://' : ['http', 'keyword', 'json'].includes(k) ? 'https://' : '', interval_sec: k === 'push' ? 3600 : edit.interval_sec || 60, config: k === 'metrics' ? { metrics: ['up'] } : k === 'db' ? { db_kind: 'postgres' } : k === 'dns' ? { dns_type: 'A' } : {} }) }}>
          {KINDS.map(([k, l]) => <option key={k} value={k}>{l}</option>)}</select></label>
        {edit.kind !== 'push' && <label>{['tcp', 'db'].includes(edit.kind) ? 'Host:port' : ['ping'].includes(edit.kind) ? 'Host' : edit.kind === 'dns' ? 'Domain' : 'URL'} <input className="mono" value={edit.target} placeholder={placeholder[edit.kind]} onChange={e => set({ target: e.target.value.trim() })} /></label>}
        {edit.kind === 'keyword' && <label>Text that must appear <input value={edit.keyword} onChange={e => set({ keyword: e.target.value })} /></label>}
        {edit.kind === 'json' && <div className="row"><label>JSON path <input className="mono" placeholder="status or checks.0.ok" value={edit.config.json_path ?? ''} onChange={e => setC({ json_path: e.target.value })} /></label>
          <label>Must equal (blank = just present) <input className="mono" placeholder="ok" value={edit.config.json_expect ?? ''} onChange={e => setC({ json_expect: e.target.value })} /></label></div>}
        {edit.kind === 'dns' && <div className="row"><label>Record <select value={edit.config.dns_type ?? 'A'} onChange={e => setC({ dns_type: e.target.value })}>{['A', 'AAAA', 'CNAME', 'MX', 'TXT', 'NS'].map(t => <option key={t}>{t}</option>)}</select></label>
          <label>Answer must contain <input className="mono" placeholder="203.0.113.10" value={edit.config.dns_expect ?? ''} onChange={e => setC({ dns_expect: e.target.value })} /></label>
          <label>Resolver (blank = system) <input className="mono" placeholder="1.1.1.1" value={edit.config.dns_server ?? ''} onChange={e => setC({ dns_server: e.target.value })} /></label></div>}
        {edit.kind === 'ping' && <div className="row"><label>Packets <input type="number" value={edit.config.count ?? 5} onChange={e => setC({ count: +e.target.value })} /></label>
          <label>Down above loss (%) <input type="number" value={edit.config.max_loss_pct ?? 50} onChange={e => setC({ max_loss_pct: +e.target.value })} /></label></div>}
        {edit.kind === 'metrics' && <>
          <label>Metric names (comma separated, summed across labels)<input className="mono" value={(edit.config.metrics ?? []).join(',')} onChange={e => setC({ metrics: e.target.value.split(',').map(x => x.trim()).filter(Boolean) })} placeholder="nginx_connections_active, pg_up" /></label>
          <label>Down when not (optional)<input className="mono" value={edit.config.metric_rule ?? ''} onChange={e => setC({ metric_rule: e.target.value })} placeholder="pg_up == 1" /></label>
          <label>Bearer token {edit.has_auth && !edit.auth && <span className="muted small">(stored encrypted; leave blank to keep)</span>}<input type="password" autoComplete="off" value={edit.auth?.bearer ?? ''} onChange={e => set({ auth: { ...edit.auth, bearer: e.target.value } })} /></label>
          <div className="row"><label>Or username<input autoComplete="off" value={edit.auth?.username ?? ''} onChange={e => set({ auth: { ...edit.auth, username: e.target.value } })} /></label>
            <label>password<input type="password" autoComplete="new-password" value={edit.auth?.password ?? ''} onChange={e => set({ auth: { ...edit.auth, password: e.target.value } })} /></label></div>
          {edit.has_auth && <label className="check"><input type="checkbox" checked={!!edit.clear_auth} onChange={e => set({ clear_auth: e.target.checked })} /> Remove stored credentials</label>}
          <p className="muted small">Credentials are encrypted on the controller, sent only for each check, and only over https (or to a loopback address). Redirects are refused while credentials are attached.</p></>}
        {edit.kind === 'db' && <label>Database <select value={edit.config.db_kind ?? 'postgres'} onChange={e => setC({ db_kind: e.target.value })}><option value="postgres">PostgreSQL</option><option value="mysql">MySQL / MariaDB</option><option value="redis">Redis / Valkey</option></select>
          <span className="muted small">Checks that the server answers its protocol handshake. No credentials are sent or stored; it does not run queries.</span></label>}
        {['http', 'keyword', 'json'].includes(edit.kind) && <label>Expected status (0 = any 2xx/3xx) <input type="number" value={edit.expect_status} onChange={e => set({ expect_status: +e.target.value })} /></label>}
        {edit.kind === 'push' ? <>
          <div className="row"><label>Expected every (s) <input type="number" disabled={!!edit.config.cron} value={edit.interval_sec} onChange={e => set({ interval_sec: +e.target.value })} /></label>
            <label>…or cron schedule <input className="mono" placeholder="0 2 * * *" value={edit.config.cron ?? ''} onChange={e => setC({ cron: e.target.value.trim() })} /></label>
            <label>Grace (s) <input type="number" value={edit.config.grace_sec ?? 0} onChange={e => setC({ grace_sec: +e.target.value })} /></label></div>
          <p className="muted small">Cron times are in the controller's time zone (UTC in the default Docker image). A unique URL is shown once after saving.</p>
        </> : <>
          <div className="row"><label>Every (s) <input type="number" value={edit.interval_sec} onChange={e => set({ interval_sec: +e.target.value })} /></label>
            <label>Timeout (s) <input type="number" value={edit.timeout_sec} onChange={e => set({ timeout_sec: +e.target.value })} /></label></div>
          <label>Also check from these devices <NodeSelectMulti cap="probe" value={edit.sources} onChange={v => set({ sources: v.slice(0, 8) })} />
            <span className="muted small">A device runs checks only to addresses in its own <code>probe_allow</code> list (/etc/raynodes/agent.json). The controller never checks loopback, link-local or cloud-metadata addresses.</span></label>
        </>}
        <label>Depends on device <DependsOn value={edit.config.depends_on ?? ''} onChange={v => setC({ depends_on: v || undefined })} />
          <span className="muted small">While that device is offline, this monitor's notifications are held back and its incidents are linked to the device.</span></label>
        <div className="row"><label>SLO target % (0 = none) <input type="number" step="0.1" value={edit.slo} onChange={e => set({ slo: +e.target.value })} /></label>
          <label>Name on status pages <input value={edit.public_name} placeholder={edit.name} onChange={e => set({ public_name: e.target.value })} /></label></div>
        {test && test.map(t => <div key={t.source ?? ''} className={t.up ? 'ok' : 'err'}>● {t.source ? `device ${t.source.slice(0, 8)}` : 'controller'}: {t.up ? 'Up' : 'Down'}: {t.detail} ({t.ms} ms){t.cert_days != null && ` · certificate valid ${t.cert_days} more days`}</div>)}
        <div className="row">{edit.kind !== 'push' && <button onClick={() => act(async () => setTest(await api<R[]>('POST', '/api/monitors/test', edit)))}>Test now</button>}
          {edit.kind === 'push' && edit.id > 0 && <button onClick={() => save(edit, { rotate_token: true })}>Save and rotate URL</button>}
          <button className="primary" disabled={!edit.name} onClick={() => save(edit)}>Save</button></div>
      </div>
    </Modal>}
  </>
}

function StatusPages({ monitors, admin }: { monitors: M[]; admin: boolean }) {
  const [ps, reload] = usePoll<SP[]>('/api/status-pages', 0)
  const [edit, setEdit] = useState<SP | null>(null)
  const act = useAction()
  const save = async (p: SP) => { if (await act(() => api('POST', '/api/status-pages', p), 'Saved')) { setEdit(null); reload() } }
  const del = async (p: SP) => { if (window.confirm(`Delete status page /status/${p.slug}?`) && await act(() => api('POST', '/api/status-pages', { id: p.id, delete: true }), 'Deleted')) reload() }
  return <>
    <div className="row" style={{ marginTop: 28 }}><h3>Status pages</h3>{admin && <button onClick={() => setEdit({ id: 0, slug: '', title: '', monitors: [], enabled: true })}>New status page</button>}</div>
    <p className="muted small">Public pages anyone with the link can open, without signing in. They show only each monitor's public name, whether it is up, and daily uptime for 90 days: never addresses, error messages or which devices run the checks.</p>
    {!ps?.length ? <Empty>No status pages.</Empty> : <table><thead><tr><th>Title</th><th>Address</th><th>Monitors</th><th /></tr></thead><tbody>
      {ps.map(p => <tr key={p.id}><td><b>{p.title}</b>{!p.enabled && <span className="badge"> off</span>}</td>
        <td>{p.enabled ? <a href={`/status/${p.slug}`} target="_blank" rel="noreferrer" className="mono">/status/{p.slug}</a> : <span className="mono muted">/status/{p.slug}</span>}</td>
        <td>{p.monitors.length}</td>
        <td className="actions">{admin && <><button className="small" onClick={() => setEdit({ ...p })}>Edit</button><button className="small danger" onClick={() => del(p)}>Delete</button></>}</td></tr>)}
    </tbody></table>}
    {edit && <Modal title={edit.id ? 'Edit status page' : 'New status page'} onClose={() => setEdit(null)}>
      <div className="form-col">
        <label>Title <input value={edit.title} placeholder="Acme service status" onChange={e => setEdit({ ...edit, title: e.target.value })} /></label>
        <label>Address <span className="row"><span className="mono muted">/status/</span><input className="mono" value={edit.slug} placeholder="acme" onChange={e => setEdit({ ...edit, slug: e.target.value.toLowerCase() })} /></span></label>
        <label>Monitors shown <div className="chips">{monitors.map(m => <label key={m.id} className={`chip ${edit.monitors.includes(m.id) ? 'on' : ''}`}>
          <input type="checkbox" checked={edit.monitors.includes(m.id)} onChange={e => setEdit({ ...edit, monitors: e.target.checked ? [...edit.monitors, m.id] : edit.monitors.filter(x => x !== m.id) })} />{m.public_name || m.name}</label>)}</div></label>
        <label className="check"><input type="checkbox" checked={edit.enabled} onChange={e => setEdit({ ...edit, enabled: e.target.checked })} /> Published (reachable without signing in)</label>
        <button className="primary" disabled={!edit.title || !edit.slug} onClick={() => save(edit)}>Save</button>
      </div>
    </Modal>}
  </>
}

function DependsOn({ value, onChange }: { value: string; onChange: (v: string) => void }) {
  const [nodes] = usePoll<Node[]>('/api/nodes', 0)
  return <select value={value} onChange={e => onChange(e.target.value)}><option value="">None</option>{(nodes ?? []).map(n => <option key={n.id} value={n.id}>{n.hostname}</option>)}</select>
}
