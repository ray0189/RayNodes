import { useEffect, useState } from 'react'
import { api, ApiError, op, openStream, type Metrics, type Node, type Overview } from '../api'
import { MetricsTab } from './Metrics'
import { ListeningTab } from './Listening'
import { Bar, Empty, fmtBytes, fmtTime, fmtUptime, Modal, pct, StreamOutput, useAction, useConfirm, useMe, usePoll, useToast } from '../ui'

const Card = ({ label, value, tone, sub }: { label: string; value: number | string; tone?: string; sub?: string }) =>
  <div className={`card ${tone ?? ''}`}><div className="v">{value}</div><div className="l">{label}</div>{sub && <div className="s">{sub}</div>}</div>

export function OverviewPage({ go }: { go: (p: string) => void }) {
  const [o] = usePoll<Overview>('/api/overview')
  if (!o) return <Empty>Loading…</Empty>
  const upd = o.nodes.reduce((a, n) => a + (n.updates?.total ?? 0), 0), sec = o.nodes.reduce((a, n) => a + (n.updates?.security ?? 0), 0)
  const dk = o.nodes.reduce((a, n) => ({ r: a.r + (n.docker?.running ?? 0), t: a.t + (n.docker?.total ?? 0), u: a.u + (n.docker?.unhealthy ?? 0) }), { r: 0, t: 0, u: 0 })
  return <>
    <h2>Overview</h2>
    <div className="cards">
      <Card label="Devices" value={o.total} sub={o.pending_enrolments ? `${o.pending_enrolments} pending enrolment` : undefined} />
      <Card label="Online" value={o.online} tone="ok" />
      <Card label="Offline" value={o.offline} tone={o.offline ? 'bad' : undefined} />
      <Card label="Active alerts" value={o.active_alerts} tone={o.active_alerts ? 'bad' : undefined} />
      <Card label="Updates available" value={upd} tone={sec ? 'warn' : undefined} sub={sec ? `${sec} security` : undefined} />
      <Card label="Containers running" value={dk.t ? `${dk.r}/${dk.t}` : '—'} tone={dk.u ? 'bad' : undefined} sub={dk.u ? `${dk.u} unhealthy` : undefined} />
    </div>
    <NodeTable nodes={o.nodes} onSelect={() => go('devices')} />
  </>
}

export function NodeTable({ nodes, onSelect }: { nodes: Node[]; onSelect?: (n: Node) => void }) {
  if (!nodes.length) return <Empty>No devices yet. Use Devices → Add Device to adopt a node.</Empty>
  return <div className="scroll"><table>
    <thead><tr><th>Device</th><th>Status</th><th>CPU</th><th>Memory</th><th>Swap</th><th>Disk</th><th>Net</th><th>Temp</th><th>Uptime</th><th>Latency</th><th>Updates</th><th>Docker</th><th>OS / agent</th></tr></thead>
    <tbody>{nodes.map(n => { const m = n.metrics; return (
      <tr key={n.id} onClick={() => onSelect?.(n)} className={onSelect ? 'click' : ''}>
        <td><b>{n.hostname}</b><div className="muted mono">{n.id}</div></td>
        <td><span className={`dot ${n.online ? 'on' : 'off'}`} />{n.online ? 'Online' : 'Offline'}{n.online && <div className="muted small" title={n.encryption}>🔒 E2E mTLS</div>}</td>
        <td>{m ? <>{m.cpu.toFixed(0)}%<Bar v={m.cpu} /><div className="muted small">load {m.load1.toFixed(2)}</div></> : '—'}</td>
        <td>{m ? <>{fmtBytes(m.mem_used)} / {fmtBytes(m.mem_total)}<Bar v={pct(m.mem_used, m.mem_total)} /></> : '—'}</td>
        <td>{m && m.swap_total ? <>{pct(m.swap_used, m.swap_total).toFixed(0)}%<Bar v={pct(m.swap_used, m.swap_total)} /></> : '—'}</td>
        <td>{m ? <>{pct(m.disk_used, m.disk_total).toFixed(0)}%<Bar v={pct(m.disk_used, m.disk_total)} /></> : '—'}</td>
        <td className="small">{m ? <>↓ {fmtBytes(m.net_rx)}<br />↑ {fmtBytes(m.net_tx)}</> : '—'}</td>
        <td>{m?.max_temp_c != null ? `${m.max_temp_c.toFixed(0)}°C` : '—'}</td>
        <td>{m ? fmtUptime(m.uptime) : '—'}</td>
        <td>{n.latency_ms != null ? `${n.latency_ms.toFixed(0)} ms` : '—'}</td>
        <td>{n.updates ? <span className={n.updates.security ? 'warn-text' : ''}>{n.updates.total}{n.updates.security ? ` (${n.updates.security} sec)` : ''}</span> : '—'}</td>
        <td>{n.docker ? <span className={n.docker.unhealthy ? 'err' : ''}>{n.docker.running}/{n.docker.total}</span> : '—'}</td>
        <td className="small">{n.hello?.platform || n.os}<div className="muted">{n.hello?.agent_version || n.agent_version}</div></td>
      </tr>) })}</tbody>
  </table></div>
}

export function DevicesPage() {
  const me = useMe()
  const [nodes, reload] = usePoll<Node[]>('/api/nodes')
  const [adding, setAdding] = useState(false)
  const [sel, setSel] = useState<string | null>(null)
  const node = nodes?.find(n => n.id === sel)
  const [u] = usePoll<{ latest: string }>('/api/updates', 0)
  const act = useAction(), confirm = useConfirm()
  const latest = u?.latest?.replace(/^v/, '')
  const stale = (nodes ?? []).filter(n => n.online && latest && (n.hello?.agent_version ?? '').replace(/^v/, '') !== latest)
  const [res, setRes] = useState<{ hostname: string; from: string; result: string }[] | null>(null)
  const updateAll = async () => {
    const c = await confirm('Update agents', <>Install signed release <b>{u!.latest}</b> on {stale.length} device{stale.length > 1 ? 's' : ''} ({stale.map(n => n.hostname).join(', ')})? Each device verifies the signature and rolls back if the new agent fails to start.</>, true)
    if (c) await act(async () => setRes(await api('POST', '/api/nodes/update-agents', { version: u!.latest, ...c })))
  }
  return <>
    <div className="row"><h2>Devices</h2><span>
      {me.role === 'admin' && stale.length > 0 && <button onClick={updateAll}>Update {stale.length} agent{stale.length > 1 ? 's' : ''} to {u!.latest}</button>}{' '}
      {me.role === 'admin' && <button className="primary" onClick={() => setAdding(true)}>Add Device</button>}</span></div>
    {res && <Modal title="Agent updates" onClose={() => { setRes(null); reload() }}>
      {!res.length ? <Empty>Everything was already up to date.</Empty> : <table><tbody>{res.map(r => <tr key={r.hostname}><td>{r.hostname}</td><td className="small">{r.from} → {u?.latest}</td><td className={r.result === 'updated' ? 'ok' : 'err'}>{r.result}</td></tr>)}</tbody></table>}
    </Modal>}
    {nodes && <NodeTable nodes={nodes} onSelect={n => setSel(n.id)} />}
    {adding && <AddDevice onClose={() => { setAdding(false); reload() }} />}
    {node && <NodeDetail node={node} onClose={() => { setSel(null); reload() }} />}
  </>
}

type Pending = { hostname: string; fingerprint: string; remote_addr: string; os: string; arch: string; agent_version: string; expires_at: string }

function AddDevice({ onClose }: { onClose: () => void }) {
  const [tab, setTab] = useState<'command' | 'code'>('command')
  return <Modal title="Add Device" onClose={onClose} wide>
    <div className="tabs">
      <button className={tab === 'command' ? 'active' : ''} onClick={() => setTab('command')}>Install command</button>
      <button className={tab === 'code' ? 'active' : ''} onClick={() => setTab('code')}>Pairing code</button>
    </div>
    {tab === 'command' ? <InstallCommand onClose={onClose} /> : <PairingCode onClose={onClose} />}
  </Modal>
}

type TokenStatus = { status: 'pending' | 'used' | 'connected' | 'expired'; hostname?: string; online?: boolean; node_id?: string }

function InstallCommand({ onClose }: { onClose: () => void }) {
  const [mode, setMode] = useState<'full' | 'monitor'>('full')
  const [agentURL, setAgentURL] = useState(''), [needURL, setNeedURL] = useState(false)
  const [cmd, setCmd] = useState<{ id: string; command: string; expires_at: string } | null>(null)
  const [st, setSt] = useState<TokenStatus | null>(null), [copied, setCopied] = useState(false), [now, setNow] = useState(Date.now())
  const confirm = useConfirm(), toast = useToast()
  useEffect(() => {
    if (!cmd || st?.status === 'connected' || st?.status === 'expired') return
    const t = setInterval(async () => {
      setNow(Date.now())
      try { setSt(await api<TokenStatus>('GET', `/api/enrol-tokens/${cmd.id}`)) } catch { /* keep polling */ }
    }, 2000)
    return () => clearInterval(t)
  }, [cmd, st?.status])
  const generate = async () => {
    const c = await confirm('Generate install command', mode === 'full'
      ? <>The command grants <b>full administrative access</b> (root terminal, files, Docker, packages, services, power) on the server where it is run. It works once and expires in 10 minutes.</>
      : <>The command installs a <b>monitoring-only</b> agent. It works once and expires in 10 minutes.</>)
    if (!c) return
    try {
      setCmd(await api('POST', '/api/enrol-tokens', { mode, agent_url: agentURL || undefined, ...c })); setSt(null); setCopied(false)
    } catch (e) {
      if (e instanceof ApiError && e.data?.need_agent_url) setNeedURL(true)
      toast((e as Error).message, true)
    }
  }
  const copy = async () => { await navigator.clipboard.writeText(cmd!.command); setCopied(true) }
  const left = cmd ? Math.max(0, Math.round((Date.parse(cmd.expires_at) - now) / 1000)) : 0

  if (st?.status === 'connected') return <>
    <p className="ok big-text">✓ {st.hostname} is connected{st.online ? ' and online' : ''}.</p>
    <p className="muted">It has been added to your devices with an end-to-end encrypted, mutually authenticated connection.</p>
    <div className="row"><span /><button className="primary" onClick={onClose}>Done</button></div>
  </>
  if (cmd) return <>
    <p>Run this on the Linux server (Ubuntu or Debian) as <b>root</b> or a user with <b>sudo</b>:</p>
    <textarea className="console cmdbox" readOnly value={cmd.command} onFocus={e => e.target.select()} />
    <div className="row">
      <span className="muted small">{left > 0 ? <>Single use · expires in {Math.floor(left / 60)}:{String(left % 60).padStart(2, '0')}</> : 'Expired'}
        {' · '}{st?.status === 'used' ? 'Enrolling…' : st?.status === 'expired' || left === 0 ? <span className="err">expired: generate a new one</span> : 'Waiting for the server…'}</span>
      <span><button onClick={() => { setCmd(null); setSt(null) }}>Start over</button>{' '}<button className="primary" onClick={copy}>{copied ? 'Copied ✓' : 'Copy command'}</button></span>
    </div>
    <p className="muted small">The installer verifies its own signature and every binary against the RayNodes release key, pins this controller's certificate authority, and shows what access it grants before changing anything. The one-time token is passed on standard input, so it stays out of URLs, process lists and logs, and the command removes itself from bash history.</p>
  </>
  return <>
    <div className="choice">
      <label className={mode === 'full' ? 'on' : ''}><input type="radio" checked={mode === 'full'} onChange={() => setMode('full')} />
        <b>Full management</b> <span className="badge">recommended</span>
        <div className="muted small">Root terminal, files, Docker, packages, services, processes, logs, reboot/shutdown, agent updates, private networking to the server's own localhost services.</div></label>
      <label className={mode === 'monitor' ? 'on' : ''}><input type="radio" checked={mode === 'monitor'} onChange={() => setMode('monitor')} />
        <b>Monitoring only</b>
        <div className="muted small">Metrics and system information only. No remote commands or changes.</div></label>
    </div>
    {needURL && <label className="form-col">Public agent URL (the Cloudflare hostname agents connect to)
      <input placeholder="https://nodes.example.com" value={agentURL} onChange={e => setAgentURL(e.target.value.trim())} /></label>}
    <div className="row"><span className="muted small">You'll be asked to confirm your password{' '}(and 2FA code if enabled).</span>
      <button className="primary" onClick={generate}>Generate install command</button></div>
  </>
}

function PairingCode({ onClose }: { onClose: () => void }) {
  const [code, setCode] = useState(''), [p, setP] = useState<Pending | null>(null), [done, setDone] = useState('')
  const act = useAction(), confirm = useConfirm()
  return done ? <><p className="ok">Device approved and enrolled: <span className="mono">{done}</span></p><button className="primary" onClick={onClose}>Done</button></> : !p ? <>
      <p className="muted">Run the installer on the server in Node mode, then enter the pairing code it shows.</p>
      <input className="mono big" placeholder="RAY-XXXX-XXXX" value={code} onChange={e => setCode(e.target.value)} autoFocus />
      <div className="row"><span /><button className="primary" onClick={() => act(async () => setP(await api<Pending>('POST', '/api/pairing/lookup', { code })))}>Continue</button></div>
    </> : <>
      <p>Approve only if this fingerprint is <b>identical</b> to the one printed in the node's terminal.</p>
      <dl><dt>Hostname</dt><dd>{p.hostname}</dd><dt>Fingerprint</dt><dd className="mono fp">{p.fingerprint}</dd>
        <dt>Source address</dt><dd>{p.remote_addr}</dd><dt>Platform</dt><dd>{p.os}/{p.arch} · agent {p.agent_version}</dd><dt>Code expires</dt><dd>{new Date(p.expires_at).toLocaleTimeString()}</dd></dl>
      <div className="row">
        <button onClick={() => act(async () => { await api('POST', '/api/pairing/deny', { code }); onClose() }, 'Device denied')}>Deny</button>
        <button className="primary" onClick={async () => { const c = await confirm('Approve device', <>Enrol <b>{p.hostname}</b> and issue it a certificate?</>); if (c) act(async () => setDone((await api<{ node_id: string }>('POST', '/api/pairing/approve', { code, fingerprint: p.fingerprint, ...c })).node_id)) }}>Approve device</button>
      </div>
    </>
}

function Spark({ data, label, fmt }: { data: number[]; label: string; fmt: (n: number) => string }) {
  if (data.length < 2) return <div className="spark"><div className="l">{label}</div><div className="muted">collecting…</div></div>
  const max = Math.max(...data, 1), w = 300, h = 60
  const pts = data.map((v, i) => `${(i / (data.length - 1)) * w},${h - (v / max) * (h - 4) - 2}`).join(' ')
  return <div className="spark"><div className="l">{label} <b>{fmt(data[data.length - 1])}</b> <span className="muted">max {fmt(Math.max(...data))}</span></div><svg viewBox={`0 0 ${w} ${h}`} preserveAspectRatio="none"><polyline points={pts} /></svg></div>
}

const TABS = ['Summary', 'Metrics', 'Processes', 'Listening', 'Disks', 'Updates', 'Power'] as const

function NodeDetail({ node, onClose }: { node: Node; onClose: () => void }) {
  const [tab, setTab] = useState<(typeof TABS)[number]>('Summary')
  return <Modal title={node.hostname} onClose={onClose} wide>
    <div className="tabs">{TABS.map(t => <button key={t} className={tab === t ? 'active' : ''} onClick={() => setTab(t)}>{t}</button>)}</div>
    {tab === 'Summary' && <Summary node={node} onRevoked={onClose} />}
    {tab === 'Processes' && <Processes node={node} />}
    {tab === 'Metrics' && <MetricsTab node={node} />}
    {tab === 'Listening' && <ListeningTab node={node} />}
    {tab === 'Disks' && <Disks node={node} />}
    {tab === 'Updates' && <Updates node={node} />}
    {tab === 'Power' && <Power node={node} />}
  </Modal>
}

function Summary({ node, onRevoked }: { node: Node; onRevoked: () => void }) {
  const me = useMe(), confirm = useConfirm(), act = useAction()
  const [hours, setHours] = useState(1)
  const [hist] = usePoll<Metrics[]>(`/api/nodes/${node.id}/metrics?hours=${hours}`, 15000)
  const h = hist ?? []
  const rate = (k: 'net_rx' | 'net_tx') => h.slice(1).map((m, i) => Math.max(0, (m[k] - h[i][k]) / Math.max(1, (Date.parse(m.ts) - Date.parse(h[i].ts)) / 1000)))
  return <>
    <dl>
      <dt>Status</dt><dd><span className={`dot ${node.online ? 'on' : 'off'}`} />{node.online ? 'Online' : 'Offline'}{node.last_seen && ` · last seen ${fmtTime(node.last_seen)}`}</dd>
      <dt>Encryption</dt><dd>{node.encryption ?? '—'}</dd>
      <dt>Node fingerprint</dt><dd className="mono fp">{node.fingerprint}</dd>
      <dt>Certificate</dt><dd>expires {new Date(node.cert_not_after).toLocaleDateString()} (auto-renews)</dd>
      <dt>Platform</dt><dd>{node.hello?.platform} · {node.hello?.kernel} · {node.arch}</dd>
      <dt>Node policy allows</dt><dd>{node.hello?.capabilities?.join(', ') || '—'}</dd>
      <dt>Your permissions</dt><dd>{node.perms.join(', ')}</dd>
      <dt>Approved by</dt><dd>{node.approved_by}</dd>
    </dl>
    <div className="row"><b>History</b><select value={hours} onChange={e => setHours(+e.target.value)}>{[1, 6, 24, 168, 720].map(x => <option key={x} value={x}>{x < 24 ? `${x}h` : `${x / 24}d`}</option>)}</select></div>
    <div className="sparks">
      <Spark label="CPU" data={h.map(m => m.cpu)} fmt={v => `${v.toFixed(0)}%`} />
      <Spark label="Memory" data={h.map(m => pct(m.mem_used, m.mem_total))} fmt={v => `${v.toFixed(0)}%`} />
      <Spark label="Disk" data={h.map(m => pct(m.disk_used, m.disk_total))} fmt={v => `${v.toFixed(0)}%`} />
      <Spark label="Load" data={h.map(m => m.load1)} fmt={v => v.toFixed(2)} />
      <Spark label="Net in" data={rate('net_rx')} fmt={v => `${fmtBytes(v)}/s`} />
      <Spark label="Net out" data={rate('net_tx')} fmt={v => `${fmtBytes(v)}/s`} />
    </div>
    {me.role === 'admin' && <div className="row"><span /><button className="danger" onClick={async () => {
      const c = await confirm('Revoke device', <>Revoking immediately disconnects <b>{node.hostname}</b> and invalidates its certificate. It must be re-enrolled with a new identity.</>, true)
      if (c && await act(() => api('POST', `/api/nodes/${node.id}/revoke`, c), 'Device revoked')) onRevoked()
    }}>Revoke device…</button></div>}
  </>
}

type Proc = { pid: number; name: string; user: string; cpu: number; rss: number; status: string; cmdline: string }
function Processes({ node }: { node: Node }) {
  const [ps, setPs] = useState<Proc[] | null>(null), [q, setQ] = useState('')
  const act = useAction(), confirm = useConfirm()
  const load = () => act(async () => setPs(await op<Proc[]>(node.id, 'proc.list')))
  if (!ps) { load(); return <Empty>Loading…</Empty> }
  const can = node.perms.includes('admin')
  return <>
    <div className="row"><input placeholder="Filter" value={q} onChange={e => setQ(e.target.value)} /><button onClick={load}>Refresh</button></div>
    <div className="scroll tall"><table><thead><tr><th>PID</th><th>Name</th><th>User</th><th>CPU (avg)</th><th>RSS</th><th>Command</th><th /></tr></thead><tbody>
      {ps.filter(p => !q || `${p.name} ${p.cmdline} ${p.user}`.toLowerCase().includes(q.toLowerCase())).map(p => <tr key={p.pid}>
        <td>{p.pid}</td><td>{p.name}</td><td>{p.user}</td><td>{p.cpu.toFixed(1)}%</td><td>{fmtBytes(p.rss)}</td><td className="mono small trunc" title={p.cmdline}>{p.cmdline}</td>
        <td>{can && <button className="small" onClick={async () => { const c = await confirm(`Terminate ${p.name} (${p.pid})`, 'Sends SIGTERM to the process.', true); if (c) { await act(() => op(node.id, 'proc.kill', { pid: p.pid, signal: 'TERM' }, c), 'Signal sent'); load() } }}>Kill</button>}</td></tr>)}
    </tbody></table></div>
  </>
}

type Disk = { device: string; mount: string; fstype: string; total: number; used: number; free: number }
type Smart = { device: string; model: string; serial: string; capacity_bytes: number; passed: boolean | null; temp_c: number | null; power_on_hours: number | null
  reallocated?: number; pending?: number; uncorrectable?: number; percent_used?: number; media_errors?: number; critical_warning?: number; error?: string }
function smartVerdict(x: Smart): [string, string] {
  if (x.error) return ['unknown', x.error]
  const bad = x.passed === false || (x.critical_warning ?? 0) > 0 || (x.media_errors ?? 0) > 0 || (x.uncorrectable ?? 0) > 0 || (x.pending ?? 0) > 0
  const warn = (x.reallocated ?? 0) > 0 || (x.percent_used ?? 0) >= 80 || (x.temp_c ?? 0) >= 60
  return bad ? ['err', 'Failing'] : warn ? ['warn-text', 'Watch'] : x.passed === null ? ['muted', 'No data'] : ['ok', 'Healthy']
}
function Disks({ node }: { node: Node }) {
  const [d, setD] = useState<Disk[] | null>(null), [sm, setSm] = useState<{ available: boolean; disks: Smart[] } | null>(null), act = useAction()
  if (!d) { act(async () => { setD((await op<Disk[] | null>(node.id, 'disk.info')) ?? []); setSm(await op(node.id, 'disk.smart').catch(() => null) as typeof sm) }); return <Empty>Loading…</Empty> }
  return <>
    <table><thead><tr><th>Mount</th><th>Device</th><th>FS</th><th>Used</th><th>Free</th><th>Total</th></tr></thead><tbody>
      {d.map(x => <tr key={x.mount}><td className="mono">{x.mount}</td><td className="mono small">{x.device}</td><td>{x.fstype}</td><td>{pct(x.used, x.total).toFixed(0)}%<Bar v={pct(x.used, x.total)} /></td><td>{fmtBytes(x.free)}</td><td>{fmtBytes(x.total)}</td></tr>)}
    </tbody></table>
    <h3>Drive health (S.M.A.R.T.)</h3>
    {!sm ? <Empty>Drive health unavailable (agent too old or helper not running).</Empty> : !sm.available ? <Empty>Install <code>smartmontools</code> on this device to see drive health.</Empty> : !sm.disks.length ? <Empty>No SMART-capable drives found (common on VMs).</Empty> :
      <table><thead><tr><th>Drive</th><th>Health</th><th>Temp</th><th>Powered on</th><th>Wear / errors</th></tr></thead><tbody>
        {sm.disks.map(x => { const [cls, txt] = smartVerdict(x); return <tr key={x.device}>
          <td><span className="mono small">{x.device}</span> {x.model}<div className="muted small">{x.capacity_bytes ? fmtBytes(x.capacity_bytes) : ''} {x.serial}</div></td>
          <td className={cls}>● {txt}</td><td>{x.temp_c != null ? `${x.temp_c}°C` : '—'}</td>
          <td>{x.power_on_hours != null ? `${Math.round(x.power_on_hours / 24)} days` : '—'}</td>
          <td className="small">{x.percent_used != null ? `${x.percent_used}% used · ${x.media_errors} media errors` : x.reallocated != null ? `${x.reallocated} reallocated · ${x.pending ?? 0} pending · ${x.uncorrectable ?? 0} uncorrectable` : '—'}</td></tr> })}
      </tbody></table>}
  </>
}

type Pkg = { name: string; version: string; from: string; suite: string; security: boolean }
function Updates({ node }: { node: Node }) {
  const [p, setP] = useState<Pkg[] | null>(null), [ws, setWs] = useState<WebSocket | null>(null)
  const act = useAction(), confirm = useConfirm()
  const load = () => act(async () => setP(await op<Pkg[]>(node.id, 'pkg.updates')))
  if (!p && !ws) { load(); return <Empty>Loading…</Empty> }
  const can = node.perms.includes('packages')
  return <>
    <div className="row"><span>{p?.length ?? 0} upgradable · {p?.filter(x => x.security).length ?? 0} security</span><span>
      {can && <button onClick={() => act(async () => { await op(node.id, 'pkg.refresh'); load() }, 'Package lists refreshed')}>apt update</button>}{' '}
      {can && <button className="primary" onClick={async () => { const c = await confirm('Upgrade packages', <>Run <code>apt-get upgrade</code> on <b>{node.hostname}</b>?</>, true); if (c) act(async () => setWs(await openStream(node.id, 'pkg.upgrade', {}, c))) }}>Upgrade all</button>}
    </span></div>
    {ws ? <StreamOutput ws={ws} onEnd={load} /> : <div className="scroll tall"><table><thead><tr><th>Package</th><th>From</th><th>To</th><th>Suite</th></tr></thead><tbody>
      {p!.map(x => <tr key={x.name}><td>{x.name}{x.security && <span className="badge bad">security</span>}</td><td className="mono small">{x.from}</td><td className="mono small">{x.version}</td><td className="small">{x.suite}</td></tr>)}
    </tbody></table></div>}
  </>
}

function Power({ node }: { node: Node }) {
  const confirm = useConfirm(), act = useAction(), me = useMe()
  const [u] = usePoll<{ latest: string }>('/api/updates', 0)
  if (!node.perms.includes('admin')) return <Empty>You need the admin capability on this node.</Empty>
  return <>
    <p>Power actions are recorded in the audit log and require re-authentication.</p>
    <div className="row"><button className="danger" onClick={async () => { const c = await confirm('Reboot ' + node.hostname, 'The server will reboot in ~2 seconds.', true); if (c) act(() => op(node.id, 'power.reboot', {}, c), 'Reboot scheduled') }}>Reboot</button>
      <button className="danger" onClick={async () => { const c = await confirm('Shut down ' + node.hostname, 'The server will power off and must be started manually.', true); if (c) act(() => op(node.id, 'power.shutdown', {}, c), 'Shutdown scheduled') }}>Shut down</button></div>
    {me.role === 'admin' && <><h4>Agent update</h4><p className="muted">Installed: {node.hello?.agent_version}. Latest release: {u?.latest || 'unknown (set the GitHub repo in Settings)'}. Updates are signature-verified on the node and roll back if the service fails.</p>
      {u?.latest && <button onClick={async () => { const c = await confirm('Update agent', `Install signed release ${u.latest} on ${node.hostname}?`, true); if (c) act(() => op(node.id, 'agent.update', { version: u.latest }, c), 'Update installed; agent restarting') }}>Update to {u.latest}</button>}</>}
  </>
}
