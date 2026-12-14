import { useState } from 'react'
import { api, type Node } from '../api'
import { Empty, fmtTime, useAction, useConfirm, usePoll } from '../ui'

type SecEv = { id: number; node_id: string; ts: number; kind: string; subject: string; detail: string }
type End = { node?: string; hostname?: string; process?: string; ip?: string; port?: number }
type Edge = { from: End; to: End; count: number }
type SM = { nodes: { id: string; hostname: string; ips: string[]; error?: string }[]; edges: Edge[]; at: number }

const KIND: Record<string, string> = { 'fim.added': 'File added', 'fim.changed': 'File changed', 'fim.removed': 'File removed', 'fim.baseline': 'Baseline recorded',
  'ssh.accepted': 'SSH login', 'ssh.failed': 'SSH login failed', 'ssh.invalid_user': 'SSH unknown user' }

export function SecurityMonitoring() {
  const [kind, setKind] = useState('fim.')
  const [evs] = usePoll<SecEv[]>(`/api/security/events?kind=${kind}`, 30000)
  const [nodes] = usePoll<Node[]>('/api/nodes', 0)
  const host = (id: string) => nodes?.find(n => n.id === id)?.hostname ?? id
  return <section className="panel"><div className="row"><h3>Security monitoring</h3>
    <select value={kind} onChange={e => setKind(e.target.value)}><option value="fim.">File integrity</option><option value="ssh.">SSH logins</option></select></div>
    {!evs?.length ? <Empty>{kind === 'fim.' ? 'No file changes recorded yet. The first scan of each device becomes its baseline.' : 'No SSH logins recorded yet (needs systemd-journald on the device).'}</Empty> :
      <table><thead><tr><th>Time</th><th>Device</th><th>Event</th><th>{kind === 'fim.' ? 'File' : 'User'}</th><th>Details</th></tr></thead><tbody>
        {evs.map(e => <tr key={e.id}><td className="small">{fmtTime(e.ts)}</td><td>{host(e.node_id)}</td>
          <td className={e.kind === 'fim.baseline' || e.kind === 'ssh.accepted' ? '' : 'err'}>{KIND[e.kind] ?? e.kind}</td><td className="mono">{e.subject}</td><td className="small">{e.detail}</td></tr>)}
      </tbody></table>}
    <p className="muted small">Every 15 minutes each online device hashes account, sudo, SSH, cron, PAM and systemd unit files (add paths with <code>fim_paths</code> in /etc/raynodes/agent.json). Only digests and metadata leave the device, never file contents. New SSH login sources and bursts of 20+ failed logins in 10 minutes are notified.</p>
  </section>
}

export function MetricsExport() {
  const [st, reload] = usePoll<{ enabled: boolean; url: string }>('/api/metrics-export', 0)
  const [tok, setTok] = useState<string | null>(null)
  const act = useAction(), confirm = useConfirm()
  const call = async (disable: boolean) => {
    const c = await confirm(disable ? 'Disable metrics export' : st?.enabled ? 'Replace scrape token' : 'Enable metrics export', disable ? 'Scrapers will get 401 until a new token is created.' : 'A new token is shown once. Any previous token stops working.', disable)
    if (c) act(async () => { const r = await api<{ token?: string }>('POST', '/api/metrics-export', { ...c, disable }); setTok(r.token ?? null); reload() })
  }
  return <section className="panel"><h3>Prometheus metrics export</h3>
    <p>{st?.enabled ? <>Enabled at <code>{st.url}</code></> : 'Disabled.'}</p>
    {tok && <><p className="warn-text">Copy this token now; it will not be shown again.</p><pre className="wrap">{tok}</pre>
      <pre className="wrap">{`scrape_configs:\n  - job_name: raynodes\n    scheme: https\n    metrics_path: /api/metrics/prometheus\n    authorization:\n      credentials: ${tok}\n    static_configs:\n      - targets: ['${st ? new URL(st.url).host : ''}']`}</pre></>}
    <div className="row"><button className="primary" onClick={() => call(false)}>{st?.enabled ? 'Replace token' : 'Enable'}</button>{st?.enabled && <button className="danger" onClick={() => call(true)}>Disable</button>}</div>
    <p className="muted small">The token only allows reading this endpoint. Only its hash is stored.</p>
  </section>
}

const endName = (e: End) => e.node ? `${e.hostname}${e.process ? ` · ${e.process}` : ''}` : e.ip ? `${e.ip} (external)` : 'unknown'

export function ServiceMap() {
  const [load, setLoad] = useState(false)
  const [sm] = usePoll<SM>(load ? '/api/servicemap' : null, 60000)
  return <section className="panel"><div className="row"><h3>Service map</h3>{!load && <button onClick={() => setLoad(true)}>Build map</button>}</div>
    {!load ? <Empty>Builds a map of established TCP connections between processes on your online devices.</Empty> : !sm ? <Empty>Asking devices…</Empty> : <>
      {sm.nodes.filter(n => n.error).map(n => <p key={n.id} className="warn-text small">{n.hostname}: {n.error}</p>)}
      {!sm.edges.length ? <Empty>No established connections.</Empty> : <table><thead><tr><th>From</th><th /><th>To</th><th>Port</th><th>Connections</th></tr></thead><tbody>
        {sm.edges.slice(0, 300).map((e, i) => <tr key={i}><td>{endName(e.from)}</td><td>→</td><td>{endName(e.to)}</td><td>{e.to.port || ''}</td><td>{e.count}</td></tr>)}
      </tbody></table>}
      <p className="muted small">A snapshot taken {fmtTime(sm.at)} from /proc on each device (no packet capture). Short-lived connections between refreshes are not shown.</p></>}
  </section>
}
