import { useState } from 'react'
import { api, type Node } from '../api'
import { Empty, fmtTime, useAction, useMe, usePoll } from '../ui'
import { NotifyChannels } from './Notify'

type Alert = { id: number; rule_id: number; node_id: string; opened_at: number; resolved_at: number | null; message: string }
type Rule = { id: number; name: string; kind: string; threshold: number; duration_sec: number; node_id: string; enabled: boolean }
const KINDS = ['offline', 'cpu', 'mem', 'disk', 'swap', 'temp']

export function AlertsPage() {
  const me = useMe()
  const [all, setAll] = useState(false)
  const [alerts] = usePoll<Alert[]>(`/api/alerts?state=${all ? 'all' : 'open'}`, 10000)
  const [nodes] = usePoll<Node[]>('/api/nodes', 0)
  const host = (id: string) => id === '*' ? 'All devices' : nodes?.find(n => n.id === id)?.hostname ?? id
  return <>
    <div className="row"><h2>Alerts</h2><label><input type="checkbox" checked={all} onChange={e => setAll(e.target.checked)} /> include resolved</label></div>
    {!alerts?.length ? <Empty>{all ? 'No alerts recorded.' : 'No active alerts. 🎉'}</Empty> : <table><thead><tr><th>Device</th><th>Alert</th><th>Opened</th><th>Resolved</th></tr></thead><tbody>
      {alerts.map(a => <tr key={a.id}><td>{host(a.node_id)}</td><td className={a.resolved_at ? '' : 'err'}>{a.message}</td><td className="small">{fmtTime(a.opened_at)}</td><td className="small">{fmtTime(a.resolved_at)}</td></tr>)}
    </tbody></table>}
    <Rules editable={me.role === 'admin'} host={host} nodes={nodes ?? []} />
    {me.role === 'admin' && <NotifyChannels />}
  </>
}

function Rules({ editable, host, nodes }: { editable: boolean; host: (id: string) => string; nodes: Node[] }) {
  const [rules, reload] = usePoll<Rule[]>('/api/alert-rules', 0)
  const [n, setN] = useState<Omit<Rule, 'id'>>({ name: '', kind: 'cpu', threshold: 90, duration_sec: 300, node_id: '*', enabled: true })
  const act = useAction()
  const save = (r: Partial<Rule> & { delete?: boolean }) => act(async () => { await api('POST', '/api/alert-rules', r); reload() })
  return <section className="panel"><h3>Rules</h3>
    <table><thead><tr><th>Name</th><th>Condition</th><th>For</th><th>Scope</th><th /></tr></thead><tbody>
      {(rules ?? []).map(r => <tr key={r.id}><td>{r.name}{!r.enabled && <span className="badge">disabled</span>}</td><td>{r.kind === 'offline' ? 'device offline' : `${r.kind} ≥ ${r.threshold}${r.kind === 'temp' ? '°C' : '%'}`}</td><td>{r.duration_sec}s</td><td>{host(r.node_id)}</td>
        <td className="actions">{editable && <><button className="small" onClick={() => save({ ...r, enabled: !r.enabled })}>{r.enabled ? 'Disable' : 'Enable'}</button><button className="small danger" onClick={() => save({ id: r.id, delete: true })}>Delete</button></>}</td></tr>)}
    </tbody></table>
    {editable && <div className="form-grid">
      <input placeholder="Rule name" value={n.name} onChange={e => setN({ ...n, name: e.target.value })} />
      <select value={n.kind} onChange={e => setN({ ...n, kind: e.target.value })}>{KINDS.map(k => <option key={k}>{k}</option>)}</select>
      <input type="number" title="threshold" value={n.threshold} disabled={n.kind === 'offline'} onChange={e => setN({ ...n, threshold: +e.target.value })} />
      <input type="number" title="duration seconds" value={n.duration_sec} onChange={e => setN({ ...n, duration_sec: +e.target.value })} />
      <select value={n.node_id} onChange={e => setN({ ...n, node_id: e.target.value })}><option value="*">All devices</option>{nodes.map(x => <option key={x.id} value={x.id}>{x.hostname}</option>)}</select>
      <button className="primary" onClick={() => save(n)}>Add rule</button>
    </div>}
    <p className="muted small">Alerts are sent to the notification channels below.</p>
  </section>
}
