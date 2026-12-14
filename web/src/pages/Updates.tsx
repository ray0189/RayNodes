import { useState } from 'react'
import { api, type Node } from '../api'
import { Empty, Modal, fmtTime, useAction, useConfirm, useMe, usePoll } from '../ui'

type Sched = { id: number; name: string; nodes: string[]; schedule: string; security_only: boolean; reboot: string; enabled: boolean; created_by: string }
type Run = { id: number; node_id: string; at: number; ok: boolean; upgraded: number; rebooted: boolean; reboot_pending: boolean; detail: string }

export function UpdatesPage() {
  const me = useMe(), act = useAction(), confirm = useConfirm()
  const [data, reload] = usePoll<{ schedules: Sched[]; history: Run[] }>('/api/update-schedules', 10000)
  const [nodes] = usePoll<Node[]>('/api/nodes', 0)
  const [edit, setEdit] = useState<Sched | null>(null)
  const host = (id: string) => nodes?.find(n => n.id === id)?.hostname ?? id
  const run = async (s: Sched) => {
    const c = await confirm(`Run "${s.name}" now`, <>Upgrade {s.security_only ? 'security updates' : 'all packages'} on {s.nodes.length} device(s) in order{s.reboot === 'if-required' ? ', rebooting where required' : ''}. The rollout stops at the first failure.</>, true)
    if (c) act(async () => { await api('POST', '/api/update-schedules/run', { ...c, id: s.id }) }, 'Rollout started (see Jobs)')
  }
  return <>
    <div className="row"><h2>Updates</h2><span className="grow" />{me.role === 'admin' && <button className="primary" onClick={() => setEdit({ id: 0, name: '', nodes: [], schedule: '0 4 * * 0', security_only: true, reboot: 'never', enabled: true, created_by: '' })}>New rollout</button>}</div>
    <p className="muted small">A rollout updates its devices one at a time, in the order listed: put a test device first. It stops at the first failure, so later devices are left alone. Security-only rollouts need unattended-upgrades on the device; reboots happen only when the rollout allows them and the device reports one is required.</p>
    {!data?.schedules.length ? <Empty>No update rollouts.</Empty> :
      <table><thead><tr><th>Name</th><th>Devices (in order)</th><th>Updates</th><th>Reboot</th><th>Schedule</th><th /></tr></thead><tbody>
        {data.schedules.map(s => <tr key={s.id}><td>{s.name}</td><td className="small">{s.nodes.map(host).join(' → ')}</td><td>{s.security_only ? 'security only' : 'all'}</td>
          <td>{s.reboot === 'if-required' ? 'if required' : 'never'}</td><td className="mono small">{s.enabled ? s.schedule || 'manual' : 'disabled'}</td>
          <td className="row">{me.role === 'admin' && <><button onClick={() => run(s)}>Run now</button><button onClick={() => setEdit(s)}>Edit</button></>}</td></tr>)}
      </tbody></table>}
    <h3>History</h3>
    {!data?.history.length ? <Empty>No updates run yet.</Empty> :
      <div className="scroll tall"><table><thead><tr><th>When</th><th>Device</th><th>Result</th><th>Packages</th><th>Reboot</th></tr></thead><tbody>
        {data.history.map(r => <tr key={r.id}><td className="small">{fmtTime(r.at)}</td><td>{host(r.node_id)}</td>
          <td className={r.ok ? '' : 'err'}>{r.ok ? 'ok' : 'failed'}<pre className="small">{r.detail}</pre></td><td>{r.upgraded}</td>
          <td>{r.rebooted ? 'rebooted' : r.reboot_pending ? <span className="warn-text">required</span> : '—'}</td></tr>)}
      </tbody></table></div>}
    {edit && <Editor s={edit} nodes={nodes ?? []} onClose={() => setEdit(null)} onSaved={() => { setEdit(null); reload() }} />}
  </>
}

function Editor({ s, nodes, onClose, onSaved }: { s: Sched; nodes: Node[]; onClose: () => void; onSaved: () => void }) {
  const [v, setV] = useState(s)
  const act = useAction(), confirm = useConfirm()
  const move = (i: number, d: number) => { const n = [...v.nodes]; const j = i + d; if (j < 0 || j >= n.length) return; [n[i], n[j]] = [n[j], n[i]]; setV({ ...v, nodes: n }) }
  const save = async (del = false) => {
    const c = await confirm(del ? 'Delete rollout' : 'Save rollout', del ? 'Scheduled updates for these devices stop.' : 'This authorises unattended upgrades' + (v.reboot === 'if-required' ? ' and reboots' : '') + ' on these devices.', true)
    if (c && await act(() => api('POST', '/api/update-schedules', { ...v, ...c, delete: del }), 'Saved')) onSaved()
  }
  const available = nodes.filter(n => !v.nodes.includes(n.id))
  return <Modal title={s.id ? 'Edit rollout' : 'New rollout'} onClose={onClose}>
    <label>Name<input value={v.name} onChange={e => setV({ ...v, name: e.target.value })} /></label>
    <div>Devices, in rollout order
      {v.nodes.map((id, i) => <div key={id} className="row small"><span>{i + 1}. {nodes.find(n => n.id === id)?.hostname ?? id}</span><span className="grow" />
        <button className="small" onClick={() => move(i, -1)}>↑</button><button className="small" onClick={() => move(i, 1)}>↓</button><button className="small" onClick={() => setV({ ...v, nodes: v.nodes.filter(x => x !== id) })}>Remove</button></div>)}
      {available.length > 0 && <select value="" onChange={e => e.target.value && setV({ ...v, nodes: [...v.nodes, e.target.value] })}><option value="">Add device…</option>{available.map(n => <option key={n.id} value={n.id}>{n.hostname}</option>)}</select>}
    </div>
    <label className="row"><input type="checkbox" checked={v.security_only} onChange={e => setV({ ...v, security_only: e.target.checked })} />Security updates only</label>
    <label>Reboot<select value={v.reboot} onChange={e => setV({ ...v, reboot: e.target.value })}><option value="never">Never (report when one is required)</option><option value="if-required">If required, then wait for the device to return</option></select></label>
    <label>Schedule (cron, empty for manual)<input value={v.schedule} onChange={e => setV({ ...v, schedule: e.target.value })} /></label>
    <label className="row"><input type="checkbox" checked={v.enabled} onChange={e => setV({ ...v, enabled: e.target.checked })} />Enabled</label>
    <div className="row"><button className="primary" onClick={() => save()}>Save</button>{s.id > 0 && <button className="danger" onClick={() => save(true)}>Delete</button>}</div>
  </Modal>
}
