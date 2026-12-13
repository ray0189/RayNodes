import { useState } from 'react'
import { api, type Node } from '../api'
import { Empty, fmtTime, Modal, NodeSelectMulti, useAction, useConfirm, useMe, usePoll } from '../ui'

type Res = { node: string; exit_code: number; output: string; duration_ms: number; error?: string }
type Task = { id: number; name: string; schedule: string; command: string; nodes: string[]; timeout_sec: number; enabled: boolean; created_by: string; last_run: number | null }
type Run = { id: number; node_id: string; started_at: number; duration_ms: number; exit_code: number; output: string; error: string }

export function AutomationPage() {
  const me = useMe()
  return <><h2>Automation</h2><Bulk />{me.role === 'admin' && <Tasks />}</>
}

function Results({ res }: { res: Res[] }) {
  const [nodes] = usePoll<Node[]>('/api/nodes', 0)
  return <>{res.map(r => <details key={r.node} open={res.length < 4}><summary><span className={r.exit_code === 0 ? 'ok' : 'err'}>●</span> {nodes?.find(n => n.id === r.node)?.hostname ?? r.node} — exit {r.exit_code} · {r.duration_ms} ms {r.error && <span className="err">{r.error}</span>}</summary><pre className="console small">{r.output}</pre></details>)}</>
}

function Bulk() {
  const [sel, setSel] = useState<string[]>([]), [cmd, setCmd] = useState(''), [res, setRes] = useState<Res[] | null>(null), [busy, setBusy] = useState(false)
  const act = useAction(), confirm = useConfirm()
  return <section className="panel">
    <h3>Run a command on several servers</h3>
    <NodeSelectMulti cap="terminal" value={sel} onChange={setSel} />
    <textarea className="cmd" placeholder="e.g. df -h /" value={cmd} onChange={e => setCmd(e.target.value)} />
    <div className="row"><span className="muted small">Runs via /bin/sh as each node's terminal user. Audited per node.</span>
      <button className="primary" disabled={busy || !sel.length || !cmd.trim()} onClick={async () => { const c = await confirm('Run command', <>Run on <b>{sel.length}</b> server(s):<pre className="console small">{cmd}</pre></>, true); if (!c) return; setBusy(true); await act(async () => setRes(await api<Res[]>('POST', '/api/bulk', { nodes: sel, command: cmd, ...c }))); setBusy(false) }}>{busy ? 'Running…' : 'Run'}</button></div>
    {res && <Results res={res} />}
  </section>
}

const blank: Omit<Task, 'id' | 'created_by' | 'last_run'> = { name: '', schedule: '0 3 * * *', command: '', nodes: [], timeout_sec: 300, enabled: true }

function Tasks() {
  const [tasks, reload] = usePoll<Task[]>('/api/tasks', 30000)
  const [edit, setEdit] = useState<(typeof blank & { id?: number }) | null>(null), [runs, setRuns] = useState<{ t: Task; r: Run[] } | null>(null), [now, setNow] = useState<Res[] | null>(null)
  const act = useAction(), confirm = useConfirm()
  return <section className="panel">
    <div className="row"><h3>Scheduled tasks</h3><button onClick={() => setEdit({ ...blank })}>New task</button></div>
    {!tasks?.length ? <Empty>No scheduled tasks.</Empty> : <table><thead><tr><th>Name</th><th>Schedule</th><th>Command</th><th>Nodes</th><th>Last run</th><th /></tr></thead><tbody>
      {tasks.map(t => <tr key={t.id}><td>{t.name}{!t.enabled && <span className="badge">disabled</span>}</td><td className="mono small">{t.schedule}</td><td className="mono small trunc">{t.command}</td><td>{t.nodes.length}</td><td className="small">{fmtTime(t.last_run)}</td>
        <td className="actions"><button className="small" onClick={() => act(async () => setRuns({ t, r: await api<Run[]>('GET', `/api/tasks/${t.id}/runs`) }))}>History</button>
          <button className="small" onClick={async () => { const c = await confirm('Run now', t.name, true); if (c) act(async () => setNow(await api<Res[]>('POST', '/api/tasks', { id: t.id, run_now: true, ...c }))) }}>Run now</button>
          <button className="small" onClick={() => setEdit(t)}>Edit</button>
          <button className="small danger" onClick={() => act(async () => { await api('POST', '/api/tasks', { id: t.id, delete: true }); reload() }, 'Task deleted')}>Delete</button></td></tr>)}
    </tbody></table>}
    {edit && <Modal title={edit.id ? 'Edit task' : 'New task'} onClose={() => setEdit(null)} wide>
      <input placeholder="Name" value={edit.name} onChange={e => setEdit({ ...edit, name: e.target.value })} />
      <input className="mono" placeholder="Cron schedule (min hour dom month dow)" value={edit.schedule} onChange={e => setEdit({ ...edit, schedule: e.target.value })} />
      <textarea className="cmd" placeholder="Command" value={edit.command} onChange={e => setEdit({ ...edit, command: e.target.value })} />
      <NodeSelectMulti cap="terminal" value={edit.nodes} onChange={nodes => setEdit({ ...edit, nodes })} />
      <div className="row"><label><input type="checkbox" checked={edit.enabled} onChange={e => setEdit({ ...edit, enabled: e.target.checked })} /> enabled</label>
        <label>timeout (s) <input type="number" className="narrow" value={edit.timeout_sec} onChange={e => setEdit({ ...edit, timeout_sec: +e.target.value })} /></label>
        <button className="primary" onClick={async () => { const c = await confirm('Save task', 'Scheduled tasks run commands unattended on the selected servers.', true); if (c && await act(() => api('POST', '/api/tasks', { ...edit, ...c }), 'Task saved')) { setEdit(null); reload() } }}>Save</button></div>
    </Modal>}
    {runs && <Modal title={`History · ${runs.t.name}`} onClose={() => setRuns(null)} wide>{!runs.r.length ? <Empty>No runs yet.</Empty> : <Results res={runs.r.map(r => ({ node: r.node_id, exit_code: r.exit_code, output: `[${fmtTime(r.started_at)}]\n${r.output}`, duration_ms: r.duration_ms, error: r.error }))} />}</Modal>}
    {now && <Modal title="Run results" onClose={() => { setNow(null); reload() }} wide><Results res={now} /></Modal>}
  </section>
}
