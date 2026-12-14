import { useState } from 'react'
import { api, type Node } from '../api'
import { Empty, NodePicker, fmtTime, useAction, useMe, usePoll } from '../ui'

type Job = { id: number; kind: string; node_id: string; title: string; state: string; progress: number; detail: string; result: string; attempts: number; max_attempts: number; created_by: string; created_at: number; finished_at: number | null }

export function JobsPanel() {
  const me = useMe(), act = useAction()
  const [jobs, reload] = usePoll<Job[]>('/api/jobs', 3000)
  const [nodes] = usePoll<Node[]>('/api/nodes', 0)
  const [node, setNode] = useState('')
  const host = (id: string) => nodes?.find(n => n.id === id)?.hostname ?? id
  const cancel = (j: Job) => { if (window.confirm(`Cancel “${j.title}”?`)) act(async () => { await api('POST', `/api/jobs/${j.id}/cancel`); reload() }) }
  return <section className="panel"><h3>Background jobs</h3>
    {me.role !== 'viewer' && <div className="row"><NodePicker cap="monitor" value={node} onChange={setNode} />
      <button disabled={!node} onClick={() => act(async () => { await api('POST', '/api/jobs', { kind: 'security.scan', node }); reload() })}>Run file integrity scan</button></div>}
    {!jobs?.length ? <Empty>No jobs yet.</Empty> : <table><thead><tr><th>Job</th><th>Device</th><th>State</th><th>Progress</th><th>Details</th><th>By</th><th>Started</th><th /></tr></thead><tbody>
      {jobs.map(j => <tr key={j.id}><td>{j.title}</td><td>{j.node_id ? host(j.node_id) : ''}</td>
        <td className={j.state === 'failed' ? 'err' : ''}>{j.state}{j.attempts > 1 ? ` (attempt ${j.attempts}/${j.max_attempts})` : ''}</td>
        <td><progress max={1} value={j.progress} /></td><td className="small">{j.result || j.detail}</td><td>{j.created_by}</td><td className="small">{fmtTime(j.created_at)}</td>
        <td>{(j.state === 'queued' || j.state === 'running') && (me.role === 'admin' || me.username === j.created_by) && <button onClick={() => cancel(j)}>Cancel</button>}</td></tr>)}
    </tbody></table>}
    <p className="muted small">Jobs keep running if you close this page, time out on their own, retry transient failures, and resume after a controller restart.</p>
  </section>
}
