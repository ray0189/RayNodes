import { useEffect, useState } from 'react'
import { op, openStream } from '../api'
import { Empty, Modal, NodePicker, StreamOutput, useAction } from '../ui'

type Svc = { unit: string; load: string; active: string; sub: string; description: string; enabled: string }

export function ServicesPage() {
  const [node, setNode] = useState(''), [svcs, setSvcs] = useState<Svc[] | null>(null), [q, setQ] = useState(''), [onlyActive, setOnlyActive] = useState(true)
  const [logs, setLogs] = useState<{ title: string; ws: WebSocket } | null>(null)
  const act = useAction()
  const load = () => node && act(async () => setSvcs(await op<Svc[]>(node, 'svc.list')))
  useEffect(() => { setSvcs(null); load() }, [node]) // eslint-disable-line
  const action = (s: Svc, a: string) => act(async () => { await op(node, 'svc.action', { unit: s.unit, action: a }); load() }, `${a} ${s.unit}`)
  const follow = (unit: string) => act(async () => setLogs({ title: unit || 'System journal', ws: await openStream(node, 'logs.follow', { unit, lines: 300 }) }))
  return <>
    <div className="row"><h2>Services &amp; logs</h2><NodePicker cap="admin" value={node} onChange={setNode} /></div>
    <div className="row"><input placeholder="Filter services" value={q} onChange={e => setQ(e.target.value)} /><label><input type="checkbox" checked={onlyActive} onChange={e => setOnlyActive(e.target.checked)} /> active only</label><button onClick={() => follow('')}>System journal (live)</button><button onClick={load}>Refresh</button></div>
    {!svcs ? <Empty>Loading…</Empty> : <div className="scroll tall"><table><thead><tr><th>Unit</th><th>State</th><th>Enabled</th><th>Description</th><th /></tr></thead><tbody>
      {svcs.filter(s => (!onlyActive || s.active === 'active' || s.active === 'failed') && (!q || (s.unit + s.description).toLowerCase().includes(q.toLowerCase()))).map(s => <tr key={s.unit}>
        <td className="mono small">{s.unit}</td><td><span className={`dot ${s.active === 'active' ? 'on' : s.active === 'failed' ? 'off' : ''}`} />{s.active} ({s.sub})</td><td>{s.enabled}</td><td className="small">{s.description}</td>
        <td className="actions">{s.active === 'active' ? <><button className="small" onClick={() => action(s, 'restart')}>Restart</button><button className="small" onClick={() => action(s, 'stop')}>Stop</button></> : <button className="small" onClick={() => action(s, 'start')}>Start</button>}
          {s.enabled === 'enabled' ? <button className="small" onClick={() => action(s, 'disable')}>Disable</button> : s.enabled === 'disabled' ? <button className="small" onClick={() => action(s, 'enable')}>Enable</button> : null}
          <button className="small" onClick={() => follow(s.unit)}>Logs</button></td></tr>)}
    </tbody></table></div>}
    {logs && <Modal title={`Logs · ${logs.title}`} onClose={() => setLogs(null)} wide><StreamOutput ws={logs.ws} /></Modal>}
  </>
}
