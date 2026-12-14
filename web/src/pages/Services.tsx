import { useEffect, useState } from 'react'
import { op, openStream } from '../api'
import { Empty, Modal, NodePicker, StreamOutput, fmtBytes, useAction } from '../ui'

type Ev = { unit: string; at: string; kind: string; message: string }
type Detail = Record<string, string | number | string[]>
type Svc = { unit: string; load: string; active: string; sub: string; description: string; enabled: string }

export function ServicesPage() {
  const [node, setNode] = useState(''), [svcs, setSvcs] = useState<Svc[] | null>(null), [q, setQ] = useState(''), [onlyActive, setOnlyActive] = useState(true)
  const [logs, setLogs] = useState<{ title: string; ws: WebSocket } | null>(null)
  const [hist, setHist] = useState<{ unit: string; evs: Ev[] } | null>(null), [det, setDet] = useState<{ d: Detail; evs: Ev[] } | null>(null)
  const showHist = () => act(async () => setHist({ unit: '', evs: await op<Ev[]>(node, 'svc.history', {}) }))
  const showDet = (unit: string) => act(async () => { const [d, evs] = await Promise.all([op<Detail>(node, 'svc.detail', { unit }), op<Ev[]>(node, 'svc.history', { unit })]); setDet({ d, evs }) })
  const act = useAction()
  const load = () => node && act(async () => setSvcs(await op<Svc[]>(node, 'svc.list')))
  useEffect(() => { setSvcs(null); load() }, [node]) // eslint-disable-line
  const action = (s: Svc, a: string) => act(async () => { await op(node, 'svc.action', { unit: s.unit, action: a }); load() }, `${a} ${s.unit}`)
  const follow = (unit: string) => act(async () => setLogs({ title: unit || 'System journal', ws: await openStream(node, 'logs.follow', { unit, lines: 300 }) }))
  return <>
    <div className="row"><h2>Services &amp; logs</h2><NodePicker cap="admin" value={node} onChange={setNode} /></div>
    <div className="row"><input placeholder="Filter services" value={q} onChange={e => setQ(e.target.value)} /><label><input type="checkbox" checked={onlyActive} onChange={e => setOnlyActive(e.target.checked)} /> active only</label><button onClick={() => follow('')}>System journal (live)</button><button onClick={showHist}>Failures (7 days)</button><button onClick={load}>Refresh</button></div>
    {!svcs ? <Empty>Loading…</Empty> : <div className="scroll tall"><table><thead><tr><th>Unit</th><th>State</th><th>Enabled</th><th>Description</th><th /></tr></thead><tbody>
      {svcs.filter(s => (!onlyActive || s.active === 'active' || s.active === 'failed') && (!q || (s.unit + s.description).toLowerCase().includes(q.toLowerCase()))).map(s => <tr key={s.unit}>
        <td className="mono small">{s.unit}</td><td><span className={`dot ${s.active === 'active' ? 'on' : s.active === 'failed' ? 'off' : ''}`} />{s.active} ({s.sub})</td><td>{s.enabled}</td><td className="small">{s.description}</td>
        <td className="actions">{s.active === 'active' ? <><button className="small" onClick={() => action(s, 'restart')}>Restart</button><button className="small" onClick={() => action(s, 'stop')}>Stop</button></> : <button className="small" onClick={() => action(s, 'start')}>Start</button>}
          {s.enabled === 'enabled' ? <button className="small" onClick={() => action(s, 'disable')}>Disable</button> : s.enabled === 'disabled' ? <button className="small" onClick={() => action(s, 'enable')}>Enable</button> : null}
          <button className="small" onClick={() => showDet(s.unit)}>Details</button><button className="small" onClick={() => follow(s.unit)}>Logs</button></td></tr>)}
    </tbody></table></div>}
    {hist && <Modal title="Unit failures and automatic restarts, last 7 days" onClose={() => setHist(null)} wide><Events evs={hist.evs} onUnit={u => { setHist(null); showDet(u) }} /></Modal>}
    {det && <Modal title={String(det.d.Id)} onClose={() => setDet(null)} wide><DetailView d={det.d} evs={det.evs} /></Modal>}
    {logs && <Modal title={`Logs · ${logs.title}`} onClose={() => setLogs(null)} wide><StreamOutput ws={logs.ws} /></Modal>}
  </>
}

function Events({ evs, onUnit }: { evs: Ev[]; onUnit?: (u: string) => void }) {
  if (!evs.length) return <Empty>No failures or automatic restarts in the last 7 days.</Empty>
  const counts = new Map<string, number>()
  evs.forEach(e => counts.set(e.unit, (counts.get(e.unit) ?? 0) + 1))
  return <>
    {onUnit && <p className="small">{[...counts].sort((a, b) => b[1] - a[1]).slice(0, 10).map(([u, n]) => <button key={u} className="link" onClick={() => onUnit(u)}>{u} ({n}) </button>)}</p>}
    <div className="scroll tall"><table><thead><tr><th>When</th><th>Unit</th><th>Event</th><th>Message</th></tr></thead><tbody>
      {evs.map((e, i) => <tr key={i}><td className="small">{new Date(e.at).toLocaleString()}</td><td className="mono small">{e.unit}</td><td className={e.kind === 'failed' ? 'err' : 'warn-text'}>{e.kind}</td><td className="small">{e.message}</td></tr>)}
    </tbody></table></div></>
}

function DetailView({ d, evs }: { d: Detail; evs: Ev[] }) {
  const v = (k: string) => d[k] === undefined || d[k] === '' ? '—' : Array.isArray(d[k]) ? (d[k] as string[]).join(' ') : String(d[k])
  const rows: [string, string][] = [['State', `${v('ActiveState')} (${v('SubState')}), ${v('UnitFileState')}`], ['Last result', `${v('Result')}, exit status ${v('ExecMainStatus')}`],
    ['Restarts since start', v('NRestarts')], ['Restart policy', `${v('Restart')} after ${v('RestartUSec')}`], ['Active since', v('ActiveEnterTimestamp')],
    ['Main PID', v('MainPID')], ['Memory', typeof d.MemoryCurrent === 'number' ? fmtBytes(d.MemoryCurrent) + (typeof d.MemoryMax === 'number' ? ` of ${fmtBytes(d.MemoryMax)}` : '') : '—'],
    ['CPU time', typeof d.CPUUsageNSec === 'number' ? `${(d.CPUUsageNSec / 1e9).toFixed(1)} s` : '—'], ['Tasks', v('TasksCurrent')], ['Runs as', v('User')], ['Unit file', v('FragmentPath')]]
  const deps: [string, string][] = [['Requires', 'Requires'], ['Wants', 'Wants'], ['Binds to', 'BindsTo'], ['Starts after', 'After'], ['Wanted by', 'WantedBy'], ['Required by', 'RequiredBy'], ['Triggered by', 'TriggeredBy']]
  return <>
    <table><tbody>{rows.map(([k, val]) => <tr key={k}><th>{k}</th><td className="mono small">{val}</td></tr>)}</tbody></table>
    <h3>Dependencies</h3>
    <table><tbody>{deps.filter(([, k]) => Array.isArray(d[k]) && (d[k] as string[]).length).map(([label, k]) => <tr key={k}><th>{label}</th><td className="mono small">{(d[k] as string[]).join('  ')}</td></tr>)}</tbody></table>
    <h3>Failures and restarts (7 days)</h3><Events evs={evs} />
  </>
}
