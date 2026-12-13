import { useEffect, useRef, useState } from 'react'
import { api, type Node } from '../api'
import { Empty } from '../ui'

type Line = { id: number; node_id: string; ts: number; p: number; unit?: string; ident?: string; msg: string }
const PRIO = ['emerg', 'alert', 'crit', 'error', 'warning', 'notice', 'info', 'debug']
const RANGES: [string, number][] = [['15 min', 900], ['1 h', 3600], ['24 h', 86400], ['7 d', 604800], ['All', 0]]

export function LogsPage() {
  const [nodes, setNodes] = useState<Node[]>([])
  const [node, setNode] = useState(''), [prio, setPrio] = useState(4), [range, setRange] = useState(86400)
  const [text, setText] = useState(''), [unit, setUnit] = useState(''), [units, setUnits] = useState<string[]>([])
  const [lines, setLines] = useState<Line[] | null>(null), [err, setErr] = useState(''), [more, setMore] = useState(false)
  const [follow, setFollow] = useState(false)
  const q = useRef('')
  useEffect(() => { api<Node[]>('GET', '/api/nodes').then(setNodes).catch(() => {}) }, [])
  useEffect(() => { api<{ units: string[] }>('GET', `/api/logs/units?node=${node}`).then(r => setUnits(r.units)).catch(() => setUnits([])) }, [node])
  const query = (before = 0) => {
    const p = new URLSearchParams({ prio: String(prio), limit: '200' })
    if (node) p.set('node', node)
    if (unit) p.set('unit', unit)
    if (text.trim()) p.set('q', text.trim())
    if (range) p.set('from', String(Date.now() - range * 1000))
    if (before) p.set('before', String(before))
    return p.toString()
  }
  const load = async (append = false) => {
    const qs = query(append && lines?.length ? lines[lines.length - 1].id : 0)
    q.current = qs
    try {
      const r = await api<{ lines: Line[] }>('GET', '/api/logs?' + qs)
      if (q.current !== qs) return // a newer query superseded this one
      setLines(prev => append && prev ? [...prev, ...r.lines] : r.lines); setMore(r.lines.length === 200); setErr('')
    } catch (e) { setErr(e instanceof Error ? e.message : String(e)) }
  }
  useEffect(() => { const t = setTimeout(() => load(), text ? 300 : 0); return () => clearTimeout(t) }, [node, prio, range, unit, text]) // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => { if (!follow) return; const t = setInterval(() => load(), 3000); return () => clearInterval(t) }, [follow, node, prio, range, unit, text]) // eslint-disable-line react-hooks/exhaustive-deps
  const host = (id: string) => nodes.find(n => n.id === id)?.hostname ?? id
  return <>
    <div className="row"><h2>Logs</h2></div>
    <p className="muted small">Journal entries collected from devices whose policy enables log collection (<code>"collect_logs": true</code> in the agent configuration). Credentials are masked on the device and again here.</p>
    <div className="filters">
      <input type="search" placeholder="Search text…" value={text} onChange={e => setText(e.target.value)} maxLength={200} />
      <select value={node} onChange={e => setNode(e.target.value)}><option value="">All devices</option>{nodes.map(n => <option key={n.id} value={n.id}>{n.hostname}</option>)}</select>
      <select value={unit} onChange={e => setUnit(e.target.value)}><option value="">All sources</option>{units.map(u => <option key={u}>{u}</option>)}</select>
      <select value={prio} onChange={e => setPrio(+e.target.value)}>{PRIO.map((p, i) => <option key={p} value={i}>{i === 7 ? 'All levels' : `${p} and worse`}</option>)}</select>
      <div className="seg">{RANGES.map(([l, v]) => <button key={l} className={range === v ? 'active' : ''} onClick={() => setRange(v)}>{l}</button>)}</div>
      <label className="small"><input type="checkbox" checked={follow} onChange={e => setFollow(e.target.checked)} /> Follow</label>
    </div>
    {err && <div className="err small">{err}</div>}
    {!lines ? <Empty>Loading…</Empty> : !lines.length ? <Empty>No log lines match. If you expected some, check that log collection is enabled on the device.</Empty> :
      <div className="panel" style={{ padding: 0 }}><table><tbody>
        {lines.map(l => <tr key={l.id} className="logrow">
          <td className="meta">{new Date(l.ts).toLocaleString()}</td>
          <td className="meta"><span className={'prio p' + l.p}>{PRIO[l.p]}</span></td>
          <td className="meta">{host(l.node_id)}<br />{l.unit || l.ident}</td>
          <td>{l.msg}</td>
        </tr>)}
      </tbody></table></div>}
    {more && <div className="row"><button onClick={() => load(true)}>Load older</button></div>}
  </>
}
