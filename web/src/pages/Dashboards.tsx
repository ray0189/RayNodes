import { useEffect, useState } from 'react'
import { api, type Node } from '../api'
import { LineChart } from '../charts'
import { Empty, Modal, NodePicker, fmtBytes, useAction, useMe, usePoll } from '../ui'

type Panel = { title: string; node: string; keys: string[]; unit: string }
type Spec = { range: number; panels: Panel[] }
type Dash = { id: number; name: string; owner: string; shared: boolean; spec: string; updated_at: number }
type Resp = { ts: number[]; series: Record<string, (number | null)[]> }

const RANGES: [string, number][] = [['1 h', 3600], ['6 h', 21600], ['24 h', 86400], ['7 d', 604800], ['30 d', 2592000], ['1 y', 31536000]]
const FMT: Record<string, (n: number) => string> = {
  pct: n => `${n.toFixed(n < 10 ? 1 : 0)}%`, bytes: n => fmtBytes(n), bps: n => `${fmtBytes(n)}/s`, temp: n => `${n.toFixed(0)}°C`,
  num: n => n >= 1000 ? `${(n / 1000).toFixed(1)}k` : n.toFixed(n < 10 ? 2 : 0),
}

function PanelView({ p, range, host }: { p: Panel; range: number; host: string }) {
  const [d, setD] = useState<Resp | null>(null), [err, setErr] = useState('')
  useEffect(() => {
    let live = true
    const load = () => api<Resp>('GET', `/api/nodes/${p.node}/series?range=${range}&keys=${encodeURIComponent(p.keys.join(','))}`).then(r => live && (setD(r), setErr(''))).catch(e => live && setErr(String(e.message ?? e)))
    load(); const t = setInterval(load, 60000); return () => { live = false; clearInterval(t) }
  }, [p.node, p.keys.join(','), range])
  if (err) return <div className="panel"><h4>{p.title}</h4><p className="warn-text small">{err}</p></div>
  if (!d) return <div className="panel"><h4>{p.title}</h4><Empty>Loading…</Empty></div>
  const series = Object.keys(d.series).sort().slice(0, 8).map(k => ({ name: k, values: d.series[k] }))
  return <div className="panel"><LineChart title={`${p.title} · ${host}`} ts={d.ts} series={series} fmt={FMT[p.unit] ?? FMT.num} max={p.unit === 'pct' ? 100 : undefined} />
    {!series.length && <Empty>No data for these series.</Empty>}</div>
}

export function DashboardsPage() {
  const me = useMe()
  const [list, reload] = usePoll<Dash[]>('/api/dashboards', 0)
  const [nodes] = usePoll<Node[]>('/api/nodes', 0)
  const [sel, setSel] = useState<number | null>(null)
  const [edit, setEdit] = useState<Dash | null>(null)
  const cur = list?.find(d => d.id === sel) ?? list?.[0]
  const spec: Spec | null = cur ? JSON.parse(cur.spec) : null
  const host = (id: string) => nodes?.find(n => n.id === id)?.hostname ?? id
  const blank: Dash = { id: 0, name: '', owner: me.username, shared: false, spec: JSON.stringify({ range: 86400, panels: [] }), updated_at: 0 }
  return <>
    <div className="row"><h2>Dashboards</h2>
      {!!list?.length && <select value={cur?.id} onChange={e => setSel(Number(e.target.value))}>{list.map(d => <option key={d.id} value={d.id}>{d.name}{d.shared ? ' (shared)' : ''}</option>)}</select>}
      {cur && (cur.owner === me.username || me.role === 'admin') && <button onClick={() => setEdit(cur)}>Edit</button>}
      <button className="primary" onClick={() => setEdit(blank)}>New dashboard</button></div>
    {!cur || !spec ? <Empty>No dashboards yet. A dashboard is a saved set of charts from any devices you can view.</Empty> :
      !spec.panels.length ? <Empty>This dashboard has no panels.</Empty> :
        <div className="grid2">{spec.panels.map((p, i) => <PanelView key={i} p={p} range={spec.range} host={host(p.node)} />)}</div>}
    {cur && <p className="muted small">Owned by {cur.owner}. Sharing a dashboard shares its layout only: each viewer sees only devices they are allowed to monitor.</p>}
    {edit && <Editor d={edit} onClose={() => setEdit(null)} onSaved={id => { setEdit(null); setSel(id); reload() }} />}
  </>
}

function Editor({ d, onClose, onSaved }: { d: Dash; onClose: () => void; onSaved: (id: number | null) => void }) {
  const act = useAction()
  const [name, setName] = useState(d.name), [shared, setShared] = useState(d.shared)
  const [spec, setSpec] = useState<Spec>(JSON.parse(d.spec))
  const set = (i: number, p: Partial<Panel>) => setSpec({ ...spec, panels: spec.panels.map((x, j) => j === i ? { ...x, ...p } : x) })
  const save = () => act(async () => { const r = await api<Dash>('POST', '/api/dashboards', { id: d.id, name, shared, spec: JSON.stringify(spec) }); onSaved(r.id) })
  const del = () => { if (window.confirm(`Delete dashboard "${d.name}"?`)) act(async () => { await api('POST', '/api/dashboards', { id: d.id, delete: true }); onSaved(null) }) }
  return <Modal title={d.id ? 'Edit dashboard' : 'New dashboard'} onClose={onClose} wide>
    <div className="form"><label>Name<input value={name} maxLength={80} onChange={e => setName(e.target.value)} /></label>
      <label>Time range<select value={spec.range} onChange={e => setSpec({ ...spec, range: Number(e.target.value) })}>{RANGES.map(([l, v]) => <option key={v} value={v}>{l}</option>)}</select></label>
      <label className="check"><input type="checkbox" checked={shared} onChange={e => setShared(e.target.checked)} /> Share with all users</label></div>
    {spec.panels.map((p, i) => <div key={i} className="panel form">
      <label>Title<input value={p.title} maxLength={80} onChange={e => set(i, { title: e.target.value })} /></label>
      <label>Device<NodePicker cap="monitor" value={p.node} onChange={v => set(i, { node: v })} /></label>
      <label>Series (comma separated, * allowed)<input className="mono" value={p.keys.join(',')} placeholder="cpu, mem.pct, fs.*.pct" onChange={e => set(i, { keys: e.target.value.split(',').map(s => s.trim()).filter(Boolean) })} /></label>
      <label>Unit<select value={p.unit} onChange={e => set(i, { unit: e.target.value })}>{Object.keys(FMT).map(u => <option key={u}>{u}</option>)}</select></label>
      <button className="danger" onClick={() => setSpec({ ...spec, panels: spec.panels.filter((_, j) => j !== i) })}>Remove panel</button></div>)}
    <div className="row"><button onClick={() => setSpec({ ...spec, panels: [...spec.panels, { title: 'CPU', node: '', keys: ['cpu'], unit: 'pct' }] })} disabled={spec.panels.length >= 24}>Add panel</button>
      <span className="grow" />{!!d.id && <button className="danger" onClick={del}>Delete</button>}<button className="primary" onClick={save}>Save</button></div>
  </Modal>
}
