import { useState } from 'react'
import { api } from '../api'
import { Empty, Modal, NodePicker, useAction, useConfirm, useMe, usePoll } from '../ui'

type Param = { key: string; label: string; type: string; default?: string; help?: string }
type App = { id: string; name: string; version: string; category: string; description: string; website: string; params: Param[]; compose: string }

export function AppsPage() {
  const me = useMe()
  const [apps] = usePoll<App[]>('/api/apps/catalog', 0)
  const [sel, setSel] = useState<App | null>(null)
  const cats = [...new Set((apps ?? []).map(a => a.category))].sort()
  return <>
    <h2>Apps</h2>
    <p className="muted small">Curated apps with images pinned to a version, built into this controller (covered by its signed release). Each deploys as a new Compose project in /opt/raynodes-apps on a device that allows Docker. Services listen on 127.0.0.1 unless you choose otherwise; containers run with no-new-privileges. Manage deployed apps under Docker → Stacks.</p>
    {!apps?.length ? <Empty>Loading…</Empty> : cats.map(c => <section key={c}><h3>{c}</h3><div className="cards">
      {apps.filter(a => a.category === c).map(a => <div key={a.id} className="card">
        <b>{a.name}</b> <span className="muted small">{a.version}</span><p className="small">{a.description}</p>
        <div className="row"><a className="small" href={a.website} target="_blank" rel="noreferrer noopener">Website</a><span className="grow" />{me.role === 'admin' && <button onClick={() => setSel(a)}>Deploy</button>}</div>
      </div>)}</div></section>)}
    {sel && <Deploy app={sel} onClose={() => setSel(null)} />}
  </>
}

function Deploy({ app, onClose }: { app: App; onClose: () => void }) {
  const [node, setNode] = useState(''), [project, setProject] = useState(app.id), [vals, setVals] = useState<Record<string, string>>({})
  const [secrets, setSecrets] = useState<Record<string, string> | null>(null), [showCompose, setShowCompose] = useState(false)
  const act = useAction(), confirm = useConfirm()
  const go = async () => {
    const exposed = (vals.BIND ?? app.params.find(p => p.type === 'bind')?.default) === '0.0.0.0'
    const c = await confirm(`Deploy ${app.name}`, <>Create the Compose project <code>{project}</code> and start it{exposed ? ', reachable from the network' : ''}.</>, exposed)
    if (!c) return
    await act(async () => { const r = await api<{ secrets: Record<string, string> }>('POST', '/api/apps/deploy', { ...c, node, app: app.id, project, params: vals }); setSecrets(r.secrets) }, 'Deployment started (see Jobs)')
  }
  if (secrets) return <Modal title={`${app.name} is being deployed`} onClose={onClose}>
    {Object.keys(secrets).length ? <><p>Save these now: they are shown only once (they are also in the project's .env file on the device, readable by root only).</p>
      <table><tbody>{Object.entries(secrets).map(([k, v]) => <tr key={k}><th>{k}</th><td className="mono">{v}</td></tr>)}</tbody></table></> : <p>Follow progress under Jobs.</p>}
    <button className="primary" onClick={onClose}>Done</button>
  </Modal>
  return <Modal title={`Deploy ${app.name} ${app.version}`} onClose={onClose}>
    <label>Device<NodePicker cap="docker" value={node} onChange={setNode} /></label>
    <label>Project name<input value={project} onChange={e => setProject(e.target.value)} /></label>
    {app.params.map(p => <label key={p.key}>{p.label}
      {p.type === 'bind' ? <select value={vals[p.key] ?? p.default} onChange={e => setVals({ ...vals, [p.key]: e.target.value })}><option value="127.0.0.1">This device only (127.0.0.1)</option><option value="0.0.0.0">All networks (0.0.0.0)</option></select>
        : <input type={p.type === 'password' ? 'password' : 'text'} placeholder={p.type === 'password' ? 'leave empty to generate' : p.default} value={vals[p.key] ?? ''} onChange={e => setVals({ ...vals, [p.key]: e.target.value })} />}
      {p.help && <span className="muted small">{p.help}</span>}</label>)}
    <button className="link small" onClick={() => setShowCompose(!showCompose)}>{showCompose ? 'Hide' : 'Show'} compose file</button>
    {showCompose && <pre className="small scroll">{app.compose}</pre>}
    <div className="row"><button className="primary" disabled={!node} onClick={go}>Deploy</button></div>
  </Modal>
}
