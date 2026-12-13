import { useEffect, useState } from 'react'
import { op, openStream } from '../api'
import { Empty, fmtBytes, Modal, NodePicker, StreamOutput, useAction, useConfirm } from '../ui'

type C = { id: string; name: string; image: string; state: string; status: string; health: string; ports: string[]; project: string }
type Stat = Record<string, { cpu: number; mem_usage: number; mem_limit: number }>
type Stack = { name: string; working_dir: string; running: number; total: number; services: string[] }
const T = ['Containers', 'Stacks', 'Images', 'Volumes', 'Networks'] as const

export function DockerPage() {
  const [node, setNode] = useState(''), [tab, setTab] = useState<(typeof T)[number]>('Containers')
  return <>
    <div className="row"><h2>Docker</h2><NodePicker cap="docker" value={node} onChange={setNode} /></div>
    <p className="muted small">Docker socket access is root-equivalent: it is only reachable through the node's privileged helper, never over the network.</p>
    <div className="tabs">{T.map(t => <button key={t} className={tab === t ? 'active' : ''} onClick={() => setTab(t)}>{t}</button>)}</div>
    {node && (tab === 'Containers' ? <Containers node={node} /> : tab === 'Stacks' ? <Stacks node={node} /> : <Raw node={node} kind={tab} />)}
  </>
}

function Containers({ node }: { node: string }) {
  const [cs, setCs] = useState<C[] | null>(null), [st, setSt] = useState<Stat>({})
  const [logs, setLogs] = useState<{ name: string; ws: WebSocket } | null>(null), [ins, setIns] = useState<unknown>(null)
  const act = useAction(), confirm = useConfirm()
  const load = () => act(async () => { setCs((await op<C[]>(node, 'docker.ps')) ?? []); setSt((await op<Stat>(node, 'docker.stats')) ?? {}) })
  useEffect(() => { setCs(null); load(); const t = setInterval(load, 15000); return () => clearInterval(t) }, [node]) // eslint-disable-line
  if (!cs) return <Empty>Loading…</Empty>
  const action = (c: C, a: string) => act(async () => { await op(node, 'docker.action', { id: c.id, action: a }); load() }, `${a} ${c.name}`)
  return <>
    <div className="scroll"><table><thead><tr><th>Name</th><th>Image</th><th>State</th><th>CPU</th><th>Memory</th><th>Ports</th><th /></tr></thead><tbody>
      {cs.map(c => { const s = st[c.id]; return <tr key={c.id}>
        <td><b>{c.name}</b>{c.project && <div className="muted small">{c.project}</div>}</td><td className="small mono">{c.image}</td>
        <td><span className={`dot ${c.state === 'running' ? ((c.health ?? '').includes('unhealthy') ? 'warn' : 'on') : 'off'}`} />{c.status}</td>
        <td>{s ? `${s.cpu.toFixed(1)}%` : '—'}</td><td>{s ? fmtBytes(s.mem_usage) : '—'}</td><td className="small mono">{(c.ports ?? []).join(' ')}</td>
        <td className="actions">
          {c.state === 'running' ? <><button className="small" onClick={() => action(c, 'restart')}>Restart</button><button className="small" onClick={() => action(c, 'stop')}>Stop</button></> : <button className="small" onClick={() => action(c, 'start')}>Start</button>}
          <button className="small" onClick={() => act(async () => setLogs({ name: c.name, ws: await openStream(node, 'docker.logs', { id: c.id, tail: 300 }) }))}>Logs</button>
          <button className="small" onClick={() => act(async () => setIns(await op(node, 'docker.inspect', { id: c.id })))}>Inspect</button>
          <button className="small danger" onClick={async () => { const c2 = await confirm(`Remove ${c.name}`, 'The container will be force-removed. Volumes are kept.', true); if (c2) act(async () => { await op(node, 'docker.remove', { id: c.id, force: true }, c2); load() }, 'Removed') }}>Remove</button>
        </td></tr> })}
    </tbody></table></div>
    {logs && <Modal title={`Logs · ${logs.name}`} onClose={() => setLogs(null)} wide><StreamOutput ws={logs.ws} /></Modal>}
    {ins != null && <Modal title="Inspect (environment values redacted)" onClose={() => setIns(null)} wide><pre className="console">{JSON.stringify(ins, null, 2)}</pre></Modal>}
  </>
}

function Stacks({ node }: { node: string }) {
  const [s, setS] = useState<Stack[] | null>(null), [out, setOut] = useState<{ t: string; ws: WebSocket } | null>(null)
  const act = useAction()
  const load = () => act(async () => setS((await op<Stack[]>(node, 'docker.stacks')) ?? []))
  useEffect(() => { setS(null); load() }, [node]) // eslint-disable-line
  if (!s) return <Empty>Loading…</Empty>
  if (!s.length) return <Empty>No Docker Compose projects found on this node.</Empty>
  const run = (p: string, a: string) => act(async () => setOut({ t: `${a} ${p}`, ws: await openStream(node, 'docker.stack', { project: p, action: a }) }))
  return <>
    <table><thead><tr><th>Project</th><th>Directory</th><th>Running</th><th>Services</th><th /></tr></thead><tbody>
      {s.map(x => <tr key={x.name}><td><b>{x.name}</b></td><td className="mono small">{x.working_dir}</td><td>{x.running}/{x.total}</td><td className="small">{[...new Set(x.services ?? [])].join(', ')}</td>
        <td className="actions">{['up', 'restart', 'pull', 'down'].map(a => <button key={a} className={`small ${a === 'down' ? 'danger' : ''}`} onClick={() => run(x.name, a)}>{a}</button>)}</td></tr>)}
    </tbody></table>
    {out && <Modal title={`docker compose ${out.t}`} onClose={() => { setOut(null); load() }} wide><StreamOutput ws={out.ws} /></Modal>}
  </>
}

function Raw({ node, kind }: { node: string; kind: 'Images' | 'Volumes' | 'Networks' }) {
  const [d, setD] = useState<unknown>(null), act = useAction(), confirm = useConfirm()
  const opn = kind === 'Images' ? 'docker.images' : kind === 'Volumes' ? 'docker.volumes' : 'docker.networks'
  const load = () => act(async () => setD(await op(node, opn)))
  useEffect(() => { setD(null); load() }, [node, kind]) // eslint-disable-line
  if (!d) return <Empty>Loading…</Empty>
  if (kind === 'Images') return <table><thead><tr><th>Tags</th><th>ID</th><th>Size</th><th>Created</th><th /></tr></thead><tbody>
    {((d as { Id: string; RepoTags: string[] | null; Size: number; Created: number }[] | null) ?? []).map(i => <tr key={i.Id}><td className="mono small">{(i.RepoTags ?? ['<none>']).join(', ')}</td><td className="mono small">{i.Id.slice(7, 19)}</td><td>{fmtBytes(i.Size)}</td><td className="small">{new Date(i.Created * 1000).toLocaleDateString()}</td>
      <td><button className="small danger" onClick={async () => { const c = await confirm('Remove image', i.RepoTags?.join(', ') ?? i.Id, true); if (c) { await act(() => op(node, 'docker.rmi', { id: i.Id }, c), 'Image removed'); load() } }}>Remove</button></td></tr>)}
  </tbody></table>
  if (kind === 'Volumes') return <table><thead><tr><th>Name</th><th>Driver</th><th>Mountpoint</th></tr></thead><tbody>
    {((d as { Volumes: { Name: string; Driver: string; Mountpoint: string }[] | null }).Volumes ?? []).map(v => <tr key={v.Name}><td className="mono small">{v.Name}</td><td>{v.Driver}</td><td className="mono small">{v.Mountpoint}</td></tr>)}
  </tbody></table>
  return <table><thead><tr><th>Name</th><th>Driver</th><th>Scope</th><th>Subnet</th></tr></thead><tbody>
    {((d as { Id: string; Name: string; Driver: string; Scope: string; IPAM?: { Config?: { Subnet?: string }[] } }[] | null) ?? []).map(n => <tr key={n.Id}><td>{n.Name}</td><td>{n.Driver}</td><td>{n.Scope}</td><td className="mono small">{n.IPAM?.Config?.map(c => c.Subnet).join(', ')}</td></tr>)}
  </tbody></table>
}
