import { useEffect, useState } from 'react'
import { api, op, type Node } from '../api'
import { ServiceMap } from './Observe'
import { Empty, NodePicker, fmtBytes, useAction, useConfirm, useMe, usePoll } from '../ui'

type Fwd = { id: string; name: string; src_node: string; listen_port: number; dst_node: string; target: string; enabled: boolean; created_by: string }
type NetInfo = { interfaces: { name: string; mac: string; addrs: string[]; rx: number; tx: number }[]; listening: { addr: string; port: number; pid: number; process: string }[] }

export function NetworkingPage() {
  const me = useMe()
  return <><h2>Networking</h2>{me.role === 'admin' && <Forwards />}<ServiceMap /><Interfaces /></>
}

function Forwards() {
  const [d, reload] = usePoll<{ forwards: Fwd[]; node_errors: Record<string, string> }>('/api/forwards', 10000)
  const [nodes] = usePoll<Node[]>('/api/nodes', 0)
  const [f, setF] = useState({ name: '', src_node: '', listen_port: 2222, dst_node: '', target: '127.0.0.1:22' })
  const act = useAction(), confirm = useConfirm()
  const host = (id: string) => nodes?.find(n => n.id === id)?.hostname ?? id
  return <section className="panel">
    <h3>Private service forwards</h3>
    <p className="muted small">A forward opens a <b>loopback-only</b> port on the source node. Connections are relayed by the controller to the destination node inside a separate node-to-node TLS session, so the controller only sees ciphertext. The destination must list the target in its local <code>network_allow</code> policy.</p>
    <table><thead><tr><th>Name</th><th>On source</th><th>Destination</th><th>Status</th><th /></tr></thead><tbody>
      {(d?.forwards ?? []).map(x => <tr key={x.id}><td>{x.name}</td><td className="mono small">{host(x.src_node)} → 127.0.0.1:{x.listen_port}</td><td className="mono small">{host(x.dst_node)} → {x.target}</td>
        <td>{x.enabled ? <span className="ok">enabled</span> : 'disabled'}{d?.node_errors[x.src_node] && <div className="err small">{d.node_errors[x.src_node]}</div>}</td>
        <td className="actions"><button className="small" onClick={() => act(async () => { await api('POST', `/api/forwards/${x.id}`, { enabled: !x.enabled }); reload() })}>{x.enabled ? 'Disable' : 'Enable'}</button>
          <button className="small danger" onClick={() => act(async () => { await api('POST', `/api/forwards/${x.id}`, { delete: true }); reload() }, 'Forward deleted')}>Delete</button></td></tr>)}
    </tbody></table>
    <div className="form-grid">
      <input placeholder="Name (e.g. NAS SSH)" value={f.name} onChange={e => setF({ ...f, name: e.target.value })} />
      <select value={f.src_node} onChange={e => setF({ ...f, src_node: e.target.value })}><option value="">Source node…</option>{nodes?.map(n => <option key={n.id} value={n.id}>{n.hostname}</option>)}</select>
      <input type="number" placeholder="Local port" value={f.listen_port} onChange={e => setF({ ...f, listen_port: +e.target.value })} />
      <select value={f.dst_node} onChange={e => setF({ ...f, dst_node: e.target.value })}><option value="">Destination node…</option>{nodes?.map(n => <option key={n.id} value={n.id}>{n.hostname}</option>)}</select>
      <input placeholder="Target host:port" value={f.target} onChange={e => setF({ ...f, target: e.target.value })} />
      <button className="primary" onClick={async () => { const c = await confirm('Create forward', <>Allow <b>{host(f.src_node)}</b> to reach <b>{f.target}</b> on <b>{host(f.dst_node)}</b>?</>); if (c) act(async () => { await api('POST', '/api/forwards', { ...f, ...c }); reload() }, 'Forward created') }}>Add forward</button>
    </div>
  </section>
}

function Interfaces() {
  const [node, setNode] = useState(''), [n, setN] = useState<NetInfo | null>(null), act = useAction()
  useEffect(() => { setN(null); if (node) act(async () => setN(await op<NetInfo>(node, 'net.info'))) }, [node]) // eslint-disable-line
  return <section className="panel">
    <div className="row"><h3>Interfaces &amp; listening ports</h3><NodePicker cap="monitor" value={node} onChange={setNode} /></div>
    {!n ? <Empty>Loading…</Empty> : <div className="two">
      <table><thead><tr><th>Interface</th><th>Addresses</th><th>RX / TX</th></tr></thead><tbody>{n.interfaces.map(i => <tr key={i.name}><td>{i.name}<div className="muted small mono">{i.mac}</div></td><td className="mono small">{i.addrs?.join(' ')}</td><td className="small">{fmtBytes(i.rx)} / {fmtBytes(i.tx)}</td></tr>)}</tbody></table>
      <table><thead><tr><th>Listen</th><th>Process</th></tr></thead><tbody>{(n.listening ?? []).sort((a, b) => a.port - b.port).map((l, i) => <tr key={i}><td className="mono small">{l.addr}:{l.port}</td><td className="small">{l.process || '—'} {l.pid ? `(${l.pid})` : ''}</td></tr>)}</tbody></table>
    </div>}
  </section>
}
