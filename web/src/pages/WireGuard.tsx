import { type Node } from '../api'
import { Empty, fmtBytes, usePoll } from '../ui'

type Peer = { public_key: string; preshared_key: boolean; endpoint?: string; allowed_ips?: string[]; last_handshake: number; rx_bytes: number; tx_bytes: number; keepalive: number }
type Iface = { name: string; public_key: string; listen_port: number; peers: Peer[] }
type WG = { nodes: { node_id: string; installed: boolean; interfaces: Iface[]; error?: string }[]; links: { from: string; to: string; interface: string; state: string }[] }

const ago = (t: number) => { if (!t) return 'never'; const s = Math.max(0, Date.now() / 1000 - t); return s < 120 ? `${Math.round(s)} s ago` : s < 7200 ? `${Math.round(s / 60)} min ago` : `${Math.round(s / 3600)} h ago` }

export function WireGuardPage() {
  const [d] = usePoll<WG>('/api/wireguard', 30000)
  const [nodes] = usePoll<Node[]>('/api/nodes', 0)
  const host = (id: string) => nodes?.find(n => n.id === id)?.hostname ?? id
  const keyOwner = new Map<string, string>()
  d?.nodes.forEach(n => n.interfaces.forEach(i => keyOwner.set(i.public_key, `${host(n.node_id)} (${i.name})`)))
  const withWG = (d?.nodes ?? []).filter(n => n.interfaces.length || n.error).sort((a, b) => host(a.node_id).localeCompare(host(b.node_id)))
  return <>
    <h2>WireGuard</h2>
    <p className="muted small">Read-only view of WireGuard on your devices. Private and preshared keys never leave the device. A peer is stale when it has an endpoint but no handshake in the last 3 minutes.</p>
    {d && d.links.length > 0 && <><h3>Links between your devices</h3><table><thead><tr><th>From</th><th>To</th><th>Interface</th><th>State</th></tr></thead><tbody>
      {d.links.map((l, i) => <tr key={i}><td>{host(l.from)}</td><td>{host(l.to)}</td><td className="mono">{l.interface}</td><td className={l.state === 'up' ? '' : 'warn-text'}>{l.state === 'up' ? '✓ up' : l.state === 'stale' ? '! stale' : '— no handshake yet'}</td></tr>)}
    </tbody></table></>}
    {!d ? <Empty>Loading…</Empty> : !withWG.length ? <Empty>No WireGuard interfaces on online devices.</Empty> : withWG.map(n => <section key={n.node_id}>
      <h3>{host(n.node_id)}</h3>{n.error && <p className="err">{n.error}</p>}
      {n.interfaces.map(i => <div key={i.name}><p className="small"><b className="mono">{i.name}</b> port {i.listen_port || '—'} · key <span className="mono">{i.public_key.slice(0, 12)}…</span></p>
        <table><thead><tr><th>Peer</th><th>Endpoint</th><th>Allowed IPs</th><th>Last handshake</th><th>Received</th><th>Sent</th></tr></thead><tbody>
          {i.peers.map(p => { const stale = p.endpoint && (!p.last_handshake || Date.now() / 1000 - p.last_handshake > 180)
            return <tr key={p.public_key}><td>{keyOwner.get(p.public_key) ?? <span className="mono small">{p.public_key.slice(0, 12)}…</span>}{p.preshared_key && <span className="muted small"> + PSK</span>}</td>
              <td className="mono small">{p.endpoint ?? '—'}</td><td className="mono small">{p.allowed_ips?.join(', ')}</td><td className={stale ? 'warn-text' : ''}>{ago(p.last_handshake)}</td><td>{fmtBytes(p.rx_bytes)}</td><td>{fmtBytes(p.tx_bytes)}</td></tr> })}
        </tbody></table></div>)}
    </section>)}
  </>
}
