import { useEffect, useState } from 'react'
import { op, type Node } from '../api'
import { Empty } from '../ui'

type L = { proto: string; addr: string; port: number; exposure: 'all' | 'loopback' | 'specific'; pid?: number; process?: string; container?: string; service?: string }

// Read-only: which services listen on this device and where they are reachable.
export function ListeningTab({ node }: { node: Node }) {
  const [ls, setLs] = useState<L[] | null>(null), [err, setErr] = useState('')
  const load = () => { setErr(''); op<L[] | null>(node.id, 'sys.listeners').then(r => setLs(r ?? []), e => setErr(e.message)) }
  useEffect(load, [node.id])
  if (err) return <div className="err">{err}</div>
  if (!ls) return <Empty>Scanning…</Empty>
  if (!ls.length) return <Empty>Nothing is listening for network connections.</Empty>
  const exposed = ls.filter(l => l.exposure !== 'loopback').length
  return <>
    <div className="row"><span className="muted small">{ls.length} listening sockets · {exposed} reachable from other machines (subject to firewall rules)</span><button onClick={load}>Rescan</button></div>
    <table><thead><tr><th>Service</th><th>Port</th><th>Listening on</th><th>Process</th></tr></thead><tbody>
      {ls.map(l => <tr key={l.proto + l.addr + l.port}>
        <td>{l.service || <span className="muted">Unknown</span>}{l.service?.includes('unencrypted') && <span className="badge bad">risk</span>}</td>
        <td>{l.port}/{l.proto}</td>
        <td>{l.exposure === 'loopback' ? <span className="badge ok" style={{ marginLeft: 0 }}>this machine only</span> : l.exposure === 'all' ? <span className="badge warn" style={{ marginLeft: 0 }}>all interfaces</span> : <span className="badge" style={{ marginLeft: 0 }}>{l.addr}</span>}</td>
        <td>{l.process || <span className="muted">—</span>}{l.pid ? <span className="muted"> · pid {l.pid}</span> : ''}{l.container && <span className="muted"> · container {l.container}</span>}</td>
      </tr>)}</tbody></table>
  </>
}
