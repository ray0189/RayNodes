import { api, type Node } from '../api'
import { Empty, fmtBytes, fmtTime, useAction, usePoll } from '../ui'

type Item = { kind: string; name: string; health: string; level?: string; size?: number; used?: number; devices?: string[]; failed?: string[]; progress?: number; detail?: string }
type Rep = { node_id: string; at: number; items: Item[]; error?: string }
const KIND: Record<string, string> = { md: 'RAID', zpool: 'ZFS pool', vg: 'LVM volume group', lv: 'LVM volume' }
const ICON: Record<string, string> = { ok: '✓', warning: '!', rebuilding: '↻', degraded: '▲', failed: '✕' }

export function StoragePage() {
  const act = useAction()
  const [reps, reload] = usePoll<Rep[]>('/api/storage', 30000)
  const [nodes] = usePoll<Node[]>('/api/nodes', 0)
  const host = (id: string) => nodes?.find(n => n.id === id)?.hostname ?? id
  const sorted = [...(reps ?? [])].sort((a, b) => host(a.node_id).localeCompare(host(b.node_id)))
  return <>
    <h2>Storage</h2>
    <p className="muted small">RAID arrays, ZFS pools and LVM, read every 5 minutes (read-only). A degraded, rebuilding or failed item, or a thin pool over 90% full, raises an alert that resolves when it recovers.</p>
    {!sorted.length ? <Empty>No reports yet (collected every 5 minutes from online devices).</Empty> : sorted.map(r => <section key={r.node_id}>
      <div className="row"><h3>{host(r.node_id)}</h3><span className="muted small">{fmtTime(r.at)}</span><button className="small" onClick={() => act(async () => { await api('GET', `/api/storage?refresh=${r.node_id}`); reload() })}>Refresh</button></div>
      {r.error ? <p className="err">{r.error}</p> : !r.items.length ? <p className="muted small">No RAID, ZFS or LVM on this device.</p> :
        <table><thead><tr><th>Health</th><th>Type</th><th>Name</th><th>Size</th><th>Used</th><th>Detail</th></tr></thead><tbody>
          {r.items.map(it => <tr key={it.kind + it.name}><td className={it.health === 'ok' ? '' : it.health === 'warning' || it.health === 'rebuilding' ? 'warn-text' : 'err'}>{ICON[it.health] ?? '?'} {it.health}{it.progress ? ` ${it.progress.toFixed(1)}%` : ''}</td>
            <td>{KIND[it.kind] ?? it.kind}{it.level ? ` (${it.level})` : ''}</td><td className="mono small">{it.name}{it.devices?.length ? <div className="muted">{it.devices.map(d => it.failed?.includes(d) ? `${d} (failed)` : d).join(', ')}</div> : null}</td>
            <td>{it.size ? fmtBytes(it.size) : ''}</td><td>{it.used ? fmtBytes(it.used) : ''}</td><td><pre className="small">{it.detail}</pre></td></tr>)}
        </tbody></table>}
    </section>)}
  </>
}
