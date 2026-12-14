import { type Node } from '../api'
import { Empty, fmtBytes, usePoll } from '../ui'

type VM = { name: string; state: string; vcpus: number; memory_kib: number; max_memory_kib: number; disks: number; disk_bytes: number; nics: number }

export function VMsPage() {
  const [d] = usePoll<{ node_id: string; vms: VM[]; error?: string }[]>('/api/vms', 30000)
  const [nodes] = usePoll<Node[]>('/api/nodes', 0)
  const host = (id: string) => nodes?.find(n => n.id === id)?.hostname ?? id
  return <>
    <h2>Virtual machines</h2>
    <p className="muted small">libvirt (KVM/QEMU) virtual machines on devices that have it, read-only. Start, stop and console are not available yet.</p>
    {!d ? <Empty>Loading…</Empty> : !d.length ? <Empty>No online device runs libvirt.</Empty> :
      [...d].sort((a, b) => host(a.node_id).localeCompare(host(b.node_id))).map(n => <section key={n.node_id}><h3>{host(n.node_id)}</h3>
        {n.error ? <p className="err">{n.error}</p> : !n.vms.length ? <p className="muted small">No virtual machines defined.</p> :
          <table><thead><tr><th>Name</th><th>State</th><th>vCPUs</th><th>Memory</th><th>Disks</th><th>Network</th></tr></thead><tbody>
            {n.vms.map(v => <tr key={v.name}><td>{v.name}</td><td className={v.state === 'running' ? '' : v.state === 'crashed' ? 'err' : 'muted'}>{v.state}</td><td>{v.vcpus || '—'}</td>
              <td>{v.memory_kib ? fmtBytes(v.memory_kib * 1024) : '—'}{v.max_memory_kib ? ` / ${fmtBytes(v.max_memory_kib * 1024)}` : ''}</td>
              <td>{v.disks ? `${v.disks} (${fmtBytes(v.disk_bytes)})` : '—'}</td><td>{v.nics || '—'}</td></tr>)}
          </tbody></table>}</section>)}
  </>
}
