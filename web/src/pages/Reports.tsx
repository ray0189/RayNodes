import { Empty, usePoll } from '../ui'

type Row = { hostname: string; node_id: string; status: string; online: boolean; os: string; agent_version: string; cert_expires: string; vulns_critical: number; vulns_high: number; vulns_other: number; backup_plans: number; last_backup_ok: string; backup_failing: boolean; last_update: string; reboot_pending: boolean }
const d = (s: string) => s ? new Date(s).toLocaleDateString() : '—'

export function ReportsPage() {
  const [rows] = usePoll<Row[]>('/api/reports/fleet', 0)
  return <>
    <div className="row"><h2>Fleet report</h2><span className="grow" /><a className="button" href="/api/reports/fleet?format=csv" download>Download CSV</a></div>
    <p className="muted small">One row per device you can see. Downloads are recorded in the audit log.</p>
    {!rows ? <Empty>Loading…</Empty> : !rows.length ? <Empty>No devices.</Empty> :
      <div className="scroll tall"><table><thead><tr><th>Device</th><th>Online</th><th>OS</th><th>Agent</th><th>Certificate</th><th>Critical / high vulns</th><th>Last good backup</th><th>Last update</th></tr></thead><tbody>
        {rows.map(r => <tr key={r.node_id}><td>{r.hostname}</td><td>{r.online ? '✓' : <span className="muted">offline</span>}</td><td className="small">{r.os}</td><td className="mono small">{r.agent_version}</td><td>{d(r.cert_expires)}</td>
          <td className={r.vulns_critical ? 'err' : r.vulns_high ? 'warn-text' : ''}>{r.vulns_critical} / {r.vulns_high}</td>
          <td className={r.backup_failing || (r.backup_plans && !r.last_backup_ok) ? 'err' : ''}>{r.backup_plans ? d(r.last_backup_ok) + (r.backup_failing ? ' (failing)' : '') : <span className="muted">no plan</span>}</td>
          <td>{d(r.last_update)}{r.reboot_pending && <span className="warn-text"> · reboot required</span>}</td></tr>)}
      </tbody></table></div>}
  </>
}
