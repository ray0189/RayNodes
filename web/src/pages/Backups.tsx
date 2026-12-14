import { useState } from 'react'
import { api, type Node } from '../api'
import { Empty, Modal, NodePicker, fmtBytes, fmtTime, useAction, useConfirm, useMe, usePoll } from '../ui'

type Keep = { last?: number; daily?: number; weekly?: number; monthly?: number; yearly?: number }
type Cfg = { paths: string[]; excludes?: string[]; keep: Keep; append_only: boolean; limit_upload_kib?: number; compression?: string; check_read_percent?: number; dumps?: Dump[] }
type Dump = { engine: string; container: string; user?: string }
type Plan = { id: number; name: string; node_id: string; repository: string; config: Cfg; schedule: string; enabled: boolean; created_by: string
  last_run_at: number | null; last_ok_at: number | null; last_status: string; last_snapshot: string; last_detail: string }
type Snap = { id: string; short_id: string; time: string; hostname: string; paths: string[]; tags: string[]; summary?: { total_files_processed: number; total_bytes_processed: number; data_added: number } }
type Entry = { name: string; path: string; type: string; size: number; mtime: string }

const KEEP: [keyof Keep, string][] = [['last', 'Last'], ['daily', 'Daily'], ['weekly', 'Weekly'], ['monthly', 'Monthly'], ['yearly', 'Yearly']]

export function BackupsPage() {
  const me = useMe(), act = useAction()
  const [plans, reload] = usePoll<Plan[]>('/api/backups', 10000)
  const [nodes] = usePoll<Node[]>('/api/nodes', 0)
  const [edit, setEdit] = useState<Plan | null>(null)
  const [snaps, setSnaps] = useState<Plan | null>(null)
  const host = (id: string) => nodes?.find(n => n.id === id)?.hostname ?? id
  const blank: Plan = { id: 0, name: '', node_id: '', repository: '', config: { paths: ['/etc'], keep: { daily: 7, weekly: 4, monthly: 6 }, append_only: false, check_read_percent: 5 }, schedule: '0 3 * * *', enabled: true, created_by: '', last_run_at: null, last_ok_at: null, last_status: '', last_snapshot: '', last_detail: '' }
  const run = (p: Plan, check = false) => act(async () => { await api('POST', `/api/backups/${p.id}/run${check ? '?check=1' : ''}`) }, check ? 'Verification queued (see Jobs)' : 'Backup queued (see Jobs)')
  return <>
    <div className="row"><h2>Backups</h2><span className="grow" />{me.role === 'admin' && <button className="primary" onClick={() => setEdit(blank)}>New backup plan</button>}</div>
    {!plans?.length ? <Empty>No backup plans. A plan backs up paths on one device to its own restic repository: encrypted, deduplicated and incremental. The device must allow backups in its policy (allow_backup) and have restic installed.</Empty> :
      <table><thead><tr><th>Plan</th><th>Device</th><th>Repository</th><th>Schedule</th><th>Last backup</th><th>Result</th><th /></tr></thead><tbody>
        {plans.map(p => <tr key={p.id}><td>{p.name}{p.config.append_only && <span className="badge" title="RayNodes never deletes from this repository">append-only</span>}</td><td>{host(p.node_id)}</td>
          <td className="mono small">{p.repository}</td><td className="mono small">{p.enabled ? p.schedule || 'manual' : 'disabled'}</td>
          <td className="small">{p.last_ok_at ? fmtTime(p.last_ok_at) : 'never'}</td>
          <td className={p.last_status === 'failed' ? 'err small' : 'small'}>{p.last_status}{p.last_detail ? `: ${p.last_detail}` : ''}</td>
          <td className="row"><button onClick={() => run(p)}>Back up now</button><button onClick={() => run(p, true)}>Verify</button><button onClick={() => setSnaps(p)}>Snapshots</button>
            {me.role === 'admin' && <button onClick={() => setEdit(p)}>Edit</button>}</td></tr>)}
      </tbody></table>}
    <p className="muted small">Each device should use its own repository and password: a device only ever receives its own plans' credentials, and only while a job runs. To protect history against a compromised device, use an append-only target (rest-server --append-only, or a bucket with object lock) and mark the plan append-only; RayNodes then never deletes from it, and retention must run where delete rights live.</p>
    {edit && <Editor p={edit} onClose={() => setEdit(null)} onSaved={() => { setEdit(null); reload() }} />}
    {snaps && <Snapshots p={snaps} host={host} onClose={() => setSnaps(null)} />}
  </>
}

function Editor({ p, onClose, onSaved }: { p: Plan; onClose: () => void; onSaved: () => void }) {
  const act = useAction(), confirm = useConfirm()
  const [f, setF] = useState<Plan>(p)
  const [pw, setPw] = useState(''), [env, setEnv] = useState('')
  const setC = (c: Partial<Cfg>) => setF({ ...f, config: { ...f.config, ...c } })
  const lines = (s: string) => s.split('\n').map(x => x.trim()).filter(Boolean)
  const save = async (del = false) => {
    const c = await confirm(del ? `Delete plan “${p.name}”` : 'Save backup plan', del ? 'The plan and its schedule are removed. The repository and its snapshots are not touched.' : 'Repository credentials are encrypted on the controller and sent only to this plan’s device.', del)
    if (!c) return
    const envObj: Record<string, string> = {}
    for (const l of lines(env)) { const i = l.indexOf('='); if (i > 0) envObj[l.slice(0, i).trim()] = l.slice(i + 1).trim() }
    act(async () => { await api('POST', '/api/backups', del ? { ...c, id: p.id, delete: true } : { ...c, ...f, password_repo: pw, env: Object.keys(envObj).length ? envObj : undefined }); onSaved() }, del ? 'Deleted' : 'Saved')
  }
  return <Modal title={p.id ? `Edit ${p.name}` : 'New backup plan'} onClose={onClose} wide>
    <div className="form">
      <label>Name<input value={f.name} maxLength={80} onChange={e => setF({ ...f, name: e.target.value })} /></label>
      <label>Device{p.id ? <input disabled value={f.node_id} /> : <NodePicker cap="backup" value={f.node_id} onChange={v => setF({ ...f, node_id: v })} />}</label>
      <label>Repository<input className="mono" value={f.repository} placeholder="/srv/backups/web · sftp:user@nas:/backups/web · rest:https://host/web/ · s3:host/bucket/web · b2:bucket:web · rclone:remote:path" onChange={e => setF({ ...f, repository: e.target.value })} /></label>
      <label>Repository password {p.id ? <span className="muted small">(leave blank to keep; required if the repository changes)</span> : ''}<input type="password" autoComplete="new-password" value={pw} onChange={e => setPw(e.target.value)} /></label>
      <label>Storage credentials, one NAME=value per line <span className="muted small">(e.g. AWS_ACCESS_KEY_ID, B2_ACCOUNT_KEY, RESTIC_REST_PASSWORD)</span><textarea className="mono" rows={3} value={env} autoComplete="off" onChange={e => setEnv(e.target.value)} /></label>
      <label>Paths to back up, one per line<textarea className="mono" rows={3} value={f.config.paths.join('\n')} onChange={e => setC({ paths: lines(e.target.value) })} /></label>
      <label>Databases to dump first, one per line as <code>postgres container</code> or <code>mysql container</code> (runs inside the container with its own credentials; a failed dump fails the backup)<textarea className="mono" rows={2} value={(f.config.dumps ?? []).map(d => d.engine + ' ' + d.container + (d.user ? ' ' + d.user : '')).join('\n')} onChange={e => setC({ dumps: lines(e.target.value).map(l => { const [engine, container, user] = l.trim().split(/\s+/); return { engine, container: container ?? '', ...(user ? { user } : {}) } }) })} /></label>
      <label>Exclude patterns, one per line<textarea className="mono" rows={2} value={(f.config.excludes ?? []).join('\n')} onChange={e => setC({ excludes: lines(e.target.value) })} /></label>
      <label>Schedule (cron; empty = manual)<input className="mono" value={f.schedule} onChange={e => setF({ ...f, schedule: e.target.value })} /></label>
      <div className="row">{KEEP.map(([k, l]) => <label key={k}>Keep {l.toLowerCase()}<input type="number" min={0} style={{ width: 70 }} value={f.config.keep[k] ?? 0} onChange={e => setC({ keep: { ...f.config.keep, [k]: Number(e.target.value) || undefined } })} /></label>)}</div>
      <div className="row"><label>Upload limit (KiB/s, 0 = none)<input type="number" min={0} value={f.config.limit_upload_kib ?? 0} onChange={e => setC({ limit_upload_kib: Number(e.target.value) || undefined })} /></label>
        <label>Compression<select value={f.config.compression ?? 'auto'} onChange={e => setC({ compression: e.target.value })}><option>auto</option><option>max</option><option>off</option></select></label>
        <label>Verify reads back (% of data)<input type="number" min={0} max={100} value={f.config.check_read_percent ?? 0} onChange={e => setC({ check_read_percent: Number(e.target.value) })} /></label></div>
      <label className="check"><input type="checkbox" checked={f.config.append_only} onChange={e => setC({ append_only: e.target.checked })} /> Append-only target: never delete snapshots from the device</label>
      <label className="check"><input type="checkbox" checked={f.enabled} onChange={e => setF({ ...f, enabled: e.target.checked })} /> Enabled</label>
    </div>
    <div className="row"><span className="grow" />{!!p.id && <button className="danger" onClick={() => save(true)}>Delete plan</button>}<button className="primary" onClick={() => save()}>Save</button></div>
  </Modal>
}

function Snapshots({ p, host, onClose }: { p: Plan; host: (id: string) => string; onClose: () => void }) {
  const me = useMe()
  const [snaps, , err] = usePoll<Snap[]>(`/api/backups/${p.id}/snapshots`, 0)
  const [browse, setBrowse] = useState<Snap | null>(null)
  return <Modal title={`Snapshots of ${p.name}`} onClose={onClose} wide>
    {err ? <p className="err">{err}</p> : !snaps ? <Empty>Asking {host(p.node_id)}…</Empty> : !snaps.length ? <Empty>No snapshots yet.</Empty> :
      <table><thead><tr><th>Snapshot</th><th>Time</th><th>Host</th><th>Paths</th><th>Files</th><th>Size</th><th>Added</th><th /></tr></thead><tbody>
        {[...snaps].reverse().map(s => <tr key={s.id}><td className="mono">{s.short_id}</td><td className="small">{new Date(s.time).toLocaleString()}</td><td>{s.hostname}</td>
          <td className="mono small">{s.paths.join(', ')}</td><td>{s.summary?.total_files_processed ?? ''}</td><td>{s.summary ? fmtBytes(s.summary.total_bytes_processed) : ''}</td>
          <td>{s.summary ? fmtBytes(s.summary.data_added) : ''}</td><td><button onClick={() => setBrowse(s)}>Browse{me.role === 'admin' ? ' / restore' : ''}</button></td></tr>)}
      </tbody></table>}
    {browse && <Browse p={p} snap={browse} onClose={() => setBrowse(null)} />}
  </Modal>
}

function Browse({ p, snap, onClose }: { p: Plan; snap: Snap; onClose: () => void }) {
  const me = useMe(), act = useAction(), confirm = useConfirm()
  const [dir, setDir] = useState(snap.paths[0] ?? '/')
  const [ls] = usePoll<{ entries: Entry[]; truncated: boolean }>(`/api/backups/${p.id}/ls?snapshot=${snap.id}&dir=${encodeURIComponent(dir)}`, 0)
  const [sel, setSel] = useState<string[]>([])
  const [node, setNode] = useState(p.node_id), [target, setTarget] = useState('')
  const up = dir === '/' ? '/' : dir.replace(/\/[^/]+$/, '') || '/'
  const restore = async () => {
    const cross = node !== p.node_id
    const c = await confirm('Restore files', `${sel.length ? sel.length + ' selected item(s)' : 'The whole snapshot'} will be written into ${target}${cross ? ' on another device, which receives this plan’s repository credentials for the job' : ''}. The target must be an empty or new directory inside that device’s restore_roots.`, true)
    if (c) act(async () => { await api('POST', `/api/backups/${p.id}/restore`, { ...c, snapshot: snap.id, include: sel, target, node }); onClose() }, 'Restore queued (see Jobs)')
  }
  return <Modal title={`Snapshot ${snap.short_id}`} onClose={onClose} wide>
    <div className="row"><button disabled={dir === '/'} onClick={() => setDir(up)}>Up</button><span className="mono">{dir}</span></div>
    {!ls ? <Empty>Loading…</Empty> : <table><tbody>{ls.entries.map(e => <tr key={e.path}>
      {me.role === 'admin' && <td><input type="checkbox" checked={sel.includes(e.path)} onChange={ev => setSel(ev.target.checked ? [...sel, e.path] : sel.filter(x => x !== e.path))} /></td>}
      <td>{e.type === 'dir' ? <button className="link" onClick={() => setDir(e.path)}>{e.name}/</button> : e.name}</td><td>{e.type === 'file' ? fmtBytes(e.size) : ''}</td><td className="small">{new Date(e.mtime).toLocaleString()}</td></tr>)}</tbody></table>}
    {ls?.truncated && <p className="muted small">Showing the first 5000 entries.</p>}
    {me.role === 'admin' && <div className="form"><h4>Restore</h4>
      <label>Onto device<NodePicker cap="backup" value={node} onChange={setNode} /></label>
      <label>Into directory (new or empty, inside the device’s restore_roots)<input className="mono" value={target} placeholder="/srv/restore/2026-12-14" onChange={e => setTarget(e.target.value)} /></label>
      <button className="danger" disabled={!target} onClick={restore}>Restore {sel.length ? `${sel.length} selected` : 'everything'}</button></div>}
  </Modal>
}
