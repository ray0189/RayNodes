import { useState } from 'react'
import { api, type Node } from '../api'
import { Empty, Modal, NodePicker, fmtTime, useAction, useConfirm, useMe, usePoll } from '../ui'

type VScan = { node_id: string; at: number; ecosystem: string; packages: number; findings: number; status: string; detail: string }
type Finding = { node_id: string; source: string; version: string; vuln_id: string; cves: string[]; severity: string; score: number; fixed: string; summary: string; pkgs: string[]; first_seen: number }
const SEV = ['critical', 'high', 'medium', 'low', 'unknown']
const sevIcon: Record<string, string> = { critical: '⛔', high: '▲', medium: '●', low: '○', unknown: '?' }

export function VulnsPage() {
  const act = useAction(), me = useMe()
  const [data] = usePoll<{ scans: VScan[]; findings: Finding[] }>('/api/vulns', 15000)
  const [nodes] = usePoll<Node[]>('/api/nodes', 0)
  const [node, setNode] = useState(''), [sev, setSev] = useState(''), [fixable, setFixable] = useState(false), [q, setQ] = useState('')
  const host = (id: string) => nodes?.find(n => n.id === id)?.hostname ?? id
  const fs = (data?.findings ?? []).filter(f => (!node || f.node_id === node) && (!sev || f.severity === sev) && (!fixable || f.fixed) &&
    (!q || (f.source + ' ' + f.vuln_id + ' ' + f.cves.join(' ') + ' ' + f.pkgs.join(' ')).toLowerCase().includes(q.toLowerCase())))
  const count = (s: string) => fs.filter(f => f.severity === s).length
  return <>
    <div className="row"><h2>Vulnerabilities</h2><span className="grow" />
      {me.role !== 'viewer' && <button className="primary" onClick={() => act(async () => { await api('POST', '/api/vulns/scan', { node }) }, 'Scan queued (see Jobs)')}>{node ? 'Scan this device' : 'Scan all devices'}</button>}</div>
    <p className="muted small">Installed packages are matched against OSV.dev (Debian, Ubuntu and Alpine security trackers) once a day. Only package names, versions and the release are sent. Severity is the distribution's own rating where it has one, otherwise the CVSS base score.</p>
    {!data?.scans.length ? <Empty>No scans yet.</Empty> : <>
      <table><thead><tr><th>Device</th><th>Release</th><th>Packages</th><th>Advisories</th><th>Scanned</th><th /></tr></thead><tbody>
        {data.scans.map(s => <tr key={s.node_id}><td>{host(s.node_id)}</td><td className="mono small">{s.ecosystem || '—'}</td><td>{s.packages}</td><td>{s.status === 'ok' ? s.findings : <span className="muted">{s.detail}</span>}</td>
          <td className="small">{fmtTime(s.at)}</td><td><button className="small" onClick={() => setNode(node === s.node_id ? '' : s.node_id)}>{node === s.node_id ? 'All devices' : 'Show only'}</button></td></tr>)}
      </tbody></table>
      <div className="row">
        <select value={sev} onChange={e => setSev(e.target.value)}><option value="">All severities</option>{SEV.map(s => <option key={s} value={s}>{s} ({count(s)})</option>)}</select>
        <label className="row small"><input type="checkbox" checked={fixable} onChange={e => setFixable(e.target.checked)} />Fix available</label>
        <input placeholder="Package, CVE…" value={q} onChange={e => setQ(e.target.value)} />
        <span className="muted small">{fs.length} shown · {SEV.slice(0, 4).map(s => `${count(s)} ${s}`).join(' · ')}</span>
      </div>
      <div className="scroll tall"><table><thead><tr><th>Severity</th><th>Package</th><th>Installed</th><th>Fixed in</th><th>Advisory</th>{!node && <th>Device</th>}<th>Since</th></tr></thead><tbody>
        {fs.slice(0, 2000).map(f => <tr key={f.node_id + f.source + f.vuln_id}>
          <td className={`sev-${f.severity}`}>{sevIcon[f.severity]} {f.severity}{f.score ? ` ${f.score.toFixed(1)}` : ''}</td>
          <td><b>{f.source}</b><div className="muted small">{f.pkgs.join(', ')}</div></td>
          <td className="mono small">{f.version}</td><td className="mono small">{f.fixed || <span className="muted">no fix yet</span>}</td>
          <td><a href={`https://osv.dev/vulnerability/${encodeURIComponent(f.vuln_id)}`} target="_blank" rel="noreferrer noopener">{f.cves[0] ?? f.vuln_id}</a><div className="small">{f.summary}</div></td>
          {!node && <td>{host(f.node_id)}</td>}<td className="small">{fmtTime(f.first_seen)}</td></tr>)}
      </tbody></table></div>
    </>}
  </>
}

type Det = { path: string; signature: string; quarantined?: string; error?: string }
type AVScan = { id: number; node_id: string; at: number; paths: string[]; status: string; detections: Det[]; detail: string; seconds: number }
type AVPolicy = { node_id: string; paths: string[]; schedule: string; max_file_mib: number; auto_quarantine: boolean; updated_by: string }
type QItem = { id: string; path: string; signature: string; sha256: string; size: number; at: string }

export function AntivirusPage() {
  const act = useAction(), me = useMe(), confirm = useConfirm()
  const [data, reload] = usePoll<{ policies: AVPolicy[]; scans: AVScan[] }>('/api/av', 10000)
  const [nodes] = usePoll<Node[]>('/api/nodes', 0)
  const [edit, setEdit] = useState<AVPolicy | null>(null), [q, setQ] = useState<string>('')
  const host = (id: string) => nodes?.find(n => n.id === id)?.hostname ?? id
  const quarantine = async (node: string, path: string) => {
    const c = await confirm('Quarantine file', <>Move <code>{path}</code> on {host(node)} into quarantine? The device checks it with ClamAV again first.</>, true)
    if (c) act(async () => { await api('POST', '/api/av/action', { ...c, node, action: 'quarantine', path }) }, 'Quarantined')
  }
  return <>
    <div className="row"><h2>Antivirus</h2><span className="grow" />{me.role === 'admin' && <button className="primary" onClick={() => setEdit({ node_id: '', paths: ['/home', '/srv', '/tmp', '/var/www'], schedule: '0 2 * * *', max_file_mib: 100, auto_quarantine: false, updated_by: '' })}>New scan policy</button>}</div>
    <p className="muted small">ClamAV runs on the device at the lowest CPU and disk priority, on one filesystem, without following symbolic links. The device must allow it (allow_antivirus) and have clamav installed with up-to-date signatures (freshclam). Scanning loads about 1 GB of signatures into memory.</p>
    {!data?.policies.length ? <Empty>No scan policies.</Empty> :
      <table><thead><tr><th>Device</th><th>Paths</th><th>Schedule</th><th>Quarantine</th><th /></tr></thead><tbody>
        {data.policies.map(p => <tr key={p.node_id}><td>{host(p.node_id)}</td><td className="mono small">{p.paths.join(' ')}</td><td className="mono small">{p.schedule || 'manual'}</td>
          <td>{p.auto_quarantine ? 'automatic' : 'manual'}</td>
          <td className="row">{me.role !== 'viewer' && <button onClick={() => act(async () => { await api('POST', '/api/av/scan', { node: p.node_id }) }, 'Scan queued (see Jobs)')}>Scan now</button>}
            <button onClick={() => setQ(p.node_id)}>Quarantine</button>{me.role === 'admin' && <button onClick={() => setEdit(p)}>Edit</button>}</td></tr>)}
      </tbody></table>}
    <h3>Recent scans</h3>
    {!data?.scans.length ? <Empty>No scans yet.</Empty> :
      <div className="scroll tall"><table><thead><tr><th>When</th><th>Device</th><th>Result</th><th>Detections</th></tr></thead><tbody>
        {data.scans.map(s => <tr key={s.id}><td className="small">{fmtTime(s.at)}</td><td>{host(s.node_id)}</td>
          <td className={s.status === 'detected' ? 'err' : s.status === 'failed' ? 'warn-text' : ''}>{s.status}<div className="small muted">{s.detail}</div></td>
          <td>{s.detections.slice(0, 50).map(d => <div key={d.path} className="small"><span className="mono">{d.path}</span> — {d.signature}
            {d.quarantined ? <span className="badge">quarantined</span> : d.error ? <span className="err"> ({d.error})</span> : me.role === 'admin' && <button className="small danger" onClick={() => quarantine(s.node_id, d.path)}>Quarantine</button>}</div>)}
            {s.detections.length > 50 && <div className="muted small">and {s.detections.length - 50} more</div>}</td></tr>)}
      </tbody></table></div>}
    {edit && <PolicyEditor p={edit} onClose={() => setEdit(null)} onSaved={() => { setEdit(null); reload() }} />}
    {q && <Quarantine node={q} host={host(q)} onClose={() => setQ('')} />}
  </>
}

function PolicyEditor({ p, onClose, onSaved }: { p: AVPolicy; onClose: () => void; onSaved: () => void }) {
  const [v, setV] = useState(p), [paths, setPaths] = useState(p.paths.join('\n'))
  const act = useAction(), confirm = useConfirm()
  const save = async (del = false) => {
    const c = await confirm(del ? 'Delete scan policy' : 'Save scan policy', del ? 'Scheduled scans of this device stop.' : v.auto_quarantine ? 'Detected files will be moved into quarantine automatically.' : 'Scans will run as configured.', del || v.auto_quarantine)
    if (c && await act(() => api('POST', '/api/av/policies', { ...v, ...c, delete: del, paths: paths.split('\n').map(x => x.trim()).filter(Boolean) }), 'Saved')) onSaved()
  }
  return <Modal title={p.node_id ? 'Edit scan policy' : 'New scan policy'} onClose={onClose}>
    {!p.node_id && <label>Device<NodePicker cap="antivirus" value={v.node_id} onChange={id => setV({ ...v, node_id: id })} /></label>}
    <label>Paths to scan (one per line)<textarea rows={5} value={paths} onChange={e => setPaths(e.target.value)} /></label>
    <label>Schedule (cron, empty for manual only)<input value={v.schedule} onChange={e => setV({ ...v, schedule: e.target.value })} /></label>
    <label>Largest file to scan (MiB)<input type="number" min={1} max={4000} value={v.max_file_mib} onChange={e => setV({ ...v, max_file_mib: +e.target.value })} /></label>
    <label className="row"><input type="checkbox" checked={v.auto_quarantine} onChange={e => setV({ ...v, auto_quarantine: e.target.checked })} />Quarantine detected files automatically</label>
    <div className="row"><button className="primary" onClick={() => save()}>Save</button>{p.node_id && <button className="danger" onClick={() => save(true)}>Delete</button>}</div>
  </Modal>
}

function Quarantine({ node, host, onClose }: { node: string; host: string; onClose: () => void }) {
  const [items, reload] = usePoll<QItem[]>(`/api/av/quarantine?node=${node}`, 0)
  const act = useAction(), confirm = useConfirm(), me = useMe()
  const doit = async (it: QItem, action: 'release' | 'delete') => {
    const c = await confirm(action === 'release' ? 'Release from quarantine' : 'Delete permanently', action === 'release'
      ? <>Put <code>{it.path}</code> back where it was, with its original owner and mode? Only do this for a false positive.</>
      : <>Permanently delete the quarantined copy of <code>{it.path}</code>? This cannot be undone.</>, true)
    if (c && await act(() => api('POST', '/api/av/action', { ...c, node, action, id: it.id }), action === 'release' ? 'Released' : 'Deleted')) reload()
  }
  return <Modal title={`Quarantine on ${host}`} onClose={onClose} wide>
    {!items?.length ? <Empty>Nothing in quarantine.</Empty> :
      <table><thead><tr><th>Original path</th><th>Signature</th><th>SHA-256</th><th>When</th><th /></tr></thead><tbody>
        {items.map(it => <tr key={it.id}><td className="mono small">{it.path}</td><td>{it.signature}</td><td className="mono small" title={it.sha256}>{it.sha256.slice(0, 16)}…</td>
          <td className="small">{new Date(it.at).toLocaleString()}</td>
          <td className="row">{me.role === 'admin' && <><button className="small" onClick={() => doit(it, 'release')}>Release</button><button className="small danger" onClick={() => doit(it, 'delete')}>Delete</button></>}</td></tr>)}
      </tbody></table>}
  </Modal>
}
