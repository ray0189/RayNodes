import { useEffect, useRef, useState } from 'react'
import { api, op, resumableUpload } from '../api'
import { Empty, fmtBytes, Modal, NodePicker, useAction, useConfirm, useMe } from '../ui'

type Entry = { name: string; size: number; mode: string; mtime: string; dir: boolean; link: boolean; uid: number; gid?: number }
type Listing = { path: string; roots: string[]; entries: Entry[] }
type Hit = { path: string; size: number; dir: boolean; mtime: string }
const join = (a: string, b: string) => (a.endsWith('/') ? a : a + '/') + b
const parent = (p: string) => p.replace(/\/[^/]+\/?$/, '') || '/'
const base = (p: string) => p.replace(/^.*\//, '')

type PaneState = { node: string; path: string; sel: string[] }

export function FilesPage() {
  const [left, setLeft] = useState<PaneState>({ node: '', path: '', sel: [] })
  const [right, setRight] = useState<PaneState>({ node: '', path: '', sel: [] })
  const [tick, setTick] = useState(0)
  const me = useMe(), act = useAction(), confirm = useConfirm()
  const copy = async (from: PaneState, to: PaneState, names: string[]) => {
    if (!from.node || !to.node || !to.path || !names.length) return
    const items = names.map(n => ({ src: join(from.path, n), dst: join(to.path, n) }))
    if (!window.confirm(`Copy ${names.length} file(s) to ${to.path}?`)) return
    const replace = window.confirm('Replace files that already exist at the destination?\n\nOK = replace (asks for your password). Cancel = skip existing files (their jobs fail with "destination exists").')
    let c = undefined
    if (replace) { c = await confirm('Replace existing files', 'Files of the same name at the destination will be replaced after each copy is verified.', true); if (!c) return }
    act(async () => { await api('POST', '/api/files/copy', { ...(c ?? {}), src_node: from.node, dst_node: to.node, items, overwrite: replace }) }, `${names.length} copy job(s) queued — see Jobs`)
  }
  return <>
    <h2>Files</h2>
    {me.role === 'viewer' && <p className="muted">Viewers can browse but not copy.</p>}
    <div className="panes">
      <Pane st={left} set={setLeft} tick={tick} onDropNames={names => copy(right, left, names)} />
      <div className="pane-actions">
        <button title="Copy selected left → right" disabled={!left.sel.length || !right.path} onClick={() => copy(left, right, left.sel)}>→</button>
        <button title="Copy selected right → left" disabled={!right.sel.length || !left.path} onClick={() => copy(right, left, right.sel)}>←</button>
        <button title="Refresh both" onClick={() => setTick(tick + 1)}>⟳</button>
      </div>
      <Pane st={right} set={setRight} tick={tick} onDropNames={names => copy(left, right, names)} />
    </div>
    <p className="muted small">Copies between devices run as background jobs: 8 MiB pieces, each checked with SHA-256, resumed after interruptions, and the whole file verified before it replaces anything. Drag files from one pane to the other, or select and use the arrows.</p>
  </>
}

function Pane({ st, set, tick, onDropNames }: { st: PaneState; set: (s: PaneState) => void; tick: number; onDropNames: (n: string[]) => void }) {
  const [l, setL] = useState<Listing | null>(null)
  const [edit, setEdit] = useState<{ path: string; content: string } | null>(null)
  const [hits, setHits] = useState<{ q: string; hits: Hit[]; truncated: boolean } | null>(null)
  const [up, setUp] = useState<{ name: string; done: number; size: number } | null>(null)
  const [sums, setSums] = useState<Record<string, string>>({})
  const abort = useRef<AbortController | null>(null)
  const act = useAction(), confirm = useConfirm()
  const { node, path } = st
  const load = (p = path) => node && act(async () => { const r = await op<Listing>(node, 'files.list', { path: p }); setL(r); set({ ...st, path: r.path, sel: [] }); setHits(null) })
  useEffect(() => { setL(null); if (node) act(async () => { const r = await op<Listing>(node, 'files.list', { path: '' }); setL(r); set({ ...st, path: '', sel: [] }) }) }, [node]) // eslint-disable-line
  useEffect(() => { if (tick && path) load() }, [tick]) // eslint-disable-line
  const atRoot = !path || l?.roots.includes(path)
  const toggle = (n: string) => set({ ...st, sel: st.sel.includes(n) ? st.sel.filter(x => x !== n) : [...st.sel, n] })
  const doUpload = async (f: File) => {
    const exists = !!l?.entries.some(x => x.name === f.name)
    if (exists && !window.confirm(`Replace ${f.name}?`)) return
    abort.current = new AbortController()
    setUp({ name: f.name, done: 0, size: f.size })
    await act(async () => { const r = await resumableUpload(node, join(path, f.name), f, exists, d => setUp({ name: f.name, done: d, size: f.size }), abort.current!.signal); setSums({ ...sums, [f.name]: r.sha256 }) }, `Uploaded ${f.name}`)
    setUp(null); load()
  }
  return <div className="pane" onDragOver={e => { if (path) e.preventDefault() }} onDrop={e => {
    e.preventDefault()
    if (!path) return
    const names = e.dataTransfer.getData('application/x-raynodes-files')
    if (names) onDropNames(JSON.parse(names))
    else if (e.dataTransfer.files.length) doUpload(e.dataTransfer.files[0])
  }}>
    <div className="row"><NodePicker cap="files" value={node} onChange={v => set({ node: v, path: '', sel: [] })} /></div>
    {l && !path && (l.roots.length ? <>{l.roots.map(r => <div key={r}><button className="link" onClick={() => load(r)}>📁 {r}</button></div>)}</> : <Empty>No file roots allowed by this device's policy.</Empty>)}
    {l && path && <>
      <div className="row"><div className="mono crumbs">{!atRoot && <button className="small" onClick={() => load(parent(path))}>↑</button>} {path}</div></div>
      <div className="row">
        <button className="small" onClick={() => load()}>Refresh</button>
        <button className="small" onClick={async () => { const n = prompt('New folder name'); if (n) { await act(() => op(node, 'files.mkdir', { path: join(path, n) })); load() } }}>New folder</button>
        <button className="small" onClick={async () => { const n = prompt('New file name'); if (n) setEdit({ path: join(path, n), content: '' }) }}>New file</button>
        <label className="button small">Upload<input type="file" hidden onChange={e => { const f = e.target.files?.[0]; e.target.value = ''; if (f) doUpload(f) }} /></label>
        <form className="row" onSubmit={e => { e.preventDefault(); const q = new FormData(e.currentTarget).get('q') as string; if (q) act(async () => { const r = await op<{ hits: Hit[]; truncated: boolean }>(node, 'files.find', { path, pattern: q }); setHits({ q, ...r }) }) }}>
          <input name="q" placeholder="Search names…" style={{ width: 130 }} /></form>
      </div>
      {up && <div className="row small"><span>Uploading {up.name}: {fmtBytes(up.done)} of {fmtBytes(up.size)}</span><progress max={up.size} value={up.done} /><button className="small" onClick={() => abort.current?.abort()}>Pause</button></div>}
      {hits ? <div className="scroll tall"><div className="row"><b>{hits.hits.length}{hits.truncated ? '+' : ''} matches for “{hits.q}”</b><button className="small" onClick={() => setHits(null)}>Close</button></div>
        <table><tbody>{hits.hits.map(h => <tr key={h.path}><td className="mono small"><button className="link" onClick={() => load(h.dir ? h.path : parent(h.path))}>{h.path}</button></td><td>{h.dir ? '' : fmtBytes(h.size)}</td></tr>)}</tbody></table></div> :
      <div className="scroll tall"><table><thead><tr><th /><th>Name</th><th>Size</th><th>Mode</th><th>Modified</th><th /></tr></thead><tbody>
        {[...l.entries].sort((a, b) => Number(b.dir) - Number(a.dir) || a.name.localeCompare(b.name)).map(e => { const p = join(path, e.name); return <tr key={e.name}
          draggable={!e.dir} onDragStart={ev => ev.dataTransfer.setData('application/x-raynodes-files', JSON.stringify(st.sel.includes(e.name) ? st.sel : [e.name]))}>
          <td>{!e.dir && !e.link && <input type="checkbox" checked={st.sel.includes(e.name)} onChange={() => toggle(e.name)} />}</td>
          <td>{e.dir ? <button className="link" onClick={() => load(p)}>📁 {e.name}</button> : <span>{e.link ? '🔗' : '📄'} {e.name}</span>}
            {sums[e.name] && <div className="mono small muted" title="SHA-256">{sums[e.name]}</div>}</td>
          <td>{e.dir ? '' : fmtBytes(e.size)}</td><td className="mono small">{e.mode}</td><td className="small">{new Date(e.mtime).toLocaleString()}</td>
          <td className="actions">
            {!e.dir && <button className="small" onClick={() => act(async () => setEdit({ path: p, content: (await op<{ content: string }>(node, 'files.read', { path: p })).content }))}>Edit</button>}
            {!e.dir && <a className="button small" href={`/api/nodes/${node}/download?resumable=1&path=${encodeURIComponent(p)}`}>Download</a>}
            {!e.dir && <button className="small" onClick={() => act(async () => { const h = await op<{ sha256: string }>(node, 'files.hash', { path: p }); setSums({ ...sums, [e.name]: h.sha256 }) })}>SHA-256</button>}
            <button className="small" onClick={async () => { const n = prompt('Rename to', e.name); if (n && n !== e.name) { await act(() => op(node, 'files.rename', { from: p, to: join(path, n) })); load() } }}>Rename</button>
            <button className="small danger" onClick={async () => { const c = await confirm(`Delete ${e.name}`, e.dir ? 'The folder and everything inside it will be permanently deleted.' : 'The file will be permanently deleted.', true); if (c) { await act(() => op(node, 'files.delete', { path: p, recursive: e.dir }, c), 'Deleted'); load() } }}>Delete</button>
          </td></tr> })}
      </tbody></table></div>}
    </>}
    {edit && <Modal title={edit.path} onClose={() => setEdit(null)} wide>
      <textarea className="editor" spellCheck={false} value={edit.content} onChange={e => setEdit({ ...edit, content: e.target.value })} />
      <div className="row"><span className="muted small">Saved atomically, preserving mode and owner. {base(edit.path)}</span><button className="primary" onClick={async () => { if (await act(() => op(node, 'files.write', { path: edit.path, content: edit.content }), 'Saved')) { setEdit(null); load() } }}>Save</button></div>
    </Modal>}
  </div>
}
