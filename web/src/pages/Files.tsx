import { useEffect, useState } from 'react'
import { op, upload } from '../api'
import { Empty, fmtBytes, Modal, NodePicker, useAction, useConfirm } from '../ui'

type Entry = { name: string; size: number; mode: string; mtime: string; dir: boolean; link: boolean; uid: number }
type Listing = { path: string; roots: string[]; entries: Entry[] }
const join = (a: string, b: string) => (a.endsWith('/') ? a : a + '/') + b
const parent = (p: string) => p.replace(/\/[^/]+\/?$/, '') || '/'

export function FilesPage() {
  const [node, setNode] = useState(''), [path, setPath] = useState(''), [l, setL] = useState<Listing | null>(null)
  const [edit, setEdit] = useState<{ path: string; content: string } | null>(null)
  const act = useAction(), confirm = useConfirm()
  const load = (p = path) => node && act(async () => { const r = await op<Listing>(node, 'files.list', { path: p }); setL(r); setPath(r.path) })
  useEffect(() => { setPath(''); setL(null); if (node) act(async () => setL(await op<Listing>(node, 'files.list', { path: '' }))) }, [node]) // eslint-disable-line
  const atRoot = !path || l?.roots.includes(path)
  return <>
    <div className="row"><h2>Files</h2><NodePicker cap="files" value={node} onChange={setNode} /></div>
    {l && !path && <>{l.roots.length ? <><p className="muted">Allowed roots (from the node's policy):</p>{l.roots.map(r => <div key={r}><button className="link" onClick={() => load(r)}>📁 {r}</button></div>)}</> : <Empty>No file roots allowed by node policy.</Empty>}</>}
    {l && path && <>
      <div className="row">
        <div className="mono crumbs">{!atRoot && <button className="small" onClick={() => load(parent(path))}>↑</button>} {path}</div>
        <div className="row">
          <button onClick={() => load()}>Refresh</button>
          <button onClick={async () => { const n = prompt('New folder name'); if (n) { await act(() => op(node, 'files.mkdir', { path: join(path, n) })); load() } }}>New folder</button>
          <button onClick={async () => { const n = prompt('New file name'); if (n) setEdit({ path: join(path, n), content: '' }) }}>New file</button>
          <label className="button">Upload<input type="file" hidden onChange={async e => { const f = e.target.files?.[0]; e.target.value = ''; if (!f) return; const exists = l.entries.some(x => x.name === f.name); if (exists && !window.confirm(`Overwrite ${f.name}?`)) return; await act(() => upload(node, join(path, f.name), f, exists), `Uploaded ${f.name}`); load() }} /></label>
        </div>
      </div>
      <div className="scroll tall"><table><thead><tr><th>Name</th><th>Size</th><th>Mode</th><th>Modified</th><th /></tr></thead><tbody>
        {[...l.entries].sort((a, b) => Number(b.dir) - Number(a.dir) || a.name.localeCompare(b.name)).map(e => { const p = join(path, e.name); return <tr key={e.name}>
          <td>{e.dir ? <button className="link" onClick={() => load(p)}>📁 {e.name}</button> : <span>{e.link ? '🔗' : '📄'} {e.name}</span>}</td>
          <td>{e.dir ? '' : fmtBytes(e.size)}</td><td className="mono small">{e.mode}</td><td className="small">{new Date(e.mtime).toLocaleString()}</td>
          <td className="actions">
            {!e.dir && <button className="small" onClick={() => act(async () => setEdit({ path: p, content: (await op<{ content: string }>(node, 'files.read', { path: p })).content }))}>Edit</button>}
            {!e.dir && <a className="button small" href={`/api/nodes/${node}/download?path=${encodeURIComponent(p)}`}>Download</a>}
            <button className="small" onClick={async () => { const n = prompt('Rename to', e.name); if (n && n !== e.name) { await act(() => op(node, 'files.rename', { from: p, to: join(path, n) })); load() } }}>Rename</button>
            <button className="small danger" onClick={async () => { const c = await confirm(`Delete ${e.name}`, e.dir ? 'The folder and everything inside it will be permanently deleted.' : 'The file will be permanently deleted.', true); if (c) { await act(() => op(node, 'files.delete', { path: p, recursive: e.dir }, c), 'Deleted'); load() } }}>Delete</button>
          </td></tr> })}
      </tbody></table></div>
    </>}
    {edit && <Modal title={edit.path} onClose={() => setEdit(null)} wide>
      <textarea className="editor" spellCheck={false} value={edit.content} onChange={e => setEdit({ ...edit, content: e.target.value })} />
      <div className="row"><span className="muted small">Saved atomically, preserving mode and owner.</span><button className="primary" onClick={async () => { if (await act(() => op(node, 'files.write', { path: edit.path, content: edit.content }), 'Saved')) { setEdit(null); load() } }}>Save</button></div>
    </Modal>}
  </>
}
