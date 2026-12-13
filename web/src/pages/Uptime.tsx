import { useState } from 'react'
import { api } from '../api'
import { Empty, fmtTime, Modal, useAction, useMe, usePoll } from '../ui'

type R = { ts: number; up: boolean; ms: number; detail: string; cert_days?: number }
type M = { id: number; name: string; kind: string; target: string; interval_sec: number; timeout_sec: number; expect_status: number; keyword: string; enabled: boolean
  up?: boolean | null; last?: R | null; uptime_24h?: number | null; uptime_7d?: number | null; avg_ms?: number; recent?: R[] }
const blank: M = { id: 0, name: '', kind: 'http', target: 'https://', interval_sec: 60, timeout_sec: 10, expect_status: 0, keyword: '', enabled: true }
const pct = (v?: number | null) => v == null ? '—' : `${v >= 99.995 ? '100' : v.toFixed(2)}%`

export function UptimePage() {
  const me = useMe(), admin = me.role === 'admin'
  const [ms, reload] = usePoll<M[]>('/api/monitors', 15000)
  const [edit, setEdit] = useState<M | null>(null), [test, setTest] = useState<R | null>(null)
  const act = useAction()
  const save = async (m: M, del = false) => { if (await act(() => api('POST', '/api/monitors', del ? { id: m.id, delete: true } : m), del ? 'Deleted' : 'Saved')) { setEdit(null); reload() } }
  const down = (ms ?? []).filter(m => m.enabled && m.up === false).length
  return <>
    <div className="row"><h2>Uptime</h2>{admin && <button className="primary" onClick={() => { setTest(null); setEdit({ ...blank }) }}>Add monitor</button>}</div>
    <p className="muted small">Checks run from the controller. A monitor is marked down after two failures in a row; notifications go to your channels (Alerts page). HTTPS checks also warn 14 days before a certificate expires.</p>
    {ms && ms.length > 0 && <div className="cards">
      <div className="card ok"><div className="v">{ms.filter(m => m.enabled && m.up).length}</div><div className="l">Up</div></div>
      <div className={`card ${down ? 'bad' : ''}`}><div className="v">{down}</div><div className="l">Down</div></div>
    </div>}
    {!ms?.length ? <Empty>No monitors yet. Add a website, API or TCP port to watch.</Empty> :
      <table><thead><tr><th>Monitor</th><th>Status</th><th>Last 60 checks</th><th>24 h</th><th>7 days</th><th>Avg</th><th>Cert</th><th /></tr></thead><tbody>
        {ms.map(m => <tr key={m.id}>
          <td><b>{m.name}</b><div className="muted small mono trunc" title={m.target}>{m.kind === 'keyword' ? 'keyword · ' : m.kind === 'tcp' ? 'tcp · ' : ''}{m.target}</div></td>
          <td>{!m.enabled ? <span className="badge">paused</span> : m.up == null ? <span className="muted">pending</span> : <span className={m.up ? 'ok' : 'err'} title={m.last?.detail}>● {m.up ? 'Up' : 'Down'}</span>}
            {m.last && <div className="muted small">{m.last.detail} · {fmtTime(m.last.ts)}</div>}</td>
          <td><div className="beats">{(m.recent ?? []).map(r => <span key={r.ts} className={r.up ? 'b up' : 'b down'} title={`${new Date(r.ts * 1000).toLocaleString()} · ${r.detail} · ${r.ms} ms`} />)}</div></td>
          <td>{pct(m.uptime_24h)}</td><td>{pct(m.uptime_7d)}</td><td>{m.avg_ms ? `${m.avg_ms} ms` : '—'}</td>
          <td className={m.last?.cert_days != null && m.last.cert_days <= 14 ? 'warn-text' : ''}>{m.last?.cert_days != null ? `${m.last.cert_days} d` : '—'}</td>
          <td className="actions">{admin && <><button className="small" onClick={() => save({ ...m, enabled: !m.enabled })}>{m.enabled ? 'Pause' : 'Resume'}</button>
            <button className="small" onClick={() => { setTest(null); setEdit({ ...m }) }}>Edit</button><button className="small danger" onClick={() => save(m, true)}>Delete</button></>}</td></tr>)}
      </tbody></table>}
    {edit && <Modal title={edit.id ? 'Edit monitor' : 'Add monitor'} onClose={() => setEdit(null)}>
      <div className="form-col">
        <label>Name <input value={edit.name} onChange={e => setEdit({ ...edit, name: e.target.value })} placeholder="Company website" /></label>
        <label>Type <select value={edit.kind} onChange={e => setEdit({ ...edit, kind: e.target.value, target: e.target.value === 'tcp' ? '' : edit.target })}>
          <option value="http">HTTP(S): status code</option><option value="keyword">HTTP(S): page contains text</option><option value="tcp">TCP port open</option></select></label>
        <label>{edit.kind === 'tcp' ? 'Host:port' : 'URL'} <input className="mono" value={edit.target} placeholder={edit.kind === 'tcp' ? 'db.example.com:5432' : 'https://example.com/health'} onChange={e => setEdit({ ...edit, target: e.target.value.trim() })} /></label>
        {edit.kind === 'keyword' && <label>Text that must appear <input value={edit.keyword} onChange={e => setEdit({ ...edit, keyword: e.target.value })} /></label>}
        {edit.kind !== 'tcp' && <label>Expected status (0 = any 2xx/3xx) <input type="number" value={edit.expect_status} onChange={e => setEdit({ ...edit, expect_status: +e.target.value })} /></label>}
        <div className="row"><label>Every (s) <input type="number" value={edit.interval_sec} onChange={e => setEdit({ ...edit, interval_sec: +e.target.value })} /></label>
          <label>Timeout (s) <input type="number" value={edit.timeout_sec} onChange={e => setEdit({ ...edit, timeout_sec: +e.target.value })} /></label></div>
        {test && <div className={test.up ? 'ok' : 'err'}>● {test.up ? 'Up' : 'Down'}: {test.detail} ({test.ms} ms){test.cert_days != null && ` · certificate valid ${test.cert_days} more days`}</div>}
        <div className="row"><button onClick={() => act(async () => setTest(await api<R>('POST', '/api/monitors/test', edit)))}>Test now</button>
          <button className="primary" disabled={!edit.name} onClick={() => save(edit)}>Save</button></div>
      </div>
    </Modal>}
  </>
}
