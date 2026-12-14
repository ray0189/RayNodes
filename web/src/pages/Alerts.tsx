import { Fragment, useState } from 'react'
import { api, type Node } from '../api'
import { Empty, fmtTime, useAction, useMe, usePoll } from '../ui'
import { NotifyChannels } from './Notify'

type Alert = { id: number; rule_id: number; node_id: string; opened_at: number; resolved_at: number | null; message: string
  severity: string; suppressed: string; acked_by: string; acked_at: number | null; escalated_at: number | null }
type Rule = { id: number; name: string; kind: string; threshold: number; duration_sec: number; node_id: string; enabled: boolean; metric: string; escalate_sec: number }
type Ev = { key: string; title: string; severity: string; nodes?: string[]; at: number; resolved_at?: number; link: string; point?: boolean; cause?: string }
type Hyp = { key: string; title: string; confidence: string; reasons: string[] }
type Inc = { id: number; opened_at: number; updated_at: number; resolved_at: number | null; title: string
  data: { events: Ev[]; dropped?: number; hypotheses: Hyp[]; grouping: string; note: string } }
type MW = { id: number; name: string; scope: string; starts_at: number; ends_at: number; created_by: string }
type FC = { node_id: string; hostname: string; metric: string; label: string
  forecast: { status: string; explain: string; current: number; per_day: number; days?: number; days_lo?: number; days_hi?: number; span_days: number; points: number } }
type Mon = { id: number; name: string }

const KINDS: [string, string][] = [['offline', 'Device offline'], ['cpu', 'CPU above %'], ['mem', 'Memory above %'], ['disk', 'Disk above %'], ['swap', 'Swap above %'],
  ['temp', 'Temperature above °C'], ['anomaly', 'Unusual for this time of week'], ['forecast', 'Projected to fill within N days']]

const days = (d?: number) => d == null ? '—' : d < 1 ? `${Math.max(1, Math.round(d * 24))} h` : d > 3650 ? '> 10 y' : `${Math.round(d)} d`

export function AlertsPage() {
  const me = useMe()
  const [all, setAll] = useState(false)
  const [alerts, reload] = usePoll<Alert[]>(`/api/alerts?state=${all ? 'all' : 'open'}`, 10000)
  const [nodes] = usePoll<Node[]>('/api/nodes', 0)
  const act = useAction()
  const host = (id: string) => id === '*' ? 'All devices' : nodes?.find(n => n.id === id)?.hostname ?? id
  const canAck = me.role !== 'viewer'
  return <>
    <Incidents host={host} />
    <div className="row"><h2>Alerts</h2><label><input type="checkbox" checked={all} onChange={e => setAll(e.target.checked)} /> include resolved</label></div>
    {!alerts?.length ? <Empty>{all ? 'No alerts recorded.' : 'No active alerts.'}</Empty> : <table><thead><tr><th>Device</th><th>Alert</th><th>Opened</th><th>Resolved</th><th>Status</th><th /></tr></thead><tbody>
      {alerts.map(a => <tr key={a.id}><td>{host(a.node_id)}</td>
        <td className={a.resolved_at ? '' : 'err'}>{a.message}{a.severity === 'critical' && <span className="badge bad">critical</span>}</td>
        <td className="small">{fmtTime(a.opened_at)}</td><td className="small">{fmtTime(a.resolved_at)}</td>
        <td className="small">{a.suppressed && <span className="badge" title="Recorded, but no notification was sent">muted: {a.suppressed}</span>}
          {a.escalated_at && <span className="badge bad">escalated</span>}
          {a.acked_at && <span className="badge ok" title={fmtTime(a.acked_at)}>acknowledged by {a.acked_by}</span>}</td>
        <td className="actions">{canAck && !a.resolved_at && !a.acked_at && <button className="small" onClick={() => act(async () => { await api('POST', `/api/alerts/${a.id}/ack`); reload() })}>Acknowledge</button>}</td></tr>)}
    </tbody></table>}
    <Capacity />
    <Maintenance editable={me.role === 'admin'} host={host} nodes={nodes ?? []} />
    <Rules editable={me.role === 'admin'} host={host} nodes={nodes ?? []} />
    {me.role === 'admin' && <NotifyChannels />}
  </>
}

type Claim = { text: string; evidence: string[] }
type Diag = { result: { summary: Claim; likely_causes: Claim[]; proposed_actions: Claim[]; unknowns: string[]; dropped_uncited: number; model: string }; evidence: { id: string; kind: string; text: string }[] }

// Opt-in (module "ai"); read-only: proposed actions are text, never run.
function AIDiagnosis({ id }: { id: number }) {
  const me = useMe(), act = useAction()
  const [d, setD] = useState<Diag | null>(null), [busy, setBusy] = useState(false), [show, setShow] = useState<string | null>(null)
  if (me.role === 'viewer') return null
  const run = () => { setBusy(true); act(async () => setD(await api<Diag>('POST', `/api/incidents/${id}/diagnose`))).finally(() => setBusy(false)) }
  const cite = (c: Claim) => <>{c.text} {c.evidence.map(e => <button key={e} className="link small" onClick={() => setShow(show === e ? null : e)}>[{e}]</button>)}</>
  if (!d) return <p><button className="small" disabled={busy} onClick={run}>{busy ? 'Asking Claude…' : 'Summarise with AI'}</button> <span className="muted small">Sends this incident's redacted details to the Claude API.</span></p>
  const ev = d.evidence.find(e => e.id === show)
  return <div className="hyp"><h4>AI summary <span className="muted small">({d.result.model}; check it against the cited evidence)</span></h4>
    <p>{cite(d.result.summary)}</p>
    {d.result.likely_causes.length > 0 && <><b className="small">Likely causes</b><ul>{d.result.likely_causes.map((c, k) => <li key={k}>{cite(c)}</li>)}</ul></>}
    {d.result.proposed_actions.length > 0 && <><b className="small">Suggested next steps (not run automatically)</b><ul>{d.result.proposed_actions.map((c, k) => <li key={k}>{cite(c)}</li>)}</ul></>}
    {d.result.unknowns.length > 0 && <><b className="small">Open questions</b><ul>{d.result.unknowns.map((u, k) => <li key={k} className="small">{u}</li>)}</ul></>}
    {d.result.dropped_uncited > 0 && <p className="muted small">{d.result.dropped_uncited} statement(s) without valid evidence were removed.</p>}
    {ev && <pre className="small">{ev.id} ({ev.kind}): {ev.text}</pre>}
  </div>
}

function Incidents({ host }: { host: (id: string) => string }) {
  const [all, setAll] = useState(false)
  const [incs] = usePoll<Inc[]>(`/api/incidents?state=${all ? 'all' : 'open'}`, 10000)
  const [open, setOpen] = useState<number | null>(null)
  return <section className="panel"><div className="row"><h3>Incidents</h3><label><input type="checkbox" checked={all} onChange={e => setAll(e.target.checked)} /> include resolved</label></div>
    {!incs?.length ? <Empty>{all ? 'No incidents recorded.' : 'No open incidents.'}</Empty> : <table><thead><tr><th>Incident</th><th>Signals</th><th>Started</th><th>Resolved</th><th /></tr></thead><tbody>
      {incs.map(i => <Fragment key={i.id}><tr>
        <td className={i.resolved_at ? '' : 'err'}>{i.title}</td><td>{i.data.events.length}{i.data.dropped ? `+${i.data.dropped}` : ''}</td>
        <td className="small">{fmtTime(i.opened_at)}</td><td className="small">{fmtTime(i.resolved_at)}</td>
        <td className="actions"><button className="small" onClick={() => setOpen(open === i.id ? null : i.id)}>{open === i.id ? 'Hide' : 'Details'}</button></td></tr>
        {open === i.id && <tr className="sub"><td colSpan={5}>
          <h4>Likely starting points</h4>
          {i.data.hypotheses.map(h => <div key={h.key} className="hyp"><b>{h.title}</b> <span className={`badge ${h.confidence === 'high' ? 'ok' : h.confidence === 'medium' ? 'warn' : ''}`}>{h.confidence} confidence</span>
            <ul>{h.reasons.map((r, k) => <li key={k} className="small">{r}</li>)}</ul></div>)}
          <p className="muted small">{i.data.note}</p>
          <AIDiagnosis id={i.id} />
          <h4>Timeline</h4>
          <table className="inner"><thead><tr><th>Time</th><th>Signal</th><th>Devices</th><th>Linked by</th><th>Resolved</th></tr></thead><tbody>
            {[...i.data.events].sort((a, b) => a.at - b.at).map((e, k) => <tr key={k}><td className="small">{fmtTime(e.at)}</td><td>{e.title}{e.point && <span className="badge">event</span>}</td>
              <td className="small">{(e.nodes ?? []).map(host).join(', ') || '—'}</td>
              <td className="small">{{ first: 'first signal', structural: 'shared device', temporal: 'timing only' }[e.link] ?? e.link}</td>
              <td className="small">{e.point ? '' : fmtTime(e.resolved_at)}</td></tr>)}
          </tbody></table>
        </td></tr>}
      </Fragment>)}
    </tbody></table>}
  </section>
}

function Capacity() {
  const [fc] = usePoll<FC[]>('/api/forecasts', 60000)
  const rows = (fc ?? []).filter(f => f.forecast.status !== 'insufficient-data')
  const waiting = (fc ?? []).length - rows.length
  return <section className="panel"><h3>Capacity forecasts</h3>
    {!rows.length ? <Empty>{fc ? 'Not enough history yet: forecasts need at least 3 days of hourly data.' : 'Loading…'}</Empty> :
      <table><thead><tr><th>Device</th><th>Resource</th><th>Now</th><th>Growth / day</th><th>Full in</th><th>Range</th></tr></thead><tbody>
        {rows.map(f => <tr key={f.node_id + f.metric} title={f.forecast.explain}><td>{f.hostname}</td><td>{f.label}</td><td>{f.forecast.current.toFixed(1)}%</td>
          <td>{f.forecast.status === 'ok' ? `+${f.forecast.per_day.toFixed(2)} pts` : '—'}</td>
          <td className={f.forecast.days != null && f.forecast.days < 14 ? 'err' : ''}>{f.forecast.status === 'ok' || f.forecast.status === 'full' ? days(f.forecast.days) : f.forecast.status === 'no-trend' ? 'no clear growth' : 'not growing'}</td>
          <td className="small">{f.forecast.status === 'ok' ? `${days(f.forecast.days_lo)} to ${f.forecast.days_hi == null ? 'no upper bound' : days(f.forecast.days_hi)}` : ''}</td></tr>)}
      </tbody></table>}
    <p className="muted small">Straight-line trend over up to 14 days of hourly data, using a method that ignores short spikes. History before a sharp drop (a cleanup) is ignored. Ranges assume the recent rate continues and understate real uncertainty.{waiting > 0 && ` ${waiting} resource(s) are still collecting history.`}</p>
  </section>
}

const toLocal = (t: number) => { const d = new Date(t * 1000); d.setMinutes(d.getMinutes() - d.getTimezoneOffset()); return d.toISOString().slice(0, 16) }

function Maintenance({ editable, host, nodes }: { editable: boolean; host: (id: string) => string; nodes: Node[] }) {
  const [mws, reload] = usePoll<MW[]>('/api/maintenance', 30000)
  const [mons] = usePoll<Mon[]>(editable ? '/api/monitors' : null, 0)
  const now = Math.floor(Date.now() / 1000)
  const [n, setN] = useState({ name: '', scope: '*', starts_at: now, ends_at: now + 3600 })
  const act = useAction()
  const scopeName = (s: string) => s === '*' ? 'Everything' : s.startsWith('node:') ? host(s.slice(5)) : `Monitor: ${mons?.find(m => `monitor:${m.id}` === s)?.name ?? s.slice(8)}`
  return <section className="panel"><h3>Maintenance windows</h3>
    {!mws?.length ? <Empty>No current or planned maintenance.</Empty> : <table><thead><tr><th>Name</th><th>Covers</th><th>From</th><th>To</th><th>By</th><th /></tr></thead><tbody>
      {mws.map(m => <tr key={m.id}><td>{m.name}{m.starts_at <= now && <span className="badge warn">active</span>}</td><td>{scopeName(m.scope)}</td>
        <td className="small">{fmtTime(m.starts_at)}</td><td className="small">{fmtTime(m.ends_at)}</td><td className="small">{m.created_by}</td>
        <td className="actions">{editable && <button className="small" onClick={() => { if (window.confirm(m.starts_at <= now ? `End "${m.name}" now?` : `Cancel "${m.name}"?`)) act(async () => { await api('POST', '/api/maintenance', { id: m.id, end: true }); reload() }) }}>{m.starts_at <= now ? 'End now' : 'Cancel'}</button>}</td></tr>)}
    </tbody></table>}
    {editable && <div className="form-grid">
      <input placeholder="Reason, e.g. kernel updates" value={n.name} onChange={e => setN({ ...n, name: e.target.value })} />
      <select value={n.scope} onChange={e => setN({ ...n, scope: e.target.value })}><option value="*">Everything</option>
        {nodes.map(x => <option key={x.id} value={`node:${x.id}`}>{x.hostname}</option>)}
        {(mons ?? []).map(m => <option key={m.id} value={`monitor:${m.id}`}>Monitor: {m.name}</option>)}</select>
      <input type="datetime-local" value={toLocal(n.starts_at)} onChange={e => setN({ ...n, starts_at: Math.floor(new Date(e.target.value).getTime() / 1000) })} />
      <input type="datetime-local" value={toLocal(n.ends_at)} onChange={e => setN({ ...n, ends_at: Math.floor(new Date(e.target.value).getTime() / 1000) })} />
      <button className="primary" onClick={() => act(async () => { await api('POST', '/api/maintenance', n); reload(); setN({ ...n, name: '' }) }, 'Maintenance window saved')}>Add window</button>
    </div>}
    <p className="muted small">During a window, alerts are still recorded but no notifications are sent. Anything still open when the window ends is notified then. Windows last at most 7 days.</p>
  </section>
}

function cond(r: Rule) {
  switch (r.kind) {
    case 'offline': return 'device offline'
    case 'anomaly': return `${r.metric} unusual for the time of week (sensitivity ${r.threshold})`
    case 'forecast': return `${r.metric} projected to reach 100% within ${r.threshold} days`
    case 'temp': return `temp ≥ ${r.threshold}°C`
  }
  return `${r.kind} ≥ ${r.threshold}%`
}

function Rules({ editable, host, nodes }: { editable: boolean; host: (id: string) => string; nodes: Node[] }) {
  const [rules, reload] = usePoll<Rule[]>('/api/alert-rules', 0)
  const [n, setN] = useState<Omit<Rule, 'id'>>({ name: '', kind: 'cpu', threshold: 90, duration_sec: 300, node_id: '*', enabled: true, metric: '', escalate_sec: 0 })
  const act = useAction()
  const save = (r: Partial<Rule> & { delete?: boolean }) => act(async () => { await api('POST', '/api/alert-rules', r); reload() })
  const kind = (k: string) => setN({ ...n, kind: k, threshold: k === 'anomaly' ? 4 : k === 'forecast' ? 14 : k === 'temp' ? 85 : 90, metric: k === 'anomaly' ? 'cpu' : k === 'forecast' ? 'fs._.pct' : '', duration_sec: k === 'anomaly' ? 900 : k === 'forecast' ? 3600 : 300 })
  return <section className="panel"><h3>Rules</h3>
    <table><thead><tr><th>Name</th><th>Condition</th><th>For</th><th>Escalate</th><th>Scope</th><th /></tr></thead><tbody>
      {(rules ?? []).map(r => <tr key={r.id}><td>{r.name}{!r.enabled && <span className="badge">disabled</span>}</td><td>{cond(r)}</td><td>{r.duration_sec}s</td>
        <td>{r.escalate_sec ? `${Math.round(r.escalate_sec / 60)} min` : '—'}</td><td>{host(r.node_id)}</td>
        <td className="actions">{editable && <><button className="small" onClick={() => save({ ...r, enabled: !r.enabled })}>{r.enabled ? 'Disable' : 'Enable'}</button><button className="small danger" onClick={() => save({ id: r.id, delete: true })}>Delete</button></>}</td></tr>)}
    </tbody></table>
    {editable && <><div className="form-grid">
      <input placeholder="Rule name" value={n.name} onChange={e => setN({ ...n, name: e.target.value })} />
      <select value={n.kind} onChange={e => kind(e.target.value)}>{KINDS.map(([k, l]) => <option key={k} value={k}>{l}</option>)}</select>
      {(n.kind === 'anomaly' || n.kind === 'forecast') && <input placeholder="metric, e.g. cpu, load1, fs._.pct" title="Series name as shown on the Metrics page" value={n.metric} onChange={e => setN({ ...n, metric: e.target.value })} />}
      <label className="small">{n.kind === 'anomaly' ? 'Sensitivity (3 = most sensitive, 10 = least)' : n.kind === 'forecast' ? 'Days ahead' : 'Threshold'}
        <input type="number" value={n.threshold} disabled={n.kind === 'offline'} onChange={e => setN({ ...n, threshold: +e.target.value })} /></label>
      <label className="small">For (seconds) <input type="number" value={n.duration_sec} onChange={e => setN({ ...n, duration_sec: +e.target.value })} /></label>
      <label className="small">Escalate if not acknowledged (minutes, 0 = never) <input type="number" value={n.escalate_sec / 60} onChange={e => setN({ ...n, escalate_sec: Math.round(+e.target.value * 60) })} /></label>
      <select value={n.node_id} onChange={e => setN({ ...n, node_id: e.target.value })}><option value="*">All devices</option>{nodes.map(x => <option key={x.id} value={x.id}>{x.hostname}</option>)}</select>
      <button className="primary" onClick={() => save(n)}>Add rule</button>
    </div>
    {n.kind === 'anomaly' && <p className="muted small">Compares the last 15 minutes with the same hour on the same weekday over the past 4 weeks (or the same hour on recent days until 3 weeks of history exist). It stays silent until there is enough history.</p>}
    {n.kind === 'forecast' && <p className="muted small">Fires when the straight-line trend reaches 100% within the given number of days. Needs 3 days of history; it never fires when the data shows no clear growth.</p>}</>}
    <p className="muted small">Alerts are sent to the notification channels below. Alerts that open within 20 seconds of each other are sent as one message.</p>
  </section>
}
