import { useState } from 'react'
import { api } from '../api'
import { Empty, useAction, useConfirm, usePoll } from '../ui'

type Ch = { id: string; type: string; name: string; enabled: boolean; url?: string; url_host?: string; token_set?: boolean; chat_id?: string
  smtp_host?: string; smtp_port?: number; smtp_user?: string; smtp_pass_set?: boolean; from?: string; to?: string; events?: string[] }

const TYPES: Record<string, { label: string; help: string }> = {
  ntfy: { label: 'ntfy', help: 'Topic URL, e.g. https://ntfy.sh/my-secret-topic. Access token optional.' },
  gotify: { label: 'Gotify', help: 'Server URL and an application token.' },
  telegram: { label: 'Telegram', help: 'Create a bot with @BotFather; chat ID from @userinfobot (or a group ID).' },
  discord: { label: 'Discord', help: 'Channel settings → Integrations → Webhooks → Copy URL.' },
  slack: { label: 'Slack', help: 'An incoming-webhook URL.' },
  webhook: { label: 'Webhook (JSON)', help: 'Any https endpoint; receives event, title, message, hostname, severity.' },
  email: { label: 'Email (SMTP)', help: 'TLS is required: port 465, or 587 with STARTTLS. Unencrypted servers are refused.' },
}
const EVENTS: [string, string][] = [['alert.opened', 'Alerts'], ['alert.resolved', 'Resolved'], ['node.enrolled', 'Device added'],
  ['node.revoked', 'Device removed'], ['security', 'Security'], ['update.available', 'Updates'], ['container.restarted', 'Container restarts'], ['container.oom', 'Container out of memory']]
const rid = () => Array.from(crypto.getRandomValues(new Uint8Array(6)), b => b.toString(36).padStart(2, '0')).join('').slice(0, 10)

export function NotifyChannels() {
  const [list, reload] = usePoll<Ch[]>('/api/notify/channels', 0)
  const [edit, setEdit] = useState<(Ch & { token?: string; smtp_pass?: string; isNew?: boolean }) | null>(null)
  const act = useAction(), confirm = useConfirm()
  const save = async (c: Ch & { token?: string; smtp_pass?: string }, del = false) => {
    const pw = await confirm(del ? 'Delete channel' : 'Save notification channel', del ? `Delete ${c.name}?` : 'Secrets are encrypted at rest and never shown again.', del)
    if (!pw) return
    const { isNew: _n, token_set: _t, smtp_pass_set: _s, url_host: _u, ...ch } = c as Ch & { isNew?: boolean }
    if (await act(() => api('POST', '/api/notify/channels', { channel: ch, delete: del, ...pw }), del ? 'Deleted' : 'Saved')) { setEdit(null); reload() }
  }
  const f = edit, set = (p: Partial<Ch & { token: string; smtp_pass: string }>) => setEdit({ ...edit!, ...p })
  return <section className="panel"><div className="row"><h3>Notification channels</h3>
    <button className="primary" onClick={() => setEdit({ id: rid(), type: 'ntfy', name: '', enabled: true, events: [], isNew: true })}>Add channel</button></div>
    {!list?.length ? <Empty>No channels yet. Add ntfy, Gotify, Telegram, Discord, Slack, email or a webhook to get alerts on your phone.</Empty> :
      <table><thead><tr><th>Name</th><th>Type</th><th>Events</th><th /></tr></thead><tbody>
        {list.map(c => <tr key={c.id}><td>{c.name}{!c.enabled && <span className="badge">off</span>}</td><td>{TYPES[c.type]?.label}<span className="muted small"> {c.url_host || c.url || c.smtp_host || ''}</span></td>
          <td className="small">{c.events?.length ? c.events.map(e => EVENTS.find(x => x[0] === e)?.[1]).join(', ') : 'All'}</td>
          <td className="actions"><button className="small" onClick={() => act(() => api('POST', '/api/notify/test', { id: c.id }), 'Test sent')}>Test</button>
            <button className="small" onClick={() => setEdit({ ...c })}>Edit</button><button className="small danger" onClick={() => save(c, true)}>Delete</button></td></tr>)}
      </tbody></table>}
    {f && <div className="panel form-col">
      <div className="row"><label>Type <select value={f.type} disabled={!f.isNew} onChange={e => set({ type: e.target.value })}>{Object.entries(TYPES).map(([k, v]) => <option key={k} value={k}>{v.label}</option>)}</select></label>
        <label>Name <input value={f.name} onChange={e => set({ name: e.target.value })} placeholder="My phone" /></label>
        <label><input type="checkbox" checked={f.enabled} onChange={e => set({ enabled: e.target.checked })} /> enabled</label></div>
      <p className="muted small">{TYPES[f.type].help}</p>
      {['ntfy', 'gotify', 'discord', 'slack', 'webhook'].includes(f.type) && <label>URL <input value={f.url ?? ''} placeholder={f.url_host ? `saved (${f.url_host}); leave blank to keep` : 'https://…'} onChange={e => set({ url: e.target.value.trim() })} /></label>}
      {['ntfy', 'gotify', 'telegram'].includes(f.type) && <label>{f.type === 'telegram' ? 'Bot token' : f.type === 'gotify' ? 'App token' : 'Access token (optional)'}
        <input type="password" autoComplete="off" value={f.token ?? ''} placeholder={f.token_set ? 'saved; leave blank to keep' : ''} onChange={e => set({ token: e.target.value.trim() })} /></label>}
      {f.type === 'telegram' && <label>Chat ID <input value={f.chat_id ?? ''} onChange={e => set({ chat_id: e.target.value.trim() })} /></label>}
      {f.type === 'email' && <div className="form-grid">
        <input placeholder="SMTP host" value={f.smtp_host ?? ''} onChange={e => set({ smtp_host: e.target.value.trim() })} />
        <input type="number" placeholder="Port" value={f.smtp_port ?? 587} onChange={e => set({ smtp_port: +e.target.value })} />
        <input placeholder="Username" value={f.smtp_user ?? ''} onChange={e => set({ smtp_user: e.target.value })} />
        <input type="password" autoComplete="off" placeholder={f.smtp_pass_set ? 'password saved' : 'Password'} value={f.smtp_pass ?? ''} onChange={e => set({ smtp_pass: e.target.value })} />
        <input placeholder="From" value={f.from ?? ''} onChange={e => set({ from: e.target.value.trim() })} />
        <input placeholder="To (comma separated)" value={f.to ?? ''} onChange={e => set({ to: e.target.value })} /></div>}
      <div className="small">Send: {EVENTS.map(([k, l]) => <label key={k} style={{ marginRight: 12 }}><input type="checkbox" checked={!f.events?.length || f.events.includes(k)}
        onChange={e => { const cur = f.events?.length ? f.events : EVENTS.map(x => x[0]); const nx = e.target.checked ? [...cur, k] : cur.filter(x => x !== k); set({ events: nx.length === EVENTS.length ? [] : nx }) }} /> {l}</label>)}</div>
      <div className="row"><button onClick={() => setEdit(null)}>Cancel</button><button className="primary" disabled={!f.name} onClick={() => save({ ...f, smtp_port: f.type === 'email' ? (f.smtp_port ?? 587) : undefined })}>Save</button></div>
    </div>}
  </section>
}
