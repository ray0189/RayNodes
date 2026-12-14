import { useEffect, useState } from 'react'
import { api } from '../api'
import { useAction, useConfirm, usePoll } from '../ui'
import { CloudflareSettings } from './Cloudflare'

type S = { metrics_retention_days: number; webhook_url: string; update_repo: string }
export function SettingsPage() {
  const [s] = usePoll<S>('/api/settings', 0)
  const [u, reloadU] = usePoll<{ controller_version: string; latest: string; repo: string }>('/api/updates', 0)
  const [f, setF] = useState<S | null>(null)
  const act = useAction(), confirm = useConfirm()
  useEffect(() => { if (s) setF(s) }, [s])
  if (!f) return null
  return <>
    <h2>Settings</h2>
    <Modules />
    <AISettings />
    <section className="panel form-col">
      <label>Metrics history retention (days)<input type="number" min={1} max={365} value={f.metrics_retention_days} onChange={e => setF({ ...f, metrics_retention_days: +e.target.value })} /></label>
      <label>Alert webhook URL (https, Slack/Discord/generic)<input value={f.webhook_url} placeholder="https://hooks.slack.com/…" onChange={e => setF({ ...f, webhook_url: e.target.value })} /></label>
      <label>GitHub repository for releases (owner/name)<input value={f.update_repo} placeholder="you/RayNodes" onChange={e => setF({ ...f, update_repo: e.target.value })} /></label>
      <div className="row"><button onClick={() => act(() => api('POST', '/api/settings/test-webhook', {}), 'Test notification sent')}>Send test notification</button>
        <button className="primary" onClick={async () => { const c = await confirm('Save settings', 'Changes apply immediately.'); if (c) { await act(() => api('POST', '/api/settings', { ...f, ...c }), 'Settings saved'); setTimeout(reloadU, 3000) } }}>Save</button></div>
    </section>
    <CloudflareSettings />
    <section className="panel"><h3>Updates</h3>
      <p>Controller {u?.controller_version} · latest release {u?.latest || 'unknown'}</p>
      <p className="muted small">Controller updates run from the host: <code>sudo bash install.sh</code> → [3] Update. The installer verifies the release signature, backs up the database and keeps the previous binary for rollback. Agents can be updated per device from Devices → Power.</p>
    </section>
    <section className="panel"><h3>Backup</h3>
      <p className="muted small">On the host: <code>docker compose -f /opt/raynodes/host/docker-compose.yml run --rm controller backup --out /data/backup.tar.gz</code>. The archive contains the CA private key — store it encrypted and offline.</p>
    </section>
  </>
}

type Mod = { id: string; name: string; desc: string; enabled: boolean }

function Modules() {
  const [mods, reload] = usePoll<Mod[]>('/api/modules', 0)
  const [want, setWant] = useState<Record<string, boolean>>({})
  const act = useAction(), confirm = useConfirm()
  if (!mods) return null
  const on = (m: Mod) => want[m.id] ?? m.enabled
  const changed = mods.some(m => on(m) !== m.enabled)
  const save = async () => {
    const c = await confirm('Change modules', 'Disabled modules stop their background work, refuse their device operations and hide their pages. Their stored data is kept.', false)
    if (c) act(async () => { await api('POST', '/api/modules', { ...c, disabled: mods.filter(m => !on(m)).map(m => m.id) }); setWant({}); reload(); setTimeout(() => location.reload(), 300) })
  }
  return <section className="panel"><h3>Modules</h3>
    <table><tbody>{mods.map(m => <tr key={m.id}><td><label className="check"><input type="checkbox" checked={on(m)} onChange={e => setWant({ ...want, [m.id]: e.target.checked })} /> {m.name}</label></td><td className="muted small">{m.desc}</td></tr>)}</tbody></table>
    <div className="row"><button className="primary" disabled={!changed} onClick={save}>Save modules</button></div>
    <p className="muted small">Devices, metrics, alerts, users and the audit log are always on. A device's own policy still decides what it allows.</p>
  </section>
}

function AISettings() {
  const act = useAction(), confirm = useConfirm()
  const [cfg, reload] = usePoll<{ configured: boolean; model: string; models: string[] }>('/api/ai/config', 0)
  const [key, setKey] = useState(''), [model, setModel] = useState('')
  if (!cfg) return null
  const save = async (clear = false) => {
    const c = await confirm(clear ? 'Remove API key' : 'Save AI settings', clear ? 'AI summaries stop working until a key is set again.' : 'The key is stored encrypted and used only for incident summaries an operator asks for.', true)
    if (c && await act(() => api('POST', '/api/ai/config', { ...c, api_key: key, model: model || cfg.model, clear }), 'Saved')) { setKey(''); reload() }
  }
  return <section className="panel"><h3>AI diagnostics</h3>
    <p className="muted small">Enable the "AI diagnostics" module above to use it. When an operator asks for an incident summary, the controller sends that incident's events, correlation hypotheses and the involved devices' storage, vulnerability and version details, with credentials redacted, to the Claude API. The model gets no tools: it cannot reach devices, and its suggestions are never run. Every request is audited.</p>
    <p className="small">API key: {cfg.configured ? 'set' : <span className="warn-text">not set</span>}</p>
    <label>New API key (from the Claude Console)<input type="password" autoComplete="off" value={key} onChange={e => setKey(e.target.value)} /></label>
    <label>Model<select value={model || cfg.model} onChange={e => setModel(e.target.value)}>{cfg.models.map(m => <option key={m}>{m}</option>)}</select></label>
    <div className="row"><button className="primary" onClick={() => save()}>Save</button>{cfg.configured && <button className="danger" onClick={() => save(true)}>Remove key</button>}</div>
  </section>
}
