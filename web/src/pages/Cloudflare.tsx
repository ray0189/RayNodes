import { useState } from 'react'
import { api, ApiError } from '../api'
import { Empty, useAction, useConfirm, usePoll } from '../ui'

type Status = { connected: boolean; account_name: string; dashboard_host: string; agent_host: string; tunnel_token_file: boolean
  managed: { id: number; kind: string; hostname: string; tunnel_id: string }[] | null }
type Tunnel = { id: string; name: string; status: string; remote_config: boolean; connections: unknown[] | null }
type Plan = { tunnel: Tunnel; routes: { hostname: string; state: string; existing?: string }[] | null; dns: { hostname: string; state: string; existing?: string }[]
  can_apply: boolean; nothing_to_do: boolean; problems: string[]; warnings: string[] }

const stateLabel: Record<string, string> = { missing: 'will be added', ours: 'already set up ✓', conflict: 'in use: left unchanged' }

export function CloudflareSettings() {
  const [st, reload] = usePoll<Status>('/api/cloudflare', 0)
  const [token, setToken] = useState(''), [accounts, setAccounts] = useState<{ id: string; name: string }[] | null>(null)
  const [tunnels, setTunnels] = useState<Tunnel[] | null>(null), [sel, setSel] = useState(''), [service, setService] = useState('http://localhost:8443')
  const [plan, setPlan] = useState<Plan | null>(null), [check, setCheck] = useState<Record<string, string> | null>(null)
  const act = useAction(), confirm = useConfirm()
  if (!st) return null

  const connect = async (account_id?: string) => {
    const c = await confirm('Connect Cloudflare', 'The API token is encrypted at rest and only used for the actions you confirm here.')
    if (!c) return
    try { await api('POST', '/api/cloudflare/token', { token: token || undefined, account_id, ...c }); setToken(''); setAccounts(null); reload() }
    catch (e) { if (e instanceof ApiError && e.data?.accounts) setAccounts(e.data.accounts as { id: string; name: string }[]); else act(async () => { throw e }) }
  }
  const loadTunnels = () => act(async () => setTunnels(await api<Tunnel[]>('GET', '/api/cloudflare/tunnels')))
  const preview = (id: string) => { setSel(id); act(async () => setPlan(await api<Plan>('POST', '/api/cloudflare/plan', { tunnel_id: id, service }))) }
  const apply = async () => {
    const c = await confirm('Publish RayNodes through this tunnel', <>RayNodes will <b>add</b> {st.dashboard_host} and {st.agent_host} to <b>{plan!.tunnel.name}</b> and create their DNS records. Existing routes and records are not changed.</>)
    if (c && await act(() => api('POST', '/api/cloudflare/apply', { tunnel_id: sel, service, ...c }), 'Published through Cloudflare')) { setPlan(null); reload() }
  }

  return <section className="panel">
    <h3>Cloudflare Tunnel</h3>
    <p className="muted small">Optional. If you already added the two hostnames to a tunnel by hand, you don't need this. RayNodes only <b>adds</b> its own two hostnames, never edits or deletes your other routes or DNS records, and can later remove exactly what it added.</p>
    {!st.connected ? <>
      <p className="small">Create an API token at <b>dash.cloudflare.com → My Profile → API Tokens → Create Custom Token</b> with: <code>Account · Cloudflare Tunnel · Edit</code>, <code>Account · Account Settings · Read</code>, <code>Zone · DNS · Edit</code>, <code>Zone · Zone · Read</code> (limited to your domain).</p>
      <div className="row"><input type="password" autoComplete="off" placeholder="Cloudflare API token" value={token} onChange={e => setToken(e.target.value.trim())} />
        <button className="primary" disabled={!token} onClick={() => connect()}>Connect</button></div>
      {accounts && <div className="row">Choose account: {accounts.map(a => <button key={a.id} onClick={() => connect(a.id)}>{a.name}</button>)}</div>}
    </> : <>
      <dl><dt>Account</dt><dd>{st.account_name}</dd><dt>Hostnames</dt><dd className="mono small">{st.dashboard_host || '—'} · {st.agent_host || '—'}</dd></dl>
      <div className="row">
        <span><button onClick={loadTunnels}>Use an existing tunnel</button>{' '}
          <button onClick={async () => { const n = prompt('Name for the new tunnel', 'raynodes'); if (!n) return; const c = await confirm('Create a tunnel for RayNodes', <>A new tunnel is created and RayNodes publishes its two hostnames through it. It is run by the bundled cloudflared: if you did not enable it when installing, run <code>echo COMPOSE_PROFILES=tunnel | sudo tee /opt/raynodes/host/.env && cd /opt/raynodes/host && sudo docker compose up -d</code>.</>); if (c && await act(() => api('POST', '/api/cloudflare/create-tunnel', { name: n, ...c }), 'Tunnel created and published')) reload() }}>Create a new tunnel</button></span>
        <span><button onClick={() => act(async () => setCheck(await api('GET', '/api/cloudflare/check')))}>Test public URLs</button>{' '}
          <button className="danger" onClick={async () => { const c = await confirm('Disconnect Cloudflare', 'The stored API token is deleted. Published hostnames keep working.', true); if (c && await act(() => api('POST', '/api/cloudflare/token', { remove: true, ...c }))) reload() }}>Disconnect</button></span>
      </div>
      {check && <div className="small">{Object.entries(check).map(([h, r]) => <div key={h}><span className={r === 'ok' ? 'ok' : 'err'}>●</span> <span className="mono">{h}</span>: {r}</div>)}</div>}
      {tunnels && (tunnels.length ? <>
        <label className="form-col small">Service address cloudflared uses to reach the controller
          <input className="mono" value={service} onChange={e => setService(e.target.value.trim())} />
          <span className="muted">http://localhost:8443 if cloudflared runs on this host; http://raynodes-controller:8443 if it runs in Docker on the raynodes network.</span></label>
        <table><thead><tr><th>Tunnel</th><th>Status</th><th>Managed</th><th /></tr></thead><tbody>
          {tunnels.map(t => <tr key={t.id}><td>{t.name}</td><td>{t.status}</td><td className="small">{t.remote_config ? 'Cloudflare dashboard' : 'config file (manual)'}</td>
            <td><button className="small" onClick={() => preview(t.id)}>Preview</button></td></tr>)}
        </tbody></table></> : <Empty>No tunnels in this account.</Empty>)}
      {plan && <div className="panel">
        <b>Preview for {plan.tunnel.name}</b>
        {(plan.routes ?? []).map(r => <div key={'r' + r.hostname} className="small">Route <span className="mono">{r.hostname}</span> → {service}: <b>{stateLabel[r.state]}</b>{r.existing && ` (currently ${r.existing})`}</div>)}
        {plan.dns.map(d => <div key={'d' + d.hostname} className="small">DNS <span className="mono">{d.hostname}</span>: <b>{stateLabel[d.state]}</b>{d.existing && ` (${d.existing})`}</div>)}
        {plan.warnings.map(w => <div key={w} className="warn-text small">⚠ {w}</div>)}
        {plan.problems.map(p => <div key={p} className="err small">✗ {p}</div>)}
        <div className="row"><span />{plan.nothing_to_do ? <span className="ok">Everything is already set up.</span> : <button className="primary" disabled={!plan.can_apply} onClick={apply}>Publish</button>}</div>
      </div>}
      {!!st.managed?.length && <div className="small">
        <b>Added by RayNodes:</b> {st.managed.map(m => <span key={m.id} className="badge">{m.kind}: {m.hostname}</span>)}
        {' '}<button className="small danger" onClick={async () => { const c = await confirm('Remove from Cloudflare', 'Removes only the routes and DNS records RayNodes added (and only if unchanged). The dashboard will stop being reachable through them.', true); if (c && await act(() => api('POST', '/api/cloudflare/remove', c), 'Removed')) reload() }}>Remove</button></div>}
    </>}
  </section>
}
