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
