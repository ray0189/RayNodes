import { useState } from 'react'
import { api, type Node } from '../api'
import { Empty, fmtTime, Modal, useAction, useConfirm, useMe, usePoll } from '../ui'
import { MetricsExport, SecurityMonitoring } from './Observe'

const CAPS = ['monitor', 'terminal', 'docker', 'files', 'packages', 'network', 'backup', 'antivirus', 'admin']
type Grant = { node_id: string; caps: string[] }
type User = { id: number; username: string; role: string; disabled: boolean; totp: boolean; passkeys: number; grants: Grant[] }

const b64u = (b: ArrayBuffer) => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')

export function SecurityPage({ refreshMe }: { refreshMe: () => void }) {
  const me = useMe()
  const [info] = usePoll<{ ca_fingerprint: string; version: string; protocol: string }>('/api/controller', 0)
  return <>
    <h2>Security</h2>
    {info && <section className="panel"><dl>
      <dt>Controller CA fingerprint</dt><dd className="mono fp">{info.ca_fingerprint}</dd>
      <dt>Agent transport</dt><dd>{info.protocol}</dd><dt>Version</dt><dd>{info.version}</dd></dl>
      <p className="muted small">Nodes pin this fingerprint during installation. Agent traffic is end-to-end encrypted to the controller; Cloudflare relays it without being able to decrypt it. Browser↔dashboard traffic is ordinary HTTPS that Cloudflare terminates — protect it with Cloudflare Access plus RayNodes passkeys/2FA.</p>
    </section>}
    <SecurityMonitoring />
    <Account refreshMe={refreshMe} />
    {me.role === 'admin' && <Users />}
    {me.role === 'admin' && <MetricsExport />}
    {me.role === 'admin' && <Audit />}
  </>
}

function Account({ refreshMe }: { refreshMe: () => void }) {
  const me = useMe(), act = useAction(), confirm = useConfirm()
  const [totp, setTotp] = useState<{ secret: string; qr: string } | null>(null), [code, setCode] = useState(''), [pw, setPw] = useState('')
  const [codes, setCodes] = useState<string[] | null>(null)
  const [pks, reloadPk] = usePoll<{ id: string; name: string; created_at: number; last_used: number | null }[]>('/api/me/passkeys', 0)
  const [sessions, reloadS] = usePoll<{ id: string; current: boolean; created_at: number; last_seen: number; ip: string }[]>('/api/me/sessions', 0)
  const addPasskey = async () => {
    const name = prompt('Name this passkey (e.g. "MacBook Touch ID")', 'Passkey'); if (name == null) return
    const c = await confirm('Add passkey', 'Confirm your identity to register a new passkey.'); if (!c) return
    await act(async () => {
      const { session, options } = await api<{ session: string; options: { publicKey: PublicKeyCredentialCreationOptionsJSON } }>('POST', '/api/me/passkeys/begin', { name, ...c })
      const cred = await navigator.credentials.create({ publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(options.publicKey) }) as PublicKeyCredential
      await api('POST', `/api/me/passkeys/finish?session=${session}`, cred.toJSON())
      reloadPk(); refreshMe()
    }, 'Passkey added')
  }
  return <section className="panel"><h3>My account · {me.username}</h3>
    <div className="two">
      <div>
        <h4>Two-factor authentication</h4>
        {me.totp ? <><p className="ok">Authenticator app enabled · {me.recovery_codes} recovery codes left</p>
          <button onClick={async () => { const c = await confirm('Regenerate recovery codes', 'Old codes stop working.'); if (c) act(async () => setCodes((await api<{ recovery_codes: string[] }>('POST', '/api/me/recovery/regenerate', c)).recovery_codes)) }}>New recovery codes</button>{' '}
          <button className="danger" onClick={async () => { const c = await confirm('Disable 2FA', 'Your account will be protected by password only.', true); if (c && await act(() => api('POST', '/api/me/totp/disable', c), '2FA disabled')) refreshMe() }}>Disable</button></>
          : !totp ? <button className="primary" onClick={() => act(async () => setTotp(await api('POST', '/api/me/totp/setup', {})))}>Set up authenticator app</button>
          : <div className="stack"><img src={totp.qr} alt="TOTP QR code" className="qr" /><code className="small">{totp.secret}</code>
            <input placeholder="6-digit code" inputMode="numeric" value={code} onChange={e => setCode(e.target.value)} />
            <input type="password" placeholder="Your password" value={pw} onChange={e => setPw(e.target.value)} />
            <button className="primary" onClick={() => act(async () => { setCodes((await api<{ recovery_codes: string[] }>('POST', '/api/me/totp/enable', { code, password: pw })).recovery_codes); setTotp(null); refreshMe() })}>Enable</button></div>}
        <h4>Passkeys</h4>
        {(pks ?? []).map(p => <div key={p.id} className="row small"><span>🔑 {p.name} · last used {fmtTime(p.last_used)}</span><button className="small danger" onClick={async () => { const c = await confirm('Remove passkey', p.name, true); if (c) { await act(() => api('POST', '/api/me/passkeys/delete', { id: p.id, ...c })); reloadPk(); refreshMe() } }}>Remove</button></div>)}
        {"parseCreationOptionsFromJSON" in (window.PublicKeyCredential ?? {}) ? <button onClick={addPasskey}>Add passkey</button> : <p className="muted small">This browser lacks WebAuthn JSON support.</p>}
      </div>
      <div>
        <h4>Password</h4>
        <button onClick={async () => { const n = prompt('New password (min 12 characters)'); if (!n) return; const c = await confirm('Change password', 'Other sessions will be signed out.'); if (c) act(() => api('POST', '/api/me/password', { ...c, new_password: n }), 'Password changed') }}>Change password</button>
        <h4>Sessions</h4>
        {(sessions ?? []).map(s => <div key={s.id} className="small">{s.current ? '● this browser' : '○'} {s.ip} · last active {fmtTime(s.last_seen)}</div>)}
        <button className="small" onClick={() => act(async () => { await api('POST', '/api/me/sessions/revoke-others', {}); reloadS() }, 'Other sessions signed out')}>Sign out other sessions</button>
      </div>
    </div>
    {codes && <Modal title="Recovery codes" onClose={() => setCodes(null)}><p>Store these somewhere safe. Each works once and they are shown only now.</p><pre className="console">{codes.join('\n')}</pre></Modal>}
  </section>
}

function Users() {
  const [users, reload] = usePoll<User[]>('/api/users', 0)
  const [nodes] = usePoll<Node[]>('/api/nodes', 0)
  const [edit, setEdit] = useState<User | null>(null), [nu, setNu] = useState({ username: '', new_password: '', role: 'operator' })
  const act = useAction(), confirm = useConfirm()
  const update = async (u: User, body: object, msg: string) => { const c = await confirm(msg, <>User <b>{u.username}</b></>); if (c && await act(() => api('POST', `/api/users/${u.id}`, { ...body, ...c }), 'Saved')) { reload(); setEdit(null) } }
  return <section className="panel"><h3>Users &amp; permissions</h3>
    <table><thead><tr><th>User</th><th>Role</th><th>MFA</th><th>Access</th><th /></tr></thead><tbody>
      {(users ?? []).map(u => <tr key={u.id}><td>{u.username}{u.disabled && <span className="badge bad">disabled</span>}</td><td>{u.role}</td><td className="small">{u.totp ? 'TOTP ' : ''}{u.passkeys ? `${u.passkeys} passkey` : ''}{!u.totp && !u.passkeys && <span className="warn-text">none</span>}</td>
        <td className="small">{u.role === 'admin' ? 'everything' : u.grants.map(g => `${g.node_id === '*' ? 'all' : nodes?.find(n => n.id === g.node_id)?.hostname ?? g.node_id}: ${g.caps.join('+') || 'monitor'}`).join('; ') || 'none'}</td>
        <td className="actions"><button className="small" onClick={() => setEdit(u)}>Edit</button></td></tr>)}
    </tbody></table>
    <div className="form-grid">
      <input placeholder="Username" value={nu.username} onChange={e => setNu({ ...nu, username: e.target.value })} />
      <input type="password" placeholder="Initial password (12+)" value={nu.new_password} onChange={e => setNu({ ...nu, new_password: e.target.value })} />
      <select value={nu.role} onChange={e => setNu({ ...nu, role: e.target.value })}><option>viewer</option><option>operator</option><option>admin</option></select>
      <button className="primary" onClick={async () => { const c = await confirm('Create user', nu.username); if (c && await act(() => api('POST', '/api/users', { ...nu, ...c }), 'User created')) { setNu({ username: '', new_password: '', role: 'operator' }); reload() } }}>Add user</button>
    </div>
    <p className="muted small">Admins can do everything. Operators and viewers only see devices they are granted; viewers are limited to read-only monitoring. Every grant is enforced by the controller, and each node additionally enforces its own local policy.</p>
    {edit && <EditUser u={edit} nodes={nodes ?? []} onClose={() => setEdit(null)} update={update} />}
  </section>
}

function EditUser({ u, nodes, onClose, update }: { u: User; nodes: Node[]; onClose: () => void; update: (u: User, b: object, m: string) => void }) {
  const [role, setRole] = useState(u.role), [grants, setGrants] = useState<Grant[]>(u.grants)
  const toggle = (node: string, cap: string) => setGrants(gs => { const g = gs.find(x => x.node_id === node) ?? { node_id: node, caps: [] }; const caps = g.caps.includes(cap) ? g.caps.filter(c => c !== cap) : [...g.caps, cap]; return [...gs.filter(x => x.node_id !== node), ...(caps.length ? [{ node_id: node, caps }] : [])] })
  const has = (node: string, cap: string) => !!grants.find(g => g.node_id === node)?.caps.includes(cap)
  return <Modal title={`Edit ${u.username}`} onClose={onClose} wide>
    <div className="row"><label>Role <select value={role} onChange={e => setRole(e.target.value)}><option>viewer</option><option>operator</option><option>admin</option></select></label>
      <span><button onClick={() => update(u, { disabled: !u.disabled }, u.disabled ? 'Enable user' : 'Disable user')}>{u.disabled ? 'Enable' : 'Disable'}</button>{' '}
        <button onClick={() => { const p = prompt('New password'); if (p) update(u, { new_password: p }, 'Reset password') }}>Reset password</button>{' '}
        <button onClick={() => update(u, { reset_mfa: true }, 'Reset MFA')}>Reset MFA</button>{' '}
        <button className="danger" onClick={() => update(u, { delete: true }, 'Delete user')}>Delete</button></span></div>
    {role !== 'admin' ? <div className="scroll"><table><thead><tr><th>Device</th>{CAPS.map(c => <th key={c}>{c}</th>)}</tr></thead><tbody>
      {[{ id: '*', hostname: 'All devices' } as Node, ...nodes].map(n => <tr key={n.id}><td>{n.hostname}</td>{CAPS.map(c => <td key={c}><input type="checkbox" disabled={role === 'viewer' && c !== 'monitor'} checked={has(n.id, c)} onChange={() => toggle(n.id, c)} /></td>)}</tr>)}
    </tbody></table></div> : <Empty>Administrators have full access.</Empty>}
    <div className="row"><span /><button className="primary" onClick={() => update(u, { role, grants }, 'Save permissions')}>Save</button></div>
  </Modal>
}

function Audit() {
  const [audit] = usePoll<{ ts: string; actor: string; action: string; target: string; outcome: string; detail: string; ip: string }[]>('/api/audit', 10000)
  const [q, setQ] = useState('')
  return <section className="panel"><div className="row"><h3>Audit log</h3><input placeholder="Filter" value={q} onChange={e => setQ(e.target.value)} /></div>
    <div className="scroll tall"><table><thead><tr><th>Time</th><th>Actor</th><th>Action</th><th>Target</th><th>Outcome</th><th>Detail</th><th>IP</th></tr></thead>
      <tbody>{(audit ?? []).filter(a => !q || JSON.stringify(a).toLowerCase().includes(q.toLowerCase())).map((a, i) => <tr key={i}><td className="small">{new Date(a.ts).toLocaleString()}</td><td>{a.actor}</td><td className="mono small">{a.action}</td><td className="mono small">{a.target}</td><td className={a.outcome === 'success' ? 'ok' : a.outcome === 'pending' ? '' : 'err'}>{a.outcome}</td><td className="mono small trunc" title={a.detail}>{a.detail}</td><td className="small">{a.ip}</td></tr>)}</tbody></table></div>
  </section>
}
