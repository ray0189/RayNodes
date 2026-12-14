import { Component, useCallback, useEffect, useState, type ReactNode } from 'react'
import { api, ApiError, setCsrf, type Me } from './api'
import { ConfirmProvider, MeCtx, ToastProvider } from './ui'
import { DevicesPage, OverviewPage } from './pages/Devices'
import { TerminalPage } from './pages/Terminal'
import { DockerPage } from './pages/Docker'
import { FilesPage } from './pages/Files'
import { ServicesPage } from './pages/Services'
import { NetworkingPage } from './pages/Networking'
import { DashboardsPage } from './pages/Dashboards'
import { JobsPanel } from './pages/Jobs'
import { BackupsPage } from './pages/Backups'
import { AntivirusPage, VulnsPage } from './pages/Threats'
import { UpdatesPage } from './pages/Updates'
import { AppsPage } from './pages/Apps'
import { WireGuardPage } from './pages/WireGuard'
import { VMsPage } from './pages/VMs'
import { ReportsPage } from './pages/Reports'
import { StoragePage } from './pages/Storage'
import { AutomationPage } from './pages/Automation'
import { AlertsPage } from './pages/Alerts'
import { UptimePage } from './pages/Uptime'
import { LogsPage } from './pages/Logs'
import { SecurityPage } from './pages/Security'
import { SettingsPage } from './pages/Settings'
import { StatusPublic } from './pages/StatusPublic'

const NAV = [['overview', 'Overview'], ['dashboards', 'Dashboards'], ['devices', 'Devices'], ['terminal', 'Terminal'], ['docker', 'Docker'], ['apps', 'Apps'], ['files', 'Files'], ['services', 'Services'], ['networking', 'Networking'], ['automation', 'Automation'], ['uptime', 'Uptime'], ['logs', 'Logs'], ['backups', 'Backups'], ['packages', 'Updates'], ['storage', 'Storage'], ['wireguard', 'WireGuard'], ['virt', 'VMs'], ['reports', 'Reports'], ['vulns', 'Vulnerabilities'], ['antivirus', 'Antivirus'], ['alerts', 'Alerts'], ['jobs', 'Jobs'], ['security', 'Security'], ['settings', 'Settings']] as const
type Page = (typeof NAV)[number][0]

export default function App() {
  const pub = location.pathname.match(/^\/status\/([a-z0-9-]{2,40})\/?$/)
  if (pub) return <StatusPublic slug={pub[1]} />
  return <ConsoleApp />
}

function ConsoleApp() {
  const [me, setMe] = useState<Me | null | undefined>(undefined)
  const [page, setPage] = useState<Page>(() => (location.hash.slice(1) as Page) || 'overview')
  const refreshMe = useCallback(() => api<Me>('GET', '/api/me').then(m => { setCsrf(m.csrf); setMe(m) }).catch(() => setMe(null)), [])
  useEffect(() => { refreshMe() }, [refreshMe])
  const [off, setOff] = useState<Set<string>>(new Set())
  useEffect(() => { if (me) api<{ id: string; enabled: boolean }[]>('GET', '/api/modules').then(ms => setOff(new Set(ms.filter(m => !m.enabled).map(m => m.id)))).catch(() => {}) }, [me])
  useEffect(() => { location.hash = page }, [page])
  if (me === undefined) return null
  if (me === null) return <Login onLogin={refreshMe} />
  const nav = NAV.filter(([id]) => (id !== 'settings' || me.role === 'admin') && !off.has(id))
  return <MeCtx.Provider value={me}><ToastProvider><ConfirmProvider>
    <div className="shell">
      <aside>
        <div className="brand">RayNodes</div>
        <nav>{nav.map(([id, label]) => <button key={id} className={`nav ${page === id ? 'active' : ''}`} onClick={() => setPage(id)}>{label}</button>)}</nav>
        <div className="who">{me.username} · {me.role}{!me.totp && !me.passkeys && <span className="warn-text">No 2FA — enable it in Security</span>}<button className="link" onClick={async () => { await api('POST', '/api/logout'); setMe(null) }}>Sign out</button></div>
      </aside>
      <main><PageBoundary key={page}>{{
        overview: <OverviewPage go={p => setPage(p as Page)} />, devices: <DevicesPage />, terminal: <TerminalPage />, docker: <DockerPage />, files: <FilesPage />,
        services: <ServicesPage />, dashboards: <DashboardsPage />, networking: <NetworkingPage />, automation: <AutomationPage />, uptime: <UptimePage />, logs: <LogsPage />, alerts: <AlertsPage />, jobs: <><h2>Jobs</h2><JobsPanel /></>, backups: <BackupsPage />, apps: <AppsPage />, wireguard: <WireGuardPage />, virt: <VMsPage />, reports: <ReportsPage />, packages: <UpdatesPage />, storage: <StoragePage />, vulns: <VulnsPage />, antivirus: <AntivirusPage />, security: <SecurityPage refreshMe={refreshMe} />, settings: <SettingsPage />,
      }[page]}</PageBoundary></main>
    </div>
  </ConfirmProvider></ToastProvider></MeCtx.Provider>
}

function Login({ onLogin }: { onLogin: () => void }) {
  const [u, setU] = useState(''), [p, setP] = useState(''), [code, setCode] = useState(''), [need2fa, setNeed2fa] = useState(false), [recovery, setRecovery] = useState(false), [err, setErr] = useState('')
  const submit = async () => {
    setErr('')
    try { await api('POST', '/api/login', { username: u, password: p, ...(need2fa ? recovery ? { recovery_code: code } : { totp: code } : {}) }); onLogin() }
    catch (x) { if (x instanceof ApiError && x.data?.totp_required) setNeed2fa(true); else setErr((x as Error).message) }
  }
  const passkey = async () => {
    setErr('')
    try {
      const { session, options } = await api<{ session: string; options: { publicKey: PublicKeyCredentialRequestOptionsJSON } }>('POST', '/api/login/passkey/begin', {})
      const cred = await navigator.credentials.get({ publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(options.publicKey) }) as PublicKeyCredential
      await api('POST', `/api/login/passkey/finish?session=${session}`, cred.toJSON()); onLogin()
    } catch (x) { setErr((x as Error).message) }
  }
  return <form className="login" onSubmit={e => { e.preventDefault(); submit() }}>
    <h1>RayNodes</h1>
    {!need2fa ? <>
      <input autoComplete="username webauthn" placeholder="Username" value={u} onChange={e => setU(e.target.value)} />
      <input type="password" autoComplete="current-password" placeholder="Password" value={p} onChange={e => setP(e.target.value)} />
    </> : <>
      <p className="muted">{recovery ? 'Enter one of your recovery codes.' : 'Enter the code from your authenticator app.'}</p>
      <input autoFocus inputMode={recovery ? 'text' : 'numeric'} autoComplete="one-time-code" placeholder={recovery ? 'xxxx-xxxx-xxxx-xxxx' : '123456'} value={code} onChange={e => setCode(e.target.value)} />
      <button type="button" className="link" onClick={() => setRecovery(!recovery)}>{recovery ? 'Use authenticator code' : 'Use a recovery code'}</button>
    </>}
    {err && <div className="err">{err}</div>}
    <button className="primary">Sign in</button>
    {!need2fa && "parseRequestOptionsFromJSON" in (window.PublicKeyCredential ?? {}) && <button type="button" onClick={passkey}>Sign in with a passkey</button>}
  </form>
}

class PageBoundary extends Component<{ children: ReactNode }, { err: Error | null }> {
  state = { err: null as Error | null }
  static getDerivedStateFromError(err: Error) { return { err } }
  render() {
    if (!this.state.err) return this.props.children
    return <div className="panel"><h3>This page hit an error</h3><p className="err mono small">{this.state.err.message}</p>
      <button onClick={() => this.setState({ err: null })}>Try again</button></div>
  }
}
