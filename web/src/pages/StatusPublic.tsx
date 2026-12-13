import { useEffect, useState } from 'react'

type Day = { day: number; uptime: number | null }
type PM = { name: string; status: 'up' | 'down' | 'unknown'; uptime_90d: number | null; days: Day[] }
type Page = { title: string; status: 'operational' | 'degraded' | 'unknown'; monitors: PM[]; updated_at: number }

const day = (d: number) => new Date(d * 86400000).toLocaleDateString(undefined, { timeZone: 'UTC', month: 'short', day: 'numeric', year: 'numeric' })
const cls = (u: number | null) => u == null ? 'none' : u >= 99.9 ? 'up' : u >= 95 ? 'part' : 'down'

/** Public, unauthenticated status page at /status/{slug}. */
export function StatusPublic({ slug }: { slug: string }) {
  const [p, setP] = useState<Page | null | undefined>(undefined)
  useEffect(() => {
    const load = () => fetch(`/api/public/status/${encodeURIComponent(slug)}`).then(r => r.ok ? r.json() : null).then(setP).catch(() => setP(null))
    load(); const t = setInterval(load, 60000); return () => clearInterval(t)
  }, [slug])
  useEffect(() => { if (p) document.title = p.title }, [p])
  if (p === undefined) return null
  if (p === null) return <div className="status-public"><h1>Status page not found</h1></div>
  const banner = { operational: ['ok', 'All systems operational'], degraded: ['bad', 'Some systems are down'], unknown: ['', 'Status unknown'] }[p.status]
  return <div className="status-public">
    <h1>{p.title}</h1>
    <div className={`banner ${banner[0]}`}>{p.status === 'operational' ? '✓' : p.status === 'degraded' ? '!' : '?'} {banner[1]}</div>
    {p.monitors.map(m => <section key={m.name}>
      <div className="row"><b>{m.name}</b><span className={m.status === 'up' ? 'ok' : m.status === 'down' ? 'err' : 'muted'}>{m.status === 'up' ? '● Operational' : m.status === 'down' ? '● Down' : '○ No recent data'}</span></div>
      <div className="days" role="img" aria-label={`Daily uptime for ${m.name} over 90 days`}>{m.days.map(d =>
        <span key={d.day} className={`d ${cls(d.uptime)}`} title={`${day(d.day)}: ${d.uptime == null ? 'no data' : `${d.uptime.toFixed(2)}% uptime`}`} />)}</div>
      <div className="row muted small"><span>90 days ago</span><span>{m.uptime_90d == null ? '' : `${m.uptime_90d.toFixed(2)}% uptime`}</span><span>Today</span></div>
    </section>)}
    <p className="muted small">Updated {new Date(p.updated_at * 1000).toLocaleString()} · Powered by RayNodes</p>
  </div>
}
