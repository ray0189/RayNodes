import { useEffect, useRef, useState } from 'react'
import { api, type Node } from '../api'
import { Heatmap, LineChart, type Series } from '../charts'
import { Empty, fmtBytes } from '../ui'

type Resp = { tier: string; step: number; ts: number[]; series: Record<string, (number | null)[]> }
type Live = { online: boolean; supported: boolean; samples: { ts: number; v: Record<string, number> }[] }
type Proc = { pid: number; name: string; cpu: number; rss: number }
type Ctr = { id: string; name?: string; project?: string; state?: string; health?: string; cpu: number; throttled: number; mem: number; mem_limit?: number; pids: number; oom_kills: number; restarts?: number; last_exit_oom?: boolean }
const RANGES: [string, number][] = [['Live', 0], ['1 h', 3600], ['6 h', 21600], ['24 h', 86400], ['7 d', 604800], ['30 d', 2592000], ['1 y', 31536000]]
const pct = (n: number) => `${n.toFixed(n < 10 ? 1 : 0)}%`
const bps = (n: number) => `${fmtBytes(n)}/s`
const num = (n: number) => n >= 1000 ? `${(n / 1000).toFixed(1)}k` : n.toFixed(n < 10 ? 2 : 0)
const temp = (n: number) => `${n.toFixed(0)}°C`
const PATTERNS = ['cpu', 'cpu.user', 'cpu.system', 'cpu.iowait', 'cpu.steal', 'mem.pct', 'swap.pct', 'psi.*', 'disk.*', 'net.*', 'temp.*', 'gpu.*', 'load1', 'load5', 'load15', 'fs.*']

// Group series values by key pattern; returns [displayName, values].
function pick(d: Resp, re: RegExp, name: (m: RegExpMatchArray) => string): Series[] {
  const out: Series[] = []
  for (const k of Object.keys(d.series).sort()) { const m = k.match(re); if (m && d.series[k].some(v => v != null && v !== 0)) out.push({ name: name(m), values: d.series[k] }) } // all-zero series (idle tunnels etc.) only add noise
  // rank by recent magnitude so the busiest show when capped at 8
  const recent = (s: Series) => { let v = 0; for (let i = s.values.length - 1, n = 0; i >= 0 && n < 30; i--, n++) v += s.values[i] ?? 0; return v }
  return out.sort((a, b) => recent(b) - recent(a))
}

export function MetricsTab({ node }: { node: Node }) {
  const [range, setRange] = useState(3600)
  const [d, setD] = useState<Resp | null>(null), [cores, setCores] = useState<Resp | null>(null), [ctrD, setCtrD] = useState<Resp | null>(null)
  const [top, setTop] = useState<Proc[] | null>(null), [ctrs, setCtrs] = useState<Ctr[]>([]), [err, setErr] = useState('')
  const [liveOk, setLiveOk] = useState(true)
  const liveBuf = useRef<{ ts: number[]; rows: Record<string, number>[] }>({ ts: [], rows: [] })
  const since = useRef(0)

  useEffect(() => {
    let stop = false
    liveBuf.current = { ts: [], rows: [] }; since.current = 0
    const toResp = (): Resp => {
      const b = liveBuf.current, keys = new Set<string>()
      b.rows.forEach(r => Object.keys(r).forEach(k => keys.add(k)))
      const series: Resp['series'] = {}
      keys.forEach(k => { series[k] = b.rows.map(r => r[k] ?? null) })
      return { tier: 'live', step: 1, ts: b.ts, series }
    }
    const load = async () => {
      try {
        if (range === 0) {
          const l = await api<Live>('GET', `/api/nodes/${node.id}/live?since=${since.current}`)
          setLiveOk(l.online && l.supported)
          for (const s of l.samples) { liveBuf.current.ts.push(s.ts / 1000); liveBuf.current.rows.push(s.v); since.current = s.ts }
          const n = liveBuf.current.ts.length
          if (n > 180) { liveBuf.current.ts = liveBuf.current.ts.slice(n - 180); liveBuf.current.rows = liveBuf.current.rows.slice(n - 180) }
          const r = toResp(); if (!stop) { setD(r); setCores(r); setCtrD(r) }
        } else {
          const q = encodeURIComponent(PATTERNS.join(','))
          const [a, c, k] = await Promise.all([api<Resp>('GET', `/api/nodes/${node.id}/series?range=${range}&keys=${q}`), api<Resp>('GET', `/api/nodes/${node.id}/series?range=${range}&keys=cpu.core.*`), api<Resp>('GET', `/api/nodes/${node.id}/series?range=${range}&keys=${encodeURIComponent('ctr.*.cpu,ctr.*.mem')}`)])
          if (!stop) { setD(a); setCores(c); setCtrD(k) }
        }
        const k = await api<{ sample?: { top?: Proc[]; containers?: Ctr[] } }>('GET', `/api/nodes/${node.id}/series/keys`)
        if (!stop) { setTop(k.sample?.top ?? null); setCtrs(k.sample?.containers ?? []); setErr('') }
      } catch (e) { if (!stop) setErr(e instanceof Error ? e.message : String(e)) }
    }
    load()
    const t = setInterval(load, range === 0 ? 1000 : range <= 21600 ? 15000 : 60000)
    return () => { stop = true; clearInterval(t) }
  }, [node.id, range])

  const res = d?.tier === 'raw' ? 'raw samples' : d?.tier === 'live' ? '1 s live samples' : d ? `${d.tier} averages` : ''
  return <>
    <div className="row"><div className="seg">{RANGES.map(([l, v]) => <button key={l} className={range === v ? 'active' : ''} onClick={() => setRange(v)}>{l}</button>)}</div>
      <span className="muted small">{res}{range === 0 && !liveOk && ' · this agent does not support live mode yet (update it)'}</span></div>
    {err && <div className="err small">{err}</div>}
    {!d ? <Empty>Loading…</Empty> : !d.ts.length && range !== 0 ? <Empty>No detailed metrics yet. They appear once this device runs agent v0.4 or later.</Empty> : <div className="chart-grid">
      <LineChart title="CPU" ts={d.ts} max={100} fmt={pct} series={[['cpu', 'total'], ['cpu.user', 'user'], ['cpu.system', 'system'], ['cpu.iowait', 'iowait'], ['cpu.steal', 'steal']].filter(([k]) => d.series[k]).map(([k, n]) => ({ name: n, values: d.series[k] }))} />
      {cores && Object.keys(cores.series).some(k => k.startsWith('cpu.core.')) &&
        <Heatmap title="Per-core CPU" ts={cores.ts} fmt={pct} rows={Object.keys(cores.series).filter(k => k.startsWith('cpu.core.')).sort((a, b) => +a.split('.')[2] - +b.split('.')[2]).map(k => ({ name: 'core ' + k.split('.')[2], values: cores.series[k] }))} />}
      <LineChart title="Memory" ts={d.ts} max={100} fmt={pct} series={[['mem.pct', 'memory'], ['swap.pct', 'swap']].filter(([k]) => d.series[k]).map(([k, n]) => ({ name: n, values: d.series[k] }))} />
      {d.series['psi.cpu'] && <LineChart title="Pressure (time stalled)" ts={d.ts} fmt={pct} series={[['psi.cpu', 'cpu'], ['psi.mem', 'memory'], ['psi.io', 'io'], ['psi.io_full', 'io (full)']].filter(([k]) => d.series[k]).map(([k, n]) => ({ name: n, values: d.series[k] }))} />}
      <LineChart title="Load average" ts={d.ts} fmt={num} series={[['load1', '1 min'], ['load5', '5 min'], ['load15', '15 min']].filter(([k]) => d.series[k]).map(([k, n]) => ({ name: n, values: d.series[k] }))} />
      <LineChart title="Disk read" ts={d.ts} fmt={bps} series={pick(d, /^disk\.(.+)\.read_bps$/, m => m[1])} />
      <LineChart title="Disk write" ts={d.ts} fmt={bps} series={pick(d, /^disk\.(.+)\.write_bps$/, m => m[1])} />
      <LineChart title="Disk busy" ts={d.ts} max={100} fmt={pct} series={pick(d, /^disk\.(.+)\.util$/, m => m[1])} />
      <LineChart title="Network received" ts={d.ts} fmt={bps} series={pick(d, /^net\.(.+)\.rx_bps$/, m => m[1])} />
      <LineChart title="Network sent" ts={d.ts} fmt={bps} series={pick(d, /^net\.(.+)\.tx_bps$/, m => m[1])} />
      <LineChart title="Filesystems used" ts={d.ts} max={100} fmt={pct} series={pick(d, /^fs\.(.+)\.pct$/, m => m[1].replace(/^_?/, '/').replace(/^\/+/, '/'))} />
      {Object.keys(d.series).some(k => k.startsWith('temp.')) && <LineChart title="Temperatures" ts={d.ts} fmt={temp} series={pick(d, /^temp\.(.+)$/, m => m[1].replace(/_/g, ' '))} />}
      {Object.keys(d.series).some(k => /^gpu\.\d+\.util$/.test(k)) && <LineChart title="GPU utilisation" ts={d.ts} max={100} fmt={pct} series={pick(d, /^gpu\.(\d+)\.util$/, m => 'GPU ' + m[1])} />}
      {ctrD && Object.keys(ctrD.series).some(k => /^ctr\..+\.cpu$/.test(k)) && <LineChart title="Container CPU (100% = one core)" ts={ctrD.ts} fmt={pct} series={pick(ctrD, /^ctr\.(.+)\.cpu$/, m => m[1])} />}
      {ctrD && Object.keys(ctrD.series).some(k => /^ctr\..+\.mem$/.test(k)) && <LineChart title="Container memory" ts={ctrD.ts} fmt={fmtBytes} series={pick(ctrD, /^ctr\.(.+)\.mem$/, m => m[1])} />}
    </div>}
    {ctrs.length > 0 && <><h4>Containers (latest sample)</h4><table><thead><tr><th>Container</th><th>Health</th><th>CPU</th><th>Memory</th><th>Throttled</th><th>Processes</th><th>Restarts</th><th>OOM kills</th></tr></thead><tbody>
      {ctrs.map(c => <tr key={c.id}><td>{c.name || c.id}{c.project && <div className="muted small">{c.project}</div>}</td>
        <td>{c.health ? <span className={'badge ' + (c.health === 'healthy' ? 'ok' : c.health === 'unhealthy' ? 'bad' : '')} style={{ marginLeft: 0 }}>{c.health}</span> : <span className="muted">—</span>}</td>
        <td>{c.cpu.toFixed(1)}%</td><td>{fmtBytes(c.mem)}{c.mem_limit ? <span className="muted"> / {fmtBytes(c.mem_limit)}</span> : ''}</td>
        <td>{c.throttled > 0.5 ? <span className="warn-text">{c.throttled.toFixed(0)}%</span> : '0%'}</td><td>{c.pids}</td>
        <td>{c.restarts ?? <span className="muted" title="Allow Docker in the node policy to see restart counts">—</span>}</td>
        <td>{c.oom_kills > 0 ? <span className="bad-text">{c.oom_kills}</span> : 0}{c.last_exit_oom && <span className="badge bad">last exit: out of memory</span>}</td></tr>)}</tbody></table></>}
    {top && top.length > 0 && <><h4>Top processes (latest sample)</h4><table><thead><tr><th>PID</th><th>Name</th><th>CPU</th><th>Memory</th></tr></thead><tbody>
      {top.map(p => <tr key={p.pid}><td>{p.pid}</td><td>{p.name}</td><td>{p.cpu.toFixed(1)}%</td><td>{fmtBytes(p.rss)}</td></tr>)}</tbody></table></>}
  </>
}
