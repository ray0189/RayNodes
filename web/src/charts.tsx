import { useEffect, useRef, useState } from 'react'

// Categorical slots (validated light/dark, fixed order, never cycled).
const LIGHT = ['#257de0', '#f47230', '#00b894', '#f2a600', '#ee7fac', '#008a17', '#6a4ce2', '#ec4647']
const DARK = ['#338ced', '#e76624', '#00a888', '#d28e05', '#e24d8b', '#0aac23', '#9887ef', '#eb6263']
const BLUE = ['#cce3fd', '#9dc8f7', '#6aabf1', '#338ced', '#2370cd', '#1757ac', '#0e3d7e']
export const MAX_SERIES = 8

function useDark() {
  const q = typeof window !== 'undefined' ? window.matchMedia('(prefers-color-scheme: dark)') : null
  const [d, setD] = useState(q?.matches ?? false)
  useEffect(() => { if (!q) return; const f = () => setD(q.matches); q.addEventListener('change', f); return () => q.removeEventListener('change', f) }, [q])
  return d
}
function useWidth<T extends HTMLElement>() {
  const ref = useRef<T>(null), [w, setW] = useState(600)
  useEffect(() => { const el = ref.current; if (!el) return; const ro = new ResizeObserver(e => setW(Math.max(200, e[0].contentRect.width))); ro.observe(el); return () => ro.disconnect() }, [])
  return [ref, w] as const
}

export type Series = { name: string; values: (number | null)[] }
const tfmt = (t: number, span: number) => { const d = new Date(t * 1000); return span > 2 * 86400 ? d.toLocaleDateString(undefined, { month: 'short', day: 'numeric' }) : d.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit', second: span < 600 ? '2-digit' : undefined }) }

export function LineChart({ title, ts, series, fmt, max, height = 150 }: { title: string; ts: number[]; series: Series[]; fmt: (n: number) => string; max?: number; height?: number }) {
  const dark = useDark(), pal = dark ? DARK : LIGHT
  const [ref, W] = useWidth<HTMLDivElement>()
  const [hov, setHov] = useState<number | null>(null)
  if (ts.length && !series.length) return null // nothing measured for this chart
  const shown = series.slice(0, MAX_SERIES)
  const L = 56, R = 8, T = 8, B = 22, w = W - L - R, h = height - T - B
  let top = max ?? 0
  if (max == null) for (const s of shown) for (const v of s.values) if (v != null && v > top) top = v
  if (top <= 0) top = 1
  if (max == null) top *= 1.1
  const t0 = ts[0] ?? 0, t1 = ts[ts.length - 1] ?? 1, span = Math.max(1, t1 - t0)
  const x = (t: number) => L + ((t - t0) / span) * w, y = (v: number) => T + h - (v / top) * h
  const path = (vals: (number | null)[]) => {
    let d = '', pen = false
    // break the line across gaps larger than 3 typical steps
    const step = ts.length > 1 ? (t1 - t0) / (ts.length - 1) : 1
    vals.forEach((v, i) => {
      if (v == null || (i > 0 && ts[i] - ts[i - 1] > step * 3)) { pen = false; if (v == null) return }
      d += `${pen ? 'L' : 'M'}${x(ts[i]).toFixed(1)},${y(Math.min(v, top)).toFixed(1)}`; pen = true
    })
    return d
  }
  const onMove = (e: React.MouseEvent<SVGSVGElement>) => {
    if (!ts.length) return
    const r = e.currentTarget.getBoundingClientRect(), px = e.clientX - r.left
    const t = t0 + ((px - L) / w) * span
    let best = 0
    for (let i = 1; i < ts.length; i++) if (Math.abs(ts[i] - t) < Math.abs(ts[best] - t)) best = i
    setHov(best)
  }
  const last = (s: Series) => { for (let i = s.values.length - 1; i >= 0; i--) if (s.values[i] != null) return s.values[i]!; return null }
  return <div className="chart" ref={ref}>
    <div className="chart-head"><b>{title}</b>
      {shown.length >= 2 && <span className="legend">{shown.map((s, i) => <span key={s.name}><i style={{ background: pal[i] }} />{s.name} <b>{last(s) != null ? fmt(last(s)!) : '—'}</b></span>)}</span>}
      {shown.length === 1 && <span className="legend"><b>{last(shown[0]) != null ? fmt(last(shown[0])!) : '—'}</b></span>}
      {series.length > MAX_SERIES && <span className="muted small">top {MAX_SERIES} of {series.length}</span>}
    </div>
    {!ts.length ? <div className="chart-empty muted small" style={{ height }}>No data for this range yet.</div> :
      <svg width={W} height={height} onMouseMove={onMove} onMouseLeave={() => setHov(null)} role="img" aria-label={title}>
        {[0, 0.5, 1].map(f => <g key={f}><line x1={L} x2={L + w} y1={T + h - f * h} y2={T + h - f * h} className="grid" />
          <text x={L - 6} y={T + h - f * h + 4} textAnchor="end" className="axis">{fmt(top * f)}</text></g>)}
        {[0, 0.5, 1].map(f => <text key={f} x={L + f * w} y={height - 6} textAnchor={f === 0 ? 'start' : f === 1 ? 'end' : 'middle'} className="axis">{tfmt(t0 + f * span, span)}</text>)}
        {shown.map((s, i) => <path key={s.name} d={path(s.values)} fill="none" stroke={pal[i]} strokeWidth={2} strokeLinejoin="round" strokeLinecap="round" />)}
        {hov != null && <g>
          <line x1={x(ts[hov])} x2={x(ts[hov])} y1={T} y2={T + h} className="crosshair" />
          {shown.map((s, i) => s.values[hov] != null && <circle key={s.name} cx={x(ts[hov])} cy={y(Math.min(s.values[hov]!, top))} r={4} fill={pal[i]} stroke="var(--panel)" strokeWidth={2} />)}
        </g>}
      </svg>}
    {hov != null && ts.length > 0 && <div className="tip" style={{ left: Math.min(x(ts[hov]) + 12, W - 190) }}>
      <div className="muted">{new Date(ts[hov] * 1000).toLocaleString()}</div>
      {shown.map((s, i) => <div key={s.name}><i style={{ background: pal[i] }} />{s.name} <b>{s.values[hov] != null ? fmt(s.values[hov]!) : '—'}</b></div>)}
    </div>}
  </div>
}

// Heatmap: one row per series (e.g. CPU core), sequential single hue.
export function Heatmap({ title, ts, rows, max = 100, fmt }: { title: string; ts: number[]; rows: Series[]; max?: number; fmt: (n: number) => string }) {
  const ramp = useDark() ? [...BLUE].reverse() : BLUE // low values recede toward the surface in both modes
  const [ref, W] = useWidth<HTMLDivElement>()
  const [hov, setHov] = useState<{ r: number; c: number } | null>(null)
  const cols = Math.min(ts.length, 240), stride = Math.max(1, Math.ceil(ts.length / cols))
  const L = 56, rh = Math.max(4, Math.min(14, Math.floor(160 / Math.max(1, rows.length)))), cw = (W - L - 8) / Math.max(1, Math.ceil(ts.length / stride))
  const color = (v: number | null) => v == null ? 'transparent' : ramp[Math.min(ramp.length - 1, Math.floor((Math.min(v, max) / max) * ramp.length))]
  const val = (s: Series, c: number) => { let sum = 0, n = 0; for (let i = c * stride; i < Math.min(ts.length, (c + 1) * stride); i++) if (s.values[i] != null) { sum += s.values[i]!; n++ } return n ? sum / n : null }
  const nc = Math.ceil(ts.length / stride)
  return <div className="chart" ref={ref}>
    <div className="chart-head"><b>{title}</b><span className="legend small">0 {ramp.map(c => <i key={c} style={{ background: c, width: 14 }} />)} {fmt(max)}</span></div>
    {!ts.length ? <div className="chart-empty muted small">No data.</div> :
      <svg width={W} height={rows.length * rh + 4} onMouseLeave={() => setHov(null)}>
        {rows.map((s, r) => <g key={s.name}>
          {(rows.length <= 16 || r % Math.ceil(rows.length / 16) === 0) && <text x={L - 6} y={r * rh + rh - 2} textAnchor="end" className="axis">{s.name}</text>}
          {Array.from({ length: nc }, (_, c) => <rect key={c} x={L + c * cw} y={r * rh} width={Math.max(1, cw - 1)} height={rh - 1} fill={color(val(s, c))} onMouseEnter={() => setHov({ r, c })} />)}
        </g>)}
      </svg>}
    {hov && <div className="tip" style={{ left: Math.min(L + hov.c * cw + 12, W - 190) }}><div className="muted">{new Date(ts[hov.c * stride] * 1000).toLocaleString()}</div>{rows[hov.r].name} <b>{val(rows[hov.r], hov.c) != null ? fmt(val(rows[hov.r], hov.c)!) : '—'}</b></div>}
  </div>
}
