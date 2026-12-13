import { useEffect, useRef, useState } from 'react'
import { Terminal } from '@xterm/xterm'
import { FitAddon } from '@xterm/addon-fit'
import '@xterm/xterm/css/xterm.css'
import { openStream, type Node } from '../api'
import { NodePicker, useConfirm, usePoll } from '../ui'

type Tab = { id: number; node: string; name: string }

export function TerminalPage() {
  const [tabs, setTabs] = useState<Tab[]>([]), [active, setActive] = useState(0), [node, setNode] = useState('')
  const [nodes] = usePoll<Node[]>('/api/nodes', 0)
  const next = useRef(1)
  const open = () => { if (!node) return; const id = next.current++; setTabs(t => [...t, { id, node, name: nodes?.find(n => n.id === node)?.hostname ?? node }]); setActive(id) }
  const close = (id: number) => { setTabs(t => t.filter(x => x.id !== id)); if (active === id) setActive(tabs.find(x => x.id !== id)?.id ?? 0) }
  return <>
    <div className="row"><h2>Terminal</h2><div className="row"><NodePicker cap="terminal" value={node} onChange={setNode} /><button className="primary" onClick={open}>New session</button></div></div>
    <div className="tabs">{tabs.map(t => <span key={t.id} className={`tab ${active === t.id ? 'active' : ''}`}><button onClick={() => setActive(t.id)}>{t.name} #{t.id}</button><button className="x" onClick={() => close(t.id)}>×</button></span>)}</div>
    {!tabs.length && <p className="muted">Pick a device and open a session. Sessions are end-to-end encrypted to the node, run as the node's configured terminal user, and are recorded in the audit log (not their contents).</p>}
    {tabs.map(t => <TermView key={t.id} node={t.node} visible={t.id === active} />)}
  </>
}

function TermView({ node, visible }: { node: string; visible: boolean }) {
  const el = useRef<HTMLDivElement>(null), fitRef = useRef<FitAddon | null>(null)
  const confirm = useConfirm()
  const [status, setStatus] = useState('connecting')
  useEffect(() => {
    let ws: WebSocket | null = null, disposed = false
    const term = new Terminal({ cursorBlink: true, fontSize: 13, fontFamily: 'ui-monospace, SFMono-Regular, Menlo, monospace', theme: { background: '#0d1117' } })
    const fit = new FitAddon(); fitRef.current = fit
    term.loadAddon(fit); term.open(el.current!); fit.fit()
    const enc = new TextEncoder()
    ;(async () => {
      try {
        ws = await openStream(node, 'terminal', { cols: term.cols, rows: term.rows })
      } catch (e) {
        // the terminal capability is not "dangerous", but surface errors clearly
        term.writeln(`\r\n\x1b[31m${(e as Error).message}\x1b[0m`); setStatus('error'); return
      }
      if (disposed) { ws.close(); return }
      ws.onopen = () => { setStatus('connected'); ws!.send(JSON.stringify({ type: 'resize', cols: term.cols, rows: term.rows })) }
      ws.onmessage = e => term.write(typeof e.data === 'string' ? e.data : new Uint8Array(e.data))
      ws.onclose = () => { setStatus('closed'); term.writeln('\r\n\x1b[33m[session closed]\x1b[0m') }
      term.onData(d => ws?.readyState === 1 && ws.send(enc.encode(d)))
      term.onResize(({ cols, rows }) => ws?.readyState === 1 && ws.send(JSON.stringify({ type: 'resize', cols, rows })))
    })()
    const ro = new ResizeObserver(() => { try { fit.fit() } catch { /* hidden */ } })
    ro.observe(el.current!)
    return () => { disposed = true; ro.disconnect(); ws?.close(); term.dispose() }
  }, [node, confirm])
  useEffect(() => { if (visible) setTimeout(() => fitRef.current?.fit(), 0) }, [visible])
  return <div className={visible ? 'termwrap' : 'hidden'}><div className="muted small">{status}</div><div className="term" ref={el} /></div>
}
