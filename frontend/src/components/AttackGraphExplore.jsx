// The attack graph as a canvas to explore - drag, zoom, a minimap, hover to follow a node's
// edges, click a node or an edge for what the evidence says about it.
//
// It draws the same graph as AttackGraph.jsx and adds nothing to it: db.build_graph() derives
// every edge in SQL from confirmed findings (CLAUDE.md gotcha #10) and a node's kind and
// callouts come from db.node_facts (gotcha #80); this view only lays them out and lets the
// analyst move around. The static SVG stays the one that goes into reports (svgExport.js) -
// this one is never exported. Built on @xyflow/react (pinned, bundled - nothing fetched at
// runtime); the layered layout is our own and deterministic, so the same graph always opens
// the same way.

import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import {
  Background,
  BackgroundVariant,
  BaseEdge,
  Controls,
  Handle,
  MarkerType,
  MiniMap,
  Panel,
  Position,
  ReactFlow,
  ReactFlowProvider,
  useInternalNode,
  useNodesState,
  useReactFlow,
} from '@xyflow/react'
import '@xyflow/react/dist/style.css'
import { ICONS, LEVELS, ROLE, callout, levelOf } from './AttackGraph.jsx'
import { MitreTags, RuleName } from './common.jsx'
import { LEVEL_EN, eventTs, fmtNum } from '../format.js'

const COL_GAP = 340 // between layers
const ROW_GAP = 120 // between nodes in a layer
const CARD_W = 220 // .agx-node's width
const HANDLE_Y = 28 // a card's handles, from its top (half a card without a callout)
const ROLE_EN = { source: 'Source', pivot: 'Pivot', sink: 'Sink', host: 'Host' }
// Colours are tokens (styles.css), so both themes hold; the SVG uses the same ones.
const ROLE_COLOR = { source: 'var(--danger)', pivot: 'var(--warn)', sink: 'var(--info)', host: 'var(--warn)' }
const LEVEL_COLOR = { critical: 'var(--danger)', high: 'var(--warn)', medium: 'var(--info)', low: 'var(--muted)' }
const IP = /^\d{1,3}(\.\d{1,3}){3}$/
const kindOf = (id, f) => (ICONS[f.kind] ? f.kind : IP.test(id) ? 'address' : 'host')

function push(m, k, v) {
  const a = m.get(k)
  if (a) a.push(v)
  else m.set(k, [v])
}

/** Layered layout: cycles broken by a DFS, layers by longest path (so a chain
 *  source -> pivot -> pivot -> sink reads left to right in as many columns as it has steps),
 *  then barycenter sweeps to cut crossings. Same input, same picture. */
function layout(ids, edges) {
  const key = (s, d) => `${s}\u0000${d}`
  const out = new Map()
  for (const e of edges) push(out, e.from, e.to)

  const seen = new Map()
  const back = new Set()
  for (const root of ids) {
    if (seen.get(root)) continue
    const stack = [{ u: root, i: 0 }]
    seen.set(root, 1)
    while (stack.length) {
      const top = stack[stack.length - 1]
      const nbrs = out.get(top.u) || []
      if (top.i >= nbrs.length) {
        seen.set(top.u, 2)
        stack.pop()
        continue
      }
      const v = nbrs[top.i++]
      const s = seen.get(v) || 0
      if (s === 1) back.add(key(top.u, v))
      else if (s === 0) {
        seen.set(v, 1)
        stack.push({ u: v, i: 0 })
      }
    }
  }

  const succ = new Map()
  const indeg = new Map(ids.map((id) => [id, 0]))
  for (const e of edges) {
    if (back.has(key(e.from, e.to))) continue
    push(succ, e.from, e.to)
    indeg.set(e.to, indeg.get(e.to) + 1)
  }
  const layer = new Map(ids.map((id) => [id, 0]))
  const queue = ids.filter((id) => indeg.get(id) === 0)
  for (let q = 0; q < queue.length; q++) {
    const u = queue[q]
    for (const v of succ.get(u) || []) {
      layer.set(v, Math.max(layer.get(v), layer.get(u) + 1))
      indeg.set(v, indeg.get(v) - 1)
      if (indeg.get(v) === 0) queue.push(v)
    }
  }

  const cols = Array.from({ length: Math.max(0, ...layer.values()) + 1 }, () => [])
  for (const id of ids) cols[layer.get(id)].push(id)
  // An edge that skips columns gets a placeholder in each column it crosses: the placeholders
  // take part in the ordering like nodes, so the edge gets its own lane and is routed through
  // it (waypoints) instead of running under the cards in between.
  const nbr = new Map()
  const link = (a, b) => {
    push(nbr, a, b)
    push(nbr, b, a)
  }
  const lanes = new Map() // edge index -> its placeholder ids, left to right
  edges.forEach((e, i) => {
    const a = layer.get(e.from)
    const b = layer.get(e.to)
    if (back.has(key(e.from, e.to)) || b - a < 1) {
      if (Math.abs(a - b) === 1) link(e.from, e.to)
      return
    }
    let prev = e.from
    const lane = []
    for (let l = a + 1; l < b; l++) {
      const d = `\u0000${i}:${l}`
      cols[l].push(d)
      lane.push(d)
      link(prev, d)
      prev = d
    }
    link(prev, e.to)
    if (lane.length) lanes.set(i, lane)
  })
  const sweep = (dir) => {
    for (let c = dir === 1 ? 1 : cols.length - 2; c >= 0 && c < cols.length; c += dir) {
      const ref = new Map(cols[c - dir].map((id, i) => [id, i]))
      cols[c] = cols[c]
        .map((id, i) => {
          const ns = (nbr.get(id) || []).map((n) => ref.get(n)).filter((v) => v !== undefined)
          return { id, i, bary: ns.length ? ns.reduce((a, b) => a + b, 0) / ns.length : i }
        })
        .sort((a, b) => a.bary - b.bary || a.i - b.i)
        .map((s) => s.id)
    }
  }
  for (let k = 0; k < 4; k++) {
    sweep(1)
    sweep(-1)
  }

  const tallest = Math.max(1, ...cols.map((c) => c.length))
  const mid = ((tallest - 1) * ROW_GAP) / 2
  const all = new Map()
  cols.forEach((c, ci) => {
    const top = mid - ((c.length - 1) * ROW_GAP) / 2
    c.forEach((id, i) => all.set(id, { x: ci * COL_GAP, y: top + i * ROW_GAP }))
  })
  const pos = new Map(ids.map((id) => [id, all.get(id)]))
  // A lane runs across each column it crosses at the height of a card's handles.
  const waypoints = new Map()
  for (const [i, lane] of lanes) {
    waypoints.set(
      i,
      lane.flatMap((d) => {
        const p = all.get(d)
        return [
          { x: p.x, y: p.y + HANDLE_Y },
          { x: p.x + CARD_W, y: p.y + HANDLE_Y },
        ]
      }),
    )
  }
  return { pos, waypoints }
}

/** An edge drawn through its lane's waypoints, while both its ends are where the layout put
 *  them; once the analyst drags one, it is a plain curve between the two. */
function RoutedEdge({ id, source, target, sourceX, sourceY, targetX, targetY, data, ...rest }) {
  const s = useInternalNode(source)
  const t = useInternalNode(target)
  const at = (n, p) => n && p && Math.abs(n.internals.positionAbsolute.x - p.x) < 1 && Math.abs(n.internals.positionAbsolute.y - p.y) < 1
  const via = data?.waypoints && at(s, data.from) && at(t, data.to) ? data.waypoints : []
  const pts = [{ x: sourceX, y: sourceY }, ...via, { x: targetX, y: targetY }]
  let d = `M ${pts[0].x} ${pts[0].y}`
  for (let k = 1; k < pts.length; k++) {
    const a = pts[k - 1]
    const b = pts[k]
    const dx = Math.max(24, (b.x - a.x) / 2)
    d += ` C ${a.x + dx} ${a.y}, ${b.x - dx} ${b.y}, ${b.x} ${b.y}`
  }
  // The label sits on the first stretch, near the source - as the diagram anchors it.
  const labelX = (pts[0].x + pts[1].x) / 2
  const labelY = (pts[0].y + pts[1].y) / 2
  return (
    <BaseEdge
      id={id}
      path={d}
      labelX={labelX}
      labelY={labelY}
      markerEnd={rest.markerEnd}
      style={rest.style}
      label={rest.label}
      labelStyle={rest.labelStyle}
      labelShowBg
      labelBgStyle={rest.labelBgStyle}
      labelBgPadding={rest.labelBgPadding}
      labelBgBorderRadius={rest.labelBgBorderRadius}
      interactionWidth={20}
    />
  )
}

const edgeTypes = { routed: RoutedEdge }

function NodeCard({ data }) {
  const { id, fact, kind, role, dim, focus } = data
  const c = callout(fact)
  const actions = fact.actions || []
  const gaps = fact.evidence_gaps || []
  return (
    <div className={`agx-node agx-${role}${dim ? ' is-dim' : ''}${focus ? ' is-focus' : ''}`}>
      <Handle type="target" position={Position.Left} className="agx-handle" isConnectable={false} />
      <svg className="agx-disc" viewBox="0 0 24 24" aria-hidden="true">
        {ICONS[kind]}
      </svg>
      <div className="agx-node-text">
        <div className="agx-name" title={id}>
          {id}
        </div>
        <div className="agx-sub">
          {kind} · {(ROLE_EN[role] || 'Host').toLowerCase()}
        </div>
        {c && (
          <span className={`agx-callout ${c.cls}`} title={c.title}>
            {c.text}
          </span>
        )}
        {actions.length > 0 && (
          <div className="agx-host-actions">
            {actions.length} host action{actions.length === 1 ? '' : 's'}
          </div>
        )}
        {gaps.length > 0 && (
          <div className="agx-gap-pill" title={gaps.map((g) => g.reason).join(' · ')}>
            Evidence gap
          </div>
        )}
      </div>
      <Handle type="source" position={Position.Right} className="agx-handle" isConnectable={false} />
    </div>
  )
}

const nodeTypes = { ag: NodeCard }

function LevelTag({ level }) {
  return <span className={`sev-tag sev-tag-${level}`}>{LEVEL_EN[level] || level}</span>
}

/** "2026-09-17 02:04:13.9+07:00" -> ms, or NaN. Event times arrive in GMT+7 with their offset. */
const tsMs = (ts) => (ts ? Date.parse(String(ts).replace(' ', 'T')) : NaN)

/** How long from `a` to `b`, in the largest unit that reads: "26 min", "3 h 5 min", "38 days". */
function span(a, b) {
  const s = (tsMs(b) - tsMs(a)) / 1000
  if (!Number.isFinite(s) || s < 0) return ''
  if (s < 60) return `${Math.round(s)} s`
  if (s < 3600) return `${Math.round(s / 60)} min`
  if (s < 86400) {
    const h = Math.floor(s / 3600)
    const m = Math.round((s % 3600) / 60)
    return m ? `${h} h ${m} min` : `${h} h`
  }
  return `${Math.round(s / 86400)} days`
}

/** A time, or a time range with how long it lasted - each shown to the second, whole in the title. */
function When({ first, last }) {
  if (!first) return null
  // One time when it all happened within the same second: "→ the same second (0 s)" said nothing.
  if (!last || eventTs(last) === eventTs(first)) return <span title={last && last !== first ? `${first} → ${last}` : first}>{eventTs(first)}</span>
  return (
    <span title={`${first} → ${last}`}>
      {eventTs(first)} → {eventTs(last)} <span className="muted">({span(first, last)})</span>
    </span>
  )
}

/** A list shown up to what the API sent, with how many there were in all. */
const some = (list, all) => (list.length ? list.join(', ') + (all > list.length ? ` +${fmtNum(all - list.length)}` : '') : '')

/** What happened on one edge, as the evidence says it (GET /graph/edge): each kind of event in
 *  the order it first happened, and the findings behind the edge with the AI's account of each.
 *  Nothing here is inferred by the page. */
function EdgeStory({ e, findings, loadEdge }) {
  const [data, setData] = useState(null)
  const [error, setError] = useState('')
  useEffect(() => {
    let alive = true
    setData(null)
    setError('')
    loadEdge(e.from, e.to)
      .then((d) => alive && setData(d))
      .catch((err) => alive && setError(err.message))
    return () => {
      alive = false
    }
  }, [loadEdge, e.from, e.to])

  // A task's edge names each finding group by its case and key (`refs`, projects.graph).
  const byKey = findings?.byKey
  const groups = (e.refs || (e.keys || []).map((key) => ({ key }))).map(
    (r) => byKey?.get(`${r.case_id || ''}|${r.key}`) || r)

  return (
    <>
      <section className="agx-section">
        <div className="agx-h">What happened</div>
        {error && <div className="agx-err">{error}</div>}
        {!data && !error && <div className="muted">Loading…</div>}
        {data?.cases?.length > 1 && (
          <div className="muted agx-note">
            In {data.cases.length} files: {data.cases.map((c) => `${c.case_file || c.case_id} (${fmtNum(c.total)})`).join(', ')}
          </div>
        )}
        {data && (
          <ol className="agx-steps">
            {(data.summary || []).map((s, i) => (
              <li key={`${s.action}-${i}`}>
                <div className="agx-step-head">
                  <b>{s.event || (s.verdicts.length ? 'Traffic' : 'Event')}</b>
                  <span className="agx-count">×{fmtNum(s.count)}</span>
                </div>
                <div className="agx-step-when">
                  <When first={s.first} last={s.last} />
                </div>
                {(s.programs.length > 0 || s.ports.length > 0 || s.account_count > 0 || s.verdicts.length > 0) && (
                  <div className="agx-step-facts">
                    {s.programs.length > 0 && (
                      <span>
                        program <span className="agx-mono">{some(s.programs, s.program_count)}</span>
                      </span>
                    )}
                    {s.ports.length > 0 && (
                      <span>
                        port <span className="agx-mono">{some(s.ports, s.port_count)}</span>
                      </span>
                    )}
                    {s.account_count > 0 && (
                      <span>
                        {fmtNum(s.account_count)} account{s.account_count === 1 ? '' : 's'}
                      </span>
                    )}
                    {s.verdicts.length > 0 && <span>{s.verdicts.join(', ')}</span>}
                  </div>
                )}
              </li>
            ))}
          </ol>
        )}
      </section>

      {groups.length > 0 && (
        <section className="agx-section">
          <div className="agx-h">Findings ({groups.length})</div>
          {!findings && <div className="muted">Loading…</div>}
          {findings?.error && <div className="agx-err">{findings.error}</div>}
          {findings &&
            !findings.error &&
            groups.map((f) => (
              <div key={`${f.case_id || ''}|${f.key}`} className="agx-finding">
                <div className="agx-edge-row-head">
                  {f.level && <LevelTag level={f.level} />}
                  <a className="agx-mono" href={`#/finding/${f.case_id}/${encodeURIComponent(f.key)}`}>
                    {f.fd || 'Open finding'}
                  </a>
                  {f.review?.status && (
                    <span className={`agx-decision agx-dec-${f.review.status.toLowerCase()}`}>{f.review.status}</span>
                  )}
                </div>
                <div className="agx-finding-rule">
                  <RuleName rid={f.rid || f.key.split('|')[0]} max={60} />
                  {f.cnt != null && <span className="agx-count"> · {fmtNum(f.cnt)} events</span>}
                </div>
                {f.ts_first && (
                  <div className="agx-step-when">
                    <When first={f.ts_first} last={f.ts_last} />
                  </div>
                )}
                {f.ai_review?.what_happened?.text ? (
                  <div className="agx-ai">
                    <span className="agx-ai-tag">AI</span> {f.ai_review.what_happened.text}
                  </div>
                ) : (
                  f.descr && <div className="agx-edge-row-label">{f.descr}</div>
                )}
              </div>
            ))}
          {findings && !findings.error && groups.some((f) => f.ai_review?.what_happened) && (
            <div className="muted agx-note">AI explains; the analyst&apos;s decision is the badge.</div>
          )}
        </section>
      )}
    </>
  )
}

/** One edge in the side panel: its level, when it happened, techniques, the accounts on it -
 *  each as the API gave it - and then what happened on it (EdgeStory). */
function EdgeFacts({ e, loadEdge, findings }) {
  const level = levelOf(e)
  return (
    <>
      <div className="agx-row">
        <LevelTag level={level} />
        <span className="agx-count">{fmtNum(e.count)} rule matches</span>
      </div>
      {e.first && (
        <div className="agx-step-when">
          <When first={e.first} last={e.last} />
        </div>
      )}
      {!!e.mitre?.length && (
        <div className="agx-row agx-tags">
          <MitreTags list={e.mitre} />
        </div>
      )}
      {!!e.accounts?.length && (
        <div className="agx-kv">
          <span>Accounts</span>
          <span className="agx-list agx-mono">
            {e.accounts.map((a) => (
              <span key={a}>{a}</span>
            ))}
            {e.account_count > e.accounts.length && (
              <span className="muted">+{fmtNum(e.account_count - e.accounts.length)} more</span>
            )}
          </span>
        </div>
      )}
      {loadEdge ? <EdgeStory e={e} findings={findings} loadEdge={loadEdge} /> : <div className="agx-label-text">{e.label}</div>}
    </>
  )
}

function SidePanel({ sel, graph, loadEdge, findings, onSelect, onClose }) {
  useEffect(() => {
    const onKey = (ev) => ev.key === 'Escape' && onClose()
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [onClose])

  if (sel.type === 'edge') {
    const e = graph.edges[sel.index]
    if (!e) return null
    return (
      <aside className="agx-panel is-wide" aria-label="Edge">
        <header className="agx-panel-head">
          <div className="agx-panel-titles">
            <div className="agx-panel-title">{e.step ? `Step #${e.step} · Edge` : 'Edge'}</div>
          </div>
          <button type="button" className="agx-close" aria-label="Close" onClick={onClose}>
            ×
          </button>
        </header>
        <div className="agx-panel-body">
          <div className="agx-path">
            <button type="button" className="link-btn agx-mono" onClick={() => onSelect({ type: 'node', id: e.from })}>
              {e.from}
            </button>
            <span className="muted">→</span>
            <button type="button" className="link-btn agx-mono" onClick={() => onSelect({ type: 'node', id: e.to })}>
              {e.to}
            </button>
          </div>
          <EdgeFacts e={e} loadEdge={loadEdge} findings={findings} />
        </div>
      </aside>
    )
  }

  const { id } = sel
  const fact = graph.facts[id] || {}
  const kind = kindOf(id, fact)
  const role = graph.role.get(id) || 'host'
  const c = callout(fact)
  const actions = fact.actions || []
  const outgoing = graph.edges.map((e, index) => ({ e, index })).filter(({ e }) => e.from === id)
  const incoming = graph.edges.map((e, index) => ({ e, index })).filter(({ e }) => e.to === id)
  const inAccts = new Set(incoming.flatMap(({ e }) => (e.accounts || []).map((a) => a.toLowerCase())))
  const freshOutbound =
    inAccts.size > 0
      ? [...new Set(outgoing.flatMap(({ e }) => e.accounts || []))].filter((a) => !inAccts.has(a.toLowerCase()))
      : []
  const byKey = findings?.byKey
  const list = (title, rows, other) =>
    rows.length > 0 && (
      <section className="agx-section">
        <div className="agx-h">
          {title} ({rows.length})
        </div>
        {rows.map(({ e, index }) => (
          <button key={index} type="button" className="agx-edge-row" onClick={() => onSelect({ type: 'edge', index })}>
            <span className="agx-edge-row-head">
              {e.step && <span className="agx-mono muted">#{e.step}</span>}
              <LevelTag level={levelOf(e)} />
              <span className="agx-mono agx-ellipsis">{e[other]}</span>
            </span>
            <span className="agx-edge-row-label">{e.label}</span>
            {e.first && (
              <span className="agx-step-when">
                <When first={e.first} last={e.last} />
              </span>
            )}
          </button>
        ))}
      </section>
    )

  return (
    <aside className="agx-panel" aria-label={id}>
      <header className="agx-panel-head">
        <svg className={`agx-disc agx-${role}`} viewBox="0 0 24 24" aria-hidden="true">
          {ICONS[kind]}
        </svg>
        <div className="agx-panel-titles">
          <div className="agx-panel-title agx-mono">{id}</div>
          <div className="muted">
            {kind} · {(ROLE_EN[role] || 'Host').toLowerCase()}
          </div>
        </div>
        <button type="button" className="agx-close" aria-label="Close" onClick={onClose}>
          ×
        </button>
      </header>
      <div className="agx-panel-body">
        {fact.about && <div className="agx-label-text">{fact.about}</div>}
        {c && (
          <div className="agx-row">
            <span className={`agx-callout ${c.cls}`}>{c.text}</span>
            <span className="muted">{c.title}</span>
          </div>
        )}
        {freshOutbound.length > 0 && (
          <div className="agx-pivot-acct">
            New account outbound: <span className="agx-mono">{freshOutbound.join(', ')}</span>
          </div>
        )}
        {fact.evidence_gaps?.length > 0 && (
          <section className="agx-section">
            <div className="agx-h">Evidence gaps ({fact.evidence_gaps.length})</div>
            {fact.evidence_gaps.map((g, i) => (
              <div key={`${g.kind}-${i}`} className="agx-gap-note">
                {g.reason}
              </div>
            ))}
          </section>
        )}
        {actions.length > 0 && (
          <section className="agx-section">
            <div className="agx-h">Actions on this host ({actions.length})</div>
            {actions.map((a) => {
              const refs = a.refs || (a.keys || []).map((key) => ({ key }))
              return (
                <div key={a.rid} className="agx-finding">
                  <div className="agx-edge-row-head">
                    <LevelTag level={a.level || 'medium'} />
                    <span className="agx-count">×{fmtNum(a.count)}</span>
                  </div>
                  <div className="agx-finding-rule">
                    <RuleName rid={a.rid} max={60} />
                  </div>
                  {a.first && (
                    <div className="agx-step-when">
                      <When first={a.first} last={a.last} />
                    </div>
                  )}
                  {!!a.mitre?.length && (
                    <div className="agx-row agx-tags">
                      <MitreTags list={a.mitre} />
                    </div>
                  )}
                  {refs.length > 0 && (
                    <div className="agx-row agx-tags">
                      {refs.map((r) => {
                        const f = byKey?.get(`${r.case_id || ''}|${r.key}`) || r
                        return f.case_id ? (
                          <a
                            key={`${f.case_id}|${f.key}`}
                            className="agx-mono"
                            href={`#/finding/${f.case_id}/${encodeURIComponent(f.key)}`}
                          >
                            {f.fd || 'Open finding'}
                          </a>
                        ) : null
                      })}
                    </div>
                  )}
                </div>
              )
            })}
          </section>
        )}
        {list('Outgoing', outgoing, 'to')}
        {list('Incoming', incoming, 'from')}
      </div>
    </aside>
  )
}

function Explore({ graph, loadEdge, loadFindings }) {
  const { fitView } = useReactFlow()
  const fitViewRef = useRef(fitView)
  fitViewRef.current = fitView
  const [nodes, setNodes, onNodesChange] = useNodesState([])
  const [hover, setHover] = useState(null)
  const [sel, setSel] = useState(null)
  const [moved, setMoved] = useState(false)
  // Reconcile selection when the graph updates so a removed node/edge never breaks SidePanel.
  useEffect(() => {
    setSel((prev) => {
      if (!prev) return null
      if (prev.type === 'node') return graph.role.has(prev.id) ? prev : null
      if (prev.type === 'edge') return graph.edges[prev.index] ? prev : null
      return null
    })
  }, [graph])
  // The case's findings, fetched the first time an edge or host-action node is opened.
  // Invalidate whenever the graph or loader changes so SidePanel never displays stale findings.
  const [findings, setFindings] = useState(null)
  useEffect(() => {
    setFindings(null)
  }, [graph, loadFindings])
  const wantFindings =
    !!loadFindings && (sel?.type === 'edge' || (sel?.type === 'node' && !!(graph.facts[sel.id]?.actions?.length)))
  useEffect(() => {
    if (!wantFindings || findings) return
    let alive = true
    loadFindings()
      .then((d) => alive && setFindings({
        byKey: new Map((d.findings || []).map((f) => [`${f.case_id || ''}|${f.key}`, f])) }))
      .catch((err) => alive && setFindings({ error: err.message }))
    return () => {
      alive = false
    }
  }, [wantFindings, findings, loadFindings])

  // Neighbours of the hovered node (or the selected one), so the rest can step back.
  const focusId = hover || (sel?.type === 'node' ? sel.id : null)
  const near = useMemo(() => {
    if (!focusId) return null
    const s = new Set([focusId])
    for (const e of graph.edges) {
      if (e.from === focusId) s.add(e.to)
      if (e.to === focusId) s.add(e.from)
    }
    return s
  }, [focusId, graph.edges])

  // Positions are laid out once per graph; a node the analyst dragged stays where they put it.
  const lay = useMemo(() => layout(graph.ids, graph.edges), [graph])
  useEffect(() => {
    setMoved(false)
    const { pos } = lay
    setNodes((prev) => {
      const had = new Map(prev.map((n) => [n.id, n.position]))
      const sameIds = prev.length === graph.ids.length && prev.every((n) => graph.role.has(n.id))
      return graph.ids.map((id) => {
        const fact = graph.facts[id] || {}
        return {
          id,
          type: 'ag',
          position: (sameIds ? had.get(id) : null) || pos.get(id),
          data: { id, fact, kind: kindOf(id, fact), role: graph.role.get(id) },
        }
      })
    })
    requestAnimationFrame(() => fitViewRef.current?.({ padding: 0.15, duration: 200 }))
  }, [graph, lay, setNodes])

  const resetLayout = useCallback(() => {
    const { pos } = lay
    setNodes((prev) => prev.map((n) => ({ ...n, position: pos.get(n.id) || n.position })))
    setMoved(false)
    requestAnimationFrame(() => fitViewRef.current?.({ padding: 0.15, duration: 200 }))
  }, [lay, setNodes])

  useEffect(() => {
    setNodes((prev) =>
      prev.map((n) => {
        const dim = !!near && !near.has(n.id)
        const focus = n.id === focusId
        return n.data.dim === dim && n.data.focus === focus ? n : { ...n, data: { ...n.data, dim, focus } }
      }),
    )
  }, [near, focusId, setNodes])

  const edges = useMemo(
    () =>
      graph.edges.map((e, i) => {
        const level = levelOf(e)
        const color = LEVEL_COLOR[level]
        const on = sel?.type === 'edge' && sel.index === i
        const dim = near && !(near.has(e.from) && near.has(e.to) && (e.from === focusId || e.to === focusId))
        const stepTag = e.step ? `#${e.step}` : ''
        const tech = e.mitre?.[0] || ''
        const edgeLabel = [stepTag, tech].filter(Boolean).join(' · ') || undefined
        return {
          id: `e${i}`,
          source: e.from,
          target: e.to,
          type: 'routed',
          label: edgeLabel,
          className: `agx-edge${dim ? ' is-dim' : ''}`,
          labelStyle: { fill: color, fontFamily: 'var(--mono)', fontSize: 11, fontWeight: 600 },
          labelBgStyle: { fill: 'var(--panel)' },
          labelBgPadding: [6, 3],
          labelBgBorderRadius: 999,
          style: { stroke: color, strokeWidth: on ? 3 : 1.8 },
          markerEnd: { type: MarkerType.ArrowClosed, color, width: 16, height: 16 },
          data: { index: i, waypoints: lay.waypoints.get(i), from: lay.pos.get(e.from), to: lay.pos.get(e.to) },
        }
      }),
    [graph.edges, lay, near, focusId, sel],
  )

  const close = useCallback(() => setSel(null), [])

  return (
    <div className={`agx-stage${sel ? ' has-panel' : ''}`}>
      <div className="agx-wrap">
        <ReactFlow
          nodes={nodes}
          edges={edges}
          onNodesChange={onNodesChange}
          nodeTypes={nodeTypes}
          edgeTypes={edgeTypes}
          onNodeClick={(_, n) => setSel({ type: 'node', id: n.id })}
          onEdgeClick={(_, e) => setSel({ type: 'edge', index: e.data.index })}
          onNodeMouseEnter={(_, n) => setHover(n.id)}
          onNodeMouseLeave={() => setHover(null)}
          onNodeDragStop={() => setMoved(true)}
          onPaneClick={close}
          nodesConnectable={false}
          edgesFocusable
          fitView
          fitViewOptions={{ padding: 0.15 }}
          minZoom={0.1}
          maxZoom={2}
          proOptions={{ hideAttribution: true }}
          className="agx-flow"
        >
          <Background variant={BackgroundVariant.Dots} gap={18} size={1} className="agx-bg" />
          <Controls showInteractive={false} className="agx-controls" />
          <MiniMap
            pannable
            zoomable
            className="agx-minimap"
            nodeColor={(n) => ROLE_COLOR[n.data?.role] || 'var(--muted)'}
            nodeStrokeWidth={0}
            nodeBorderRadius={6}
          />
          <Panel position="top-left">
            <div className="agx-legend">
              <div className="agx-legend-row">
                {ROLE.map((r) => (
                  <span key={r} className="agx-legend-item">
                    <span className="agx-legend-dot" style={{ background: ROLE_COLOR[r] }} />
                    {ROLE_EN[r]}
                  </span>
                ))}
              </div>
              <div className="agx-legend-row">
                {LEVELS.map((lv) => (
                  <span key={lv} className="agx-legend-item">
                    <span className="agx-legend-line" style={{ background: LEVEL_COLOR[lv] }} />
                    {LEVEL_EN[lv]}
                  </span>
                ))}
              </div>
              {graph.gaps?.length > 0 && (
                <div className="agx-legend-row agx-gap-banner"
                     title={graph.gaps.map((g) => g.reason).join('\n')}>
                  Evidence gaps on {new Set(graph.gaps.map((g) => g.node)).size} internal node(s) (click node for details)
                </div>
              )}
            </div>
          </Panel>
          {moved && (
            <Panel position="top-right">
              <button type="button" className="secondary" onClick={resetLayout}>
                Reset layout
              </button>
            </Panel>
          )}
        </ReactFlow>
      </div>
      {sel && (
        <SidePanel sel={sel} graph={graph} loadEdge={loadEdge} findings={findings} onSelect={setSel} onClose={close} />
      )}
    </div>
  )
}

/** `loadEdge(from, to)` answers what happened on an edge (a task's GET .../graph/edge) and
 *  `loadFindings()` the findings its groups are (each with `case_id`); both optional. */
export default function AttackGraphExplore({ graph, loadEdge = null, loadFindings = null }) {
  const [query, setQuery] = useState('')
  const [levelFilter, setLevelFilter] = useState('')
  const [roleFilter, setRoleFilter] = useState('')
  const [externalOnly, setExternalOnly] = useState(false)

  // Nodes in the order the edges name them (build_graph sorts edges worst first), each with the
  // role the SVG gives it: no edge in - source, no edge out - sink, both - pivot.
  const prepared = useMemo(() => {
    const edges = ((graph && graph.edges) || []).filter((e) => e.from && e.to && e.from !== e.to)
    const ids = []
    const seen = new Set()
    const ins = new Set()
    const outs = new Set()
    for (const e of edges) {
      for (const n of [e.from, e.to]) {
        if (seen.has(n)) continue
        seen.add(n)
        ids.push(n)
      }
      outs.add(e.from)
      ins.add(e.to)
    }
    for (const node of (graph && graph.nodes) || []) {
      if (node.actions?.length && !seen.has(node.id)) {
        seen.add(node.id)
        ids.push(node.id)
      }
    }
    const role = new Map(
      ids.map((n) => [
        n,
        !ins.has(n) && !outs.has(n) ? 'host' : !ins.has(n) ? 'source' : !outs.has(n) ? 'sink' : 'pivot',
      ]),
    )
    const facts = Object.fromEntries(((graph && graph.nodes) || []).map((n) => [n.id, n]))
    return { ids, edges, role, facts, gaps: (graph && graph.gaps) || [] }
  }, [graph])

  const levelCounts = useMemo(() => {
    const counts = { critical: 0, high: 0, medium: 0, low: 0 }
    for (const e of prepared.edges) {
      const lv = levelOf(e)
      counts[lv] = (counts[lv] || 0) + 1
    }
    return counts
  }, [prepared.edges])

  const hasFilter = !!(query.trim() || levelFilter || roleFilter || externalOnly)

  const filtered = useMemo(() => {
    if (!hasFilter) return prepared
    const needle = query.trim().toLowerCase()
    const nodeMatches = (id) => {
      const f = prepared.facts[id] || {}
      if (roleFilter && prepared.role.get(id) !== roleFilter) return false
      if (externalOnly && !f.external) return false
      if (!needle) return true
      const hay = [
        id,
        f.kind,
        f.about,
        f.listed_by,
        ...(f.addresses || []),
        ...(f.actions || []).map((a) => `${a.rid || ''} ${a.descr || ''} ${a.mitre?.join(' ') || ''}`),
      ].filter(Boolean).join(' ').toLowerCase()
      return hay.includes(needle)
    }
    const edgeMatchesText = (e) => {
      if (!needle) return true
      const hay = [
        e.from,
        e.to,
        e.label,
        ...(e.rules || []),
        ...(e.mitre || []),
        ...(e.accounts || []),
      ].filter(Boolean).join(' ').toLowerCase()
      return hay.includes(needle)
    }

    const edges = prepared.edges.filter((e) => {
      if (levelFilter && levelOf(e) !== levelFilter) return false
      const fFrom = prepared.facts[e.from] || {}
      const fTo = prepared.facts[e.to] || {}
      if (roleFilter && prepared.role.get(e.from) !== roleFilter && prepared.role.get(e.to) !== roleFilter) {
        return false
      }
      if (externalOnly && !fFrom.external && !fTo.external) return false
      if (needle && !edgeMatchesText(e) && !nodeMatches(e.from) && !nodeMatches(e.to)) {
        return false
      }
      return true
    })

    const keep = new Set()
    for (const e of edges) {
      keep.add(e.from)
      keep.add(e.to)
    }
    // Include standalone host-action nodes that match when no severity edge filter hides them.
    if (!levelFilter) {
      for (const id of prepared.ids) {
        if (prepared.role.get(id) === 'host' && nodeMatches(id)) keep.add(id)
      }
    }
    const ids = prepared.ids.filter((id) => keep.has(id))
    const gaps = prepared.gaps.filter((g) => keep.has(g.node))
    return { ids, edges, role: prepared.role, facts: prepared.facts, gaps }
  }, [prepared, hasFilter, query, levelFilter, roleFilter, externalOnly])

  const clearFilters = () => {
    setQuery('')
    setLevelFilter('')
    setRoleFilter('')
    setExternalOnly(false)
  }

  if (!prepared.ids.length) return null
  return (
    <div className="agx-container">
      <div className="agx-filters" role="region" aria-label="Filter attack path">
        <div className="agx-filter-chips" role="group" aria-label="Filter by severity">
          <button
            type="button"
            className={`ioc-kind-chip${!levelFilter ? ' is-active' : ''}`}
            aria-pressed={!levelFilter}
            onClick={() => setLevelFilter('')}
          >
            <span>All</span>
            <span className="mono ioc-kind-n">{fmtNum(prepared.edges.length)}</span>
          </button>
          {LEVELS.filter((lv) => levelCounts[lv] > 0).map((lv) => (
            <button
              key={lv}
              type="button"
              className={`ioc-kind-chip${levelFilter === lv ? ' is-active' : ''}`}
              aria-pressed={levelFilter === lv}
              onClick={() => setLevelFilter(levelFilter === lv ? '' : lv)}
            >
              <span>{LEVEL_EN[lv]}</span>
              <span className="mono ioc-kind-n">{fmtNum(levelCounts[lv])}</span>
            </button>
          ))}
        </div>

        <select
          className="agx-role-select"
          aria-label="Filter by node role"
          value={roleFilter}
          onChange={(e) => setRoleFilter(e.target.value)}
        >
          <option value="">All roles</option>
          {ROLE.map((r) => (
            <option key={r} value={r}>{ROLE_EN[r]}</option>
          ))}
        </select>

        <label className="ioc-defang">
          <input type="checkbox" checked={externalOnly} onChange={(e) => setExternalOnly(e.target.checked)} />
          <span>External only</span>
        </label>

        <input
          type="search"
          className="agx-search"
          placeholder="Filter IP, host, account, MITRE, rule..."
          aria-label="Search attack path"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
        />

        {hasFilter && (
          <button type="button" className="rv-btn" onClick={clearFilters}>
            Clear
          </button>
        )}

        <span className="cell-sub agx-filter-count">
          Showing {fmtNum(filtered.ids.length)} of {fmtNum(prepared.ids.length)} nodes · {fmtNum(filtered.edges.length)} of {fmtNum(prepared.edges.length)} links
        </span>
      </div>

      {filtered.ids.length === 0 ? (
        <div className="agx-empty">
          No nodes or links match the current filter.{' '}
          <button type="button" className="link-button" onClick={clearFilters}>Clear filters</button>
        </div>
      ) : (
        <ReactFlowProvider>
          <Explore graph={filtered} loadEdge={loadEdge} loadFindings={loadFindings} />
        </ReactFlowProvider>
      )}
    </div>
  )
}
