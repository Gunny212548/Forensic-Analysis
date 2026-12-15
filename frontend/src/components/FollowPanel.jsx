import { useEffect, useState } from 'react'
import { getLeadEvents, getLeads, postEventReview } from '../api.js'
import { fmtBytes, fmtNum } from '../format.js'
import { useAccess } from '../permissions.js'
import { Empty } from './common.jsx'

const TITLE = { forward: 'What happened next', backward: 'How did it get here' }
const LINK = { L1: 'Connection', L2: 'Sign-in', L3: 'Account used', L4: 'Process / session', row: 'Timeline row' }
const PAGE = 20

/** Following the attacker from a confirmed event (docs/specs/attack_tracking.md): the leads the
 *  server finds before or after it, each with the facts that hold for it in words, and the
 *  analyst's choice on each - Attack event or Not related. Nothing is remembered: closing the
 *  panel ends the walk. `start` is what getLeads takes ({ start, direction, side }), `label`
 *  says in words where the walk began. A lead is decided as a whole only when it falls on one day
 *  and every one of its events came back; otherwise event by event, since its pair may also be
 *  ordinary work (a CI job on the attacker's path). */
export default function FollowPanel({ task, start, label, closedReason = '', onClose, onChanged }) {
  const [query, setQuery] = useState(start)
  const [from, setFrom] = useState(label)
  // In-panel walk history so the analyst can step back without restarting; cleared on close.
  const [history, setHistory] = useState([])
  const [data, setData] = useState(null)
  const [error, setError] = useState('')
  const [open, setOpen] = useState('') // the lead whose events are listed
  const [busy, setBusy] = useState('')
  const [saveError, setSaveError] = useState('')
  const [startStatus, setStartStatus] = useState('')
  const [version, setVersion] = useState(0) // bumped after a decision, so an open event page reloads
  const { can, why } = useAccess()
  const mayReview = can('finding:review')
  const canAct = mayReview && !closedReason
  const lockTitle = closedReason || why('finding:review') || undefined

  useEffect(() => {
    let alive = true
    setData(null)
    setError('')
    setSaveError('')
    setOpen('')
    getLeads(task.company_id, task.project_id, query)
      .then((d) => alive && setData(d))
      .catch((err) => alive && setError(err.message))
    return () => {
      alive = false
    }
  }, [task.company_id, task.project_id, query])

  useEffect(() => {
    if (query.side !== 'all' || !query.start?.events?.length) {
      setStartStatus('')
      return undefined
    }
    let alive = true
    Promise.resolve(getLeadEvents(task.company_id, task.project_id, query.start.events))
      .then((d) => {
        if (!alive || !d?.events?.length) return
        setStartStatus(d.events[0]?.status || '')
      })
      .catch(() => {})
    return () => {
      alive = false
    }
  }, [task.company_id, task.project_id, query, version])

  useEffect(() => {
    const onKey = (e) => e.key === 'Escape' && onClose()
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [onClose])

  async function mark(id, events, action, lead) {
    setBusy(id)
    setSaveError('')
    const byCase = {}
    for (const e of events) (byCase[e.case_id] ||= []).push(e.row_id)
    const origin = { followed: from, direction: query.direction, link: LINK[lead.kind], lead: `${lead.from} -> ${lead.to}` }
    try {
      for (const [cid, rows] of Object.entries(byCase)) await postEventReview(cid, rows, action, origin)
      if (id === 'start') {
        setStartStatus(action === 'attack' ? 'Attack event' : action === 'unrelated' ? 'Not related' : '')
      }
      onChanged?.()
      setData(await getLeads(task.company_id, task.project_id, query))
      setVersion((v) => v + 1)
    } catch (err) {
      setSaveError(err.message)
    } finally {
      setBusy('')
    }
  }

  // From the lead's events the analyst marked as the attack, not every event of its pair: a
  // pair may also be ordinary work (the CI job on the attacker's path).
  function follow(lead, direction) {
    const marked = lead.events.filter((e) => e.status === 'Attack event')
    setHistory((prev) => [...prev, { query, from }])
    setFrom(`${LINK[lead.kind]} ${lead.from} -> ${lead.to}`)
    setQuery({ start: { events: marked.map(({ case_id, row_id }) => ({ case_id, row_id })) }, direction, side: 'peer' })
  }

  function stepBack() {
    if (!history.length) return
    const prev = history[history.length - 1]
    setHistory((h) => h.slice(0, -1))
    setQuery(prev.query)
    setFrom(prev.from)
  }

  const s = data?.start
  return (
    <div className="up-layer">
      <div className="up-scrim" onClick={onClose} aria-hidden="true" />
      <aside className="up-sheet ev-sheet" role="dialog" aria-modal="true" aria-labelledby="fl-title">
        <header className="up-head">
          <div>
            <div className="fl-kicker-row">
              <div className="ui-kicker">Follow{history.length > 0 ? ` · Step ${history.length + 1}` : ''}</div>
              {history.length > 0 && (
                <button type="button" className="rv-btn fl-back" onClick={stepBack}>
                  ← Back
                </button>
              )}
            </div>
            <h2 id="fl-title" className="ev-title">{TITLE[query.direction]}</h2>
            <div className="cell-sub">From {from}</div>
            {history.length > 0 && (
              <div className="cell-sub fl-trail">
                Trail: {[...history.map((h) => h.from), from].join(' › ')}
              </div>
            )}
            {s && (
              <div className="cell-sub">
                {[...s.hosts, ...s.addresses.filter((a) => !s.hosts.includes(a))].join(', ') || '—'}
                {s.accounts.length > 0 && ` · as ${s.accounts.join(', ')}`}
                {' · '}{query.direction === 'forward' ? `after ${s.first}` : `before ${s.last}`}
              </div>
            )}
          </div>
          <button type="button" className="up-close" aria-label="Close" onClick={onClose}>×</button>
        </header>
        <div className="up-body">
          {closedReason && <div className="map-note">{closedReason}</div>}
          {/* Started from a Timeline row: that event itself can be decided here, so any event of the
              evidence can join the attack, whether or not a lead reaches it (AT-Q2). */}
          {query.side === 'all' && query.start.events && (
            <div className="rv-actions" title={lockTitle}>
              <span className="cell-sub">This event:</span>
              <span className="rv-status">{startStatus || 'Not marked'}</span>
              <button className="rv-btn rv-accept" disabled={!!busy || !canAct || startStatus === 'Attack event'}
                      onClick={() => mark('start', query.start.events, 'attack', { kind: 'row', from, to: '' })}>
                {busy === 'start' ? 'Saving...' : 'Attack event'}
              </button>
              <button className="rv-btn" disabled={!!busy || !canAct || !startStatus}
                      onClick={() => mark('start', query.start.events, 'unreview', { kind: 'row', from, to: '' })}>
                Undo
              </button>
            </div>
          )}
          {error && <Empty>{error}</Empty>}
          {!error && !data && <Empty>Loading...</Empty>}
          {saveError && <div className="map-note map-warn">{saveError}</div>}
          {data && !data.leads.length && <Empty>Nothing in the task's evidence is linked to this {query.direction === 'forward' ? 'after' : 'before'} it.</Empty>}
          {data && data.leads.length > 0 && (
            <div className="cell-sub">
              {fmtNum(data.total)} leads, most facts first
              {data.total > data.leads.length ? ` - the first ${data.leads.length} shown` : ''}. A fact is
              something the evidence shows, never a verdict; the decision is yours.
            </div>
          )}
          {data?.leads.map((lead, i) => {
            const id = `${i}|${lead.kind}|${lead.from}|${lead.to}|${lead.port}|${lead.account}`
            const oneDay = (lead.first || '').slice(0, 10) === (lead.last || '').slice(0, 10)
            const whole = lead.events.length >= lead.count
            const shown = open === id
            return (
              <div className="rv-item fl-lead" key={id}>
                <div className="rv-head">
                  <span className="rv-status">{LINK[lead.kind]}</span>
                  <span className="mono">{lead.from} → {lead.to}{lead.port ? `:${lead.port}` : ''}</span>
                  {lead.account && <span className="mono">as {lead.account}</span>}
                  <span className="rv-n">
                    {fmtNum(lead.count)} events
                    {lead.refused ? ` · ${fmtNum(lead.refused)} refused` : ''}
                    {lead.bytes ? ` · ${fmtBytes(lead.bytes)} sent` : ''}
                  </span>
                </div>
                <div className="rv-meta">{lead.first}{lead.last !== lead.first ? ` → ${lead.last}` : ''}</div>
                <div className="fl-facts">
                  {lead.facts.length
                    ? lead.facts.map((f) => <span className="context-chip" key={f.id}>{f.text}</span>)
                    : <span className="cell-sub">No fact holds</span>}
                </div>
                {(lead.decided.attack > 0 || lead.decided.unrelated > 0) && (
                  <div className="rv-who">
                    {lead.decided.attack > 0 && `${fmtNum(lead.decided.attack)} marked attack event`}
                    {lead.decided.attack > 0 && lead.decided.unrelated > 0 && ' · '}
                    {lead.decided.unrelated > 0 && `${fmtNum(lead.decided.unrelated)} not related`}
                  </div>
                )}
                <div className="rv-actions" title={lockTitle}>
                  {oneDay && whole ? (
                    <>
                      <button className="rv-btn rv-accept" disabled={!!busy || !canAct}
                              onClick={() => mark(id, lead.events, 'attack', lead)}>
                        Attack event
                      </button>
                      <button className="rv-btn" disabled={!!busy || !canAct}
                              onClick={() => mark(id, lead.events, 'unrelated', lead)}>
                        Not related
                      </button>
                    </>
                  ) : (
                    <span className="cell-sub">
                      {oneDay ? 'Too many events to decide at once' : 'On more than one day'} - decide the events one by one
                    </span>
                  )}
                  <button className="rv-btn" aria-expanded={shown} onClick={() => setOpen(shown ? '' : id)}>
                    Events {shown ? '▴' : '▾'}
                  </button>
                  {lead.decided.attack > 0 && (
                    <>
                      <button className="rv-btn" onClick={() => follow(lead, 'forward')}>What happened next ▸</button>
                      <button className="rv-btn" onClick={() => follow(lead, 'backward')}>◂ How did it get here</button>
                    </>
                  )}
                </div>
                {shown && (
                  <LeadEvents task={task} lead={lead} version={version} busy={!!busy} canAct={canAct} lockTitle={lockTitle}
                              onMark={(e, action) => mark(`${id}#${e.case_id}#${e.row_id}`, [e], action, lead)} />
                )}
              </div>
            )
          })}
        </div>
      </aside>
    </div>
  )
}

/** A lead's events a page at a time (the server describes each page), each with its decision. */
function LeadEvents({ task, lead, version, busy, canAct, lockTitle, onMark }) {
  const [page, setPage] = useState(0)
  const [rows, setRows] = useState(null)
  const [error, setError] = useState('')
  const pages = Math.max(1, Math.ceil(lead.events.length / PAGE))
  useEffect(() => {
    let alive = true
    setError('')
    const refs = lead.events.slice(page * PAGE, (page + 1) * PAGE).map(({ case_id, row_id }) => ({ case_id, row_id }))
    getLeadEvents(task.company_id, task.project_id, refs)
      .then((d) => alive && setRows(d.events))
      .catch((err) => alive && setError(err.message))
    return () => {
      alive = false
    }
  }, [task.company_id, task.project_id, lead.events, page, version])
  if (error) return <Empty>{error}</Empty>
  if (!rows) return <Empty>Loading...</Empty>
  return (
    <>
      <div className="table-scroll fl-events-wrap">
        <table className="events-table fl-events">
          <thead>
            <tr>
              <th>time</th>
              <th>file</th>
              <th>event</th>
              <th />
              <th>raw message</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((e) => (
              <tr key={`${e.case_id}#${e.row_id}`}>
                <td className="mono">{e.ts}</td>
                <td className="mono fl-file">{e.case_file || e.case_id}</td>
                <td className="fl-ev">{e.event || ''}{e.status ? <div className="cell-sub">{e.status}</div> : null}</td>
                <td className="fl-row-actions" title={lockTitle}>
                  <button className="rv-btn rv-accept" disabled={busy || !canAct}
                          onClick={() => onMark(e, e.status === 'Attack event' ? 'unreview' : 'attack')}>
                    {e.status === 'Attack event' ? 'Undo' : 'Attack'}
                  </button>
                  {e.status !== 'Not related' && (
                    <button className="rv-btn" disabled={busy || !canAct} onClick={() => onMark(e, 'unrelated')}>
                      Not related
                    </button>
                  )}
                </td>
                <td className="raw-cell fl-raw" title={e.raw}>
                  <div className="fl-raw-text">{e.raw}</div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <div className="fl-pager">
        {pages > 1 && (
          <>
            <button className="rv-btn" disabled={page === 0} onClick={() => setPage(page - 1)}>‹ Earlier</button>
            <span className="cell-sub">Page {page + 1} of {fmtNum(pages)}</span>
            <button className="rv-btn" disabled={page + 1 >= pages} onClick={() => setPage(page + 1)}>Later ›</button>
          </>
        )}
        {lead.count > lead.events.length && (
          <span className="cell-sub">
            The first {fmtNum(lead.events.length)} in time order; a later one can be marked from its
            Timeline row (Start from here).
          </span>
        )}
      </div>
    </>
  )
}
