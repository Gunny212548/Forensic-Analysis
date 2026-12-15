import { useCallback, useId, useState } from 'react'
import { getEvents, getTaskEvents } from '../api.js'
import { LEVEL_EN, SEV_CLASS, fmtNum, safeExternalUrl } from '../format.js'
import { Empty, MitreTags } from './common.jsx'
import FollowPanel from './FollowPanel.jsx'
import ProfilePanel from './ProfilePanel.jsx'
import VirtualBody from './VirtualBody.jsx'
import { useVirtualRows } from './useVirtualRows.js'

/** Every event of the case in one scrolling box whose scrollbar stands for all of
 *  them from the start (the user, 2026-11-02: scroll, not load more). A case can
 *  hold 65k+ rows and 25k findings, so the client never asks for the whole table:
 *  only the rows in view are drawn, and the server pages they fall in are fetched
 *  as they come into view (useVirtualRows). FR-11.2: every event of the case by
 *  default, the rule matches one click away. `order` "time" is the Timeline step:
 *  every event by event time, then row, and the rule matches too (file order is
 *  "row", where the matches come most severe first). */
const TIME_STEPS = [
  { label: '5m', sec: 5 * 60 },
  { label: '15m', sec: 15 * 60 },
  { label: '30m', sec: 30 * 60 },
  { label: '1h', sec: 60 * 60 },
  { label: '6h', sec: 6 * 60 * 60 },
  { label: '24h', sec: 24 * 60 * 60 },
]

export default function EventsTable({ caseId, task = null, order = 'row', closedReason = '', onChanged = null }) {
  const fieldId = useId()
  const [flagged, setFlagged] = useState(false)
  // The behaviour profile open above the table, if any: { kind, value }.
  const [profile, setProfile] = useState(null)
  // The event-time window applied: { since, until }, GMT+7, '' = open at that end.
  const [win, setWin] = useState({ since: '', until: '' })
  const [sinceInput, setSinceInput] = useState('')
  const [untilInput, setUntilInput] = useState('')
  const [stepSec, setStepSec] = useState(15 * 60)
  const [search, setSearch] = useState('')
  const [searchInput, setSearchInput] = useState('')
  const [fileFilter, setFileFilter] = useState('')
  const [winError, setWinError] = useState('')
  // A walk started from one Timeline row (FollowPanel, attack_tracking.md AT-Q2), or null.
  const [following, setFollowing] = useState(null)
  const startFrom = task
    ? (e) => setFollowing({
        query: { start: { events: [{ case_id: e.case_id, row_id: e.row_id }] }, direction: 'forward', side: 'all' },
        label: `${e.event || 'event'} at ${e.ts || e.ts_raw || ''} (${e.case_file || e.case_id})`,
      })
    : null

  // `task` ({ company_id, project_id }): the task's Timeline - every event of every case of it
  // in event time, each naming its file (docs/specs/task_flow.md); else one case's events.
  const fetchPage = useCallback(
    (offset, limit) => (task
      ? getTaskEvents(task.company_id, task.project_id, { limit, offset, flagged, ...win, q: search, caseId: fileFilter })
      : getEvents(caseId, { limit, offset, flagged, order, ...win, q: search })),
    [caseId, task?.company_id, task?.project_id, flagged, order, win, search, fileFilter], // eslint-disable-line react-hooks/exhaustive-deps
  )
  const scope = task ? `${task.company_id}/${task.project_id}` : caseId
  const v = useVirtualRows(
    fetchPage,
    (d) => d.events,
    `${scope}|${flagged}|${order}|${win.since}|${win.until}|${search}|${fileFilter}`,
  )
  const data = v.meta

  // A profile is the case's own (profiles.py): on a task, the case the clicked row came from.
  const showProfile = (kind, value, rowCase, rowFile) =>
    setProfile({ kind, value, caseId: rowCase || caseId, caseFile: rowFile || '' })
  const caseHref = task
    ? (cid) => `#/tasks/${encodeURIComponent(task.company_id)}/${encodeURIComponent(task.project_id)}/cases/${encodeURIComponent(cid)}`
    : null

  // With step=1 the browser drops ":00" seconds from the value; put them back, or
  // "To 10:15:00" would be read as the whole minute (routers/cases.py _when).
  const fullIso = (val) => (val && val.length === 16 ? `${val}:00` : val || '')

  function applyFilters(e) {
    e.preventDefault()
    const since = fullIso(sinceInput)
    const until = fullIso(untilInput)
    const q = searchInput.trim()
    if (since && until && since > until) {
      setWinError('"From" is after "To"')
      return
    }
    setWinError('')
    setSinceInput(since)
    setUntilInput(until)
    setWin({ since, until })
    setSearch(q)
  }

  function clearFilters() {
    setWinError('')
    setSinceInput('')
    setUntilInput('')
    setWin({ since: '', until: '' })
    setSearch('')
    setSearchInput('')
    setFileFilter('')
  }

  const windowed = !!(win.since || win.until)
  const filtered = windowed || !!search || !!fileFilter
  const first = toLocalInput(data?.ts_first)
  const last = toLocalInput(data?.ts_last)
  const taskFiles = task ? (data?.cases || []) : []

  /** Adjust the time window in one click, anchored on From:
   *  - 'add'      (+): add step to To (starting from From when To is empty)
   *  - 'subtract' (−): subtract step from To down to From; when To is empty or equals From,
   *                    step backwards from From -> [From - step, From]
   *  - 'prev'     (‹): shift the window earlier by step
   *  - 'next'     (›): shift the window later by step */
  function adjustWindow(mode) {
    const deltaMs = stepSec * 1000
    const sMs = parseLocalIso(fullIso(sinceInput))
    const uMs = parseLocalIso(fullIso(untilInput))
    const fMs = parseLocalIso(first)
    const lMs = parseLocalIso(last)

    let nextS = sMs
    let nextU = uMs

    if (mode === 'add') {
      if (sMs != null && uMs != null) {
        nextS = sMs
        nextU = Math.max(uMs, sMs) + deltaMs
      } else if (sMs != null) {
        nextS = sMs
        nextU = sMs + deltaMs
      } else if (uMs != null) {
        nextU = uMs + deltaMs
      } else if (fMs != null) {
        nextS = fMs
        nextU = lMs != null ? Math.min(fMs + deltaMs, lMs) : fMs + deltaMs
      } else if (lMs != null) {
        nextS = lMs
        nextU = lMs + deltaMs
      } else {
        return
      }
    } else if (mode === 'subtract') {
      if (sMs != null && uMs != null) {
        if (uMs > sMs) {
          nextS = sMs
          nextU = Math.max(sMs, uMs - deltaMs)
        } else {
          nextS = sMs - deltaMs
          nextU = sMs
        }
      } else if (sMs != null) {
        nextS = sMs - deltaMs
        nextU = sMs
      } else if (uMs != null) {
        nextU = uMs - deltaMs
      } else if (lMs != null) {
        nextS = fMs != null ? Math.max(lMs - deltaMs, fMs) : lMs - deltaMs
        nextU = lMs
      } else if (fMs != null) {
        nextS = fMs - deltaMs
        nextU = fMs
      } else {
        return
      }
    } else if (mode === 'prev' || mode === 'next') {
      const sign = mode === 'next' ? 1 : -1
      if (sMs != null || uMs != null) {
        if (sMs != null) nextS = sMs + sign * deltaMs
        if (uMs != null) nextU = uMs + sign * deltaMs
      } else if (fMs != null && lMs != null) {
        if (mode === 'next') {
          nextS = fMs
          nextU = Math.min(fMs + deltaMs, lMs)
        } else {
          nextS = Math.max(lMs - deltaMs, fMs)
          nextU = lMs
        }
      } else {
        return
      }
    }

    const since = nextS != null ? formatLocalIso(nextS) : ''
    const until = nextU != null ? formatLocalIso(nextU) : ''
    setWinError('')
    setSinceInput(since)
    setUntilInput(until)
    setWin({ since, until })
    setSearch(searchInput.trim())
  }

  const canStepTime = !!(sinceInput || untilInput || first || last)
  const stepLabel = TIME_STEPS.find((s) => s.sec === stepSec)?.label || '15m'

  const toggle = (
    <form className="ev-toolbar" onSubmit={applyFilters}>
      <div className="ev-toolbar-row">
        <div className="seg" role="group" aria-label="Event filter">
          <button type="button" className={!flagged ? 'on' : ''} aria-pressed={!flagged} onClick={() => setFlagged(false)}>
            All events
          </button>
          <button type="button" className={flagged ? 'on' : ''} aria-pressed={flagged} onClick={() => setFlagged(true)}>
            Flagged only
          </button>
        </div>
        {taskFiles.length > 1 && (
          <select
            className="ev-file-select"
            aria-label="Evidence file"
            value={fileFilter}
            onChange={(e) => setFileFilter(e.target.value)}
          >
            <option value="">All files ({taskFiles.length})</option>
            {taskFiles.map((c) => (
              <option key={c.case_id} value={c.case_id}>
                {c.case_file || c.case_id}
              </option>
            ))}
          </select>
        )}
        <input
          type="search"
          name="q"
          className="ev-search"
          maxLength={200}
          value={searchInput}
          onChange={(e) => setSearchInput(e.target.value)}
          placeholder="Search IP, account, host, raw..."
          aria-label="Search events"
        />
        <button type="submit" className="secondary">Filter</button>
        {filtered && (
          <button type="button" className="secondary" onClick={clearFilters}>
            Clear
          </button>
        )}
      </div>
      {/* Event-time window (GMT+7, as every time on the page); both ends inclusive. */}
      <div className="ev-toolbar-row ev-toolbar-time time-window">
        <span className="tw-field">
          <label htmlFor={`${fieldId}-since`}>From</label>
          <input
            id={`${fieldId}-since`}
            name="since"
            type="datetime-local"
            step="1"
            value={sinceInput}
            onChange={(e) => setSinceInput(e.target.value)}
            min={first}
            max={last}
          />
        </span>
        <span className="tw-field">
          <label htmlFor={`${fieldId}-until`}>To</label>
          <input
            id={`${fieldId}-until`}
            name="until"
            type="datetime-local"
            step="1"
            value={untilInput}
            onChange={(e) => setUntilInput(e.target.value)}
            min={first}
            max={last}
          />
        </span>
        <div className="tw-stepper" role="group" aria-label="Adjust time range">
          <button
            type="button"
            className="tw-step-btn"
            disabled={!canStepTime}
            title={`Shift range earlier by ${stepLabel}`}
            aria-label="Shift time range earlier"
            onClick={() => adjustWindow('prev')}
          >
            ‹
          </button>
          <button
            type="button"
            className="tw-step-btn"
            disabled={!canStepTime}
            title={`Subtract ${stepLabel} from To (or step back from From)`}
            aria-label="Subtract time step"
            onClick={() => adjustWindow('subtract')}
          >
            −
          </button>
          <select
            className="tw-step-select"
            aria-label="Time range step"
            value={stepSec}
            onChange={(e) => setStepSec(Number(e.target.value))}
          >
            {TIME_STEPS.map((s) => (
              <option key={s.sec} value={s.sec}>{s.label}</option>
            ))}
          </select>
          <button
            type="button"
            className="tw-step-btn"
            disabled={!canStepTime}
            title={`Add ${stepLabel} to To from From`}
            aria-label="Add time step"
            onClick={() => adjustWindow('add')}
          >
            +
          </button>
          <button
            type="button"
            className="tw-step-btn"
            disabled={!canStepTime}
            title={`Shift range later by ${stepLabel}`}
            aria-label="Shift time range later"
            onClick={() => adjustWindow('next')}
          >
            ›
          </button>
        </div>
        <span className="cell-sub">GMT+7</span>
        {winError && <span className="status-line err">{winError}</span>}
      </div>
    </form>
  )
  const between =
    (search ? ` matching "${search}"` : '') +
    (windowed
      ? ` between ${win.since ? win.since.replace('T', ' ') : 'the first event'} and ${win.until ? win.until.replace('T', ' ') : 'the last'}`
      : '')

  let body
  if (v.error && !data) body = <Empty>Could not load: {v.error}</Empty>
  else if (!data) body = <Empty>Loading...</Empty>
  else if (!v.total) {
    body = (
      <Empty>
        {filtered
          ? `No ${flagged ? 'flagged ' : ''}events${between || ' match these filters'}`
          : flagged
            ? 'The rule engine flagged nothing in this file'
            : 'No events in this file'}
      </Empty>
    )
  } else {
    body = (
      <>
        <Empty style={{ paddingBottom: 8 }}>
          {/* Flagged: a line per rule match - an event two rules matched is two lines
              (gotcha #6), so the lines outnumber the events flagged. */}
          {flagged
            ? `${fmtNum(v.total)} rule matches on ${fmtNum(data.flagged_count)} of ${fmtNum(data.total_rows)} events${between}, ${order === 'time' ? 'in time order' : 'most severe first'}`
            : `${fmtNum(v.total)} events${between} (${fmtNum(data.flagged_count)} flagged)`}
          {/* A window can only hold an event whose time was read (db.time_window). */}
          {windowed ? ' - events with no readable time are left out' : ''}
          {v.error ? ` - could not load some of them: ${v.error}` : ''}
        </Empty>
        {/* One line a row; the box scrolls both ways and its scrollbar is the whole list. */}
        <div className="events-scroll" ref={v.box} onScroll={v.onScroll}>
          {flagged ? <FlaggedRows v={v} onProfile={showProfile} showFile={!!task} caseHref={caseHref} />
            : <AllRows v={v} onProfile={showProfile} showFile={!!task} caseHref={caseHref} onStart={startFrom} />}
        </div>
      </>
    )
  }

  return (
    <>
      {toggle}
      {profile && (
        <ProfilePanel caseId={profile.caseId} caseFile={profile.caseFile} kind={profile.kind} value={profile.value}
                      onClose={() => setProfile(null)} />
      )}
      {following && (
        <FollowPanel task={task} start={following.query} label={following.label} closedReason={closedReason}
                     onClose={() => setFollowing(null)} onChanged={onChanged} />
      )}
      {body}
    </>
  )
}

/** "2020-11-03 22:50:18.511369+07:00" (how the API writes a time) as a
 *  datetime-local value, "2020-11-03T22:50:18" - the zone is GMT+7 on both sides. */
function toLocalInput(ts) {
  if (!ts) return undefined
  const m = /^(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2}:\d{2})/.exec(ts)
  return m ? `${m[1]}T${m[2]}` : undefined
}

/** Parse "YYYY-MM-DDTHH:MM(:SS)" in UTC arithmetic so browser TZ / DST never shifts GMT+7 times. */
function parseLocalIso(val) {
  if (!val) return null
  const m = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})(?::(\d{2}))?/.exec(val)
  if (!m) return null
  return Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +(m[6] || 0))
}

function formatLocalIso(ms) {
  const d = new Date(ms)
  const p = (n) => String(n).padStart(2, '0')
  return `${d.getUTCFullYear()}-${p(d.getUTCMonth() + 1)}-${p(d.getUTCDate())}T${p(d.getUTCHours())}:${p(d.getUTCMinutes())}:${p(d.getUTCSeconds())}`
}

/** SigmaHQ rules that mark this event without making it a suggestion - medium and below,
 *  threat hunting, or the twin of one of our rules (docs/specs/sigma_windows.md S-D4, S-D7).
 *  Each names its author, as the Detection Rule License 1.1 asks of every match.
 *  Beside the event type, on its line: every row of the list is one line high. */
function SigmaMarks({ marks }) {
  if (!marks || !marks.length) return null
  return (
    <span className="sigma-marks">
      {marks.map((m) => {
        const safe = safeExternalUrl(m.url)
        const cls = `sigma-mark sev-tag sev-tag-${m.level}`
        const tip = `SigmaHQ rule by ${m.author || 'unknown author'} (Detection Rule License 1.1)` +
          (m.twin_of ? ` - the same events ${m.twin_of} decides` : '')
        return safe ? (
          <a key={m.rid} href={safe} target="_blank" rel="noreferrer noopener" className={cls} title={tip}>
            {m.title}
          </a>
        ) : (
          <span key={m.rid} className={cls} title={tip}>{m.title}</span>
        )
      })}
    </span>
  )
}

function AllRows({ v, onProfile, showFile, caseHref = null, onStart = null }) {
  return (
    <table className="events-table vlist">
      <thead>
        <tr>
          <th>time</th>
          {showFile && <th>file</th>}
          <WhoHeads />
          <th>event</th>
          <th>verdict</th>
          <th>application</th>
          <th>context</th>
          <th>raw message</th>
        </tr>
      </thead>
      <VirtualBody
        v={v}
        cols={showFile ? 11 : 10}
        row={(e, i, ref) => (
          <tr key={i} ref={ref} data-i={i}>
            {/* ts is the parsed GMT+7 event time; ts_raw is the source text,
                shown only when nothing parsed (CLAUDE.md gotcha #21). */}
            <td>
              {e.ts || e.ts_raw || ''}
              {/* A Check Point update log repeats a connection already logged: nothing to start from. */}
              {onStart && e.row_id != null && e.action !== 'log_update' && (
                <div>
                  <button type="button" className="link-btn fl-start" title="Follow what this event led to"
                          onClick={() => onStart(e)}>
                    Start from here
                  </button>
                </div>
              )}
            </td>
            {showFile && <FileCell e={e} caseHref={caseHref} />}
            <WhoCells e={e} onProfile={onProfile} />
            {/* Layer A: the event type, named by the server (db.EVENT_TYPES)
                so the table and the MCP tools use the same words. */}
            <td>
              {e.event || ''}
              <SigmaMarks marks={e.sigma} />
            </td>
            <td>{e.verdict || ''}</td>
            <td>
              {e.app || ''}
              {e.risk != null ? ` · risk ${e.risk}/5` : ''}
            </td>
            {/* Layer C: facts about the event, never a verdict (db.list_raw). */}
            <td>
              {(e.context || []).map((c) => (
                <span key={c} className="context-chip">
                  {c}
                </span>
              ))}
            </td>
            {/* The whole record on one line - the box scrolls sideways to it. */}
            <td className="raw-cell">{e.raw || ''}</td>
          </tr>
        )}
      />
    </table>
  )
}

/** The evidence file a task's event came from; it opens that file's evidence panel. */
function FileCell({ e, caseHref = null }) {
  const label = e.case_file || e.case_id || ''
  return (
    <td className="mono" title={label}>
      {caseHref && e.case_id ? (
        <a className="table-link" href={caseHref(e.case_id)}>{label}</a>
      ) : (
        label
      )}
    </td>
  )
}

/** Where an event happened and who was in it - the same four columns in both tables. */
function WhoHeads() {
  return (
    <>
      <th title="The computer or device that wrote this record - a Windows event's Computer, a syslog line's host, a FortiGate's devname. Not the destination.">
        host
      </th>
      <th>source</th>
      <th>destination</th>
      <th>account</th>
    </>
  )
}

function WhoCells({ e, onProfile }) {
  return (
    <>
      {/* The machine that logged it (raw_events.hostname); empty where the log has none. */}
      <td className="mono">{e.hostname || ''}</td>
      <td>
        {/* Opens the address's or account's behaviour profile above the table. */}
        {e.srcip ? (
          <button type="button" className="link-btn mono" onClick={() => onProfile('source', e.srcip, e.case_id, e.case_file)}>
            {e.srcip}
          </button>
        ) : (
          ''
        )}
      </td>
      <td>{e.dstip || ''}</td>
      <td>
        {e.username ? (
          <button type="button" className="link-btn mono" onClick={() => onProfile('account', e.username, e.case_id, e.case_file)}>
            {e.username}
          </button>
        ) : (
          ''
        )}
      </td>
    </>
  )
}

/** One line per rule match: the event's time, where and who, then what the rule said. */
function FlaggedRows({ v, onProfile, showFile, caseHref = null }) {
  return (
    <table className="events-table vlist">
      <thead>
        <tr>
          <th>time</th>
          {showFile && <th>file</th>}
          <WhoHeads />
          <th>rule</th>
          <th>level</th>
          <th>description</th>
          <th>mitre</th>
          <th>raw message</th>
        </tr>
      </thead>
      <VirtualBody
        v={v}
        cols={showFile ? 11 : 10}
        row={(e, i, ref) => (
          <tr key={i} ref={ref} data-i={i}>
            <td>{e.ts || e.ts_raw || ''}</td>
            {showFile && <FileCell e={e} caseHref={caseHref} />}
            <WhoCells e={e} onProfile={onProfile} />
            <td className="mono">{e.rid || ''}</td>
            <td className={SEV_CLASS[e.level] || ''}>{LEVEL_EN[e.level] || ''}</td>
            <td>{e.descr || ''}</td>
            <td>
              <MitreTags list={e.mitre} />
            </td>
            <td className="raw-cell">{e.raw || ''}</td>
          </tr>
        )}
      />
    </table>
  )
}
