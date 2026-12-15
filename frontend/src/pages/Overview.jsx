import { useCallback, useEffect, useRef, useState } from 'react'
import { getOverview } from '../api.js'
import { LEVEL_EN, SEV_LABEL, ago, fmtNum } from '../format.js'
import {
  AreaCard, Badge, IconTile, Section,
} from '../components/cards.jsx'
import { RuleOptimizePanel } from '../components/AiForensicPanels.jsx'
import { useAccess } from '../permissions.js'

const POLL_MS = 15000
const SEVS = ['critical', 'high', 'medium', 'low']
const SEV_EN = { ...LEVEL_EN, ...SEV_LABEL, informational: 'Informational' }
const SEV_TONE = { critical: 'danger', high: 'warn', medium: 'info', low: 'muted' }
const ROLE_EN = { sources: 'source', destinations: 'destination', accounts: 'account' }
const ROLE_ICON = { sources: 'server', destinations: 'globe', accounts: 'user' }

/** Where a link to a case goes (gotcha #88): its task's step, or - no step - the file's
 *  evidence panel on the task; a case in no task opens its customer's page, to move it into
 *  one. Read from the overview's own case list, so no link goes through the old
 *  #/case/<id> redirect (it asked the server for the case first). */
function caseLinker(cases) {
  const at = new Map((cases || []).map((m) => [m.case_id, m]))
  return (caseId, step) => {
    const m = at.get(caseId)
    if (!m) return '#/tasks'
    if (!m.project_id) return m.company_id ? `#/customers/${m.company_id}` : '#/tasks'
    const base = `#/tasks/${m.company_id}/${m.project_id}`
    return step ? `${base}/${step}` : `${base}/cases/${encodeURIComponent(caseId)}`
  }
}

/** The Overview, redesigned 2026-10-19 at the user's request and laid out like
 *  SOCRadar's report since 2026-10-27 (CLAUDE.md). It answers three
 *  questions in this order: what is waiting for me (the attention row), how are
 *  we doing (the summary card, the detection areas, severity, top affected)
 *  and what do I open next (the most urgent findings, recent activity).
 *
 *  Every figure comes from GET /api/overview - never a placeholder - and every
 *  tile that counts something links to where it can be worked. What used to be
 *  here and now lives elsewhere: the findings table is the Findings page, the
 *  case list is Customers, the ATT&CK technique list is waiting for its own page. */
export default function Overview({ companyId }) {
  return companyId ? <CustomerDashboard companyId={companyId} /> : <ChooseCustomer />
}

/** The Dashboard with no customer chosen: a card per customer, each with that customer's own
 *  figures - tasks open, suggestions to review and the worst of them, attack events confirmed,
 *  how much is decided, where its tasks stand, its evidence and its last upload. There is no
 *  Dashboard of every customer together (the user, 2026-11-24: "จะไม่มี Dashboard ที่เอาข้อมูล
 *  ลูกค้ามารวมกัน"): no figure here adds one customer's to another's. Then (the same day) "บอก
 *  รายละเอียดมากขึ้น" - more about each. Nothing is chosen for the analyst: a card opens that
 *  customer's Dashboard. Worst not decided first, as the Customers page orders them. */
function NewTaskAction() {
  const { can, why } = useAccess()
  if (can('project:create')) {
    return <a className="btn-primary" href="#/tasks/new">+ New task</a>
  }
  return (
    <button type="button" className="btn-primary" disabled title={why('project:create') || undefined}>
      + New task
    </button>
  )
}

function ChooseCustomer() {
  const { can } = useAccess()
  const [data, setData] = useState(null)
  const [error, setError] = useState('')
  const [query, setQuery] = useState('')
  const abortRef = useRef(null)
  useEffect(() => {
    const load = () => {
      abortRef.current?.abort()
      const ac = new AbortController()
      abortRef.current = ac
      getOverview(undefined, undefined, { signal: ac.signal })
        .then((d) => {
          if (ac.signal.aborted) return
          setData(d)
          setError('')
        })
        .catch((err) => {
          if (err?.name !== 'AbortError') setError(err.message)
        })
    }
    load()
    const t = setInterval(() => {
      if (!document.hidden) load()
    }, POLL_MS)
    return () => {
      clearInterval(t)
      abortRef.current?.abort()
    }
  }, [])
  const rows = (data?.by_customer || []).filter((r) => r.company_id)
  const needle = query.trim().toLowerCase()
  const shown = needle ? rows.filter((r) => (r.name || '').toLowerCase().includes(needle)) : rows
  const stageName = Object.fromEntries((data?.task_stages || []).map((x) => [x.id, x.name]))
  return (
    <section className="page ov">
      <div className="top-bar">
        <div>
          <h1>Dashboard</h1>
          <div className="subtitle">One customer at a time - open a customer for its investigations and threat overview</div>
        </div>
        <div className="actions">
          {rows.length > 4 && (
            <input
              type="search"
              className="ev-search"
              maxLength={120}
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Filter customers..."
              aria-label="Filter customers"
            />
          )}
          <NewTaskAction />
        </div>
      </div>
      {error && !data && <div className="panel empty">Could not load the customers: {error}</div>}
      {error && data && <div className="status-line err" role="alert">Could not refresh: {error}</div>}
      {!error && !data && <div className="empty">Loading...</div>}
      {data && !rows.length && (
        <div className="panel empty">
          No customer yet{can('customer:manage') ? <> - start one with <a href="#/tasks/new">+ New task</a></> : ' - ask a manager to start the first task'}
        </div>
      )}
      {data && rows.length > 0 && !shown.length && (
        <div className="panel empty">No customer matches &quot;{query.trim()}&quot;.</div>
      )}
      <div className="ov-cards">
        {shown.map((r) => (
          <CustomerCard key={r.company_id} r={r} stageName={stageName} />
        ))}
      </div>
    </section>
  )
}

/** One customer's card: its own figures only, focused on urgency, progress and blockers. */
function CustomerCard({ r, stageName }) {
  const decided = r.reviewable - r.unreviewed
  const share = r.reviewable ? Math.round((decided / r.reviewable) * 100) : 0
  const stages = Object.entries(r.task_stages || {})
  const blockers = [
    r.inferred_files > 0 && `${fmtNum(r.inferred_files)} ${r.inferred_files === 1 ? 'mapping' : 'mappings'} to confirm`,
    r.failed_cases > 0 && `${fmtNum(r.failed_cases)} ${r.failed_cases === 1 ? 'file' : 'files'} failed`,
    r.attention_count > 0 && `${fmtNum(r.attention_count)} evidence ${r.attention_count === 1 ? 'problem' : 'problems'}`,
  ].filter(Boolean)
  const severeBlocker = r.failed_cases > 0 || r.attention_count > 0
  const accentTone = r.highest || (r.reviewable ? 'ok' : 'muted')
  return (
    <a className={`ov-card ov-card-sev-${accentTone}`} href={`#/dashboard/${encodeURIComponent(r.company_id)}`}>
      <div className="ov-card-head">
        <IconTile icon="customers" tone={r.highest ? SEV_TONE[r.highest] || 'muted' : 'ok'} />
        <div className="ov-card-title">
          <div className="ov-card-name">{r.name}</div>
          <div className="ov-card-sub">{r.last_upload ? `Last upload ${ago(r.last_upload)}` : 'No upload yet'}</div>
        </div>
        {r.highest ? (
          <span className={`sev-tag sev-tag-${r.highest}`} title="the worst suggestion not decided">
            {SEV_EN[r.highest]}
          </span>
        ) : (
          <Badge tone={r.reviewable ? 'ok' : 'muted'}>{r.reviewable ? 'All decided' : 'Nothing suggested'}</Badge>
        )}
      </div>
      <div className="ov-card-figs">
        <div><strong>{fmtNum(r.open_tasks)}</strong><span>Open tasks of {fmtNum(r.tasks)}</span></div>
        <div className={r.unreviewed ? `tone-${SEV_TONE[r.highest] || 'muted'}` : ''}>
          <strong>{fmtNum(r.unreviewed)}</strong><span>To review</span>
        </div>
        <div><strong>{fmtNum(r.confirmed)}</strong><span>Confirmed attacks</span></div>
      </div>
      {r.reviewable > 0 && (
        <div className="ov-card-line">
          <div className="ov-card-label">Decided <span className="mono">{share}%</span></div>
          <div className="ov-card-meter" role="img" aria-label={`${decided} of ${r.reviewable} decided`}>
            <span style={{ width: `${share}%` }} />
          </div>
        </div>
      )}
      <div className="ov-stage-pills">
        {stages.length ? stages.map(([id, n]) => (
          <span key={id} className="ov-stage-pill">
            {stageName[id] || id} <strong className="mono">{fmtNum(n)}</strong>
          </span>
        )) : <span className="cell-sub">No task yet</span>}
      </div>
      {blockers.length > 0 && (
        <div className={`ov-card-blocker${severeBlocker ? ' is-bad' : ''}`}>
          {blockers.join(' · ')}
        </div>
      )}
      <div className="ov-card-more">Open dashboard →</div>
    </a>
  )
}

/** One customer's Dashboard — never mixes unrelated tasks into combined charts:
 *  - Multi-task tabs ("Open tasks (N)" / "Closed (K)") show separate per-task cards only.
 *  - Single-task tabs show that one task's isolated Hero, daily chart, Top affected, areas, ATT&CK and Top rules. */
function CustomerDashboard({ companyId }) {
  // 'auto' -> server defaults to 'open' when open tasks exist (else 'all');
  // 'open' | 'closed' | 'task:<project_id>' reflects an explicit 1-click tab choice (reset on customer change / reload).
  const [tabChoice, setTabChoice] = useState('auto')
  const [data, setData] = useState(null)
  const [error, setError] = useState('')
  const abortRef = useRef(null)

  useEffect(() => {
    setTabChoice('auto')
    setData(null)
  }, [companyId])

  const selectedProjectId = tabChoice.startsWith('task:') ? tabChoice.slice(5) : undefined
  const requestedScope = selectedProjectId ? undefined : (tabChoice === 'closed' ? 'all' : tabChoice)

  const load = useCallback(async () => {
    abortRef.current?.abort()
    const ac = new AbortController()
    abortRef.current = ac
    try {
      const next = await getOverview(companyId, selectedProjectId, { scope: requestedScope, signal: ac.signal })
      if (ac.signal.aborted) return
      setData(next)
      setError('')
    } catch (err) {
      if (err?.name !== 'AbortError') setError(err.message)
    }
  }, [companyId, selectedProjectId, requestedScope])

  useEffect(() => {
    setError('')
    load()
    const t = setInterval(() => {
      if (!document.hidden) load()
    }, POLL_MS)
    return () => {
      clearInterval(t)
      abortRef.current?.abort()
    }
  }, [load])

  if (error && !data) return <div className="panel empty">Could not load the overview: {error}</div>
  if (!data) return <div className="empty">Loading...</div>

  const t = data.totals
  const scoped = (data.customer_options || []).find((c) => c.company_id === data.company_id)
  const customerName = scoped ? scoped.name : companyId
  const projectOptions = data.project_options || []
  const openTasks = projectOptions.filter((p) => p.status !== 'closed')
  const closedTasks = projectOptions.filter((p) => p.status === 'closed')
  const selectedProject = selectedProjectId
    ? projectOptions.find((p) => p.project_id === selectedProjectId) || { project_id: selectedProjectId, name: selectedProjectId, status: 'open' }
    : null

  // Determine the active view mode:
  // - Single task ('task'): when user clicked a task tab, OR when only 1 open task exists on initial load,
  //   OR when 0 open tasks and only 1 closed task exists. Charts are ALWAYS isolated to that 1 task.
  // - Open tasks list ('open'): when 2+ open tasks exist and no single task is selected (separate cards only, NO combined charts).
  // - Closed tasks list ('closed'): when user clicked Closed tab or 0 open tasks & 2+ closed tasks (separate cards only).
  let activeTask = selectedProject
  let activeView = 'task'
  if (!activeTask) {
    if (tabChoice === 'closed') {
      activeView = 'closed'
    } else if (openTasks.length === 1) {
      activeTask = openTasks[0]
      activeView = 'task'
    } else if (openTasks.length > 1) {
      activeView = 'open'
    } else if (closedTasks.length === 1) {
      activeTask = closedTasks[0]
      activeView = 'task'
    } else if (closedTasks.length > 1) {
      activeView = 'closed'
    } else {
      activeView = 'empty'
    }
  }

  const listRows = activeView === 'open'
    ? (data.by_project || []).filter((p) => p.status !== 'closed')
    : activeView === 'closed'
      ? (data.by_project || []).filter((p) => p.status === 'closed')
      : []

  const sevTotals = Object.fromEntries(
    SEVS.map((s) => [s, data.areas.reduce((n, a) => n + (a.total[s] || 0), 0)]),
  )
  const caseHref = caseLinker(data.cases)
  const attentionFiles = data.attention_files || []
  const inferredFiles = attentionFiles.filter((a) => a.inferred)
  const otherFileWarnings = attentionFiles.filter((a) => !a.inferred)
  const criticalHref = activeTask
    ? `#/tasks/${encodeURIComponent(data.company_id)}/${encodeURIComponent(activeTask.project_id)}/attack-events`
    : (data.review_case ? caseHref(data.review_case, 'attack-events') : '#/tasks')
  const todo = [
    { n: t.critical_undecided, label: 'critical findings not decided', href: criticalHref },
    { n: inferredFiles.length,
      label: inferredFiles.length === 1 ? 'inferred mapping to confirm' : 'inferred mappings to confirm',
      href: inferredFiles.length ? caseHref(inferredFiles[0].case_id) : '#/tasks' },
    { n: t.failed_cases, label: 'evidence failed', href: data.failed_case ? caseHref(data.failed_case) : '#/tasks' },
    { n: data.attention.length, label: 'evidence problems',
      href: data.attention.length ? caseHref(data.attention[0].case_id) : '#/tasks' },
    { n: otherFileWarnings.length,
      label: otherFileWarnings.length === 1 ? 'file reading warning' : 'file reading warnings',
      href: otherFileWarnings.length ? caseHref(otherFileWarnings[0].case_id) : '#/tasks' },
  ].filter((x) => x.n > 0)
  const bad = t.critical_undecided > 0 || t.failed_cases > 0 || data.attention.length > 0
  const highest = SEVS.find((s) => sevTotals[s] > 0)
  const fileAlerts = [
    ...(data.attention || []).map((a) => ({ ...a, bad: true })),
    ...inferredFiles.map((a) => ({ ...a, bad: false })),
  ]
  const hasAttention = todo.length > 0 || fileAlerts.length > 0
  const sevBadge = t.unreviewed ? (
    <Badge tone={SEV_TONE[highest] || 'muted'}>Highest: {SEV_EN[highest] || '—'}</Badge>
  ) : (
    <Badge tone="ok">{t.reviewable ? 'All decided' : 'Nothing suggested'}</Badge>
  )

  return (
    <section className="page ov">
      <div className="top-bar">
        <div>
          <div className="back-link">
            <a href="#/dashboard">Dashboard</a> › {customerName}
          </div>
          <h1>{customerName}</h1>
          <div className="subtitle">
            <span className="live-dot" />{' '}
            {t.last_upload ? `Last upload ${ago(t.last_upload)}` : 'No upload yet'} · updated {ago(data.generated_at)}
          </div>
        </div>
        <div className="actions">
          <select
            className="ov-customer"
            aria-label="Customer"
            value={data.company_id || ''}
            onChange={(e) => {
              window.location.hash = `#/dashboard/${e.target.value}`
            }}
          >
            {(data.customer_options || []).map((c) => (
              <option key={c.company_id} value={c.company_id}>
                {c.name}
              </option>
            ))}
          </select>
          <button type="button" className="secondary" onClick={load}>
            Refresh
          </button>
          <NewTaskAction />
        </div>
      </div>

      {error && <div className="status-line err" role="alert">Could not refresh the overview: {error}</div>}

      {/* 1-click Task Tabs: open tasks list (separate cards) or any individual task (isolated charts) */}
      {projectOptions.length > 0 && (
        <TaskTabs
          companyId={data.company_id}
          openTasks={openTasks}
          closedTasks={closedTasks}
          activeView={activeView}
          activeTask={activeTask}
          onSelect={setTabChoice}
        />
      )}

      {activeView === 'empty' && (
        <div className="panel empty">
          No task yet for {customerName}. Start an investigation with + New task above.
        </div>
      )}

      {(activeView === 'open' || activeView === 'closed') && (
        <TaskCardGrid
          companyId={data.company_id}
          kind={activeView}
          rows={listRows}
          areas={data.areas}
          unfiled={activeView === 'open' ? (data.unfiled_cases || 0) : 0}
          onInspect={(pid) => setTabChoice(`task:${pid}`)}
        />
      )}

      {activeView === 'task' && activeTask && (
        <>
          {/* Unified Hero Status Card — strictly for this single task */}
          <div className="panel ov-hero">
            <div className="ov-hero-top">
              <div className="ov-hero-main">
                <div className="ov-hero-lead">
                  <IconTile icon="shield-alert" tone={t.unreviewed ? SEV_TONE[highest] || 'muted' : 'ok'} />
                  <div>
                    <div className="ui-kicker">To review</div>
                    <div className="ov-hero-num-row">
                      <strong className={`ov-hero-num${t.unreviewed ? ` tone-${SEV_TONE[highest] || 'muted'}` : ''}`}>
                        {fmtNum(t.unreviewed)}
                      </strong>
                      {sevBadge}
                    </div>
                  </div>
                </div>
                <DecisionBar d={data.decisions} total={t.reviewable} compact />
              </div>

              <div className="ov-hero-stats">
                <div className="ov-hero-stat" title="Status of the selected task">
                  <div className="ov-hero-stat-label">Task status</div>
                  <div className="ov-hero-stat-val">
                    <Badge tone={activeTask.status === 'closed' ? 'ok' : 'info'}>
                      {activeTask.status === 'closed' ? 'Closed' : 'Open'}
                    </Badge>
                  </div>
                </div>
                <div className="ov-hero-stat" title="Suggestions accepted (or accepted with a change) as part of an attack">
                  <div className="ov-hero-stat-label">Confirmed attacks</div>
                  <div className={`ov-hero-stat-val mono${t.confirmed ? ' tone-danger' : ''}`}>
                    {fmtNum(t.confirmed)}
                  </div>
                </div>
                <div className="ov-hero-stat" title="Evidence files processed and ready for analysis">
                  <div className="ov-hero-stat-label">Files processed</div>
                  <div className="ov-hero-stat-val mono">
                    {fmtNum(t.ready)} <span className="muted">/ {fmtNum(t.cases)}</span>
                  </div>
                </div>
              </div>
            </div>

            {hasAttention && (
              <div className={`ov-hero-attn${bad ? ' is-bad' : ''}`} role={bad ? 'alert' : 'status'}>
                {todo.length > 0 && (
                  <div className="ov-hero-attn-links">
                    {todo.map((x) => (
                      <a key={x.label} href={x.href}>
                        <strong>{fmtNum(x.n)}</strong> {x.label}
                      </a>
                    ))}
                  </div>
                )}
                {fileAlerts.length > 0 && (
                  <ul className="ov-hero-attn-files">
                    {fileAlerts.slice(0, 5).map((a) => (
                      <li key={`${a.case_id}|${a.file}|${a.reason}`} className={a.bad ? 'is-bad' : ''}>
                        <a href={caseHref(a.case_id)}>{a.file}</a> — {a.reason}
                      </li>
                    ))}
                    {fileAlerts.length > 5 && <li className="muted">and {fmtNum(fileAlerts.length - 5)} more</li>}
                  </ul>
                )}
              </div>
            )}
          </div>

          {/* Threat Overview — strictly for this single task */}
          <ChartPanel icon="clock" tone="info" title="Suggestions by day"
                      sub="By the day their first event happened, split by Sigma level">
            <LevelColumns days={data.trend_days} levels={data.trend_levels || {}} />
          </ChartPanel>

          <div className="ov-row ov-row-even">
            <TopAffected entities={data.top_entities} />
            <ChartPanel icon="findings" tone="info" title="Detection areas"
                        sub="Suggestions per area — click an area to open Attack events">
              <HBars rows={data.areas.map((a) => {
                const n = SEVS.reduce((k, s) => k + (a.total[s] || 0), 0)
                return { id: a.id, name: a.name, value: n, title: a.about,
                         href: a.case_id ? caseHref(a.case_id, 'attack-events') : undefined,
                         sub: n && a.undecided ? `${fmtNum(a.undecided)} not decided` : '' }
              })} empty="Nothing suggested yet" />
            </ChartPanel>
          </div>

          <TacticsCompact tactics={data.tactics || []} />

          {/* Tuning: folded at the bottom so it stays out of daily triage */}
          <TopRules rules={data.top_rules || []} caseHref={caseHref} companyId={data.company_id} />
        </>
      )}
    </section>
  )
}

/** A chart's panel, headed as the folding sections are (icon tile, title, a line under it). */
function ChartPanel({ icon, tone = 'info', title, sub, children }) {
  return (
    <div className="panel ov-panel ov-chart-panel">
      <div className="ov-chart-head">
        <IconTile icon={icon} tone={tone} />
        <div>
          <h2>{title}</h2>
          {sub && <div className="ui-section-sub">{sub}</div>}
        </div>
      </div>
      {children}
    </div>
  )
}

/** Columns per day, stacked critical at the base to low on top, one shared y-scale; a
 *  2px surface gap between segments, the day's levels in a tooltip on hover (the whole
 *  column height is the hit target). The legend names each level with its count. */
function LevelColumns({ days, levels }) {
  const [hover, setHover] = useState(null)
  if (!days.length) return <div className="empty">Nothing suggested yet</div>
  const per = days.map((_, i) => SEVS.map((s) => (levels[s] || [])[i] || 0))
  const sums = per.map((v) => v.reduce((a, b) => a + b, 0))
  const peak = Math.max(1, ...sums)
  const tick = niceTick(peak)
  const top = Math.ceil(peak / tick) * tick
  const L = 36 // room for the y ticks
  const MIN_SLOT = 18 // keeps each day visually distinct even over multi-month ranges
  const W = Math.max(900, L + days.length * MIN_SLOT)
  const scrollable = W > 900
  const H = 200
  const slot = (W - L) / days.length
  const bw = Math.max(4, Math.min(26, Math.floor(slot * 0.54)))
  const y = (v) => H - (v / top) * (H - 8)
  const at = sums.indexOf(Math.max(...sums))
  return (
    <div className="ov-chart">
      <div className="ov-legend">
        {SEVS.map((s) => (
          <span key={s}><i className={`fill-${s}`} />{SEV_EN[s]} {fmtNum((levels[s] || []).reduce((a, b) => a + b, 0))}</span>
        ))}
      </div>
      <div className={scrollable ? 'ov-chart-scroll' : undefined}>
        <div className="ov-chart-plot" style={scrollable ? { width: `${W}px` } : undefined}>
          <svg viewBox={`0 0 ${W} ${H + 2}`} role="img" className="ov-columns"
               aria-label={`Suggestions per day from ${days[0]} to ${days[days.length - 1]}, most on ${days[at]} (${sums[at]})`}>
            {Array.from({ length: top / tick + 1 }, (_, k) => k * tick).map((v) => (
              <g key={v}>
                <line className="ov-grid" x1={L} x2={W} y1={y(v)} y2={y(v)} />
                <text className="ov-tick" x={L - 6} y={y(v) + 4} textAnchor="end">{fmtNum(v)}</text>
              </g>
            ))}
            {per.map((vals, i) => {
              const slotX = L + i * slot
              const x = slotX + (slot - bw) / 2
              const bandPad = Math.min(4, Math.max(1, (slot - bw) / 3))
              let base = H
              const segs = []
              vals.forEach((v, k) => {
                if (!v) return
                const h = (v / top) * (H - 8)
                const gap = segs.length ? 2 : 0
                segs.push(<rect key={k} className={`ov-col-${SEVS[k]}`} x={x} width={bw}
                                y={base - h + gap} height={Math.max(1, h - gap)} rx={1.5} />)
                base -= h
              })
              return (
                <g key={days[i]} onMouseEnter={() => setHover(i)} onMouseLeave={() => setHover(null)}>
                  <rect className="ov-hit" x={slotX} width={slot} y={0} height={H} />
                  <rect className={`ov-band${hover === i ? ' ov-band-on' : ''}`}
                        x={x - bandPad} width={bw + bandPad * 2} y={0} height={H} rx={4} />
                  {segs}
                </g>
              )
            })}
          </svg>
          {hover !== null && (
            <div className="ov-tip" style={{ left: `${((L + (hover + 0.5) * slot) / W) * 100}%` }}>
              <div className="mono">{days[hover]}</div>
              {SEVS.filter((s, k) => per[hover][k]).map((s) => (
                <div key={s}><i className={`fill-${s}`} />{SEV_EN[s]} {fmtNum(per[hover][SEVS.indexOf(s)])}</div>
              ))}
              {!sums[hover] && <div className="muted">nothing</div>}
            </div>
          )}
        </div>
      </div>
      <div className="case-firstseen-axis ov-col-axis mono">
        <span>{days[0]}</span>
        {days.length > 2 && <span>{days[Math.floor(days.length / 2)]}</span>}
        {days.length > 1 && <span>{days[days.length - 1]}</span>}
      </div>
      <div className="ui-section-sub">most on {days[at]} ({fmtNum(sums[at])})</div>
    </div>
  )
}

/** A clean y-axis step: 1, 2 or 5 times a power of ten, about four steps to the peak. */
function niceTick(peak) {
  const raw = peak / 4
  const pow = 10 ** Math.floor(Math.log10(raw || 1))
  // Counts are whole: never a step under 1 (a peak of 2 read 0 / 0.5 / 1 / 1.5 / 2).
  return Math.max(1, [1, 2, 5, 10].map((m) => m * pow).find((t) => t >= raw) || pow)
}

/** Every suggestion as one whole (a tall segmented bar): confirmed (accepted, or accepted with
 *  a change), rejected, not decided - each part's share printed in it when it fits, its count
 *  on hover; the headline says how many are decided. Counts stay on the tiles (said once). */
function DecisionBar({ d, total, compact = false }) {
  if (!d || !total) return <div className="cell-sub">No suggestions yet</div>
  const parts = [
    { id: 'confirmed', name: 'Confirmed', n: d.accepted + d.modified },
    { id: 'rejected', name: 'Rejected', n: d.rejected },
    { id: 'undecided', name: 'Not decided', n: d.undecided },
  ]
  const pct = (n) => Math.round((n / total) * 100)
  const decided = total - d.undecided
  return (
    <div className={`ov-chart${compact ? ' ov-dec-compact' : ''}`}>
      <div className="ov-dec-head">
        <span>
          <strong>{fmtNum(decided)}</strong> of {fmtNum(total)} decided
        </span>
        <span className="mono muted">{pct(decided)}%</span>
      </div>
      <div className="ov-seg" role="img"
           aria-label={parts.map((p) => `${p.name} ${p.n} (${pct(p.n)}%)`).join(', ')}>
        {parts.filter((p) => p.n).map((p) => (
          <span key={p.id} className={`ov-seg-${p.id}`} style={{ flexGrow: p.n }}
                title={`${p.name}: ${fmtNum(p.n)} (${pct(p.n)}%)`}>
            {!compact && pct(p.n) >= 12 ? `${pct(p.n)}%` : ''}
          </span>
        ))}
      </div>
      <div className={compact ? 'ov-dec-legend' : 'ov-seg-rows'}>
        {parts.map((p) => (
          <div key={p.id} className={p.n ? '' : 'muted'} title={`${fmtNum(p.n)} suggestions`}>
            <span><i className={`ov-seg-${p.id}`} />{p.name}</span>
            <span className="mono">{pct(p.n)}%</span>
          </div>
        ))}
      </div>
      {d.modified > 0 && (
        <div className="ui-section-sub">{fmtNum(d.modified)} of the confirmed were accepted with a change</div>
      )}
    </div>
  )
}

/** Ranked horizontal bars, one series (one colour), the value at the bar's tip; a row
 *  with a link opens where it is worked. */
function HBars({ rows, empty, more }) {
  const peak = Math.max(0, ...rows.map((r) => r.value))
  if (!peak) return <div className="empty">{empty}</div>
  return (
    <div className="ov-hbars">
      {rows.map((r) => (
        <div key={r.id} className={`ov-hbar${r.value ? '' : ' ov-hbar-zero'}`} title={r.title}>
          <div className="ov-hbar-name">
            {r.href ? <a className="table-link" href={r.href}>{r.name}</a> : r.name}
            {r.sub && <span className="ui-sub"> · {r.sub}</span>}
          </div>
          <div className="ov-hbar-track">
            <span className="ov-hbar-bar">
              <span className="ov-hbar-fill" style={{ width: `${(r.value / peak) * 100}%` }} />
            </span>
            <span className="ov-hbar-n">{fmtNum(r.value)}</span>
          </div>
        </div>
      ))}
      {more && (
        <div className="ui-section-more"><a href={more.href} className="table-link">{more.label}</a></div>
      )}
    </div>
  )
}

/** 1-click Task Tab bar at the top of CustomerDashboard:
 *  - Shows "Open tasks (N)" when 2+ open tasks exist (renders separate per-task cards, never combined charts).
 *  - Shows every open task directly for 1-click isolated dashboard view.
 *  - Shows "Closed (K)" tab (or direct closed task tab if only 1 closed task) without ever mixing tasks together. */
function TaskTabs({
  companyId,
  openTasks,
  closedTasks,
  activeView,
  activeTask,
  onSelect,
}) {
  const renderTaskTab = (p) => {
    const active = activeView === 'task' && activeTask?.project_id === p.project_id
    const closed = p.status === 'closed'
    return (
      <button
        key={p.project_id}
        type="button"
        role="tab"
        aria-selected={active}
        className={`ov-tab${active ? ' is-active' : ''}${closed ? ' is-closed' : ''}`}
        title={closed ? `${p.name} (Closed)` : p.unreviewed ? `${p.name} — ${fmtNum(p.unreviewed)} not decided` : p.name}
        onClick={() => onSelect(`task:${p.project_id}`)}
      >
        {!closed && p.highest && <i className={`ov-tab-dot fill-${p.highest}`} aria-hidden="true" />}
        <span className="ov-tab-name">{p.name}</span>
        {!closed && p.unreviewed > 0 && <span className="ov-tab-count mono">{fmtNum(p.unreviewed)}</span>}
        {closed && <span className="ov-tab-tag">Closed</span>}
      </button>
    )
  }

  return (
    <div className="ov-task-tabs-wrap">
      <div className="ov-task-tabs" role="tablist" aria-label="Customer tasks">
        {openTasks.length > 1 && (
          <button
            type="button"
            role="tab"
            aria-selected={activeView === 'open'}
            className={`ov-tab${activeView === 'open' ? ' is-active' : ''}`}
            onClick={() => onSelect('open')}
          >
            <span className="ov-tab-name">Open tasks</span>
            <span className="ov-tab-count mono">{fmtNum(openTasks.length)}</span>
          </button>
        )}
        {openTasks.map(renderTaskTab)}
        {closedTasks.length === 1 && renderTaskTab(closedTasks[0])}
        {closedTasks.length > 1 && (
          <button
            type="button"
            role="tab"
            aria-selected={activeView === 'closed'}
            className={`ov-tab is-closed${activeView === 'closed' ? ' is-active' : ''}`}
            onClick={() => onSelect('closed')}
          >
            <span className="ov-tab-name">Closed</span>
            <span className="ov-tab-count mono">{fmtNum(closedTasks.length)}</span>
          </button>
        )}
      </div>
      {activeView === 'task' && activeTask && (
        <a
          className="btn-primary ov-tab-open"
          href={`#/tasks/${encodeURIComponent(companyId)}/${encodeURIComponent(activeTask.project_id)}`}
        >
          Open workspace →
        </a>
      )}
    </div>
  )
}

/** Separate per-task cards shown on "Open tasks" and "Closed" tabs — each task keeps its own
 *  counts, severity, evidence period and blockers so unrelated investigations are never combined. */
function TaskCardGrid({ companyId, kind, rows, areas, unfiled, onInspect }) {
  const areaName = Object.fromEntries(areas.map((a) => [a.id, a.name]))
  return (
    <div className="ov-task-grid-wrap">
      <div className="cell-sub ov-task-grid-note">
        {kind === 'open'
          ? 'Each task is a separate investigation — select a task to view its dashboard or open its workspace.'
          : 'Closed investigations — select one to view its summary or reopen in its workspace.'}
      </div>
      {!rows.length ? (
        <div className="panel empty">No {kind === 'open' ? 'open' : 'closed'} tasks.</div>
      ) : (
        <div className="ov-cards">
          {rows.map((p) => {
            const decided = (p.reviewable || 0) - (p.unreviewed || 0)
            const share = p.reviewable ? Math.round((decided / p.reviewable) * 100) : 0
            const cov = p.coverage || []
            const areaParts = Object.entries(p.areas || {}).map(([id, n]) => `${areaName[id] || id} ${fmtNum(n)}`)
            const accentTone = p.highest || (p.reviewable ? 'ok' : 'muted')
            const taskHref = `#/tasks/${encodeURIComponent(companyId)}/${encodeURIComponent(p.project_id)}`
            return (
              <div key={p.project_id} className={`ov-card ov-task-card ov-card-sev-${accentTone}`}>
                <div className="ov-card-head">
                  <IconTile icon="tasks" tone={p.highest ? SEV_TONE[p.highest] || 'muted' : (p.status === 'closed' ? 'ok' : 'info')} />
                  <div className="ov-card-title">
                    <div className="ov-card-name">{p.name}</div>
                    <div className="ov-card-sub mono">
                      {(p.created_at || '').slice(0, 10)}
                      {p.closed_at ? ` → ${p.closed_at.slice(0, 10)}` : ''}
                    </div>
                  </div>
                  {p.highest ? (
                    <span className={`sev-tag sev-tag-${p.highest}`} title="Worst suggestion not decided">
                      {SEV_EN[p.highest] || p.highest}
                    </span>
                  ) : (
                    <Badge tone={p.status === 'closed' || p.reviewable ? 'ok' : 'muted'}>
                      {p.status === 'closed' ? 'Closed' : p.reviewable ? 'All decided' : 'None'}
                    </Badge>
                  )}
                </div>

                <div className="ov-card-figs">
                  <div className={p.unreviewed ? `tone-${SEV_TONE[p.highest] || 'muted'}` : ''}>
                    <strong>{fmtNum(p.unreviewed)}</strong>
                    <span>To review</span>
                  </div>
                  <div>
                    <strong>{fmtNum(p.reviewable)}</strong>
                    <span>Suggestions</span>
                  </div>
                  <div>
                    <strong>{fmtNum(p.cases)}</strong>
                    <span>{p.cases === 1 ? 'File' : 'Files'}</span>
                  </div>
                </div>

                {p.reviewable > 0 && (
                  <div className="ov-card-line">
                    <div className="ov-card-label">Decided <span className="mono">{share}%</span></div>
                    <div className="ov-card-meter" role="img" aria-label={`${decided} of ${p.reviewable} decided`}>
                      <span style={{ width: `${share}%` }} />
                    </div>
                  </div>
                )}

                {(cov.length > 0 || areaParts.length > 0) && (
                  <div className="ov-task-meta">
                    {cov.length > 0 ? cov.map((c) => (
                      <span key={c.product} className="ov-task-src">
                        {c.product_name} <span className="mono">{coveragePeriod(c)}</span>
                        {c.gap_days > 0 && <span className="tone-warn"> ({fmtNum(c.gap_days)}d gap)</span>}
                      </span>
                    )) : <span>{areaParts.join(' · ')}</span>}
                  </div>
                )}

                {(p.inferred_count > 0 || (p.cases > 0 && (p.ready || 0) < p.cases)) && (
                  <div className="ov-card-blocker">
                    {[
                      p.inferred_count > 0 && `${fmtNum(p.inferred_count)} inferred ${p.inferred_count === 1 ? 'mapping' : 'mappings'} to confirm`,
                      p.cases > 0 && (p.ready || 0) < p.cases && `${fmtNum(p.cases - (p.ready || 0))} ${p.cases - (p.ready || 0) === 1 ? 'file' : 'files'} not ready`,
                    ].filter(Boolean).join(' · ')}
                  </div>
                )}

                <div className="ov-task-card-actions">
                  <button type="button" className="secondary" onClick={() => onInspect(p.project_id)}>
                    View dashboard
                  </button>
                  <a className="btn-primary" href={taskHref}>
                    Open workspace →
                  </a>
                </div>
              </div>
            )
          })}
        </div>
      )}
      {unfiled > 0 && (
        <div className="ov-task-unfiled">
          <span className="muted">No task ({fmtNum(unfiled)} {unfiled === 1 ? 'file' : 'files'})</span>
          <span className="cell-sub"> — uploaded before a task was required; move them in Customers</span>
        </div>
      )}
    </div>
  )
}

/** Compact ATT&CK tactics reached panel: highlights reached tactics in ATT&CK order and
 *  tucks unreached tactics behind a one-click summary so it balances cleanly beside Detection areas. */
function TacticsCompact({ tactics }) {
  const reached = tactics.filter((t) => t.suggestions > 0)
  const unreached = tactics.filter((t) => !t.suggestions)
  return (
    <ChartPanel icon="lateral-movement" tone={reached.length ? 'danger' : 'muted'} title="ATT&CK tactics reached"
                sub="Confirmed and suggested ATT&CK Enterprise tactics in kill-chain order">
      {!reached.length ? (
        <div className="empty">No ATT&amp;CK tactic reached yet</div>
      ) : (
        <div className="ov-tactics-compact" role="list">
          {reached.map((t) => (
            <div key={t.id} role="listitem" className="ov-tactic-chip" title={`${t.name} (${t.ta})`}>
              <span className="ov-tactic-chip-name">{t.name}</span>
              <span className="ov-tactic-chip-ta mono">{t.ta}</span>
              <strong className="ov-tactic-chip-n mono">{fmtNum(t.suggestions)}</strong>
            </div>
          ))}
        </div>
      )}
      {unreached.length > 0 && (
        <details className="ov-tactics-more">
          <summary>{fmtNum(unreached.length)} {unreached.length === 1 ? 'tactic' : 'tactics'} not reached</summary>
          <div className="ov-tactics-muted">
            {unreached.map((t) => (
              <span key={t.id} title={`${t.name} (${t.ta})`}>{t.name}</span>
            ))}
          </div>
        </details>
      )}
    </ChartPanel>
  )
}

/** A log source's period: first to last day, or the times within one day. */
function coveragePeriod(r) {
  const [d0, t0] = r.first.split(' ')
  const [d1, t1] = r.last.split(' ')
  return d0 === d1 ? `${d0} ${t0.slice(0, 5)} → ${t1.slice(0, 5)}` : `${d0} → ${d1}`
}

/** What each customer's evidence covers, per log source: its files, the first and
 *  last event, how many days between them hold an event and the gaps - a quiet day
 *  can be a log not collected (NIST SP 800-92 §2.3), so it is read before trusting
 *  one. Under it, every file whose reading needs attention (the Ingest step's test). */
function Coverage({ rows, attention, caseHref }) {
  const gaps = (r) => {
    if (!r.gap_days) return 'none'
    const g = r.longest_gap
    return `${fmtNum(r.gap_days)} ${r.gap_days === 1 ? 'day' : 'days'}, longest ${g.days} (${g.from} → ${g.to})`
  }
  return (
    <Section icon="cases" tone="info" title="Evidence coverage"
             sub="What each customer's evidence covers, per log source - read it before trusting a quiet period">
      {!rows.length ? (
        <div className="empty">No customer yet</div>
      ) : (
        <div className="table-scroll">
          <table className="ui-rows">
            <thead>
              <tr><th>#</th><th>Customer</th><th>Log source</th><th>Files</th><th>Period</th>
                <th>Days with events</th><th>Days without</th></tr>
            </thead>
            <tbody>
              {rows.map((r, i) => (
                <tr key={`${r.company_id}|${r.product}`}>
                  <td className="ui-n">{i + 1}</td>
                  <td className="ui-main">
                    {r.company_id ? (
                      <a className="table-link" href={`#/dashboard/${encodeURIComponent(r.company_id)}`}>{r.customer}</a>
                    ) : (
                      r.customer
                    )}
                  </td>
                  {r.product === null ? (
                    <td colSpan={5} className="muted">{r.cases ? 'Nothing read yet' : 'No evidence uploaded'}</td>
                  ) : (
                    <>
                      <td>{r.product_name}</td>
                      <td className="ui-count">{fmtNum(r.files)}</td>
                      <td className="ui-count">{coveragePeriod(r)}</td>
                      <td className="ui-count">{fmtNum(r.days)} of {fmtNum(r.span_days)}</td>
                      <td className={r.gap_days ? 'tone-warn ov-gap' : 'muted'}>{gaps(r)}</td>
                    </>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <div className="ui-section-more">
        {!attention.length ? (
          <span className="muted">Every file was read as its log source documents it</span>
        ) : (
          <ul className="ov-attn-files">
            {attention.slice(0, 10).map((a, i) => (
              <li key={i}>
                <a className="table-link" href={caseHref(a.case_id)}>{a.file}</a>
                <span className="cust-tag cust-tag-after">{a.customer}</span> - {a.reason}
              </li>
            ))}
            {attention.length > 10 && <li className="muted">and {fmtNum(attention.length - 10)} more</li>}
          </ul>
        )}
      </div>
    </Section>
  )
}

/** The rules that suggested most, with what the analysts decided of their
 *  suggestions - a rule whose suggestions are mostly rejected is one to re-tune.
 *  A rule opens the case holding most of its suggestions, on Attack events. */
function TopRules({ rules, caseHref, companyId, defaultOpen = false }) {
  const { can } = useAccess()
  const mayTune = !!companyId && can('customer:manage')
  const [optRid, setOptRid] = useState('')
  return (
    <Section icon="findings" tone="info" title="Top rules" defaultOpen={defaultOpen}
             sub="Rule tuning & precision (Benign TP vs False Positive) — expand to inspect or suggest filters"
             stats={rules.length ? [{ label: 'Rules', value: fmtNum(rules.length) }] : undefined}>
      {!rules.length ? (
        <div className="empty">Nothing suggested yet</div>
      ) : (
        <div className="table-scroll">
          <table className="ui-rows">
            <thead>
              <tr><th>#</th><th>Rule</th><th>Suggestions</th><th title="Accepted or modified as true attack">Accepted</th>
                <th title="Rejected as authorised or harmless (rule detected the behaviour accurately)">Benign TP</th>
                <th title="Rejected for misinterpretation, insufficient evidence, better technique or other">False positive</th>
                <th>Not decided</th>
                <th title="Attack precision = Accepted / Decided (hover cell for behaviour accuracy including Benign TP)">Precision</th>
                {mayTune && <th />}</tr>
            </thead>
            <tbody>
              {rules.map((r, i) => {
                const benign = r.benign_tp ?? 0
                const fp = r.false_positive ?? Math.max(0, (r.rejected || 0) - benign)
                const prec = r.precision != null ? `${Math.round(r.precision * 100)}%` : '—'
                const acc = r.behaviour_accuracy != null ? `${Math.round(r.behaviour_accuracy * 100)}%` : '—'
                return (
                  <tr key={r.rid}>
                    <td className="ui-n">{i + 1}</td>
                    <td>
                      <div className="ui-main">
                        <a className="table-link mono" href={caseHref(r.case_id, 'attack-events')} title={r.rid}>
                          {shortRid(r.rid)}
                        </a> · {r.label}
                      </div>
                    </td>
                    <td className="ui-count"><strong>{fmtNum(r.suggestions)}</strong></td>
                    <td className="ui-count">{fmtNum(r.accepted + r.modified)}</td>
                    <td className="ui-count muted">{fmtNum(benign)}</td>
                    <td className={`ui-count${fp ? ' tone-warn ov-gap' : ''}`}>{fmtNum(fp)}</td>
                    <td className="ui-count">{fmtNum(r.undecided)}</td>
                    <td className="ui-count mono"
                        title={r.precision != null ? `Attack precision: ${prec} · Behaviour accuracy (incl. Benign TP): ${acc}` : 'No decided suggestions yet'}>
                      {prec}
                    </td>
                    {mayTune && (
                      <td className="ui-count">
                        {(benign + fp) > 0 && (
                          <button type="button" className="rv-btn" onClick={() => setOptRid(optRid === r.rid ? '' : r.rid)}>
                            Suggest filter
                          </button>
                        )}
                      </td>
                    )}
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
      )}
      {mayTune && optRid && (
        <RuleOptimizePanel companyId={companyId} rid={optRid} onClose={() => setOptRid('')} />
      )}
    </Section>
  )
}

/** A SigmaHQ rule id is its whole UUID (gotcha #79): on a list, its first block names it. */
function shortRid(rid) {
  return rid.startsWith('SIGMA-') ? `${rid.slice(0, 14)}…` : rid
}

/** Every suggestion in the area, as the case page's Attack events counts it: the
 *  number is all of them, the line under it their levels and how many the analyst
 *  has not decided. Coloured by
 *  the worst level the area holds, grey and dimmed when it holds nothing. It
 *  opens the case holding most of them, on Attack events. */
function OverviewArea({ area, days, all, caseHref }) {
  const n = SEVS.reduce((k, s) => k + (area.total[s] || 0), 0)
  const worst = SEVS.find((s) => area.total[s])
  const levels = SEVS.filter((s) => area.total[s]).map((s) => `${fmtNum(area.total[s])} ${s}`)
  const foot = !n
    ? 'Nothing suggested'
    : `${levels.join(', ')} · ${area.undecided ? `${fmtNum(area.undecided)} not decided` : 'all decided'}`
  return (
    <AreaCard
      href={area.case_id ? caseHref(area.case_id, 'attack-events') : undefined}
      title={area.cases > 1 ? `${area.about} - in ${area.cases} cases; opens the one with the most` : area.about}
      icon={area.id}
      tone={SEV_TONE[worst] || 'muted'}
      value={fmtNum(n)}
      name={area.name}
      share={all ? Math.round((n / all) * 100) : 0}
      foot={foot}
      extra={<Spark values={area.trend} days={days} />}
      dim={!n}
    />
  )
}

/** Suggestions by the day their first event happened, every area added up -
 *  the same measure and span as the case page's chart, on the area cards'
 *  shared axis. Plain SVG (nothing fetched). */
function FirstSeen({ days, values }) {
  if (!days.length) return null
  const W = 900
  const H = 110
  const peak = Math.max(1, ...values)
  const x = (i) => (days.length === 1 ? W / 2 : (i * W) / (days.length - 1))
  const line = values.map((v, i) => `${x(i).toFixed(1)},${(H - 4 - (v / peak) * (H - 12)).toFixed(1)}`).join(' ')
  const at = values.indexOf(Math.max(...values))
  return (
    <div>
      <div className="ui-kicker">Suggestions by the day their first event happened</div>
      <div className="ui-headline">
        <strong>{fmtNum(values.reduce((a, b) => a + b, 0))}</strong>
        from {days[0]} to {days[days.length - 1]} · most on {days[at]} ({values[at]})
      </div>
      <svg className="case-firstseen" viewBox={`0 0 ${W} ${H}`} preserveAspectRatio="none" role="img"
           aria-label={`Suggestions per day of first event, most on ${days[at]} with ${values[at]}`}>
        <polygon points={`${x(0)},${H} ${line} ${x(days.length - 1)},${H}`} />
        <polyline points={line} />
      </svg>
      <div className="case-firstseen-axis mono">
        <span>{days[0]}</span>
        {days.length > 2 && <span>{days[Math.floor(days.length / 2)]}</span>}
        {days.length > 1 && <span>{days[days.length - 1]}</span>}
      </div>
    </div>
  )
}

/** Findings first seen per day as an area under a line. Plain SVG, no chart
 *  library (nothing fetched at runtime, like the attack graph). Each card is
 *  scaled to its own peak - the card says how many, the line says when. */
function Spark({ values, days }) {
  const W = 100
  const H = 30
  const peak = Math.max(0, ...values)
  if (!values.length || peak === 0) {
    return (
      <svg className="spark spark-flat" viewBox={`0 0 ${W} ${H}`} preserveAspectRatio="none" aria-hidden="true">
        <line x1="0" y1={H - 1} x2={W} y2={H - 1} />
      </svg>
    )
  }
  const v = values.length === 1 ? [values[0], values[0]] : values
  const step = W / (v.length - 1)
  const line = v.map((n, i) => `${(i * step).toFixed(1)},${(H - 2 - (n / peak) * (H - 6)).toFixed(1)}`).join(' ')
  const at = values.indexOf(peak)
  return (
    <svg
      className="spark"
      viewBox={`0 0 ${W} ${H}`}
      preserveAspectRatio="none"
      role="img"
      aria-label={`peak ${peak} findings first seen on ${days[at]}`}
    >
      <title>{`Peak: ${peak} finding${peak === 1 ? '' : 's'} first seen on ${days[at]}`}</title>
      <polygon className="spark-fill" points={`0,${H} ${line} ${W},${H}`} />
      <polyline className="spark-line" points={line} />
    </svg>
  )
}

/** Where an account was seen, one line each (the user, 2026-10-27: SYSTEM or a local
 *  Administrator is a different account on each computer): "on" the computers whose
 *  logs hold its flagged events, "from" the addresses they came from - most events
 *  first, three shown (a computer by its short name), the rest counted, every full
 *  value on hover. */
function SeenOn({ label, items, empty, short = (v) => v }) {
  if (!items.length) return <div className="cell-sub ov-seen-on">{empty}</div>
  const all = items.map(([v, n]) => `${v} (${fmtNum(n)} events)`).join('\n')
  return (
    <div className="cell-sub ov-seen-on" title={all}>
      {label}{' '}
      {items.slice(0, 3).map(([v, n], i) => (
        <span key={v}>
          {i > 0 && ' · '}
          <span className="mono">{short(v)}</span> ({fmtNum(n)})
        </span>
      ))}
      {items.length > 3 && ` +${items.length - 3} more`}
    </div>
  )
}

/** The hosts, addresses and accounts with the most accumulated risk, per customer. */
function TopAffected({ entities }) {
  return (
    <ChartPanel icon="user" tone="info" title="Top affected hosts & accounts"
                sub="Ranked by accumulated risk - an account names the computers it was seen on">
      {!entities.length && <div className="empty">No findings yet</div>}
      <div className="ov-top">
        {entities.map((e) => (
          <div className="ov-top-row" key={`${e.customer}|${e.role}|${e.entity}`}>
            <IconTile icon={ROLE_ICON[e.role] || 'server'} tone="info" />
            <div className="ov-top-main">
              <div className="mono ov-top-entity" title={e.entity}>{e.entity}</div>
              <div className="cell-sub">
                {ROLE_EN[e.role] || e.role}
              </div>
              {e.role === 'accounts' && (
                <>
                  <SeenOn label="on" items={e.hosts || []} short={(h) => h.split('.')[0]}
                          empty="computer not recorded in its events" />
                  <SeenOn label="from" items={e.sources || []} empty="source address not recorded in its events" />
                </>
              )}
            </div>
            <span className="muted">{e.cases} {e.cases === 1 ? 'evidence item' : 'evidence items'}</span>
          </div>
        ))}
      </div>
    </ChartPanel>
  )
}

/** Each level's count, then one bar split by share - every level that has
 *  findings keeps at least a sliver, so a lone critical is never invisible. */
function SeverityBreakdown({ counts, total }) {
  const pct = (s) => (total ? Math.round(((counts[s] || 0) / total) * 100) : 0)
  return (
    <>
      <div className="ov-sev-counts">
        {SEVS.map((s) => (
          <div key={s} className={`tone-${SEV_TONE[s]}`}>
            <div className="ov-sev-n">{fmtNum(counts[s])}</div>
            <div className="ov-sev-label"><i className={`fill-${s}`} />{SEV_EN[s]}</div>
          </div>
        ))}
      </div>
      <div className="ov-sev-bar" role="img"
           aria-label={SEVS.map((s) => `${counts[s] || 0} ${s}`).join(', ')}>
        {total === 0 && <span className="fill-pending" style={{ flexGrow: 1 }} />}
        {SEVS.filter((s) => counts[s]).map((s) => (
          <span key={s} className={`fill-${s}`} style={{ flexGrow: counts[s], minWidth: 6 }} />
        ))}
      </div>
      <div className="ov-sev-pcts mono">
        {SEVS.map((s) => <span key={s}>{pct(s)}% {s}</span>)}
      </div>
    </>
  )
}


/** One task's compact status strip + collapsible analytics drawer on the Task page:
 *  keeps key counts on one slim bar (~56px) so the active step starts immediately above
 *  the fold; clicking "Task analytics" opens the daily chart, coverage, areas and ATT&CK. */
export function TaskOverview({ companyId, projectId, version = 0 }) {
  const [data, setData] = useState(null)
  const [error, setError] = useState('')
  const [showAnalytics, setShowAnalytics] = useState(false)
  useEffect(() => {
    let alive = true
    getOverview(companyId, projectId)
      .then((d) => alive && (setData(d), setError('')))
      .catch((err) => alive && setError(err.message))
    return () => {
      alive = false
    }
  }, [companyId, projectId, version])
  if (error && !data) return <div className="panel empty">Could not load the task&apos;s figures: {error}</div>
  if (!data) return null
  const t = data.totals
  const sevTotals = Object.fromEntries(
    SEVS.map((s) => [s, data.areas.reduce((n, a) => n + (a.total[s] || 0), 0)]),
  )
  const caseHref = caseLinker(data.cases)
  const sevAll = SEVS.reduce((n, s) => n + sevTotals[s], 0)
  const highest = SEVS.find((s) => sevTotals[s] > 0)
  const firstSeen = data.trend_days.map((d, i) => data.areas.reduce((n, a) => n + (a.trend[i] || 0), 0))
  const decided = t.reviewable - t.unreviewed
  const share = t.reviewable ? Math.round((decided / t.reviewable) * 100) : 0
  const inferredCount = (data.attention_files || []).filter((a) => a.inferred).length
  const sevBadge = t.unreviewed ? (
    <Badge tone={SEV_TONE[highest] || 'muted'}>Highest: {SEV_EN[highest] || '—'}</Badge>
  ) : (
    <Badge tone="ok">{t.reviewable ? 'All decided' : 'Nothing suggested'}</Badge>
  )
  return (
    <>
      <div className="panel ov-task-strip">
        <div className="ov-task-strip-item">
          <span className="ov-task-strip-label">To review</span>
          <strong className={`mono ov-task-strip-val${t.unreviewed ? ` tone-${SEV_TONE[highest] || 'muted'}` : ''}`}>
            {fmtNum(t.unreviewed)}
          </strong>
          {sevBadge}
        </div>
        <div className="ov-task-strip-sep" aria-hidden="true" />
        <div className="ov-task-strip-item ov-task-strip-prog">
          <span className="ov-task-strip-label">Decided</span>
          <span className="mono">{fmtNum(decided)} / {fmtNum(t.reviewable)}</span>
          {t.reviewable > 0 && (
            <>
              <span className="ov-strip-meter" role="img" aria-label={`${share}% decided`}>
                <span style={{ width: `${share}%` }} />
              </span>
              <span className="mono muted">{share}%</span>
            </>
          )}
        </div>
        <div className="ov-task-strip-sep" aria-hidden="true" />
        <div className="ov-task-strip-item">
          <span className="ov-task-strip-label">Evidence</span>
          <span className="mono">{fmtNum(t.ready)} / {fmtNum(t.cases)} ready</span>
          {inferredCount > 0 && (
            <Badge tone="warn">
              {fmtNum(inferredCount)} inferred
            </Badge>
          )}
        </div>
        <button
          type="button"
          className="secondary ov-task-strip-toggle"
          aria-expanded={showAnalytics}
          onClick={() => setShowAnalytics((v) => !v)}
        >
          {showAnalytics ? 'Hide analytics ▴' : 'Task analytics ▾'}
        </button>
      </div>

      {showAnalytics && (
        <div className="ov ov-folded ov-task-analytics">
          {data.trend_days.length > 0 && (
            <div className="panel ov-panel">
              <FirstSeen days={data.trend_days} values={firstSeen} />
            </div>
          )}

          <Coverage rows={data.coverage || []} attention={data.attention_files || []} caseHref={caseHref} />

          <section aria-label="Detection areas">
            <div className="area-title">
              <h2 className="section-h">Detection areas</h2>
              <span className="muted">every suggestion, as each evidence item counts it · trend of suggestions first seen per day of event time</span>
            </div>
            <div className="ui-area-grid">
              {data.areas.map((a) => (
                <OverviewArea key={a.id} area={a} days={data.trend_days} all={sevAll} caseHref={caseHref} />
              ))}
            </div>
          </section>

          <div className="ov-row ov-row-even">
            <TacticsCompact tactics={data.tactics || []} />
            <TopAffected entities={data.top_entities} />
          </div>

          <div className="panel ov-panel">
            <h2>Severity breakdown</h2>
            <div className="ui-section-sub">{fmtNum(sevAll)} findings by Sigma level, all evidence in scope</div>
            <SeverityBreakdown counts={sevTotals} total={sevAll} />
          </div>
        </div>
      )}
    </>
  )
}
