import { useCallback, useEffect, useRef, useState } from 'react'
import { getOverview } from '../api.js'
import { LEVEL_EN, SEV_LABEL, ago, fmtNum, shortTs } from '../format.js'
import {
  AreaCard, Badge, BigTotal, IconTile, Section, StatTile, SummaryCard, TotalRow,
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
function ChooseCustomer() {
  const [data, setData] = useState(null)
  const [error, setError] = useState('')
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
  const coverage = data?.coverage || []
  const stageName = Object.fromEntries((data?.task_stages || []).map((x) => [x.id, x.name]))
  const areaName = Object.fromEntries((data?.areas || []).map((a) => [a.id, a.name]))
  return (
    <section className="page ov">
      <div className="top-bar">
        <div>
          <h1>Dashboard</h1>
          <div className="subtitle">One customer at a time - open a customer for its charts and figures</div>
        </div>
        <div className="actions">
          <a className="btn-primary" href="#/tasks/new">+ New task</a>
        </div>
      </div>
      {error && !data && <div className="panel empty">Could not load the customers: {error}</div>}
      {error && data && <div className="status-line err" role="alert">Could not refresh: {error}</div>}
      {!error && !data && <div className="empty">Loading...</div>}
      {data && !rows.length && (
        <div className="panel empty">No customer yet - start one with <a href="#/tasks/new">+ New task</a></div>
      )}
      <div className="ov-cards">
        {rows.map((r) => (
          <CustomerCard key={r.company_id} r={r} stageName={stageName} areaName={areaName}
                        sources={coverage.filter((c) => c.company_id === r.company_id && c.product !== null)} />
        ))}
      </div>
    </section>
  )
}

/** One customer's card: its own figures only. */
function CustomerCard({ r, sources, stageName, areaName }) {
  const decided = r.reviewable - r.unreviewed
  const share = r.reviewable ? Math.round((decided / r.reviewable) * 100) : 0
  const stages = Object.entries(r.task_stages || {})
  return (
    <a className="ov-card" href={`#/dashboard/${encodeURIComponent(r.company_id)}`}>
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
        <div><strong>{fmtNum(r.confirmed)}</strong><span>Confirmed attack events</span></div>
      </div>
      {r.reviewable > 0 && (
        <div className="ov-card-line">
          <div className="ov-card-label">Decided <span className="mono">{share}%</span></div>
          <div className="ov-card-meter" role="img" aria-label={`${decided} of ${r.reviewable} decided`}>
            <span style={{ width: `${share}%` }} />
          </div>
        </div>
      )}
      <dl className="ov-card-facts">
        <dt>Tasks</dt>
        <dd>{stages.length ? stages.map(([id, n]) => `${stageName[id] || id} ${fmtNum(n)}`).join(' · ') : 'No task yet'}</dd>
        <dt>Areas</dt>
        <dd>{Object.keys(r.areas || {}).length
          ? Object.entries(r.areas).map(([id, n]) => `${areaName[id] || id} ${fmtNum(n)}`).join(' · ')
          : <span className="muted">Nothing suggested</span>}</dd>
        <dt>Evidence</dt>
        <dd>
          {sources.length ? sources.map((c) => (
            <div key={c.product}>
              {c.product_name} <span className="mono muted ov-nowrap">{coveragePeriod(c)}</span>
              {c.gap_days > 0 && <span className="tone-warn"> · {fmtNum(c.gap_days)} {c.gap_days === 1 ? 'day' : 'days'} without events</span>}
            </div>
          )) : <span className="muted">Nothing read yet</span>}
        </dd>
      </dl>
      <div className="ov-card-more">Open dashboard →</div>
    </a>
  )
}

/** One customer's Dashboard. */
function CustomerDashboard({ companyId }) {
  const [data, setData] = useState(null)
  const [error, setError] = useState('')
  const abortRef = useRef(null)

  const load = useCallback(async () => {
    abortRef.current?.abort()
    const ac = new AbortController()
    abortRef.current = ac
    try {
      const next = await getOverview(companyId, undefined, { signal: ac.signal })
      if (ac.signal.aborted) return
      setData(next)
      setError('')
    } catch (err) {
      if (err?.name !== 'AbortError') setError(err.message)
    }
  }, [companyId])

  useEffect(() => {
    setData(null)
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
  const sevTotals = Object.fromEntries(
    SEVS.map((s) => [s, data.areas.reduce((n, a) => n + (a.total[s] || 0), 0)]),
  )
  // Drill-downs keep the customer this page is scoped to.
  const scope = data.company_id ? `&company_id=${encodeURIComponent(data.company_id)}` : ''
  const caseHref = caseLinker(data.cases)
  const todo = [
    { n: t.critical_undecided, label: 'critical findings not decided',
      href: `#/findings/severity=critical&decision=Unreviewed${scope}` },
    { n: t.failed_cases, label: 'evidence failed', href: data.failed_case ? caseHref(data.failed_case) : '#/tasks' },
    { n: data.attention.length, label: 'evidence problems',
      href: data.attention.length ? caseHref(data.attention[0].case_id) : '#/tasks' },
  ].filter((x) => x.n > 0)
  // Red when it is a critical finding nobody has decided, a failed case or tampered evidence.
  const bad = t.critical_undecided > 0 || t.failed_cases > 0 || data.attention.length > 0
  // Counted as the case page counts (the user, 2026-10-27: the Overview must match
  // what a case shows): every suggestion, and the ones the analyst has not decided.
  // The high / critical findings (FD ids) are listed on their own below, most urgent first.
  const highest = SEVS.find((s) => sevTotals[s] > 0)
  return (
    <section className="page ov">
      <div className="top-bar">
        <div>
          {/* "Dashboard" on screen (the user, 2026-11-24: "Overview ในความหมายของผมคือ Dashboard");
              the code, the route #/dashboard and /api/overview keep their names. */}
          <h1>Dashboard</h1>
          <div className="subtitle">
            <span className="live-dot" />{' '}
            {t.last_upload ? `Last upload ${ago(t.last_upload)}` : 'No upload yet'} · {t.ready} of {t.cases}{' '}
            {t.cases === 1 ? 'file' : 'files'} processed · updated {ago(data.generated_at)}
          </div>
          {/* Whose data every figure below is - named, never just counted. */}
          <div className="ov-scope">
            Customer: <strong>{scoped ? scoped.name : companyId}</strong>
          </div>
        </div>
        <div className="actions">
          {/* Each customer's cases live in that customer's own store
              (storage.py); this picks which store the page reads. */}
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
          <a className="btn-primary" href="#/tasks/new">
            + New task
          </a>
        </div>
      </div>

      {error && <div className="status-line err" role="alert">Could not refresh the overview: {error}</div>}

      {/* The overview levels - every customer, or one customer's projects: the three figures
          the user asked to see first (2026-10-28) - cases open, suggestions to review, and the
          customers, or this customer's open projects. One project's Overview has the summary
          card instead. */}
      {/* The Dashboard's figures (the user, 2026-11-24: "อยากให้เป็น dashboard มีกราฟและตัวเลข
          ภาพรวม"): tasks open (a task is the unit of work since gotcha #88, so it replaced
          "open cases"), suggestions to review and the ones the analyst confirmed - of this one
          customer (no Dashboard adds customers together, 2026-11-24). Each figure is said once. */}
      <div className="ui-stat-grid ov-stats">
        <StatTile icon="tasks" tone={t.open_tasks ? 'info' : 'ok'} value={fmtNum(t.open_tasks)}
                  label={`Open tasks of ${fmtNum(t.tasks)}`}
                  title="Investigations of this customer not closed yet" />
        <StatTile icon="shield-alert" tone={t.unreviewed ? SEV_TONE[highest] || 'muted' : 'ok'}
                  value={fmtNum(t.unreviewed)} label="To review"
                  title="Suggestions the analyst has not decided yet, in all the evidence" />
        <StatTile icon="findings" tone={t.confirmed ? 'danger' : 'muted'} value={fmtNum(t.confirmed)}
                  label="Confirmed attack events"
                  title="Suggestions the analyst accepted (or accepted with a change) as part of an attack" />
      </div>

      {/* Only when something is waiting: a thin banner of links, and nothing at all
          when there is nothing to do. */}
      {todo.length > 0 && (
        <div className={`attn-banner${bad ? ' attn-bad' : ''}`}>
          {todo.map((x) => (
            <a key={x.label} href={x.href}>
              <strong>{fmtNum(x.n)}</strong> {x.label}
            </a>
          ))}
        </div>
      )}
      {data.attention.length > 0 && (
        <ul className="attn-alert" role="alert">
          {data.attention.slice(0, 5).map((a) => (
            <li key={`${a.case_id}|${a.reason}`}>
              <a href={caseHref(a.case_id)}>{a.file}</a> - {a.reason}
            </li>
          ))}
        </ul>
      )}

      <Charts data={data} caseHref={caseHref} />

      <ByProject companyId={data.company_id} rows={data.by_project || []} unfiled={data.unfiled_cases || 0}
                 areas={data.areas} />

    </section>
  )
}

/** The Dashboard's charts (2026-11-24, the user: a dashboard with charts and overall figures),
 *  every one from GET /api/overview for what the page is scoped to: suggestions per day of
 *  their first event split by level, the analyst's decisions as one whole, each detection
 *  area, where each task stands, the ATT&CK tactics reached, the top rules and the top
 *  affected. Plain SVG / CSS, nothing fetched (as the attack graph); colours are tokens. */
function Charts({ data, caseHref }) {
  const total = data.totals.reviewable
  return (
    <>
      <div className="ov-row">
        <ChartPanel icon="clock" tone="info" title="Suggestions by day"
                    sub="By the day their first event happened, split by Sigma level">
          <LevelColumns days={data.trend_days} levels={data.trend_levels || {}} />
        </ChartPanel>
        <div className="ov-stack">
          <ChartPanel icon="shield-alert" tone={data.decisions?.undecided ? 'warn' : 'ok'} title="Analyst decisions"
                      sub="Every suggestion, as the analyst decided it">
            <DecisionBar d={data.decisions} total={total} />
          </ChartPanel>
          <ChartPanel icon="tasks" tone="info" title="Tasks by stage"
                      sub="Where each investigation stands, in the order the work goes">
            <HBars rows={(data.task_stages || []).map((s) => ({ id: s.id, name: s.name, value: s.tasks }))}
                   empty="No task yet" />
          </ChartPanel>
        </div>
      </div>
      <div className="ov-row ov-row-even">
        <ChartPanel icon="findings" tone="info" title="Detection areas"
                    sub="Suggestions per area - an area opens the task holding most of them">
          <HBars rows={data.areas.map((a) => {
            const n = SEVS.reduce((k, s) => k + (a.total[s] || 0), 0)
            return { id: a.id, name: a.name, value: n, title: a.about,
                     href: a.case_id ? caseHref(a.case_id, 'attack-events') : undefined,
                     sub: n && a.undecided ? `${fmtNum(a.undecided)} not decided` : '' }
          })} empty="Nothing suggested yet" />
        </ChartPanel>
        <TopAffected entities={data.top_entities} />
      </div>
      <Tactics tactics={data.tactics || []} />
      <TopRules rules={data.top_rules || []} caseHref={caseHref} companyId={data.company_id} />
    </>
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
  const W = 640
  const H = 230
  const L = 34 // room for the y ticks
  const slot = (W - L) / days.length
  const bw = Math.max(1, Math.min(24, slot - 2))
  const y = (v) => H - (v / top) * (H - 8)
  const at = sums.indexOf(Math.max(...sums))
  return (
    <div className="ov-chart">
      <div className="ov-legend">
        {SEVS.map((s) => (
          <span key={s}><i className={`fill-${s}`} />{SEV_EN[s]} {fmtNum((levels[s] || []).reduce((a, b) => a + b, 0))}</span>
        ))}
      </div>
      <div className="ov-chart-plot">
        <svg viewBox={`0 0 ${W} ${H + 2}`} role="img" className="ov-columns"
             aria-label={`Suggestions per day from ${days[0]} to ${days[days.length - 1]}, most on ${days[at]} (${sums[at]})`}>
          {Array.from({ length: top / tick + 1 }, (_, k) => k * tick).map((v) => (
            <g key={v}>
              <line className="ov-grid" x1={L} x2={W} y1={y(v)} y2={y(v)} />
              <text className="ov-tick" x={L - 6} y={y(v) + 4} textAnchor="end">{fmtNum(v)}</text>
            </g>
          ))}
          {per.map((vals, i) => {
            const x = L + i * slot + (slot - bw) / 2
            let base = H
            const segs = []
            vals.forEach((v, k) => {
              if (!v) return
              const h = (v / top) * (H - 8)
              const gap = segs.length ? 2 : 0
              segs.push(<rect key={k} className={`ov-col-${SEVS[k]}`} x={x} width={bw}
                              y={base - h + gap} height={Math.max(0.5, h - gap)} />)
              base -= h
            })
            return (
              <g key={days[i]} onMouseEnter={() => setHover(i)} onMouseLeave={() => setHover(null)}>
                <rect className="ov-hit" x={L + i * slot} width={slot} y={0} height={H} />
                <rect className={`ov-band${hover === i ? ' ov-band-on' : ''}`} x={x - 6} width={bw + 12} y={0} height={H} rx={4} />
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
      <div className="case-firstseen-axis mono">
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
function DecisionBar({ d, total }) {
  if (!d || !total) return <div className="empty">Nothing suggested yet</div>
  const parts = [
    { id: 'confirmed', name: 'Confirmed attack', n: d.accepted + d.modified },
    { id: 'rejected', name: 'Rejected', n: d.rejected },
    { id: 'undecided', name: 'Not decided', n: d.undecided },
  ]
  const pct = (n) => Math.round((n / total) * 100)
  return (
    <div className="ov-chart">
      <div className="ui-headline">
        <strong>{fmtNum(total - d.undecided)}</strong> of {fmtNum(total)} decided
      </div>
      <div className="ov-seg" role="img"
           aria-label={parts.map((p) => `${p.name} ${p.n} (${pct(p.n)}%)`).join(', ')}>
        {parts.filter((p) => p.n).map((p) => (
          <span key={p.id} className={`ov-seg-${p.id}`} style={{ flexGrow: p.n }}
                title={`${p.name}: ${fmtNum(p.n)} (${pct(p.n)}%)`}>
            {pct(p.n) >= 12 ? `${pct(p.n)}%` : ''}
          </span>
        ))}
      </div>
      <div className="ov-seg-rows">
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

/** The customer's projects - each one investigation - Open first, as By customer lists
 *  customers one level up: status with its dates, suggestions not decided of all, the
 *  worst not decided, cases, every suggestion per area, and the evidence each rests on.
 *  A row opens the project's own Overview, where the details are. Cases from before a
 *  project was required are counted on a last line, as "No project". */
function ByProject({ companyId, rows, unfiled, areas }) {
  const areaName = Object.fromEntries(areas.map((a) => [a.id, a.name]))
  return (
    <Section icon="tasks" tone="info" title="Tasks"
             sub="Each investigation of this customer - open one to work it">
      {!rows.length && !unfiled ? (
        <div className="empty">No task yet - start one with <a href="#/tasks/new">+ New task</a></div>
      ) : (
        <div className="table-scroll">
          <table className="ui-rows">
            <thead>
              <tr><th>#</th><th>Task</th><th>Status</th><th>Not decided</th><th>Highest not decided</th>
                <th>Evidence</th><th>Log sources</th></tr>
            </thead>
            <tbody>
              {rows.map((p, i) => {
                const parts = Object.entries(p.areas || {}).map(([id, n]) => `${areaName[id] || id} ${fmtNum(n)}`)
                return (
                  <tr key={p.project_id}>
                    <td className="ui-n">{i + 1}</td>
                    <td>
                      <div className="ui-main">
                        <a className="table-link" href={`#/tasks/${companyId}/${p.project_id}`}>{p.name}</a>
                      </div>
                      <div className="ui-sub">
                        {parts.length ? parts.join(' · ') : p.cases ? 'Nothing suggested' : 'No evidence uploaded'}
                      </div>
                    </td>
                    <td>
                      <Badge tone={p.status === 'closed' ? 'ok' : 'info'}>{p.status === 'closed' ? 'Closed' : 'Open'}</Badge>
                      <div className="ui-sub mono ov-dates">
                        {(p.created_at || '').slice(0, 10)}
                        {p.closed_at ? ` → ${p.closed_at.slice(0, 10)}` : ''}
                      </div>
                    </td>
                    <td className="ui-count"><strong>{fmtNum(p.unreviewed)}</strong> / {fmtNum(p.reviewable)}</td>
                    <td>
                      {p.highest ? (
                        <span className={`sev-tag sev-tag-${p.highest}`}>{SEV_EN[p.highest] || p.highest}</span>
                      ) : (
                        <span className="muted">{p.reviewable ? 'All decided' : '—'}</span>
                      )}
                    </td>
                    <td className="ui-count">{fmtNum(p.cases)}</td>
                    <td>
                      {(p.coverage || []).length ? (
                        p.coverage.map((c) => (
                          <div key={c.product} className="ov-evidence">
                            <div>{c.product_name}</div>
                            <div className="ui-sub mono">{coveragePeriod(c)}</div>
                            {c.gap_days > 0 && (
                              <div className="ui-sub tone-warn ov-gap">
                                {fmtNum(c.gap_days)} {c.gap_days === 1 ? 'day' : 'days'} without events
                              </div>
                            )}
                          </div>
                        ))
                      ) : (
                        <span className="muted">—</span>
                      )}
                    </td>
                  </tr>
                )
              })}
              {unfiled > 0 && (
                <tr>
                  <td className="ui-n" />
                  <td>
                    <div className="muted">No task</div>
                    <div className="ui-sub">uploaded before a task was required - move them into one</div>
                  </td>
                  <td colSpan={3} />
                  <td className="ui-count">{fmtNum(unfiled)}</td>
                  <td />
                </tr>
              )}
            </tbody>
          </table>
        </div>
      )}
    </Section>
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

/** Every ATT&CK Enterprise tactic in ATT&CK's order, as chevrons: the suggestions
 *  whose techniques reach it and the customers they are in, grey where nothing did -
 *  how far the attacks got at a glance. Order is ATT&CK's, not the order things
 *  happened (that is each case's Attack timeline). */
function Tactics({ tactics }) {
  const reached = tactics.filter((t) => t.suggestions).length
  return (
    <Section icon="lateral-movement" tone={reached ? 'danger' : 'muted'} title="ATT&CK tactics reached"
             sub="Suggestions per tactic, all evidence in scope - one suggestion can reach more than one">
      <div className="ov-tactics" role="list">
        {tactics.map((t) => (
          <div key={t.id} role="listitem" className={`ov-tactic${t.suggestions ? ' ov-tactic-on' : ''}`}
               title={`${t.name} (${t.ta})${t.suggestions ? '' : ' - not reached'}`}>
            <span className="ov-tactic-name">{t.name}</span>
            <span className="ov-tactic-n">{t.suggestions ? fmtNum(t.suggestions) : '·'}</span>
          </div>
        ))}
      </div>
    </Section>
  )
}

/** The rules that suggested most, with what the analysts decided of their
 *  suggestions - a rule whose suggestions are mostly rejected is one to re-tune.
 *  A rule opens the case holding most of its suggestions, on Attack events. */
function TopRules({ rules, caseHref, companyId }) {
  const { can } = useAccess()
  const mayTune = !!companyId && can('customer:manage')
  const [optRid, setOptRid] = useState('')
  return (
    <Section icon="findings" tone="info" title="Top rules"
             sub="The rules that suggested most, with precision split between Benign TP (authorised activity) and False Positive (rule error)">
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


/** One task's figures (the Overview's third level until 2026-11-23, folded into the task page,
 *  docs/specs/task_flow.md Q-T1): the summary card, then - folded - the evidence coverage,
 *  detection areas, tactics, severity, top affected, top rules, urgent findings and activity,
 *  counted as GET /api/overview counts them for the task. */
export function TaskOverview({ companyId, projectId, version = 0 }) {
  const [data, setData] = useState(null)
  const [error, setError] = useState('')
  useEffect(() => {
    let alive = true
    getOverview(companyId, projectId)
      .then((d) => alive && (setData(d), setError('')))
      .catch((err) => alive && setError(err.message))
    return () => {
      alive = false
    }
  }, [companyId, projectId, version])
  if (error && !data) return <div className="panel empty">Could not load the task's figures: {error}</div>
  if (!data) return null
  const t = data.totals
  const sevTotals = Object.fromEntries(
    SEVS.map((s) => [s, data.areas.reduce((n, a) => n + (a.total[s] || 0), 0)]),
  )
  const scope = `&company_id=${encodeURIComponent(companyId)}&project_id=${encodeURIComponent(projectId)}`
  const caseHref = caseLinker(data.cases)
  const sevAll = SEVS.reduce((n, s) => n + sevTotals[s], 0)
  const highest = SEVS.find((s) => sevTotals[s] > 0)
  const firstSeen = data.trend_days.map((d, i) => data.areas.reduce((n, a) => n + (a.trend[i] || 0), 0))
  const decided = t.reviewable - t.unreviewed
  const sevBadge = t.unreviewed ? (
    <Badge tone={SEV_TONE[highest] || 'muted'}>Highest: {SEV_EN[highest] || '—'}</Badge>
  ) : (
    <Badge tone="ok">{t.reviewable ? 'All decided' : 'Nothing suggested'}</Badge>
  )
  return (
    <>
      <SummaryCard
        label="Summary"
        side={
          <BigTotal
            icon="shield-alert"
            tone={t.unreviewed ? SEV_TONE[highest] || 'muted' : 'ok'}
            label="Suggestions not decided"
            value={fmtNum(t.unreviewed)}
            badge={sevBadge}
          >
            <TotalRow label="Analyst decided">
              {fmtNum(decided)} / {fmtNum(t.reviewable)}
            </TotalRow>
            {/* No mean time to contain since 2026-10-27: nothing on screen contains a
                finding any more (the Respond step went, gotcha #54). A case is open while a
                suggestion in it is not decided. */}
            <TotalRow label="Evidence to review" title="evidence items with a suggestion not decided yet">{fmtNum(t.open_cases)}</TotalRow>
            <TotalRow label="Files processed">{fmtNum(t.ready)} / {fmtNum(t.cases)}</TotalRow>
          </BigTotal>
        }
      >
        {/* No fact tiles (the user, 2026-10-28): the last upload and the files processed
            are on the line under the title, and the area cards say which areas hold
            suggestions. */}
        <FirstSeen days={data.trend_days} values={firstSeen} />
      </SummaryCard>

      <Section icon="dashboard" tone="muted" title="Task dashboard" defaultOpen={false}
               sub="Evidence coverage, detection areas, ATT&CK tactics, severity, top affected, top rules, urgent findings, activity">
        <div className="ov ov-folded">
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

          <Tactics tactics={data.tactics || []} />

          <div className="ov-row">
            <div className="panel ov-panel">
              <h2>Severity breakdown</h2>
              <div className="ui-section-sub">{fmtNum(sevAll)} findings by Sigma level, all evidence in scope</div>
              <SeverityBreakdown counts={sevTotals} total={sevAll} />
            </div>
            <TopAffected entities={data.top_entities} />
          </div>

          <TopRules rules={data.top_rules || []} caseHref={caseHref} companyId={companyId} />

          <Section
            icon="alert"
            tone={t.awaiting_review ? 'danger' : 'ok'}
            title="Most urgent findings"
            sub="High and critical findings not decided yet - worst first, then the one waiting longest"
            stats={[
              { label: 'Not decided', value: fmtNum(t.awaiting_review), tone: t.awaiting_review ? 'danger' : 'text' },
              { label: 'Critical not decided', value: fmtNum(t.critical_undecided),
                tone: t.critical_undecided ? 'danger' : 'text' },
            ]}
          >
            {!data.urgent.length ? (
              <div className="empty">Every high and critical finding is decided</div>
            ) : (
              <div className="table-scroll">
                <table className="ui-rows">
                  <thead>
                    <tr><th>#</th><th>Finding</th><th>Severity</th><th>First event</th></tr>
                  </thead>
                  <tbody>
                    {data.urgent.map((r, i) => (
                      <tr key={`${r.case_id}|${r.key}`}>
                        <td className="ui-n">{i + 1}</td>
                        <td>
                          <div className="ui-main">
                            <a className="table-link mono" href={`#/finding/${r.case_id}/${encodeURIComponent(r.key)}`}>
                              {r.fd}
                            </a>{' '}
                            · {r.name}
                          </div>
                          <div className="ui-sub">
                            <span className="mono">{r.host}</span> · {r.company_name} · {r.log_type}
                          </div>
                        </td>
                        <td><span className={`sev-tag sev-tag-${r.level}`}>{SEV_EN[r.level]}</span></td>
                        <td className="mono muted">{shortTs(r.detected)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
            <div className="ui-section-more">
              <a href={`#/findings/decision=Unreviewed${scope}`} className="table-link">
                All findings not decided →
              </a>
            </div>
          </Section>

          <Section
            icon="clock"
            tone="info"
            title="Recent activity"
            sub="Uploads, processing and analyst decisions"
            stats={[{ label: 'Latest', value: data.recent.length ? ago(data.recent[0].ts) : '—' }]}
          >
            {!data.recent.length ? (
              <div className="empty">Nothing yet</div>
            ) : (
              <ul className="activity ov-activity-list">
                {data.recent.slice(0, 5).map((r, i) => (
                  <li key={i} className={`act-${r.level || 'muted'}`}>
                    <a href={caseHref(r.case_id, r.kind === 'upload' ? undefined : 'attack-events')}>{r.text}</a>
                    {r.customer && <span className="cust-tag cust-tag-after">{r.customer}</span>}
                    <div className="mono muted">{ago(r.ts)}</div>
                  </li>
                ))}
              </ul>
            )}
          </Section>
        </div>
      </Section>
    </>
  )
}
