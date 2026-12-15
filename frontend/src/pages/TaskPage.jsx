import { useCallback, useEffect, useRef, useState } from 'react'
import {
  changeProject, deleteProject, getProjectDeletion, getProjectGraph, getProjectTimeline,
  getTaskFindings, getTaskFlow, getTaskGraphEdge, listCases, listCompanies, listProjects,
  postEventReview, renameProject, updateProjectRetention,
} from '../api.js'
import { ago, fmtNum, fmtTime } from '../format.js'
import { Empty, SeverityPill, StatusBadge } from '../components/common.jsx'
import { Badge } from '../components/cards.jsx'
import StepBar, { taskStepHref } from '../components/StepBar.jsx'
import EventsTable from '../components/EventsTable.jsx'
import ReviewPanel from '../components/ReviewPanel.jsx'
import AttackGraphExplore from '../components/AttackGraphExplore.jsx'
import { PeerReviewPanel } from '../components/AiForensicPanels.jsx'
import AttackTimelineView from '../components/AttackTimelineView.jsx'
import EvidencePanel from '../components/EvidencePanel.jsx'
import ReportPanel from '../components/ReportPanel.jsx'
import TaskIocsPanel from '../components/TaskIocsPanel.jsx'
import UploadPanel from '../components/UploadPanel.jsx'
import { RiskTables } from '../components/RiskTables.jsx'
import { TaskOverview } from './Overview.jsx'
import { useAccess } from '../permissions.js'

// While a file of the task is processed the page follows it.
const POLL_MS = 4000

/** The task page - the only working page (docs/specs/task_flow.md, 2026-11-23: "the work
 *  happens on the Task"; a case is only the evidence file). At #/tasks/<co>/<pj>/<step>, six
 *  steps over every case of the task: Cases, Timeline, Attack events, Attack timeline,
 *  Attack path, Report. A file's details open in the evidence panel,
 *  #/tasks/<co>/<pj>/cases/<case_id>. Each step's state comes from the server
 *  (GET .../flow, case_flow.build_task), never from this page. */
export default function TaskPage({ companyId, projectId, stepId, caseId }) {
  const [data, setData] = useState(null) // { customer, project, cases }
  const [flow, setFlow] = useState(null)
  const [error, setError] = useState('')
  const [version, setVersion] = useState(0) // bumped after a change the figures must show
  const [adding, setAdding] = useState(false)
  const [managing, setManaging] = useState('') // '' | 'rename' | 'delete'
  const abortRef = useRef(null)
  const hrefOf = useCallback((id) => taskStepHref(companyId, projectId, id), [companyId, projectId])

  const reload = useCallback(async () => {
    abortRef.current?.abort()
    const ac = new AbortController()
    abortRef.current = ac
    try {
      const [companies, projects, cases, f] = await Promise.all([
        listCompanies({ signal: ac.signal }),
        listProjects(companyId, { signal: ac.signal }),
        listCases(companyId, { signal: ac.signal }),
        getTaskFlow(companyId, projectId, { signal: ac.signal }),
      ])
      if (ac.signal.aborted) return
      const customer = companies.find((c) => c.company_id === companyId)
      const project = projects.find((p) => p.project_id === projectId)
      if (!customer || !project) {
        setError('Task not found')
        return
      }
      setData({ customer, project, cases: cases.filter((m) => m.project_id === projectId) })
      setFlow(f)
      setError('')
    } catch (err) {
      if (err?.name !== 'AbortError') setError(err.message)
    }
  }, [companyId, projectId])
  const changed = useCallback(() => {
    reload()
    setVersion((v) => v + 1)
  }, [reload])

  // Asked again on another step and when the analyst comes back to the tab.
  useEffect(() => {
    reload()
    return () => abortRef.current?.abort()
  }, [reload, stepId])
  useEffect(() => {
    window.addEventListener('focus', reload)
    return () => window.removeEventListener('focus', reload)
  }, [reload])
  const processing = data?.cases.some((m) => !['ready', 'failed'].includes(m.status))
  useEffect(() => {
    if (!processing) return undefined
    const t = setInterval(() => {
      if (!document.hidden) reload()
    }, POLL_MS)
    return () => clearInterval(t)
  }, [processing, reload])

  // No step in the address: the one the server recommends. replace() keeps the bare one out of Back.
  useEffect(() => {
    if (!stepId && flow?.recommended) window.location.replace(hrefOf(flow.recommended))
  }, [stepId, flow, hrefOf])

  if (error && !data) return <div className="panel empty">Could not load the task: {error}</div>
  if (!data || !flow) return <div className="empty">Loading...</div>
  const { customer, project, cases } = data
  const task = { company_id: companyId, project_id: projectId, name: project.name, company_name: customer.name }
  const stepIndex = flow.steps.findIndex((s) => s.id === stepId)
  const step = stepIndex >= 0 ? flow.steps[stepIndex] : null
  const nextStep = stepIndex >= 0 && stepIndex < flow.steps.length - 1 ? flow.steps[stepIndex + 1] : null
  const last = cases.map((m) => m.uploaded_at).filter(Boolean).sort().pop() || project.created_at
  const closedReason = project.status === 'closed' ? 'This task is closed - reopen it to make changes.' : ''

  return (
    <section className="page case-page task-page">
      <div className="top-bar">
        <div>
          <div className="back-link">
            <a href="#/tasks">Tasks</a> › <a href={`#/customers/${companyId}`}>{customer.name}</a> › {project.name}
          </div>
          <h1>
            {project.name} <ProjectStatus project={project} />
          </h1>
          <div className="subtitle">
            Opened {fmtTime(project.created_at).slice(0, 10)}
            {project.closed_at ? ` · closed ${fmtTime(project.closed_at).slice(0, 10)} by ${project.closed_by}` : ''}
            {retentionSummaryText(project.retention) ? ` · ${retentionSummaryText(project.retention)}` : ''}
            {' '}· last activity {ago(last)}
          </div>
        </div>
        <TaskActions
          project={project}
          managing={managing}
          onManage={setManaging}
          onAdd={() => setAdding(true)}
          onChange={changed}
        />
      </div>

      {managing === 'close' && project.status !== 'closed' && (
        <div className="panel tp-inline-bar">
          <ProjectClose project={project} onChange={changed} onClose={() => setManaging('')} />
        </div>
      )}
      {managing === 'rename' && (
        <div className="panel tp-inline-bar">
          <ProjectRename project={project} onChange={changed} onClose={() => setManaging('')} />
        </div>
      )}
      {managing === 'retention' && (
        <div className="panel tp-inline-bar">
          <ProjectRetention project={project} onChange={changed} onClose={() => setManaging('')} />
        </div>
      )}
      {managing === 'delete' && (
        <div className="panel tp-inline-bar">
          <ProjectDelete project={project} onClose={() => setManaging('')} />
        </div>
      )}

      {error && <div className="status-line err" role="alert">Could not refresh the task: {error}</div>}

      {/* Compact status strip + collapsible analytics drawer (saves ~250px above the fold). */}
      <TaskOverview companyId={companyId} projectId={projectId}
                    version={`${version}|${cases.map((m) => m.status).join(',')}`} />
      <StepBar hrefOf={hrefOf} flow={flow} current={stepId} hideNext />

      {step && (
        <div className="panel step-panel">
          <div className="step-panel-head">
            <div className="step-panel-title">
              <span className="ui-kicker">Step {stepIndex + 1}</span>
              <h2>{step.title}</h2>
            </div>
            {nextStep && (
              <a className="btn-secondary" href={hrefOf(nextStep.id)}>
                Next: {nextStep.title} &rarr;
              </a>
            )}
          </div>
          {/* Said once (the user, 2026-10-27): the summary strip counts the decisions, so
              Attack events' "N of M not decided yet" is not repeated here. */}
          {/* ...nor the Timeline's event count, which its table states. */}
          {!(step.id === 'attack-events' && step.total) && !(step.id === 'timeline' && step.state === 'done') && (
            <div className={`step-reason step-${step.state}`}>{step.reason}</div>
          )}
          <TaskStep step={step} task={task} project={project} cases={cases} caseId={caseId}
                    version={version} closedReason={closedReason} hrefOf={hrefOf} onChanged={changed} />
          {step.standards?.length > 0 && (
            <details className="step-standards">
              <summary>Standards reference ({step.standards.length})</summary>
              <div className="step-standards-list">
                {step.standards.map((s, i) => (
                  <span key={s.source + s.ref}>
                    {i > 0 && ' · '}
                    {s.source}
                    {s.ref ? ` (${s.ref})` : ''}
                  </span>
                ))}
              </div>
            </details>
          )}
        </div>
      )}
      {stepId && !step && (
        <div className="panel">
          <Empty>
            No step called &quot;{stepId}&quot;. <a href={hrefOf(flow.recommended)}>Open the current step</a>.
          </Empty>
        </div>
      )}

      {caseId && (
        <EvidencePanel caseId={caseId} key={caseId} closedReason={closedReason} onChanged={changed}
                       onClose={() => { window.location.hash = hrefOf('cases') }} />
      )}
      {adding && (
        <UploadPanel mode="add" task={{ ...project, company_name: customer.name }}
                     onClose={() => setAdding(false)}
                     onDone={() => { setAdding(false); changed() }} />
      )}
    </section>
  )
}

function TaskStep({ step, task, project, cases, caseId, version, closedReason, hrefOf, onChanged }) {
  switch (step.id) {
    case 'cases':
      return <TaskCases cases={cases} warnings={step.warnings} open={caseId} hrefOf={hrefOf} />
    case 'timeline':
      return cases.some((m) => m.status === 'ready')
        ? <EventsTable task={task} order="time" closedReason={closedReason} onChanged={onChanged} />
        : <Empty>The timeline opens once a file has been processed (see Evidence).</Empty>
    case 'attack-events':
      return <ReviewPanel task={task} closedReason={closedReason} onChanged={onChanged} />
    case 'attack-timeline':
      return <TaskAttackTimeline project={project} version={version} closedReason={closedReason}
                                 hrefOf={hrefOf} onChanged={onChanged} />
    case 'attack-path':
      return <TaskAttackPath project={project} version={version} hrefOf={hrefOf} />
    case 'iocs':
      return <TaskIocsPanel project={project} version={version} hrefOf={hrefOf} />
    case 'report':
      return <ReportPanel project={project} version={version} embedded onChanged={onChanged} />
    default:
      return null
  }
}

function hasInferredMapping(m) {
  if ((m.mapping?.basis || m.mapping?.method) === 'inferred') return true
  return (m.members || []).some((mem) => (mem.mapping?.basis || mem.mapping?.method) === 'inferred')
}

/** The task's evidence files: each opens its evidence panel. The step's warnings (each
 *  naming its file) are listed above them. */
function TaskCases({ cases, warnings, open, hrefOf }) {
  return (
    <>
      {warnings?.length > 0 && (
        <div className="map-note map-warn">
          {warnings.map((w) => (
            <div key={w}>{w}</div>
          ))}
        </div>
      )}
      <div className="table-scroll">
        <table className="ov-table">
          <thead>
            <tr>
              <th>Uploaded</th>
              <th>File</th>
              <th>Uploaded by</th>
              <th>Severity</th>
              <th className="num">Events</th>
              <th className="num">Flagged</th>
              <th>Status</th>
              <th aria-label="Details" />
            </tr>
          </thead>
          <tbody>
            {!cases.length && (
              <tr>
                <td colSpan={8} className="empty">No evidence yet - add the first file with + Add evidence</td>
              </tr>
            )}
            {cases.map((m) => {
              const ready = m.status === 'ready'
              const inferred = ready && hasInferredMapping(m)
              const panelHref = `${hrefOf('cases')}/${encodeURIComponent(m.case_id)}`
              return (
                <tr key={m.case_id} className={open === m.case_id ? 'row-current' : undefined}>
                  <td className="mono muted">{fmtTime(m.uploaded_at)}</td>
                  <td>
                    <a className="table-link" href={panelHref}>
                      {m.original_filename}
                    </a>
                    {inferred && (
                      <div className="cell-sub">
                        <span className="ev-inferred-badge">Inferred mapping — confirm before reporting</span>
                      </div>
                    )}
                  </td>
                  <td>{m.evidence?.recorded_by || '—'}</td>
                  <td>{ready ? <SeverityPill severity={m.severity} /> : '—'}</td>
                  <td className="num mono">{ready ? fmtNum(m.total_rows) : '—'}</td>
                  <td className="num mono">{ready ? fmtNum(m.flagged_count) : '—'}</td>
                  <td><StatusBadge status={m.status} error={m.error} /></td>
                  <td className="num">
                    <a className="table-link" href={panelHref}>Inspect →</a>
                  </td>
                </tr>
              )
            })}
          </tbody>
        </table>
      </div>
    </>
  )
}

/** Every confirmed group of every case, in the order its first event happened (P4). */
function TaskAttackTimeline({ project, version = 0, closedReason = '', hrefOf, onChanged }) {
  const [data, setData] = useState(null)
  const [error, setError] = useState('')
  useEffect(() => {
    let alive = true
    getProjectTimeline(project.company_id, project.project_id)
      .then((d) => alive && setData(d))
      .catch((err) => alive && setError(err.message))
    return () => {
      alive = false
    }
  }, [project.company_id, project.project_id, version])
  if (error) return <Empty>{error}</Empty>
  if (!data) return <Empty>Loading...</Empty>
  if (data.undecided) {
    return <Empty>Decide the remaining suggestions in <a href={hrefOf('attack-events')}>Attack events</a> first.</Empty>
  }
  const events = data.events || []
  if (!data.findings.length && !events.length) return <Empty>No attack event was confirmed in this task.</Empty>
  return (
    <>
      {data.findings.length > 0 && (
        <AttackTimelineView rows={data.findings} tacticOrder={data.tactic_order} showCase
                            caseHref={(f) => `${hrefOf('cases')}/${encodeURIComponent(f.case_id)}`}
                            findingHref={(f) => `#/finding/${f.case_id}/${encodeURIComponent(f.key)}`} />
      )}
      {events.length > 0 && (
        <FollowedEvents events={events} closedReason={closedReason} hrefOf={hrefOf} onChanged={onChanged} />
      )}
    </>
  )
}

/** The events the analyst confirmed while following a lead (docs/specs/attack_tracking.md AT-D7),
 *  in event time: no rule named them, so they carry what was followed instead. */
function FollowedEvents({ events, closedReason = '', hrefOf, onChanged }) {
  const { can, why } = useAccess()
  const mayReview = can('finding:review')
  const [busyId, setBusyId] = useState('')
  const [error, setError] = useState('')
  const lockTitle = closedReason || why('finding:review') || 'Remove from confirmed attack events'

  async function undo(e) {
    const id = `${e.case_id}#${e.row_id}`
    setBusyId(id)
    setError('')
    try {
      await postEventReview(e.case_id, [e.row_id], 'unreview', { source: 'attack_timeline' })
      onChanged?.()
    } catch (err) {
      setError(err.message)
    } finally {
      setBusyId('')
    }
  }

  return (
    <div className="fl-followed">
      <h3 className="fl-h">Confirmed from a lead ({fmtNum(events.length)})</h3>
      {error && <div className="lc-error">{error}</div>}
      <div className="table-scroll">
        <table className="ov-table">
          <thead>
            <tr>
              <th>Time</th>
              <th>File</th>
              <th>Event</th>
              <th>Where</th>
              <th>Followed</th>
              <th>Marked by</th>
              <th aria-label="Actions" />
            </tr>
          </thead>
          <tbody>
            {events.map((e) => {
              const id = `${e.case_id}#${e.row_id}`
              return (
                <tr key={id}>
                  <td className="mono muted">{e.ts}</td>
                  <td>
                    <a className="table-link" href={`${hrefOf('cases')}/${encodeURIComponent(e.case_id)}`}>
                      {e.case_file || e.case_id}
                    </a>
                  </td>
                  <td>
                    {e.event || ''}
                    <div className="cell-sub raw-cell">{e.raw}</div>
                    {!e.drawn && <div className="cell-sub">On this timeline only - no source address to draw on the path</div>}
                  </td>
                  <td className="mono">
                    {[e.src, e.dst && `${e.dst}${e.port ? `:${e.port}` : ''}`].filter(Boolean).join(' → ') || e.host || ''}
                    {e.account && <div className="cell-sub">as {e.account}{e.host ? ` on ${e.host}` : ''}</div>}
                  </td>
                  <td>
                    {e.origin?.link ? `${e.origin.link} ${e.origin.lead || ''}` : ''}
                    {e.origin?.followed && <div className="cell-sub">from {e.origin.followed}</div>}
                  </td>
                  <td>{e.actor}<div className="cell-sub">{e.marked_at ? fmtTime(e.marked_at) : ''}</div></td>
                  <td className="num">
                    <button
                      type="button"
                      className="rv-btn rv-undo"
                      disabled={busyId === id || !mayReview || !!closedReason}
                      title={lockTitle}
                      onClick={() => undo(e)}
                    >
                      {busyId === id ? '...' : 'Undo'}
                    </button>
                  </td>
                </tr>
              )
            })}
          </tbody>
        </table>
      </div>
    </div>
  )
}

/** The attack path of every case joined, as Explore (the user, 2026-11-23: the step shows the
 *  graph only as Explore; the report keeps the static SVG), and the risk ranking under it. */
function TaskAttackPath({ project, version = 0, hrefOf }) {
  const co = project.company_id
  const pj = project.project_id
  const [data, setData] = useState(null)
  const [error, setError] = useState('')
  useEffect(() => {
    let alive = true
    getProjectGraph(co, pj)
      .then((d) => alive && setData(d))
      .catch((err) => alive && setError(err.message))
    return () => {
      alive = false
    }
  }, [co, pj, version])
  const loadEdge = useCallback((src, dst) => getTaskGraphEdge(co, pj, src, dst), [co, pj])
  const loadFindings = useCallback(() => getTaskFindings(co, pj), [co, pj])
  if (error) return <Empty>{error}</Empty>
  if (!data) return <Empty>Loading...</Empty>
  if (data.undecided) {
    return <Empty>Decide the remaining suggestions in <a href={hrefOf('attack-events')}>Attack events</a> first.</Empty>
  }
  const edges = data.graph?.edges || []
  const hasConfirmed =
    edges.length > 0 ||
    (data.graph?.nodes || []).length > 0 ||
    Object.values(data.risk || {}).some((list) => Array.isArray(list) && list.length > 0)
  const shared = edges.filter((e) => (e.cases || []).length > 1).length
  return (
    <>
      <div className="section-label">Attack graph</div>
      {edges.length ? (
        <>
          <div className="agx-hint">
            <span className="muted">
              The confirmed attack events of every file joined
              {shared ? ` - ${fmtNum(shared)} ${shared === 1 ? 'link' : 'links'} seen in more than one file` : ''}.
              {' '}Drag, zoom, hover a node to follow its edges, click for details.
            </span>
          </div>
          <AttackGraphExplore graph={data.graph} loadEdge={loadEdge} loadFindings={loadFindings} />
        </>
      ) : (
        <Empty>No edges - no confirmed attack event links two entities.</Empty>
      )}
      <div className="section-label">Risk ranking, over the task&apos;s files</div>
      <RiskTables risk={data.risk || {}} />
      <PeerReviewPanel companyId={co} projectId={pj} hasConfirmed={hasConfirmed} />
    </>
  )
}

function ProjectStatus({ project }) {
  return project.status === 'closed' ? <Badge tone="ok">Closed</Badge> : <Badge tone="info">Open</Badge>
}

function TaskActions({ project, managing, onManage, onAdd, onChange }) {
  const { can, why } = useAccess()
  const detailsRef = useRef(null)
  const closed = project.status === 'closed'
  const addWhy = closed ? 'The task is closed - reopen it to add evidence' : why('case:upload')

  useEffect(() => {
    const onOutside = (e) => {
      if (detailsRef.current?.open && !detailsRef.current.contains(e.target)) {
        detailsRef.current.open = false
      }
    }
    const onKey = (e) => {
      if (e.key === 'Escape' && detailsRef.current?.open) {
        detailsRef.current.open = false
      }
    }
    document.addEventListener('mousedown', onOutside)
    window.addEventListener('keydown', onKey)
    return () => {
      document.removeEventListener('mousedown', onOutside)
      window.removeEventListener('keydown', onKey)
    }
  }, [])

  const pickManage = (mode) => {
    if (detailsRef.current) detailsRef.current.open = false
    onManage(managing === mode ? '' : mode)
  }
  return (
    <div className="cp-project-actions">
      {/* Evidence goes in from the task it belongs to (2026-11-23). */}
      <button type="button" className="btn-primary" disabled={!!addWhy || !can('case:upload')}
              title={addWhy || undefined} onClick={onAdd}>
        + Add evidence
      </button>
      <ProjectAction project={project} managing={managing} onManage={onManage} onChange={onChange} />
      <details className="tp-manage" ref={detailsRef}>
        <summary className="secondary tp-manage-btn">Manage ▾</summary>
        <div className="tp-manage-menu">
          <button
            type="button"
            className="tp-manage-item"
            disabled={!can('customer:manage')}
            title={why('customer:manage') || undefined}
            onClick={() => pickManage('rename')}
          >
            Rename task
          </button>
          <button
            type="button"
            className="tp-manage-item"
            disabled={!can('customer:manage')}
            title={why('customer:manage') || undefined}
            onClick={() => pickManage('retention')}
          >
            Retention &amp; legal hold...
          </button>
          <button
            type="button"
            className="tp-manage-item is-danger"
            disabled={!can('customer:delete')}
            title={why('customer:delete') || undefined}
            onClick={() => pickManage('delete')}
          >
            Delete task...
          </button>
          {project.status !== 'closed' && !project.can_close && project.close_blocker && (
            <div className="tp-manage-note">
              Cannot close yet: {project.close_blocker}
            </div>
          )}
        </div>
      </details>
    </div>
  )
}

/** Close an Open task (opens inline retention confirmation so the manager sets/verifies
 *  the customer-agreed deletion timeframe) or Reopen a Closed task directly. */
function ProjectAction({ project, managing, onManage, onChange }) {
  const { can, why } = useAccess()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const closing = project.status !== 'closed'
  const blocked = closing && !project.can_close
  const run = async () => {
    if (closing) {
      onManage(managing === 'close' ? '' : 'close')
      return
    }
    setBusy(true)
    setError('')
    try {
      await changeProject(project.company_id, project.project_id, 'reopen')
      onChange()
    } catch (err) {
      setError(err.message)
    } finally {
      setBusy(false)
    }
  }
  return (
    <div className="cp-project-action">
      <button type="button" className="secondary"
              disabled={busy || blocked || !can('customer:manage')}
              title={why('customer:manage') || (blocked ? `Cannot close yet: ${project.close_blocker}` : '')}
              onClick={run}>
        {busy ? '...' : closing ? 'Close task' : 'Reopen task'}
      </button>
      {error && <div className="lc-error">{error}</div>}
    </div>
  )
}

const CLOSE_RETENTION_PRESETS = [7, 14, 30, 60, 90, 180, 365]

/** Inline Close Task panel: lets Manager/Superadmin set the exact retention period agreed
 *  with the customer (or enable Legal Hold) right at Close Task time. */
function ProjectClose({ project, onChange, onClose }) {
  const ret = project.retention || {}
  const defaultDays = ret.policy_default_days ?? 30
  const initialDays = ret.override_days ?? ret.effective_days ?? defaultDays
  const [days, setDays] = useState(String(initialDays))
  const [legalHold, setLegalHold] = useState(Boolean(ret.legal_hold))
  const [reason, setReason] = useState(ret.legal_hold_reason || '')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  const parsedDays = Number.parseInt(days, 10)
  const daysValid = legalHold || (Number.isInteger(parsedDays) && parsedDays >= 1 && parsedDays <= 3650)
  const previewDate = !legalHold && Number.isInteger(parsedDays) && parsedDays >= 1 && parsedDays <= 3650
    ? new Date(Date.now() + parsedDays * 86400 * 1000).toISOString().slice(0, 10)
    : ''

  const confirm = async (e) => {
    e.preventDefault()
    if (busy || !daysValid) return
    setBusy(true)
    setError('')
    try {
      await changeProject(project.company_id, project.project_id, 'close', {
        retention_days: legalHold ? null : parsedDays,
        legal_hold: legalHold,
        legal_hold_reason: legalHold ? reason.trim() || null : null,
      })
      onClose()
      onChange()
    } catch (err) {
      setError(err.message)
      setBusy(false)
    }
  }

  return (
    <form className="cp-retention" onSubmit={confirm} style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
      <strong>Close task &amp; set data retention period</strong>
      <div className="cell-sub">
        Set how many days after closing this task&apos;s data should be automatically deleted (agreed with the customer;
        global default is {defaultDays} days).
      </div>
      {!legalHold && (
        <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
          <label htmlFor="tp-close-days">Delete task data after (days):</label>
          <input
            id="tp-close-days"
            type="number"
            min={1}
            max={3650}
            step={1}
            value={days}
            disabled={busy}
            onChange={(e) => setDays(e.target.value)}
            style={{ width: 90 }}
          />
          {CLOSE_RETENTION_PRESETS.map((p) => (
            <button key={p} type="button" className="rv-btn" disabled={busy} onClick={() => setDays(String(p))}>
              {p}d
            </button>
          ))}
        </div>
      )}
      {previewDate && (
        <div className="cell-sub">
          Scheduled auto-deletion: <strong>{previewDate}</strong> (removes evidence, DuckDB, AI reviews &amp; reports; keeps disposal audit log).
        </div>
      )}
      <label style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
        <input type="checkbox" checked={legalHold} disabled={busy}
               onChange={(e) => setLegalHold(e.target.checked)} />
        <span>Legal hold (keep data — do not auto-delete this task)</span>
      </label>
      {legalHold && (
        <input
          type="text"
          maxLength={300}
          placeholder="Optional reason (e.g. customer contract, litigation hold)"
          value={reason}
          disabled={busy}
          onChange={(e) => setReason(e.target.value)}
        />
      )}
      <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
        <button type="submit" className="btn-primary" disabled={busy || !daysValid}>
          {busy ? 'Closing...' : 'Confirm close task'}
        </button>
        <button type="button" className="secondary" disabled={busy} onClick={onClose}>Cancel</button>
      </div>
      {error && <div className="lc-error">{error}</div>}
    </form>
  )
}

/** Rename the task, inline (P3): manager and admin. */
function ProjectRename({ project, onChange, onClose }) {
  const [name, setName] = useState(project.name)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const unchanged = name.trim() === (project.name || '').trim()
  const save = async (e) => {
    e.preventDefault()
    if (busy || !name.trim() || unchanged) return
    setBusy(true)
    setError('')
    try {
      await renameProject(project.company_id, project.project_id, name.trim())
      onClose()
      onChange()
    } catch (err) {
      setError(err.message)
      setBusy(false)
    }
  }
  return (
    <form className="cp-rename" onSubmit={save}>
      <label htmlFor="tp-rename-input" className="cell-sub">Rename task:</label>
      <input id="tp-rename-input" value={name} disabled={busy} onChange={(e) => setName(e.target.value)}
             aria-label="Task name" autoFocus />
      <button type="submit" className="btn-primary" disabled={busy || !name.trim() || unchanged}>
        {busy ? 'Saving...' : 'Save'}
      </button>
      <button type="button" className="secondary" disabled={busy} onClick={onClose}>Cancel</button>
      {error && <div className="lc-error">{error}</div>}
    </form>
  )
}

function retentionSummaryText(ret) {
  if (!ret) return ''
  if (ret.state === 'legal_hold') {
    return ret.legal_hold_reason ? `Legal hold (${ret.legal_hold_reason})` : 'Legal hold (auto-delete paused)'
  }
  if (ret.state === 'due') return 'Scheduled for auto-deletion (due now)'
  if (ret.state === 'scheduled') {
    const dateStr = ret.purge_at ? fmtTime(ret.purge_at).slice(0, 10) : ''
    const d = ret.days_remaining
    return `Auto-delete in ${d} ${d === 1 ? 'day' : 'days'}${dateStr ? ` (${dateStr})` : ''}`
  }
  if (ret.state === 'disabled') return 'Auto-delete off (policy disabled)'
  if (ret.override_days != null) return `Retention override: ${ret.override_days}d after close`
  return ''
}

/** Per-task retention days override & Legal Hold (manager & superadmin). */
function ProjectRetention({ project, onChange, onClose }) {
  const ret = project.retention || {}
  const defaultDays = ret.policy_default_days ?? 30
  const [useCustom, setUseCustom] = useState(ret.override_days != null)
  const [customDays, setCustomDays] = useState(String(ret.override_days ?? defaultDays))
  const [legalHold, setLegalHold] = useState(Boolean(ret.legal_hold))
  const [reason, setReason] = useState(ret.legal_hold_reason || '')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  const parsedDays = Number.parseInt(customDays, 10)
  const daysValid = !useCustom || (Number.isInteger(parsedDays) && parsedDays >= 1 && parsedDays <= 3650)

  const save = async (e) => {
    e.preventDefault()
    if (busy || !daysValid) return
    setBusy(true)
    setError('')
    try {
      await updateProjectRetention(project.company_id, project.project_id, {
        retention_days: useCustom ? parsedDays : null,
        legal_hold: legalHold,
        legal_hold_reason: legalHold ? reason.trim() || null : null,
      })
      onClose()
      onChange()
    } catch (err) {
      setError(err.message)
      setBusy(false)
    }
  }

  return (
    <form className="cp-retention" onSubmit={save} style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
      <strong>Task data retention &amp; legal hold</strong>
      <div className="cell-sub">
        Global policy default: {ret.enabled === false ? 'disabled' : `${defaultDays} days after Close Task`}.
        Reopening a closed task automatically cancels the deletion countdown.
      </div>
      <div style={{ display: 'flex', gap: 12, alignItems: 'center', flexWrap: 'wrap' }}>
        <label style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
          <input type="radio" name="ret-mode" checked={!useCustom} disabled={busy}
                 onChange={() => setUseCustom(false)} />
          <span>Use global default ({defaultDays} days)</span>
        </label>
        <label style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
          <input type="radio" name="ret-mode" checked={useCustom} disabled={busy}
                 onChange={() => setUseCustom(true)} />
          <span>Custom days after close:</span>
        </label>
        {useCustom && (
          <input
            type="number"
            min={1}
            max={3650}
            step={1}
            value={customDays}
            disabled={busy}
            aria-label="Custom retention days"
            onChange={(e) => setCustomDays(e.target.value)}
            style={{ width: 90 }}
          />
        )}
      </div>
      <label style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
        <input type="checkbox" checked={legalHold} disabled={busy}
               onChange={(e) => setLegalHold(e.target.checked)} />
        <span>Legal hold (prevent automatic deletion of this task)</span>
      </label>
      {legalHold && (
        <input
          type="text"
          maxLength={300}
          placeholder="Optional reason (e.g. litigation hold, regulatory inquiry)"
          value={reason}
          disabled={busy}
          onChange={(e) => setReason(e.target.value)}
        />
      )}
      <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
        <button type="submit" className="btn-primary" disabled={busy || !daysValid}>
          {busy ? 'Saving...' : 'Save retention'}
        </button>
        <button type="button" className="secondary" disabled={busy} onClick={onClose}>Cancel</button>
      </div>
      {error && <div className="lc-error">{error}</div>}
    </form>
  )
}

/** Delete the task with every case in it (P3): admin and manager - what goes read from the
 *  server, the task's name typed back. */
function ProjectDelete({ project, onClose }) {
  const [info, setInfo] = useState(null)
  const [typed, setTyped] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const loadPreview = useCallback(() => {
    setError('')
    setInfo(null)
    getProjectDeletion(project.company_id, project.project_id).then(setInfo, (err) => setError(err.message))
  }, [project.company_id, project.project_id])
  useEffect(() => {
    loadPreview()
  }, [loadPreview])
  const confirm = async () => {
    setBusy(true)
    setError('')
    try {
      await deleteProject(project.company_id, project.project_id)
      window.location.hash = '#/tasks'
    } catch (err) {
      setError(err.message)
      setBusy(false)
    }
  }
  const n = (v, one, many) => `${fmtNum(v)} ${v === 1 ? one : many}`
  return (
    <div className="delete-case cp-delete-project">
      {!info ? (
        <>
          <div className={error ? 'lc-error' : 'muted'}>{error || 'Reading what would be deleted...'}</div>
          <div className="delete-actions">
            {error && (
              <button type="button" className="secondary" onClick={loadPreview}>Retry</button>
            )}
            <button type="button" className="secondary" onClick={onClose}>Cancel</button>
          </div>
        </>
      ) : (
        <>
          <div>
            Deletes the task <strong>{info.name}</strong> for good
            {info.cases
              ? `: ${n(info.cases, 'file', 'files')} (evidence, events, findings, the AI's review of them, review logs and chains of custody), ${n(info.suggestions, 'suggestion', 'suggestions')} and ${n(info.decisions, 'analyst decision', 'analyst decisions')}.`
              : '. It holds no file.'}{' '}
            Who deleted it and when, each file&apos;s record and the task&apos;s own log stay in the
            customer&apos;s deletion record.
          </div>
          {info.busy.length > 0 && (
            <div className="lc-error">
              Cannot be deleted now - wait until these are done:{' '}
              {info.busy.map((b) => `${b.file || b.case_id} (${b.reason})`).join('; ')}
            </div>
          )}
          <label>
            <span>Type <code>{info.name}</code> to confirm</span>
            <input value={typed} onChange={(e) => setTyped(e.target.value)} autoFocus spellCheck={false} />
          </label>
          <div className="delete-actions">
            <button className="danger" disabled={busy || info.busy.length > 0 || typed.trim() !== info.name.trim()}
                    onClick={confirm}>
              {busy ? 'Deleting...' : 'Delete task for good'}
            </button>
            <button className="secondary" disabled={busy} onClick={onClose}>
              Cancel
            </button>
          </div>
          {error && <div className="lc-error">{error}</div>}
        </>
      )}
    </div>
  )
}
