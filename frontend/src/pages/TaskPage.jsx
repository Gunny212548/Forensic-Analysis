import { useCallback, useEffect, useRef, useState } from 'react'
import {
  changeProject, deleteProject, getProjectDeletion, getProjectGraph, getProjectTimeline,
  getTaskFindings, getTaskFlow, getTaskGraphEdge, listCases, listCompanies, listProjects, renameProject,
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
  const step = flow.steps.find((s) => s.id === stepId)
  const last = cases.map((m) => m.uploaded_at).filter(Boolean).sort().pop() || project.created_at

  return (
    <section className="page case-page task-page">
      <div className="top-bar">
        <div>
          <div className="back-link">
            <a href="#/tasks">Tasks</a> › <a href={`#/customers/${companyId}`}>{customer.name}</a> › {project.name}
          </div>
          <h1>
            {project.name} <ProjectStatus project={project} />
            {step && <span className="muted"> · {step.title}</span>}
          </h1>
          <div className="subtitle">
            Task of {customer.name} · opened {fmtTime(project.created_at).slice(0, 10)}
            {project.closed_at ? ` · closed ${fmtTime(project.closed_at).slice(0, 10)} by ${project.closed_by}` : ''}
            {' '}· last activity {ago(last)}
          </div>
        </div>
        <TaskActions project={project} onAdd={() => setAdding(true)} onChange={changed} />
      </div>

      {error && <div className="status-line err" role="alert">Could not refresh the task: {error}</div>}

      {/* Asked again when a file's status changes too: while files were processed the card kept
          its first answer ("Files processed 3 / 5" beside a Cases list of five ready, 2026-11-24). */}
      <TaskOverview companyId={companyId} projectId={projectId}
                    version={`${version}|${cases.map((m) => m.status).join(',')}`} />
      <StepBar hrefOf={hrefOf} flow={flow} current={stepId} />

      {step && (
        <div className="panel step-panel">
          {/* Said once (the user, 2026-10-27): the summary card counts the decisions, so
              Attack events' "N of M not decided yet" is not repeated here. */}
          {/* ...nor the Timeline's event count, which its table states. */}
          {!(step.id === 'attack-events' && step.total) && !(step.id === 'timeline' && step.state === 'done') && (
            <div className={`step-reason step-${step.state}`}>{step.reason}</div>
          )}
          <TaskStep step={step} task={task} project={project} cases={cases} caseId={caseId}
                    hrefOf={hrefOf} onChanged={changed} />
          <div className="step-standards">
            Standards:{' '}
            {step.standards.map((s, i) => (
              <span key={s.source + s.ref}>
                {i > 0 && ' · '}
                {s.source}
                {s.ref ? ` (${s.ref})` : ''}
              </span>
            ))}
          </div>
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
        <EvidencePanel caseId={caseId} key={caseId} onChanged={changed}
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

function TaskStep({ step, task, project, cases, caseId, hrefOf, onChanged }) {
  switch (step.id) {
    case 'cases':
      return <TaskCases cases={cases} warnings={step.warnings} open={caseId} hrefOf={hrefOf} />
    case 'timeline':
      return cases.some((m) => m.status === 'ready')
        ? <EventsTable task={task} order="time" onChanged={onChanged} />
        : <Empty>The timeline opens once a file has been processed (see Evidence).</Empty>
    case 'attack-events':
      return <ReviewPanel task={task} onChanged={onChanged} />
    case 'attack-timeline':
      return <TaskAttackTimeline project={project} hrefOf={hrefOf} />
    case 'attack-path':
      return <TaskAttackPath project={project} hrefOf={hrefOf} />
    case 'report':
      return <ReportPanel project={project} />
    default:
      return null
  }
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
            </tr>
          </thead>
          <tbody>
            {!cases.length && (
              <tr>
                <td colSpan={7} className="empty">No evidence yet - add the first file with + Add evidence</td>
              </tr>
            )}
            {cases.map((m) => {
              const ready = m.status === 'ready'
              return (
                <tr key={m.case_id} className={open === m.case_id ? 'row-current' : undefined}>
                  <td className="mono muted">{fmtTime(m.uploaded_at)}</td>
                  <td>
                    <a className="table-link" href={`${hrefOf('cases')}/${encodeURIComponent(m.case_id)}`}>
                      {m.original_filename}
                    </a>
                  </td>
                  <td>{m.evidence?.recorded_by || '—'}</td>
                  <td>{ready ? <SeverityPill severity={m.severity} /> : '—'}</td>
                  <td className="num mono">{ready ? fmtNum(m.total_rows) : '—'}</td>
                  <td className="num mono">{ready ? fmtNum(m.flagged_count) : '—'}</td>
                  <td><StatusBadge status={m.status} error={m.error} /></td>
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
function TaskAttackTimeline({ project, hrefOf }) {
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
  }, [project.company_id, project.project_id])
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
      {events.length > 0 && <FollowedEvents events={events} hrefOf={hrefOf} />}
    </>
  )
}

/** The events the analyst confirmed while following a lead (docs/specs/attack_tracking.md AT-D7),
 *  in event time: no rule named them, so they carry what was followed instead. */
function FollowedEvents({ events, hrefOf }) {
  return (
    <div className="fl-followed">
      <h3 className="fl-h">Confirmed from a lead ({fmtNum(events.length)})</h3>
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
            </tr>
          </thead>
          <tbody>
            {events.map((e) => (
              <tr key={`${e.case_id}#${e.row_id}`}>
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
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  )
}

/** The attack path of every case joined, as Explore (the user, 2026-11-23: the step shows the
 *  graph only as Explore; the report keeps the static SVG), and the risk ranking under it. */
function TaskAttackPath({ project, hrefOf }) {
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
  }, [co, pj])
  const loadEdge = useCallback((src, dst) => getTaskGraphEdge(co, pj, src, dst), [co, pj])
  const loadFindings = useCallback(() => getTaskFindings(co, pj), [co, pj])
  if (error) return <Empty>{error}</Empty>
  if (!data) return <Empty>Loading...</Empty>
  if (data.undecided) {
    return <Empty>Decide the remaining suggestions in <a href={hrefOf('attack-events')}>Attack events</a> first.</Empty>
  }
  const edges = data.graph?.edges || []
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
      <PeerReviewPanel companyId={co} projectId={pj} />
    </>
  )
}

function ProjectStatus({ project }) {
  return project.status === 'closed' ? <Badge tone="ok">Closed</Badge> : <Badge tone="info">Open</Badge>
}

function TaskActions({ project, onAdd, onChange }) {
  const { can, why } = useAccess()
  const closed = project.status === 'closed'
  const addWhy = closed ? 'The task is closed - reopen it to add evidence' : why('case:upload')
  return (
    <div className="cp-project-actions">
      {/* Evidence goes in from the task it belongs to (2026-11-23). */}
      <button type="button" className="btn-primary" disabled={!!addWhy || !can('case:upload')}
              title={addWhy || undefined} onClick={onAdd}>
        + Add evidence
      </button>
      <ProjectRename project={project} onChange={onChange} />
      <ProjectAction project={project} onChange={onChange} />
      <ProjectDelete project={project} />
    </div>
  )
}

/** Close an Open task - only once every suggestion of its cases is decided and every case
 *  is processed (Q110); the server says what still stands in the way - or reopen it. */
function ProjectAction({ project, onChange }) {
  const { can, why } = useAccess()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const closing = project.status !== 'closed'
  const blocked = closing && !project.can_close
  const run = async () => {
    setBusy(true)
    setError('')
    try {
      await changeProject(project.company_id, project.project_id, closing ? 'close' : 'reopen')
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
      {blocked && <div className="cell-sub">Cannot close yet: {project.close_blocker}</div>}
      {error && <div className="lc-error">{error}</div>}
    </div>
  )
}

/** Rename the task, inline (P3): manager and admin. */
function ProjectRename({ project, onChange }) {
  const { can, why } = useAccess()
  const [editing, setEditing] = useState(false)
  const [name, setName] = useState(project.name)
  const [error, setError] = useState('')
  if (!editing) {
    return (
      <button type="button" className="secondary" disabled={!can('customer:manage')} title={why('customer:manage')}
              onClick={() => { setName(project.name); setEditing(true) }}>
        Rename
      </button>
    )
  }
  const save = async () => {
    setError('')
    try {
      await renameProject(project.company_id, project.project_id, name)
      setEditing(false)
      onChange()
    } catch (err) {
      setError(err.message)
    }
  }
  return (
    <div className="cp-rename">
      <input value={name} onChange={(e) => setName(e.target.value)} aria-label="Task name" autoFocus />
      <button type="button" className="btn-primary" disabled={!name.trim()} onClick={save}>Save</button>
      <button type="button" className="secondary" onClick={() => { setEditing(false); setError('') }}>Cancel</button>
      {error && <div className="lc-error">{error}</div>}
    </div>
  )
}

/** Delete the task with every case in it (P3): admin and manager - what goes read from the
 *  server, the task's name typed back. */
function ProjectDelete({ project }) {
  const { can, why } = useAccess()
  const [info, setInfo] = useState(null)
  const [open, setOpen] = useState(false)
  const [typed, setTyped] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const start = () => {
    setOpen(true)
    setError('')
    setInfo(null)
    getProjectDeletion(project.company_id, project.project_id).then(setInfo, (err) => setError(err.message))
  }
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
  if (!open) {
    return (
      <button type="button" className="secondary danger-outline" disabled={!can('customer:delete')}
              title={why('customer:delete')} onClick={start}>
        Delete task
      </button>
    )
  }
  const n = (v, one, many) => `${fmtNum(v)} ${v === 1 ? one : many}`
  return (
    <div className="delete-case cp-delete-project">
      {!info ? (
        <>
          <div className={error ? 'lc-error' : 'muted'}>{error || 'Reading what would be deleted...'}</div>
          <div className="delete-actions">
            {error && (
              <button type="button" className="secondary" onClick={start}>Retry</button>
            )}
            <button type="button" className="secondary" onClick={() => { setOpen(false); setTyped(''); setError('') }}>
              Cancel
            </button>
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
            <button className="secondary" disabled={busy} onClick={() => { setOpen(false); setTyped(''); setError('') }}>
              Cancel
            </button>
          </div>
          {error && <div className="lc-error">{error}</div>}
        </>
      )}
    </div>
  )
}
