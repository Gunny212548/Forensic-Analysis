import { useEffect, useState } from 'react'
import {
  getOverview, listCases, listCompanies, listCustomerProfiles, listProjects, moveCase, revokeCustomerProfile,
} from '../api.js'
import { LEVEL_EN, ago, fmtNum, fmtTime } from '../format.js'
import { SeverityPill, StatusBadge } from '../components/common.jsx'
import { Badge } from '../components/cards.jsx'
import { useAccess } from '../permissions.js'

const SEVS = ['critical', 'high', 'medium', 'low']

/** One customer's profile, opened from the Customers list: who they are, since when, what
 *  they sent, their tasks and every file. A task opens its own page (#/tasks/<co>/<pj>,
 *  docs/specs/task_flow.md); a file is moved between the customer's tasks here (P3). */
export default function CustomerDetail({ companyId }) {
  const [data, setData] = useState(null)
  const [error, setError] = useState('')
  const [version, setVersion] = useState(0) // bumped to read everything again after a change

  useEffect(() => {
    let alive = true
    Promise.all([
      listCompanies(),
      getOverview(companyId),
      listCases(companyId),
      listProjects(companyId),
      listCustomerProfiles(companyId).catch(() => ({ profiles: [] })),
    ])
      .then(([companies, overview, cases, projects, profRes]) => {
        if (!alive) return
        const customer = companies.find((c) => c.company_id === companyId)
        if (!customer) setError('Customer not found')
        else {
          setData({ customer, overview, cases, projects, profiles: profRes?.profiles || [] })
          setError('')
        }
      })
      .catch((err) => alive && setError(err.message))
    return () => {
      alive = false
    }
  }, [companyId, version])

  if (error && !data) return <div className="panel empty">Could not load the customer: {error}</div>
  if (!data) return <div className="empty">Loading...</div>

  const { customer, overview, cases, projects, profiles } = data
  const t = overview.totals
  const lastActivity = overview.recent[0]?.ts || cases[0]?.uploaded_at || customer.created_at
  const highest = SEVS.find((s) => overview.case_severity[s] > 0)
  const uploaders = [...new Set(cases.map((m) => m.evidence?.recorded_by).filter(Boolean))]
  const sources = logSources(cases)
  const flagged = t.findings_critical + t.findings_high + t.findings_medium + t.findings_low

  return (
    <section className="page ov">
      <div className="back-link">
        <a href="#/customers">Customers</a> › {customer.name}
      </div>

      {error && <div className="status-line err" role="alert">Could not refresh customer: {error}</div>}

      <div className="panel cp-head">
        <div className="cp-avatar" aria-hidden="true">
          {initials(customer.name)}
        </div>
        <div className="cp-title">
          <h1>{customer.name}</h1>
          <div className="subtitle">
            Customer since {fmtTime(customer.created_at).slice(0, 10)} · last activity {ago(lastActivity)}
          </div>
        </div>
        <a className="btn-secondary" href={`#/dashboard/${companyId}`}>
          Open dashboard
        </a>
      </div>

      <div className="cp-grid">
        <div className="panel">
          <h2>Profile</h2>
          <dl className="cp-dl">
            <dt>Customer ID</dt>
            <dd className="mono">{customer.company_id}</dd>
            <dt>Onboarded</dt>
            <dd>{fmtTime(customer.created_at)}</dd>
            <dt>Uploaded by</dt>
            <dd>{uploaders.length ? uploaders.map((u) => <div key={u}>{u}</div>) : '—'}</dd>
          </dl>
        </div>

        <div className="cp-main">
          <div className="panel">
            <h2>At a glance</h2>
            <dl className="cp-dl cp-glance">
              <dt>Evidence</dt>
              <dd>
                {t.cases} <span className="cell-sub">{t.ready} ready · {t.processing} processing · {t.failed} failed</span>
              </dd>
              <dt>Tasks</dt>
              <dd>{projects.length}</dd>
              <dt>Findings</dt>
              <dd>
                {fmtNum(t.reviewable)} <span className="cell-sub">{fmtNum(t.unreviewed)} awaiting review</span>
              </dd>
              <dt>Flagged events</dt>
              <dd>{fmtNum(flagged)}</dd>
              <dt>Highest severity</dt>
              <dd>{highest ? <span className={`sev-tag sev-tag-${highest}`}>{LEVEL_EN[highest]}</span> : '—'}</dd>
              {/* Here, not in the Profile column: the names are long
                  (logsources.py) and read badly wrapped into a narrow one. */}
              <dt>Log sources</dt>
              <dd>
                {sources.length ? (
                  <ul className="cp-list">
                    {sources.map((s) => (
                      <li key={s}>{s}</li>
                    ))}
                  </ul>
                ) : (
                  'None identified yet'
                )}
              </dd>
            </dl>
          </div>

          <ProjectsPanel companyId={companyId} projects={projects} cases={cases} />

          <CasesPanel cases={cases} showProject projects={projects} companyId={companyId}
                      onChange={() => setVersion((v) => v + 1)} />

          <CustomerProfilesPanel companyId={companyId} profiles={profiles}
                                 onChange={() => setVersion((v) => v + 1)} />
        </div>
      </div>
    </section>
  )
}

function ProjectStatus({ project }) {
  return project.status === 'closed' ? <Badge tone="ok">Closed</Badge> : <Badge tone="info">Open</Badge>
}

/** A case's project, changeable here (P3): manager and admin move a case into another
 *  Open project of the customer - never out of a Closed one, never while processing. */
function CaseProject({ m, projects, companyId, onChange }) {
  const { can, why } = useAccess()
  const [moving, setMoving] = useState(false)
  const [error, setError] = useState('')
  const current = projects.find((p) => p.project_id === m.project_id)
  const locked = current?.status === 'closed'
  const busy = m.status === 'queued' || m.status === 'processing'
  const reason = why('customer:manage') || (locked ? `"${current.name}" is closed - reopen it to move evidence out`
    : busy ? 'The evidence is being processed' : '')
  const move = async (e) => {
    setMoving(true)
    setError('')
    try {
      await moveCase(companyId, e.target.value, m.case_id)
      onChange()
    } catch (err) {
      setError(err.message)
    } finally {
      setMoving(false)
    }
  }
  return (
    <>
      <select className="cp-case-project" value={m.project_id || ''} aria-label={`Task of ${m.original_filename}`}
              disabled={!can('customer:manage') || locked || busy || moving} title={reason} onChange={move}>
        {!m.project_id && <option value="" disabled>No task</option>}
        {projects.map((p) => (
          <option key={p.project_id} value={p.project_id} disabled={p.status === 'closed' && p.project_id !== m.project_id}>
            {p.name}{p.status === 'closed' ? ' (closed)' : ''}
          </option>
        ))}
      </select>
      {error && <div className="lc-error">{error}</div>}
    </>
  )
}

function ProjectsPanel({ companyId, projects, cases }) {
  const unfiled = cases.filter((m) => !m.project_id).length
  return (
    <div className="panel">
      <h2>
        Tasks <span className="muted mono">{projects.length}</span>
      </h2>
      <div className="table-scroll">
        <table className="ov-table">
          <thead>
            <tr>
              <th>Task</th>
              <th>Status</th>
              <th>Opened</th>
              <th>Closed</th>
              <th className="num">Evidence</th>
              <th className="num">Not decided</th>
              <th>Highest not decided</th>
              <th>Last activity</th>
            </tr>
          </thead>
          <tbody>
            {!projects.length && (
              <tr>
                <td colSpan={8} className="empty">
                  No tasks yet - start one with <a href="#/tasks/new">+ New task</a>
                </td>
              </tr>
            )}
            {/* Open first, then the newest (projects.summary). */}
            {projects.map((p) => {
              const own = cases.filter((m) => m.project_id === p.project_id)
              return (
                <tr key={p.project_id}>
                  <td>
                    <a href={`#/tasks/${companyId}/${p.project_id}`}>{p.name}</a>
                  </td>
                  <td><ProjectStatus project={p} /></td>
                  <td className="mono muted">{fmtTime(p.created_at).slice(0, 10)}</td>
                  <td className="mono muted">{p.closed_at ? fmtTime(p.closed_at).slice(0, 10) : '—'}</td>
                  <td className="num mono">{p.cases}</td>
                  <td className="num mono">{fmtNum(p.unreviewed)} <span className="cell-sub">of {fmtNum(p.reviewable)}</span></td>
                  <td>{p.highest ? <span className={`sev-tag sev-tag-${p.highest}`}>{LEVEL_EN[p.highest] || p.highest}</span> : '—'}</td>
                  <td className="mono muted">{ago(own[0]?.uploaded_at || p.created_at)}</td>
                </tr>
              )
            })}
            {/* Cases from before a project was required (Q112): movable into one (P3). */}
            {unfiled > 0 && (
              <tr>
                <td className="muted">No task</td>
                <td colSpan={3} className="cell-sub">uploaded before a task was required</td>
                <td className="num mono">{unfiled}</td>
                <td colSpan={3} />
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  )
}

function CasesPanel({ cases, showProject = false, projects = [], companyId, onChange }) {
  const cols = showProject ? 7 : 6
  return (
    <div className="panel">
      <h2>
        Evidence <span className="muted mono">{cases.length}</span>
      </h2>
      <div className="table-scroll">
        <table className="ov-table">
          <thead>
            <tr>
              <th>Uploaded</th>
              <th>File</th>
              {showProject && <th>Task</th>}
              <th>Uploaded by</th>
              <th>Severity</th>
              <th className="num">Flagged</th>
              <th>Status</th>
            </tr>
          </thead>
          <tbody>
            {!cases.length && (
              <tr>
                <td colSpan={cols} className="empty">
                  No evidence yet
                </td>
              </tr>
            )}
            {cases.map((m) => {
              const isReady = m.status === 'ready'
              return (
                <tr key={m.case_id}>
                  <td className="mono muted">{fmtTime(m.uploaded_at)}</td>
                  <td>
                    {/* A file opens its evidence panel on its task; one in no task has none
                        until it is moved into one (the Task column). */}
                    {m.project_id
                      ? <a href={`#/tasks/${m.company_id}/${m.project_id}/cases/${encodeURIComponent(m.case_id)}`}>{m.original_filename}</a>
                      : m.original_filename}
                  </td>
                  {showProject && (
                    <td><CaseProject m={m} projects={projects} companyId={companyId} onChange={onChange} /></td>
                  )}
                  <td>{m.evidence?.recorded_by || '—'}</td>
                  <td>{isReady ? <SeverityPill severity={m.severity} /> : '—'}</td>
                  <td className="num mono">{isReady ? fmtNum(m.flagged_count) : '—'}</td>
                  <td>
                    <StatusBadge status={m.status} error={m.error} />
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

/** Customer-isolated saved Universal Ingest / custom parser profiles (U9/U10):
 *  future uploads matching a saved structure fingerprint reuse it automatically
 *  until a manager or admin revokes it here. */
function CustomerProfilesPanel({ companyId, profiles, onChange }) {
  const { can, why } = useAccess()
  const mayManage = can('customer:manage')
  const [confirmId, setConfirmId] = useState('')
  const [busyId, setBusyId] = useState('')
  const [error, setError] = useState('')

  async function doRevoke(profileId) {
    setBusyId(profileId)
    setError('')
    try {
      await revokeCustomerProfile(companyId, profileId, 'Revoked from customer profile')
      setConfirmId('')
      onChange()
    } catch (err) {
      setError(err.message)
    } finally {
      setBusyId('')
    }
  }

  return (
    <div className="panel">
      <h2>
        Saved parser profiles <span className="muted mono">{profiles.length}</span>
      </h2>
      <div className="cell-sub" style={{ marginBottom: 10 }}>
        Confirmed column mappings for this customer&apos;s custom log formats. Revoking a profile stops future
        uploads from auto-matching it (existing processed evidence stays intact).
      </div>
      {error && <div className="lc-error">{error}</div>}
      {!profiles.length ? (
        <div className="empty">No saved custom parser profiles for this customer yet.</div>
      ) : (
        <div className="table-scroll">
          <table className="ov-table">
            <thead>
              <tr>
                <th>Profile</th>
                <th>Format</th>
                <th>Mapped fields</th>
                <th>Approved</th>
                <th aria-label="Actions" />
              </tr>
            </thead>
            <tbody>
              {profiles.map((p) => {
                const fields = Object.keys(p.field_map || {})
                return (
                  <tr key={p.profile_id}>
                    <td>
                      <strong>{p.name}</strong>
                      <div className="cell-sub mono">{p.profile_id}</div>
                    </td>
                    <td className="mono">{(p.kind || '').toUpperCase()}</td>
                    <td className="cell-sub mono">{fields.join(', ') || '—'}</td>
                    <td className="cell-sub">
                      {p.approved_at ? fmtTime(p.approved_at) : '—'}
                      {p.approved_by ? ` by ${p.approved_by}` : ''}
                    </td>
                    <td className="num">
                      {confirmId === p.profile_id ? (
                        <div className="lc-actions" style={{ justifyContent: 'flex-end' }}>
                          <button
                            type="button"
                            className="rv-btn rv-reject"
                            disabled={busyId === p.profile_id}
                            onClick={() => doRevoke(p.profile_id)}
                          >
                            {busyId === p.profile_id ? 'Revoking...' : 'Confirm revoke'}
                          </button>
                          <button
                            type="button"
                            className="secondary"
                            disabled={busyId === p.profile_id}
                            onClick={() => setConfirmId('')}
                          >
                            Cancel
                          </button>
                        </div>
                      ) : (
                        <button
                          type="button"
                          className="secondary danger-outline"
                          disabled={!mayManage || !!busyId}
                          title={why('customer:manage') || 'Stop future uploads from matching this profile'}
                          onClick={() => setConfirmId(p.profile_id)}
                        >
                          Revoke
                        </button>
                      )}
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  )
}

/** "Big Fish Co" -> "BF"; one word -> its first two letters ("SUMMIT" -> "SU"). */
function initials(name) {
  const words = (name || '').trim().split(/\s+/).filter(Boolean)
  const text = words.length > 1 ? words[0][0] + words[1][0] : (words[0] || '?').slice(0, 2)
  return text.toUpperCase()
}

/** The log sources the customer's files were read as (logsources.py
 *  profiles), across plain files, line logs and zip members. */
function logSources(cases) {
  const names = new Set()
  const add = (mp) => {
    if (!mp) return
    if (mp.name) names.add(mp.name)
    for (const p of mp.line_profiles || []) names.add(p.name)
  }
  for (const m of cases) {
    add(m.mapping)
    for (const mem of m.members || []) add(mem.mapping)
  }
  return [...names].sort()
}
