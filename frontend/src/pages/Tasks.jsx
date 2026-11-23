import { useEffect, useState } from 'react'
import { listAllProjects, listCompanies } from '../api.js'
import { ago, fmtNum } from '../format.js'
import { Empty } from '../components/common.jsx'
import UploadPanel from '../components/UploadPanel.jsx'
import { useAccess } from '../permissions.js'

const LEVEL_EN = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', informational: 'Info' }
const FILTERS = [['open', 'Open'], ['closed', 'Closed'], ['all', 'All']]

/** Tasks - every customer's investigations in one list (the user, 2026-11-23, after ARTEX):
 *  a task is a project of a customer; a row opens its page. "+ New task" opens the upload
 *  panel, which makes the task from its first evidence file. `openNew` - the page was
 *  opened as #/tasks/new, from a "New task" link elsewhere. */
export default function Tasks({ openNew = false }) {
  const { can, why } = useAccess()
  const [rows, setRows] = useState(null)
  const [companies, setCompanies] = useState([])
  const [companyId, setCompanyId] = useState('')
  const [filter, setFilter] = useState('open')
  const [error, setError] = useState('')
  const [panel, setPanel] = useState(openNew)

  useEffect(() => {
    let alive = true
    listAllProjects()
      .then((r) => alive && setRows(r))
      .catch((err) => alive && setError(err.message))
    listCompanies().then((c) => alive && setCompanies(c)).catch(() => {})
    return () => {
      alive = false
    }
  }, [])

  const shown = (rows || []).filter((r) => (filter === 'all' || r.status === filter) && (!companyId || r.company_id === companyId))
  const count = (st) => (rows || []).filter((r) => r.status === st && (!companyId || r.company_id === companyId)).length
  const mayCreate = can('customer:manage')

  function closePanel() {
    setPanel(false)
    if (window.location.hash === '#/tasks/new') window.history.replaceState(null, '', '#/tasks')
  }

  return (
    <section className="page ov">
      <div className="top-bar">
        <div>
          <h1>Tasks</h1>
          <div className="subtitle">
            One task is one investigation of a customer: its question, its cases, the analyst&apos;s decisions and
            its report.
          </div>
        </div>
        <button type="button" className="btn-primary" disabled={!mayCreate} title={why('customer:manage') || undefined}
                onClick={() => setPanel(true)}>
          + New task
        </button>
      </div>

      <div className="panel">
        <div className="filter-bar tasks-filter">
          <div className="seg" role="group" aria-label="Task status">
            {FILTERS.map(([id, text]) => (
              <button type="button" key={id} className={filter === id ? 'on' : ''} aria-pressed={filter === id}
                      onClick={() => setFilter(id)}>
                {text}{id !== 'all' && rows ? <span className="seg-n">{count(id)}</span> : null}
              </button>
            ))}
          </div>
          <label htmlFor="tasks-customer">Customer</label>
          <select id="tasks-customer" value={companyId} onChange={(e) => setCompanyId(e.target.value)}>
            <option value="">Every customer</option>
            {companies.map((c) => (
              <option key={c.company_id} value={c.company_id}>{c.name}</option>
            ))}
          </select>
        </div>
        {error && <Empty>{error}</Empty>}
        {!error && !rows && <Empty>Loading...</Empty>}
        {rows && !shown.length && (
          <Empty>
            {rows.length ? 'No task matches this filter.' : 'No tasks yet - "+ New task" starts one with its first evidence.'}
          </Empty>
        )}
        {shown.length > 0 && (
          <div className="table-scroll">
            <table className="ov-table">
              <thead>
                <tr>
                  <th>Task</th>
                  <th>Customer</th>
                  <th>Question</th>
                  <th>Status</th>
                  <th className="num">Cases</th>
                  <th>Decided</th>
                  <th>Worst not decided</th>
                  <th>Last activity</th>
                </tr>
              </thead>
              <tbody>
                {shown.map((r) => {
                  const decided = r.reviewable - r.unreviewed
                  return (
                    <tr key={r.project_id}>
                      <td>
                        <a className="table-link" href={`#/customers/${r.company_id}/projects/${r.project_id}`}>{r.name}</a>
                        <div className="cell-sub mono">{r.project_id}</div>
                      </td>
                      <td>{r.company_name}</td>
                      <td className="tasks-question">{r.question || <span className="muted">No question yet</span>}</td>
                      <td>
                        <span className={`chip ${r.status === 'open' ? 'chip-info' : 'chip-ok'}`}>
                          {r.status === 'open' ? 'Open' : 'Closed'}
                        </span>
                      </td>
                      <td className="num">
                        {fmtNum(r.cases)}
                        {r.ready < r.cases && <div className="cell-sub">{r.cases - r.ready} not ready</div>}
                      </td>
                      <td>
                        {r.reviewable ? (
                          <span className={`chip ${r.unreviewed ? 'chip-warn' : 'chip-ok'}`}>
                            {fmtNum(decided)} / {fmtNum(r.reviewable)}
                          </span>
                        ) : (
                          <span className="muted">No suggestions</span>
                        )}
                      </td>
                      <td>
                        {r.unreviewed && r.highest ? (
                          <span className={`sev-tag sev-tag-${r.highest}`}>{LEVEL_EN[r.highest] || r.highest}</span>
                        ) : (
                          <span className="muted">—</span>
                        )}
                      </td>
                      <td className="muted">{r.last_activity ? ago(r.last_activity) : '—'}</td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {panel && (
        <UploadPanel mode="new" onClose={closePanel} onDone={(href) => { window.location.hash = href }} />
      )}
    </section>
  )
}
