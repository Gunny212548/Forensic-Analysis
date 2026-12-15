import { useEffect, useState } from 'react'
import { listReports, reportFileUrl } from '../api.js'
import { fmtBytes, fmtTime } from '../format.js'
import { Empty } from '../components/common.jsx'

/** Reports - every draft the system made and every final an analyst uploaded, across every
 *  customer's projects, newest first, each a download (GET /api/reports). Drafts are made and
 *  finals uploaded on the project's own page (ReportPanel); this page only hands the files out. */
export default function Reports() {
  const [files, setFiles] = useState(null)
  const [error, setError] = useState('')
  const [customer, setCustomer] = useState('')
  const [kind, setKind] = useState('')
  const [query, setQuery] = useState('')

  useEffect(() => {
    listReports()
      .then((r) => setFiles(r.files))
      .catch((err) => setError(err.message))
  }, [])

  const customers = files
    ? [...new Map(files.filter((f) => f.company_id).map((f) => [f.company_id, f.company_name || f.company_id])).entries()]
        .sort((a, b) => a[1].localeCompare(b[1]))
    : []
  const needle = query.trim().toLowerCase()
  const shown = (files || []).filter((f) => {
    if (customer && f.company_id !== customer) return false
    if (kind && (f.kind === 'final' ? 'final' : 'draft') !== kind) return false
    if (!needle) return true
    const hay = [f.company_name, f.project_name, f.project_id, f.version, f.file, f.original_name, f.actor_name, f.actor]
      .filter(Boolean)
      .join(' ')
      .toLowerCase()
    return hay.includes(needle)
  })
  const hasFilter = !!(customer || kind || needle)

  return (
    <section className="page ov">
      <div className="top-bar">
        <div>
          <h1>Reports</h1>
          <div className="subtitle">
            Every report draft and final of every task, newest first. A draft is made on its
            task&apos;s page.
          </div>
        </div>
      </div>

      <div className="panel">
        {error && <Empty>{error}</Empty>}
        {!error && !files && <Empty>Loading...</Empty>}
        {files && !files.length && (
          <Empty>No reports yet. Open a task from <a href="#/tasks">Tasks</a> to make a draft.</Empty>
        )}
        {files && files.length > 0 && (
          <>
            <div className="filter-bar fd-filters">
              <select value={customer} aria-label="Customer" onChange={(e) => setCustomer(e.target.value)}>
                <option value="">All customers</option>
                {customers.map(([id, name]) => (
                  <option key={id} value={id}>{name}</option>
                ))}
              </select>
              <select value={kind} aria-label="Report kind" onChange={(e) => setKind(e.target.value)}>
                <option value="">All kinds</option>
                <option value="draft">Draft</option>
                <option value="final">Final</option>
              </select>
              <input
                type="search"
                className="fd-search"
                maxLength={200}
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Search task, version, file, author..."
                aria-label="Search reports"
              />
              {hasFilter && (
                <button type="button" className="secondary" onClick={() => { setCustomer(''); setKind(''); setQuery('') }}>
                  Clear
                </button>
              )}
            </div>
            {!shown.length ? (
              <Empty>No report matches these filters.</Empty>
            ) : (
              <div className="table-scroll">
                <table className="ov-table">
                  <thead>
                    <tr>
                      <th>Customer · task</th>
                      <th>Version</th>
                      <th>Kind</th>
                      <th>Made</th>
                      <th>By</th>
                      <th />
                    </tr>
                  </thead>
                  <tbody>
                    {shown.map((f) => (
                      <tr key={`${f.company_id}/${f.project_id}/${f.file}`}>
                        <td>
                          {f.company_name || <span className="muted">{f.company_id}</span>}
                          <div className="cell-sub">
                            <a className="table-link" href={`#/tasks/${f.company_id}/${f.project_id}`}
                               title="Open this task">
                              {f.project_name || f.project_id}
                            </a>
                          </div>
                        </td>
                        <td className="mono">{f.version}</td>
                        <td>
                          {f.kind === 'final' ? 'Final' : (
                            <>
                              Draft
                              {f.lang && (
                                <>
                                  {' '}
                                  <span className="rp-lang-badge">{f.lang.toUpperCase()}</span>
                                </>
                              )}
                            </>
                          )}
                          {f.kind === 'final' && f.original_name && <div className="cell-sub">{f.original_name}</div>}
                        </td>
                        <td>{fmtTime(f.ts)}</td>
                        <td>{f.actor_name || f.actor}</td>
                        <td>
                          <a href={reportFileUrl(f.company_id, f.project_id, f.file)} download
                             title={`${f.file} · ${fmtBytes(f.bytes)} · SHA-256 ${f.sha256}`}>
                            Download
                          </a>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </>
        )}
      </div>
    </section>
  )
}
