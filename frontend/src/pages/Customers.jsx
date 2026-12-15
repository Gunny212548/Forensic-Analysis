import { Fragment, useCallback, useEffect, useRef, useState } from 'react'
import { getCustomerSummary } from '../api.js'
import { LEVEL_EN, ago, fmtNum } from '../format.js'
import { StatTile } from '../components/cards.jsx'
import DeleteCustomer from '../components/DeleteCustomer.jsx'
import { useAccess } from '../permissions.js'

/** docs/figma-export/Customers.svg: case load per customer (FR-6.1).
 *
 *  A customer is added only on the Upload page, where data enters the system
 *  (decided 2026-10-05), so this page has no "Add customer" button although the
 *  Figma shows one. Its one action is deleting a customer with every case it
 *  holds (admin, manager - docs/specs/customer_delete.md), confirmed in a row under it.
 *
 *  "Open" follows the analyst's decisions since 2026-10-27 (it followed the
 *  status workflow, IAI-79, until nothing on screen could move a status): a case
 *  is open while a suggestion in it is not decided. The footnote states the rule,
 *  because a number that silently means something else is worse than one that
 *  is labelled. */
export default function Customers() {
  const { can, why } = useAccess()
  const [data, setData] = useState(null)
  const [error, setError] = useState('')
  const [deleting, setDeleting] = useState(null) // the company_id whose confirmation is open
  const [query, setQuery] = useState('')
  const abortRef = useRef(null)

  const load = useCallback(async () => {
    abortRef.current?.abort()
    const ac = new AbortController()
    abortRef.current = ac
    try {
      const next = await getCustomerSummary({ signal: ac.signal })
      if (ac.signal.aborted) return
      setData(next)
      setError('')
    } catch (err) {
      if (err?.name !== 'AbortError') setError(err.message)
    }
  }, [])

  useEffect(() => {
    load()
    return () => abortRef.current?.abort()
  }, [load])

  if (error && !data) return <div className="panel empty">Could not load customers: {error}</div>
  if (!data) return <div className="empty">Loading...</div>
  // The same open / decided the table shows per customer, added up. A case is Open or Decided;
  // only a project is Closed (the user, 2026-11-04: one word for one state on every page). The
  // API field keeps its name `closed`.
  const open = data.customers.reduce((n, c) => n + (c.open || 0), 0)
  const decided = data.customers.reduce((n, c) => n + (c.closed || 0), 0)
  const needle = query.trim().toLowerCase()
  const shown = needle
    ? data.customers.filter((c) => (c.name || '').toLowerCase().includes(needle))
    : data.customers

  return (
    <section className="page ov">
      <div className="top-bar">
        <div>
          <h1>Customers</h1>
          <div className="subtitle">
            <span className="live-dot" /> {data.accounts} customer {data.accounts === 1 ? 'account' : 'accounts'},
            evidence per account
          </div>
        </div>
        <div className="actions">
          <button type="button" className="secondary" onClick={load}>
            Refresh
          </button>
        </div>
      </div>

      {error && <div className="status-line err" role="alert">Could not refresh customers: {error}</div>}

      <div className="ui-stat-grid" aria-label="Evidence load">
        <StatTile icon="customers" tone="info" value={fmtNum(data.accounts)} label="Customers" />
        <StatTile icon="cases" tone="muted" value={fmtNum(data.total_cases)} label="Evidence" />
        <StatTile icon="findings" tone={open ? 'danger' : 'ok'} value={fmtNum(open)} label="Evidence to review" />
        <StatTile icon="check" tone="ok" value={fmtNum(decided)} label="Evidence decided" />
      </div>

      <div className="panel">
        <div className="filter-bar" style={{ marginBottom: 12 }}>
          <h2 style={{ margin: 0 }}>
            Customers{' '}
            <span className="muted mono cust-count">
              {data.accounts} accounts, {data.total_cases} evidence items total
            </span>
          </h2>
          {data.customers.length > 0 && (
            <div style={{ marginLeft: 'auto', display: 'flex', gap: 8, alignItems: 'center' }}>
              <input
                type="search"
                className="fd-search"
                maxLength={200}
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Search customers..."
                aria-label="Search customers"
              />
              {query && (
                <button type="button" className="secondary" onClick={() => setQuery('')}>
                  Clear
                </button>
              )}
            </div>
          )}
        </div>
        <div className="table-scroll">
          <table className="ov-table cust-table">
            <thead>
              <tr>
                <th>Customer</th>
                <th>Evidence to review</th>
                <th>Decided</th>
                <th>Highest open severity</th>
                <th>Last activity</th>
                <th aria-label="Actions" />
              </tr>
            </thead>
            <tbody>
              {!shown.length && (
                <tr>
                  <td colSpan={6} className="empty">
                    {data.customers.length
                      ? 'No customer matches this search'
                      : <>No customers yet - add one when you start a <a href="#/tasks/new">new task</a></>}
                  </td>
                </tr>
              )}
              {shown.map((c) => (
                <Fragment key={c.company_id || 'none'}>
                  <tr>
                    <td className={c.company_id ? 'cust-name' : 'cust-name muted'}>
                      {c.company_id ? (
                        <a href={`#/customers/${c.company_id}`} title="Open this customer's details">
                          {c.name}
                        </a>
                      ) : (
                        c.name
                      )}
                    </td>
                    <td>
                      <span className={`cust-open${c.open ? ` tone-${c.open_severity || 'low'}` : ''}`}>{c.open}</span>{' '}
                      <span className="cell-sub">of {c.cases}</span>
                    </td>
                    <td className="mono muted">{c.closed}</td>
                    <td>
                      {c.open_severity ? (
                        <span className={`sev-tag sev-tag-${c.open_severity}`}>{LEVEL_EN[c.open_severity] || c.open_severity}</span>
                      ) : (
                        <span className="muted">—</span>
                      )}
                    </td>
                    <td className="mono muted">{ago(c.last_activity)}</td>
                    <td className="cust-actions">
                      {/* The "No customer" row is cases from before a customer was required:
                          no store of its own to delete. */}
                      {c.company_id && (
                        <>
                          <a className="table-link" href={`#/dashboard/${encodeURIComponent(c.company_id)}`} style={{ marginRight: 10 }}>
                            Dashboard →
                          </a>
                          <button type="button" className="secondary danger-outline" disabled={!can('customer:delete')}
                                  title={why('customer:delete') || `Delete ${c.name} and all its evidence`}
                                  aria-expanded={deleting === c.company_id}
                                  onClick={() => setDeleting(deleting === c.company_id ? null : c.company_id)}>
                            Delete
                          </button>
                        </>
                      )}
                    </td>
                  </tr>
                  {deleting === c.company_id && (
                    <DeleteCustomer companyId={c.company_id} colSpan={6}
                                    onDone={(deleted) => { setDeleting(null); if (deleted) load() }} />
                  )}
                </Fragment>
              ))}
            </tbody>
          </table>
        </div>
        <div className="field-hint cust-note">
          Evidence is to review while any suggestion in it is not decided yet, and decided once the analyst has
          decided every one. Only a task is Closed - on its own page, when the investigation ends.
          Highest open severity is the worst suggestion
          not decided. Evidence still processing or failed counts only towards the total. Last activity is the latest upload or review decision.
        </div>
      </div>
    </section>
  )
}
