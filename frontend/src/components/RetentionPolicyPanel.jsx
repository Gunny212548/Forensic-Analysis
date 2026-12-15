import { useCallback, useEffect, useState } from 'react'
import { getRetentionPolicy, runRetentionSweep, updateRetentionPolicy } from '../api.js'
import { fmtNum, fmtTime } from '../format.js'
import { useAccess } from '../permissions.js'

const PRESETS = [30, 60, 90, 180, 365]

/** Settings panel: global post-close Incident Task retention policy (default 30 days).
 *  Editable by admin & superadmin (`account:manage`); on-demand sweep restricted to superadmin. */
export default function RetentionPolicyPanel() {
  const { can } = useAccess()
  const [data, setData] = useState(null)
  const [enabled, setEnabled] = useState(true)
  const [days, setDays] = useState('30')
  const [busy, setBusy] = useState('')
  const [statusMsg, setStatusMsg] = useState('')
  const [error, setError] = useState('')

  const load = useCallback(async () => {
    try {
      const res = await getRetentionPolicy()
      setData(res)
      setEnabled(Boolean(res.policy?.enabled))
      setDays(String(res.policy?.default_days ?? 30))
      setError('')
    } catch (err) {
      setError(err.message)
    }
  }, [])

  useEffect(() => {
    load()
  }, [load])

  const minDays = data?.limits?.min_days ?? 1
  const maxDays = data?.limits?.max_days ?? 3650
  const parsedDays = Number.parseInt(days, 10)
  const daysValid = Number.isInteger(parsedDays) && parsedDays >= minDays && parsedDays <= maxDays
  const dirty =
    data?.policy &&
    (Boolean(enabled) !== Boolean(data.policy.enabled) ||
      (daysValid && parsedDays !== data.policy.default_days))

  async function save(e) {
    e.preventDefault()
    if (!daysValid || busy) return
    setBusy('save')
    setError('')
    setStatusMsg('')
    try {
      const res = await updateRetentionPolicy({ enabled: Boolean(enabled), default_days: parsedDays })
      setData(res)
      setEnabled(Boolean(res.policy?.enabled))
      setDays(String(res.policy?.default_days ?? parsedDays))
      setStatusMsg(
        res.policy.enabled
          ? `Saved: closed tasks will be automatically deleted ${res.policy.default_days} days after closing (unless on Legal Hold or overridden per task).`
          : 'Saved: automatic post-close task deletion is paused globally.',
      )
    } catch (err) {
      setError(err.message)
    } finally {
      setBusy('')
    }
  }

  async function runSweep() {
    if (busy) return
    setBusy('sweep')
    setError('')
    setStatusMsg('')
    try {
      const res = await runRetentionSweep()
      await load()
      setStatusMsg(
        `Retention sweep finished: checked ${fmtNum(res.checked)} task(s), purged ${fmtNum(res.purged.length)}, skipped ${fmtNum(res.skipped.length)}.`,
      )
    } catch (err) {
      setError(err.message)
    } finally {
      setBusy('')
    }
  }

  const canSweep = can('account:manage') && can('customer:delete')
  const entries = data?.audit?.entries || []
  const chain = data?.audit?.chain

  return (
    <div className="panel">
      <h2>
        Data retention policy{' '}
        <span className="muted cust-count">
          automatic disposal after Close Task (default 30 days)
        </span>
      </h2>
      <div className="cell-sub" style={{ marginBottom: 10 }}>
        When a task is closed and its retention period expires, all task data (evidence files, DuckDB, AI reviews,
        draft/final reports and task records) is permanently deleted, leaving only the hash-chained disposal record
        for Chain of Custody. Managers and Superadmins can override days or enable Legal Hold on individual tasks.
      </div>

      {error && <div className="status-line err" role="alert">{error}</div>}
      {statusMsg && <div className="status-line" role="status">{statusMsg}</div>}

      <form onSubmit={save} style={{ display: 'flex', flexDirection: 'column', gap: 10, maxWidth: 640 }}>
        <label style={{ display: 'flex', alignItems: 'center', gap: 8, cursor: 'pointer' }}>
          <input
            type="checkbox"
            checked={enabled}
            disabled={!!busy || !data}
            onChange={(e) => setEnabled(e.target.checked)}
          />
          <span>Automatically delete closed tasks after retention period</span>
        </label>

        <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
          <label htmlFor="ret-default-days">Default retention after Close Task (days):</label>
          <input
            id="ret-default-days"
            type="number"
            min={minDays}
            max={maxDays}
            step={1}
            value={days}
            disabled={!!busy || !data}
            onChange={(e) => setDays(e.target.value)}
            style={{ width: 96 }}
          />
          {PRESETS.map((p) => (
            <button
              key={p}
              type="button"
              className="rv-btn"
              disabled={!!busy || !data}
              onClick={() => setDays(String(p))}
            >
              {p}d
            </button>
          ))}
        </div>

        <div className="lc-actions" style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
          <button type="submit" className="btn-primary" disabled={!!busy || !data || !daysValid || !dirty}>
            {busy === 'save' ? 'Saving...' : 'Save policy'}
          </button>
          {canSweep && (
            <button type="button" className="secondary" disabled={!!busy || !data} onClick={runSweep}>
              {busy === 'sweep' ? 'Running sweep...' : 'Run retention sweep now'}
            </button>
          )}
          {data?.policy?.updated_at && (
            <span className="cell-sub">
              Last updated {fmtTime(data.policy.updated_at)} by {data.policy.updated_by}
            </span>
          )}
        </div>
      </form>

      {entries.length > 0 && (
        <div style={{ marginTop: 14 }}>
          <div className="cell-sub" style={{ marginBottom: 6 }}>
            Policy &amp; purge history ·{' '}
            <span className={chain?.intact ? 'muted' : 'ev-bad'}>
              {chain?.intact ? 'hash chain intact' : `hash chain broken: ${chain?.problem}`}
            </span>
          </div>
          <div className="table-scroll">
            <table className="ov-table">
              <thead>
                <tr>
                  <th>When</th>
                  <th>Actor</th>
                  <th>Event</th>
                  <th>Detail</th>
                </tr>
              </thead>
              <tbody>
                {entries.slice(0, 10).map((e) => (
                  <tr key={e.seq}>
                    <td className="cell-sub">{fmtTime(e.ts)}</td>
                    <td className="mono">{e.actor}</td>
                    <td>{e.action === 'retention_policy_updated' ? 'Policy updated' : 'Auto-purge sweep'}</td>
                    <td className="cell-sub">
                      {e.action === 'retention_policy_updated'
                        ? `${e.before?.enabled ? `${e.before.default_days}d` : 'off'} → ${e.after?.enabled ? `${e.after.default_days}d` : 'off'}`
                        : `${fmtNum(e.purged_count || 0)} task(s) purged`}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  )
}
