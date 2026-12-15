import { useEffect, useState } from 'react'
import { getIntelStatus } from '../api.js'
import { fmtNum, fmtTime } from '../format.js'

/** Read-only offline threat-intelligence feed inventory & freshness indicator on Settings.
 *  Purely local (GET /api/rules/intel-status) - never contacts external services. */
export default function IntelStatusPanel() {
  const [status, setStatus] = useState(null)
  const [error, setError] = useState('')

  useEffect(() => {
    let alive = true
    getIntelStatus()
      .then((d) => alive && setStatus(d))
      .catch((err) => alive && setError(err.message))
    return () => { alive = false }
  }, [])

  const counts = status?.counts || {}
  const files = status?.files || []
  const stale = status?.stale

  return (
    <div className="panel">
      <h2>
        Offline threat-intel feeds{' '}
        {status && (
          <span className={`cust-count ${stale ? 'tone-warn' : 'muted'}`}>
            {!files.length
              ? 'no feed files loaded'
              : stale
                ? `stale (oldest ${status.oldest_age_days}d > ${status.stale_days}d)`
                : `${fmtNum(counts.total || 0)} indicators · fresh (${status.oldest_age_days}d)`}
          </span>
        )}
      </h2>
      {error && <div className="empty">Could not load offline feed status: {error}</div>}
      {status && !error && (
        <>
          <div className="cell-sub" style={{ marginBottom: 8 }}>
            IP: <strong className="mono">{fmtNum(counts.ip || 0)}</strong> · Domain:{' '}
            <strong className="mono">{fmtNum(counts.domain || 0)}</strong> · URL:{' '}
            <strong className="mono">{fmtNum(counts.url || 0)}</strong> · Hash:{' '}
            <strong className="mono">{fmtNum(counts.hash || 0)}</strong>
            {' · '}Refresh offline feeds with <code className="mono">python tools/refresh_intel.py</code>
            {' · '}Optional live IOC lookups (VirusTotal / AbuseIPDB): <a href="#/llm">configure on LLM page →</a>
          </div>
          {files.length > 0 && (
            <div className="table-scroll">
              <table className="ov-table">
                <thead>
                  <tr>
                    <th>Feed file</th>
                    <th>Updated</th>
                    <th>Age</th>
                    <th>Size</th>
                  </tr>
                </thead>
                <tbody>
                  {files.map((f) => (
                    <tr key={f.name}>
                      <td className="mono">{f.name}</td>
                      <td className="cell-sub">{fmtTime(f.mtime)}</td>
                      <td className={f.age_days > status.stale_days ? 'tone-warn mono' : 'mono'}>
                        {f.age_days}d
                      </td>
                      <td className="mono cell-sub">{fmtNum(f.bytes)} B</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </>
      )}
    </div>
  )
}
