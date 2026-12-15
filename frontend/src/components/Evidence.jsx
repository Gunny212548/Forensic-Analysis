import { useCallback, useEffect, useState } from 'react'
import { getCustody, verifyEvidence } from '../api.js'
import { fmtBytes, fmtTime } from '../format.js'
import { Empty } from './common.jsx'
import { useAccess } from '../permissions.js'

/** Evidence integrity + chain of custody (app/services/store/custody.py).
 *  The digest is what makes every finding on this case citable: it shows the
 *  file analysed is the file that was handed over. */

const ACTION_EN = {
  acquired: 'Acquired (uploaded)',
  acquired_retroactively: 'Digest recorded retroactively',
  derived: 'Derived by merging other evidence items',
  used_in_merge: 'Used as a source in a merge',
  verified: 'Integrity verified',
  unverified: 'Checked - no acquisition digest to compare',
  integrity_failed: 'INTEGRITY CHECK FAILED',
  processed: 'Processed',
  relocated: "Moved into the customer's own store",
  provenance: 'Provenance recorded',
  question: 'Question recorded',
  reprocess_requested: 'Re-process requested',
  mapping_confirmed: 'Mapping confirmed',
  mapping_corrected: 'Mapping corrected',
  mapping_rejected: 'Inferred mapping rejected',
  custom_parser_applied: 'Custom parser profile applied',
  ai_review_requested: 'AI review requested',
  ai_review_stopped: 'AI review stopped',
  moved: 'Moved between tasks',
  upload_interrupted: 'Upload interrupted',
  abandoned: 'Processing abandoned',
  requeued: 'Re-queued after restart',
}

function detail(e) {
  if (e.action === 'acquired' || e.action === 'acquired_retroactively') {
    return [e.original_filename, e.bytes != null && fmtBytes(e.bytes), e.client_address && `from ${e.client_address}`]
      .filter(Boolean)
      .join(' · ')
  }
  if (e.action === 'derived') return `${(e.sources || []).length} source evidence items, ${fmtBytes(e.bytes)}`
  if (e.action === 'used_in_merge') return `merged into ${e.merged_into}`
  if (e.action === 'integrity_failed') return `expected ${e.expected}`
  if (e.action === 'relocated') return `${e.from} → ${e.to}, digest unchanged`
  if (e.action === 'processed') return `${(e.rows ?? 0).toLocaleString()} rows, ${(e.flagged ?? 0).toLocaleString()} flagged`
  // Story 3: each change with its old and new value.
  if (e.action === 'provenance' || e.action === 'question') {
    const changes = Object.entries(e.changes || {})
      .map(([k, [from, to]]) => `${k.replace(/_/g, ' ')}: ${JSON.stringify(from ?? '')} → ${JSON.stringify(to ?? '')}`)
      .join('; ')
    return e.item ? `${e.item} - ${changes}` : changes
  }
  if (e.action === 'reprocess_requested') return e.reason || ''
  if (e.action === 'mapping_confirmed') {
    return [e.member, e.profile_name, e.fields?.length && `${e.fields.length} fields`].filter(Boolean).join(' · ')
  }
  if (e.action === 'mapping_corrected' || e.action === 'custom_parser_applied') {
    return [e.member, e.profile_name, e.kind].filter(Boolean).join(' · ')
  }
  if (e.action === 'mapping_rejected') {
    return [e.member, e.reason].filter(Boolean).join(' · ')
  }
  if (e.action === 'moved') {
    return `${e.from_name || e.from_project || 'no task'} → ${e.to_name || e.to_project || ''}`
  }
  if (e.action === 'upload_interrupted') return e.reason || ''
  if (e.action === 'abandoned') {
    return [e.attempts != null && `${e.attempts} attempts`, e.reason].filter(Boolean).join(' · ')
  }
  if (e.action === 'requeued') {
    return [e.attempts != null && `attempt ${e.attempts}`, e.reason].filter(Boolean).join(' · ')
  }
  if (e.action === 'ai_review_requested') return e.reason || ''
  return e.purpose || e.note || ''
}

export default function Evidence({ caseId }) {
  const [data, setData] = useState(null)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const { can, why } = useAccess()
  // undefined = not checked this visit; true / false / null = the server's
  // answer (null: no acquisition digest exists to compare with).
  const [lastCheck, setLastCheck] = useState(undefined)

  const load = useCallback(async () => {
    try {
      setData(await getCustody(caseId))
    } catch (err) {
      setError(err.message)
    }
  }, [caseId])

  useEffect(() => {
    load()
  }, [load])

  async function verify() {
    setBusy(true)
    setError('')
    try {
      const r = await verifyEvidence(caseId)
      setLastCheck(r.match)
      setData(r)
    } catch (err) {
      setError(err.message)
    } finally {
      setBusy(false)
    }
  }

  if (error && !data) return <Empty>{error}</Empty>
  if (!data) return <Empty>Loading...</Empty>

  const ev = data.evidence
  const entries = data.entries || []
  const failed = entries.some((e) => e.action === 'integrity_failed')

  return (
    <div className="evidence">
      {!ev && (
        <div className="map-note map-warn">
          No acquisition digest was recorded for this file - it was uploaded before digests existed.
          Nothing shows that the file analysed is the file that was handed over.
        </div>
      )}
      {ev && (
        <dl className="ev-facts">
          <dt>SHA-256</dt>
          <dd className="mono ev-hash">{ev.sha256}</dd>
          <dt>Size</dt>
          <dd>{fmtBytes(ev.bytes)} as stored (a compressed upload is kept and hashed compressed)</dd>
          <dt>Recorded</dt>
          <dd>
            {fmtTime(ev.recorded_at)} by {ev.recorded_by}
            {ev.retroactive && (
              <div className="map-note map-warn">
                Recorded retroactively: this digest proves the file has not changed since{' '}
                {fmtTime(ev.recorded_at)}, not since it was uploaded.
              </div>
            )}
          </dd>
        </dl>
      )}

      <div className="ev-actions">
        <button
          className="secondary"
          onClick={verify}
          disabled={busy || !can('evidence:verify')}
          title={why('evidence:verify')}
        >
          {busy ? 'Hashing the preserved file...' : 'Verify integrity now'}
        </button>
        {lastCheck === true && <span className="ev-ok">Matches the recorded digest.</span>}
        {lastCheck === false && <span className="ev-bad">Does NOT match - the evidence has changed.</span>}
        {lastCheck === null && <span className="muted">Hashed, but there is no acquisition digest to compare with.</span>}
      </div>
      {error && <Empty>{error}</Empty>}
      {failed && (
        <div className="map-note map-warn">
          An integrity check on this evidence has failed. Findings computed after that point must not be relied on.
        </div>
      )}

      <h3 className="section-label">Chain of custody</h3>
      <div className={data.chain_intact ? 'ev-ok' : 'ev-bad'}>
        {entries.length === 0
          ? 'No custody events recorded yet.'
          : data.chain_intact
            ? entries.length === 1
              ? 'Log intact: its one entry matches its hash.'
              : `Log intact: all ${entries.length} entries link by hash.`
            : `Log altered: ${data.chain_problem}`}
      </div>
      {entries.length > 0 && (
        <table className="ev-log">
          <thead>
            <tr>
              <th>#</th>
              <th>When</th>
              <th>Event</th>
              <th>By</th>
              <th>Details</th>
              <th>SHA-256</th>
            </tr>
          </thead>
          <tbody>
            {entries.map((e) => (
              <tr key={e.seq} className={e.action === 'integrity_failed' ? 'ev-row-bad' : ''}>
                <td className="mono">{e.seq}</td>
                <td className="mono">{fmtTime(e.ts)}</td>
                <td>{ACTION_EN[e.action] || e.action}</td>
                <td>{e.actor}</td>
                <td>{detail(e)}</td>
                <td className="mono ev-short" title={e.sha256}>
                  {e.sha256 ? `${e.sha256.slice(0, 12)}…` : ''}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}

      <div className="meta-line">
        Method follows{' '}
        {(data.standards || []).map((s, i) => (
          <span key={s.id} title={s.title}>
            {i ? ', ' : ''}
            {s.id}
          </span>
        ))}
        . Each log entry carries the hash of the one before it, so an edit to an earlier entry shows here
        as "Log altered".
      </div>
    </div>
  )
}
