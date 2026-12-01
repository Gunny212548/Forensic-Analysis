import { useState } from 'react'
import { analyzeRareCommands, runClusterTriage, runPeerReview } from '../api.js'
import { LEVEL_EN, fmtNum } from '../format.js'
import { MitreTags } from './common.jsx'

/** Wave 1 #5: Adversarial Peer Reviewer on the Attack path step (on-demand, read-only). */
export function PeerReviewPanel({ companyId, projectId }) {
  const [data, setData] = useState(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  async function run() {
    setBusy(true)
    setError('')
    try {
      setData(await runPeerReview(companyId, projectId, true))
    } catch (err) {
      setError(err.message)
    } finally {
      setBusy(false)
    }
  }

  const pre = data?.deterministic
  const ai = data?.ai
  return (
    <div className="panel aif-panel">
      <div className="aif-head">
        <div>
          <div className="section-label" style={{ margin: 0 }}>Peer review &amp; evidence audit</div>
          <div className="cell-sub">
            Checks confirmed hops for clock anomalies, unexplained credential switches, and evidence gaps.
          </div>
        </div>
        <button type="button" className="secondary" disabled={busy} onClick={run}>
          {busy ? 'Reviewing...' : data ? 'Run again' : 'Run peer review'}
        </button>
      </div>
      {error && <div className="aif-err">{error}</div>}
      {data && (
        <div className="aif-body">
          {data.ai_meta?.status && data.ai_meta.status !== 'ok' && (
            <div className="cell-sub">
              Deterministic checks ran; AI critique skipped ({data.ai_meta.reason || data.ai_meta.status}).
            </div>
          )}
          {data.warnings?.length > 0 && (
            <div className="aif-warn">
              <strong>Grounding warnings:</strong> {data.warnings.join(' · ')}
            </div>
          )}
          {pre.clock_anomalies?.length > 0 && (
            <div className="aif-group">
              <h4>Clock / sequence anomalies ({pre.clock_anomalies.length})</h4>
              <ul>
                {pre.clock_anomalies.map((x, i) => <li key={i}>{x.detail}</li>)}
              </ul>
            </div>
          )}
          {pre.causal_gaps?.length > 0 && (
            <div className="aif-group">
              <h4>Deterministic causal checks ({pre.causal_gaps.length})</h4>
              <ul>
                {pre.causal_gaps.map((x, i) => <li key={i}>{x.detail}</li>)}
              </ul>
            </div>
          )}
          {pre.limitations?.length > 0 && (
            <div className="aif-group">
              <h4>Evidence limitations ({pre.evidence_gaps?.length || 0} gaps)</h4>
              <ul>
                {pre.limitations.map((x, i) => <li key={i}>{x}</li>)}
              </ul>
            </div>
          )}
          {!pre.clock_anomalies?.length && !pre.causal_gaps?.length && !pre.limitations?.length && (
            <div className="cell-sub">No deterministic clock anomalies, credential jumps, or host log gaps detected.</div>
          )}
          {ai && (
            <>
              {ai.causal_gaps?.length > 0 && (
                <div className="aif-group">
                  <h4>AI peer critique ({data.ai_meta?.model})</h4>
                  <ul>
                    {ai.causal_gaps.map((x, i) => (
                      <li key={i}><strong>{x.title}:</strong> {x.detail}</li>
                    ))}
                  </ul>
                </div>
              )}
              {ai.alternative_hypotheses?.length > 0 && (
                <div className="aif-group">
                  <h4>Alternative hypotheses to test</h4>
                  <ul>
                    {ai.alternative_hypotheses.map((x, i) => (
                      <li key={i}>
                        <strong>{x.hypothesis}</strong> — verify: {x.counter_evidence_needed}
                      </li>
                    ))}
                  </ul>
                </div>
              )}
              {ai.verification_questions?.length > 0 && (
                <div className="aif-group">
                  <h4>Pre-report verification questions</h4>
                  <ul>
                    {ai.verification_questions.map((q, i) => <li key={i}>{q}</li>)}
                  </ul>
                </div>
              )}
              {ai.scope_limitations_prose && (
                <div className="aif-group">
                  <h4>Scope &amp; limitations draft</h4>
                  <p className="aif-prose">{ai.scope_limitations_prose}</p>
                </div>
              )}
            </>
          )}
        </div>
      )}
    </div>
  )
}

/** Wave 1 #3: Cluster-Level Triage bar for undecided suggestions (on-demand, read-only). */
export function ClusterTriagePanel({ companyId, projectId, undecidedCount, onSelectIds }) {
  const [data, setData] = useState(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  if (!undecidedCount) return null

  async function run() {
    setBusy(true)
    setError('')
    try {
      setData(await runClusterTriage(companyId, projectId, true))
    } catch (err) {
      setError(err.message)
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="panel aif-panel">
      <div className="aif-head">
        <div>
          <strong>Cluster undecided suggestions</strong>
          <div className="cell-sub">
            Groups identical undecided patterns with this customer&apos;s prior decisions (never decides automatically).
          </div>
        </div>
        <div className="aif-actions">
          <button type="button" className="secondary" disabled={busy} onClick={run}>
            {busy ? 'Grouping...' : data ? 'Refresh clusters' : `Group ${fmtNum(undecidedCount)} undecided`}
          </button>
          {data && (
            <button type="button" className="rv-btn" onClick={() => setData(null)}>Hide</button>
          )}
        </div>
      </div>
      {error && <div className="aif-err">{error}</div>}
      {data && (
        <div className="aif-body">
          <div className="cell-sub">
            {fmtNum(data.stats.undecided_suggestions)} undecided suggestions collapsed into{' '}
            <strong>{fmtNum(data.stats.clusters)}</strong> cluster(s) ({data.stats.call_reduction_pct}% fewer AI calls).
            {data.ai_meta?.status && data.ai_meta.status !== 'ok' && ` AI: ${data.ai_meta.reason || data.ai_meta.status}.`}
          </div>
          {data.warnings?.length > 0 && (
            <div className="aif-warn">{data.warnings.join(' · ')}</div>
          )}
          <div className="aif-list">
            {(data.clusters || []).map((c) => (
              <div key={c.cluster_id} className="aif-card">
                <div className="aif-card-head">
                  <span className="mono">{c.cluster_id}</span>
                  <span className={`sev-tag sev-tag-${c.level}`}>{LEVEL_EN[c.level] || c.level}</span>
                  <strong>{c.rid}</strong>
                  <span className="cell-sub">{c.rule_label}</span>
                  <span className="aif-pill">{fmtNum(c.size)} suggestions · {fmtNum(c.total_events)} events</span>
                  {c.follow_on_auth_success && <span className="aif-pill aif-pill-warn">Follow-on sign-in seen</span>}
                  {onSelectIds && (
                    <button
                      type="button"
                      className="rv-btn"
                      onClick={() => onSelectIds(c.member_ids)}
                    >
                      Select {fmtNum(c.size)}
                    </button>
                  )}
                </div>
                {c.customer_history && (
                  <div className="cell-sub">
                    Customer history ({c.rid}): {c.customer_history.accepted} accepted,{' '}
                    {c.customer_history.benign_tp} benign TP, {c.customer_history.false_positive} false positive
                  </div>
                )}
                {c.ai && (
                  <div className="aif-ai-note">
                    <div>{c.ai.summary}</div>
                    <div className="cell-sub">
                      <strong>Attack fit:</strong> {c.ai.attack_indicators} · <strong>Ordinary fit:</strong> {c.ai.benign_indicators}
                    </div>
                    <div className="cell-sub"><strong>Check next:</strong> {c.ai.check_next}</div>
                  </div>
                )}
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  )
}

/** Wave 1 #2: Semantic Rare Command Analyzer (on-demand, read-only, Layer C context). */
export function RareCommandsPanel({ companyId, projectId, onFollowEvent }) {
  const [data, setData] = useState(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  async function run() {
    setBusy(true)
    setError('')
    try {
      setData(await analyzeRareCommands(companyId, projectId, { limit: 40, useLlm: true }))
    } catch (err) {
      setError(err.message)
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="panel aif-panel">
      <div className="aif-head">
        <div>
          <strong>Rare &amp; encoded commands</strong>
          <div className="cell-sub">
            Deduplicates process/sudo commands in SQL, decodes PowerShell Base64, and tags rare ones (context only).
          </div>
        </div>
        <div className="aif-actions">
          <button type="button" className="secondary" disabled={busy} onClick={run}>
            {busy ? 'Scanning...' : data ? 'Scan again' : 'Analyze rare commands'}
          </button>
          {data && (
            <button type="button" className="rv-btn" onClick={() => setData(null)}>Hide</button>
          )}
        </div>
      </div>
      {error && <div className="aif-err">{error}</div>}
      {data && (
        <div className="aif-body">
          <div className="cell-sub">
            {fmtNum(data.stats.total_command_rows)} command rows → {fmtNum(data.stats.unique_templates)} unique →{' '}
            {fmtNum(data.stats.baseline_filtered)} routine filtered → <strong>{fmtNum(data.stats.rare_count)}</strong> rare shown.
            {data.ai_meta?.status && data.ai_meta.status !== 'ok' && ` AI: ${data.ai_meta.reason || data.ai_meta.status}.`}
          </div>
          <div className="aif-list">
            {(data.commands || []).map((c) => {
              const sample = c.samples?.[0]
              return (
                <div key={c.template_id} className="aif-card">
                  <div className="aif-card-head">
                    <span className="mono">{c.template_id}</span>
                    <span className="aif-pill">×{fmtNum(c.total_count)} · {c.host_count} host(s) · {c.day_count} day(s)</span>
                    {c.decoded_command && <span className="aif-pill aif-pill-warn">Base64 decoded</span>}
                    {c.has_finding && <span className="aif-pill">Rule hit</span>}
                    {(c.ai?.behaviour_tags || []).map((t) => (
                      <span key={t} className="aif-pill">{t}</span>
                    ))}
                    <MitreTags list={c.ai?.mitre_candidates || []} />
                    {sample && onFollowEvent && (
                      <button
                        type="button"
                        className="rv-btn"
                        onClick={() => onFollowEvent(sample, `${c.template_id} ${c.hosts?.[0] || ''}`)}
                      >
                        Follow from here ▸
                      </button>
                    )}
                  </div>
                  <div className="mono aif-cmd">{c.sample_command}</div>
                  {c.decoded_command && (
                    <div className="mono aif-decoded">Decoded: {c.decoded_command}</div>
                  )}
                  <div className="cell-sub">
                    Hosts: {(c.hosts || []).join(', ') || '—'} · Accounts: {(c.accounts || []).join(', ') || '—'}
                    {c.first_ts ? ` · ${c.first_ts}` : ''}
                  </div>
                  {c.ai && (
                    <div className="aif-ai-note">
                      <div>{c.ai.intent_summary}</div>
                      {c.ai.risk_note && <div className="cell-sub">{c.ai.risk_note}</div>}
                    </div>
                  )}
                </div>
              )
            })}
          </div>
        </div>
      )}
    </div>
  )
}
