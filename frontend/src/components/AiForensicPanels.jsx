import { useEffect, useState } from 'react'
import {
  analyzeRareCommands,
  applyParserProfile,
  draftParserProfile,
  postEventReview,
  runClusterTriage,
  runCopilotInvestigate,
  runPeerReview,
  runRuleOptimize,
} from '../api.js'
import { LEVEL_EN, fmtNum } from '../format.js'
import { MitreTags } from './common.jsx'
import { EnrichmentResultCard } from './EnrichmentPanel.jsx'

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

/** Wave 2 #4: Tool-Calling Forensic Copilot panel (read-only draft; analyst confirms hops). */
export function CopilotPanel({ task, start, label, onClose, onChanged }) {
  const [data, setData] = useState(null)
  const [busy, setBusy] = useState(false)
  const [confirmBusy, setConfirmBusy] = useState(false)
  const [error, setError] = useState('')
  const [selected, setSelected] = useState(() => new Set())
  const [doneMsg, setDoneMsg] = useState('')

  useEffect(() => {
    let alive = true
    setBusy(true)
    setError('')
    setDoneMsg('')
    setSelected(new Set())
    runCopilotInvestigate(task.company_id, task.project_id, start, { maxSteps: 6, useLlm: true })
      .then((res) => {
        if (!alive) return
        setData(res)
        setSelected(new Set((res.proposed_chain || []).map((h) => h.step)))
      })
      .catch((err) => alive && setError(err.message))
      .finally(() => alive && setBusy(false))
    return () => {
      alive = false
    }
  }, [task.company_id, task.project_id, start])

  async function confirmSelected() {
    if (!data?.proposed_chain?.length || !selected.size) return
    setConfirmBusy(true)
    setError('')
    try {
      const byCase = new Map()
      for (const hop of data.proposed_chain) {
        if (!selected.has(hop.step)) continue
        for (const ev of hop.events || []) {
          if (!byCase.has(ev.case_id)) byCase.set(ev.case_id, new Set())
          byCase.get(ev.case_id).add(ev.row_id)
        }
      }
      let totalRows = 0
      for (const [cid, rows] of byCase) {
        const list = [...rows]
        totalRows += list.length
        await postEventReview(cid, list, 'attack', { source: 'copilot', from: label })
      }
      setDoneMsg(`Confirmed ${fmtNum(totalRows)} event(s) from ${selected.size} hop(s) as Attack events.`)
      onChanged?.()
    } catch (err) {
      setError(err.message)
    } finally {
      setConfirmBusy(false)
    }
  }

  return (
    <div className="panel aif-panel">
      <div className="aif-head">
        <div>
          <strong>AI Investigation Copilot — {label}</strong>
          <div className="cell-sub">
            Proposed Attack Chain Draft (read-only). Every hop cites verified database rows; nothing is confirmed until you approve.
          </div>
        </div>
        <button type="button" className="rv-btn" onClick={onClose}>Close</button>
      </div>
      {busy && <div className="cell-sub">Running read-only forensic tools...</div>}
      {error && <div className="aif-err">{error}</div>}
      {doneMsg && <div className="rv-chain ev-ok">{doneMsg}</div>}
      {data && (
        <div className="aif-body">
          <div className="cell-sub">
            {data.summary} ({(data.trace || []).length} tool call(s) logged).
            {data.ai_meta?.status && data.ai_meta.status !== 'ok' && ` AI: ${data.ai_meta.reason || data.ai_meta.status} (deterministic walk used).`}
          </div>
          {data.warnings?.length > 0 && (
            <div className="aif-warn">{data.warnings.join(' · ')}</div>
          )}
          <div className="aif-list">
            {(data.proposed_chain || []).map((h) => (
              <div key={h.step} className="aif-card">
                <div className="aif-card-head">
                  <input
                    type="checkbox"
                    checked={selected.has(h.step)}
                    onChange={(e) => {
                      const next = new Set(selected)
                      if (e.target.checked) next.add(h.step)
                      else next.delete(h.step)
                      setSelected(next)
                    }}
                  />
                  <span className="mono">#{h.step}</span>
                  <strong>{h.title}</strong>
                  {h.account && <span className="aif-pill">{h.account}</span>}
                  {h.first && <span className="cell-sub mono">{h.first}</span>}
                  <span className="aif-pill">{(h.events || []).length} verified row(s)</span>
                </div>
                <div className="cell-sub">{h.rationale}</div>
              </div>
            ))}
          </div>
          {(data.enrichments || []).length > 0 && (
            <div className="aif-list" style={{ marginTop: '10px' }}>
              <div className="cell-sub"><strong>External threat intelligence checked by Copilot:</strong></div>
              {data.enrichments.map((en, idx) => (
                <EnrichmentResultCard key={`${en.indicator}-${idx}`} result={en} />
              ))}
            </div>
          )}
          {(data.proposed_chain || []).length > 0 && (
            <div className="aif-actions">
              <button
                type="button"
                className="rv-btn rv-accept"
                disabled={confirmBusy || !selected.size}
                onClick={confirmSelected}
              >
                {confirmBusy ? 'Confirming...' : `Confirm ${selected.size} selected hop(s) as Attack events`}
              </button>
            </div>
          )}
        </div>
      )}
    </div>
  )
}

/** Wave 2 #6: Closed-Loop Rule & Filter Optimizer panel (manager/admin, mandatory dry-run proof). */
export function RuleOptimizePanel({ companyId, rid, onClose }) {
  const [data, setData] = useState(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  useEffect(() => {
    let alive = true
    setBusy(true)
    setError('')
    runRuleOptimize(companyId, rid, true)
      .then((res) => alive && setData(res))
      .catch((err) => alive && setError(err.message))
      .finally(() => alive && setBusy(false))
    return () => {
      alive = false
    }
  }, [companyId, rid])

  return (
    <div className="panel aif-panel">
      <div className="aif-head">
        <div>
          <strong>Filter proposals for <span className="mono">{rid}</span></strong>
          <div className="cell-sub">
            Dry-run verified against this customer&apos;s decided groups. Filters that would hide any accepted attack are marked unsafe.
          </div>
        </div>
        <button type="button" className="rv-btn" onClick={onClose}>Close</button>
      </div>
      {busy && <div className="cell-sub">Running TP/noise dry-run...</div>}
      {error && <div className="aif-err">{error}</div>}
      {data && (
        <div className="aif-body">
          <div className="cell-sub">
            Evaluated on {data.summary.tp_groups} accepted TP, {data.summary.benign_tp_groups} benign TP,{' '}
            {data.summary.false_positive_groups} false positive group(s).
          </div>
          {data.ai_analysis && <div className="aif-prose">{data.ai_analysis}</div>}
          {!(data.proposals || []).length ? (
            <div className="cell-sub">No safe declarative exclusion found without touching accepted attacks.</div>
          ) : (
            <div className="aif-list">
              {data.proposals.map((p, i) => (
                <div key={i} className="aif-card">
                  <div className="aif-card-head">
                    <span className={`aif-pill ${p.dry_run.safe ? '' : 'aif-pill-warn'}`}>
                      {p.dry_run.safe ? 'Safe (0 TP lost)' : `UNSAFE (${p.dry_run.tp_hidden_count} TP hidden)`}
                    </span>
                    <span className="mono">{p.field} {p.op} [{(p.values || []).join(', ')}]</span>
                    <span className="aif-pill">
                      Noise reduced: {p.dry_run.noise_eliminated}/{p.dry_run.noise_total} ({p.dry_run.noise_eliminated_pct}%)
                    </span>
                    <span className="aif-pill">
                      TP preserved: {p.dry_run.tp_preserved}/{p.dry_run.tp_total} ({p.dry_run.tp_preserved_pct}%)
                    </span>
                  </div>
                  <div className="cell-sub">{p.rationale}</div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  )
}

/** Wave 3 #1: LLM-Assisted Parser Profile Generator for unrecognized files (1,000-line dry-run gate). */
export function ParserDraftPanel({ caseId, onApplied }) {
  const [data, setData] = useState(null)
  const [busy, setBusy] = useState(false)
  const [applyBusy, setApplyBusy] = useState(false)
  const [error, setError] = useState('')
  const [msg, setMsg] = useState('')

  async function draft() {
    setBusy(true)
    setError('')
    setMsg('')
    try {
      setData(await draftParserProfile(caseId, { useLlm: true }))
    } catch (err) {
      setError(err.message)
    } finally {
      setBusy(false)
    }
  }

  async function apply() {
    if (!data?.dry_run?.profile) return
    setApplyBusy(true)
    setError('')
    try {
      await applyParserProfile(caseId, data.dry_run.profile)
      setMsg('Custom profile saved and file queued for re-processing.')
      onApplied?.()
    } catch (err) {
      setError(err.message)
    } finally {
      setApplyBusy(false)
    }
  }

  const dr = data?.dry_run
  return (
    <div className="panel aif-panel">
      <div className="aif-head">
        <div>
          <strong>Unrecognized log format — draft custom parser profile</strong>
          <div className="cell-sub">
            Drafts a declarative CSV/JSON/regex profile from the first 30 lines and dry-runs it on 1,000 lines before you approve.
          </div>
        </div>
        <button type="button" className="secondary" disabled={busy || applyBusy} onClick={draft}>
          {busy ? 'Drafting & dry-running...' : data ? 'Draft again' : 'Draft parser profile'}
        </button>
      </div>
      {error && <div className="aif-err">{error}</div>}
      {msg && <div className="rv-chain ev-ok">{msg}</div>}
      {dr && (
        <div className="aif-body">
          <div className="aif-card-head">
            <span className="aif-pill">{dr.profile.kind.toUpperCase()}</span>
            <strong>{dr.profile.name}</strong>
            <span className="aif-pill">
              Parsed: {fmtNum(dr.parsed_rows)}/{fmtNum(dr.sample_lines)} ({dr.parsed_pct}%)
            </span>
            <span className="aif-pill">Timestamps: {dr.ts_non_null_pct}%</span>
            {dr.ip_valid_pct != null && <span className="aif-pill">Valid IPs: {dr.ip_valid_pct}%</span>}
          </div>
          {dr.profile.regex && <div className="mono aif-cmd">{dr.profile.regex}</div>}
          {dr.profile.field_map && (
            <div className="cell-sub mono">
              Fields: {Object.entries(dr.profile.field_map).map(([k, v]) => `${k}←${v}`).join(' · ')}
            </div>
          )}
          {dr.preview?.length > 0 && (
            <div className="table-scroll">
              <table className="ui-rows">
                <thead>
                  <tr><th>Time</th><th>Source</th><th>Destination</th><th>User</th><th>Host</th><th>Action</th><th>Verdict</th></tr>
                </thead>
                <tbody>
                  {dr.preview.map((row, i) => (
                    <tr key={i}>
                      <td className="mono">{row.ts || '—'}</td>
                      <td className="mono">{row.srcip || '—'}</td>
                      <td className="mono">{row.dstip ? `${row.dstip}${row.dstport ? `:${row.dstport}` : ''}` : '—'}</td>
                      <td>{row.username || '—'}</td>
                      <td>{row.hostname || '—'}</td>
                      <td>{row.action || '—'}</td>
                      <td>{row.verdict || '—'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          <div className="aif-actions">
            <button
              type="button"
              className="rv-btn rv-accept"
              disabled={applyBusy || dr.parsed_rows === 0}
              onClick={apply}
            >
              {applyBusy ? 'Saving...' : 'Save profile & Re-process'}
            </button>
          </div>
        </div>
      )}
    </div>
  )
}
