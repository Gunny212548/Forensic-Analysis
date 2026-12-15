import { useEffect, useRef, useState } from 'react'
import {
  analyzeRareCommands,
  applyParserProfile,
  askAiInferredMapping,
  confirmInferredMapping,
  correctInferredMapping,
  draftParserProfile,
  postEventReview,
  rejectInferredMapping,
  runClusterTriage,
  runCopilotInvestigate,
  runPeerReview,
  runRuleOptimize,
} from '../api.js'
import { LEVEL_EN, fmtNum } from '../format.js'
import { useAccess } from '../permissions.js'
import { MitreTags } from './common.jsx'
import { EnrichmentResultCard } from './EnrichmentPanel.jsx'

/** Live elapsed-seconds counter while an AI request is in flight. */
function useElapsed(active) {
  const [sec, setSec] = useState(0)
  useEffect(() => {
    if (!active) return undefined
    const t = setInterval(() => setSec((s) => s + 1), 1000)
    return () => {
      clearInterval(t)
      setSec(0)
    }
  }, [active])
  return active ? sec : 0
}

/** Wave 1 #5: Adversarial Peer Reviewer on the Attack path step (on-demand, read-only). */
export function PeerReviewPanel({ companyId, projectId, hasConfirmed = true }) {
  const [data, setData] = useState(null)
  const [busy, setBusy] = useState(false)
  const [statusMsg, setStatusMsg] = useState('')
  const [error, setError] = useState('')
  const abortRef = useRef(null)
  const elapsed = useElapsed(busy)

  useEffect(() => () => abortRef.current?.abort(), [])

  function stop() {
    abortRef.current?.abort()
  }

  async function run() {
    abortRef.current?.abort()
    const ctrl = new AbortController()
    abortRef.current = ctrl
    setBusy(true)
    setError('')
    setStatusMsg('')
    try {
      setData(await runPeerReview(companyId, projectId, true, { signal: ctrl.signal }))
    } catch (err) {
      if (err?.name === 'AbortError') setStatusMsg('Peer review stopped by analyst.')
      else setError(err.message)
    } finally {
      if (abortRef.current === ctrl) abortRef.current = null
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
        <div className="aif-actions">
          <button
            type="button"
            className="secondary"
            disabled={busy || !hasConfirmed}
            title={!hasConfirmed ? 'Confirm at least one attack event before running peer review.' : undefined}
            onClick={run}
          >
            {busy ? 'Reviewing...' : data ? 'Run again' : 'Run peer review'}
          </button>
          {busy && (
            <button type="button" className="rv-btn" onClick={stop}>Stop</button>
          )}
        </div>
      </div>
      {busy && (
        <div className="cell-sub" role="status" style={{ marginTop: 6 }}>
          Running deterministic checks &amp; AI peer critique... ({elapsed}s)
        </div>
      )}
      {!busy && statusMsg && <div className="cell-sub" style={{ marginTop: 6 }}>{statusMsg}</div>}
      {!hasConfirmed && !data && (
        <div className="cell-sub" style={{ marginTop: 6 }}>
          Confirm at least one attack event before running peer review.
        </div>
      )}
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
export function ClusterTriagePanel({
  companyId,
  projectId,
  undecidedCount,
  selectedIds = null,
  onSelectIds,
  onClose = null,
}) {
  const [data, setData] = useState(null)
  const [busy, setBusy] = useState(false)
  const [statusMsg, setStatusMsg] = useState('')
  const [error, setError] = useState('')
  const abortRef = useRef(null)
  const elapsed = useElapsed(busy)

  useEffect(() => () => abortRef.current?.abort(), [])

  if (!undecidedCount) return null

  function stop() {
    abortRef.current?.abort()
  }

  async function run() {
    abortRef.current?.abort()
    const ctrl = new AbortController()
    abortRef.current = ctrl
    setBusy(true)
    setError('')
    setStatusMsg('')
    try {
      setData(await runClusterTriage(companyId, projectId, true, { signal: ctrl.signal }))
    } catch (err) {
      if (err?.name === 'AbortError') setStatusMsg('Cluster grouping stopped by analyst.')
      else setError(err.message)
    } finally {
      if (abortRef.current === ctrl) abortRef.current = null
      setBusy(false)
    }
  }

  const totalSelectedInClusters = data && selectedIds
    ? (data.clusters || []).reduce(
        (sum, c) => sum + (c.member_ids || []).filter((id) => selectedIds.has(id)).length,
        0,
      )
    : 0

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
          {busy && (
            <button type="button" className="rv-btn" onClick={stop}>Stop</button>
          )}
          {data && !busy && (
            <button type="button" className="rv-btn" onClick={() => setData(null)}>Clear</button>
          )}
          {onClose && (
            <button type="button" className="rv-btn" onClick={() => { stop(); onClose() }}>Close</button>
          )}
        </div>
      </div>
      {busy && (
        <div className="cell-sub" role="status" style={{ marginTop: 6 }}>
          Grouping undecided suggestions &amp; requesting AI summaries... ({elapsed}s)
        </div>
      )}
      {!busy && statusMsg && <div className="cell-sub" style={{ marginTop: 6 }}>{statusMsg}</div>}
      {error && <div className="aif-err">{error}</div>}
      {data && (
        <div className="aif-body">
          <div className="cell-sub">
            {fmtNum(data.stats.undecided_suggestions)} undecided suggestions collapsed into{' '}
            <strong>{fmtNum(data.stats.clusters)}</strong> cluster(s) ({data.stats.call_reduction_pct}% fewer AI calls).
            {data.ai_meta?.status && data.ai_meta.status !== 'ok' && ` AI: ${data.ai_meta.reason || data.ai_meta.status}.`}
            {totalSelectedInClusters > 0 && (
              <>
                {' · '}
                <strong className="aif-sel-summary">
                  ✓ {fmtNum(totalSelectedInClusters)} selected — use the bar below to Accept or Reject
                </strong>
              </>
            )}
          </div>
          {data.warnings?.length > 0 && (
            <div className="aif-warn">{data.warnings.join(' · ')}</div>
          )}
          <div className="aif-list">
            {(data.clusters || []).map((c) => {
              const members = c.member_ids || []
              const selCount = selectedIds ? members.filter((id) => selectedIds.has(id)).length : 0
              const allSelected = members.length > 0 && selCount === members.length
              const partSelected = selCount > 0 && !allSelected
              return (
              <div key={c.cluster_id} className={`aif-card${allSelected ? ' aif-card-selected' : ''}`}>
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
                      className={`rv-btn${allSelected ? ' aif-btn-selected' : partSelected ? ' aif-btn-partial' : ''}`}
                      aria-pressed={allSelected}
                      title={allSelected ? 'Click to deselect this cluster' : 'Select all suggestions in this cluster'}
                      onClick={() => onSelectIds(members, !allSelected)}
                    >
                      {allSelected
                        ? `✓ Selected (${fmtNum(members.length)})`
                        : partSelected
                          ? `Select ${fmtNum(members.length)} (${fmtNum(selCount)} selected)`
                          : `Select ${fmtNum(c.size)}`}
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
              )
            })}
          </div>
        </div>
      )}
    </div>
  )
}

/** Wave 1 #2: Rare & Encoded Command Detector (deterministic SQL + Base64 decode, no AI).
 *  Deduplicates process/sudo commands, filters fleet baselines, and decodes obfuscated
 *  PowerShell Base64 payloads immediately for the analyst to inspect. */
export function RareCommandsPanel({ companyId, projectId, onFollowEvent, onClose = null }) {
  const [data, setData] = useState(null)
  const [busy, setBusy] = useState(false)
  const [statusMsg, setStatusMsg] = useState('')
  const [error, setError] = useState('')
  const abortRef = useRef(null)
  const elapsed = useElapsed(busy)

  useEffect(() => () => abortRef.current?.abort(), [])

  function stop() {
    abortRef.current?.abort()
  }

  async function run() {
    abortRef.current?.abort()
    const ctrl = new AbortController()
    abortRef.current = ctrl
    setBusy(true)
    setError('')
    setStatusMsg('')
    try {
      const res = await analyzeRareCommands(companyId, projectId, { limit: 40, useLlm: false, signal: ctrl.signal })
      setData(res)
      if (!res?.commands?.length) {
        setStatusMsg('No suspicious or encoded process/sudo commands found in this task\u2019s evidence.')
      }
    } catch (err) {
      if (err?.name === 'AbortError') setStatusMsg('Scan stopped by analyst.')
      else setError(err.message)
    } finally {
      if (abortRef.current === ctrl) abortRef.current = null
      setBusy(false)
    }
  }

  return (
    <div className="panel aif-panel">
      <div className="aif-head">
        <div>
          <strong>Suspicious &amp; encoded commands</strong>
          <div className="cell-sub">
            Detects rare process/sudo commands in SQL and automatically decodes PowerShell Base64 payloads for analyst review (deterministic, no AI).
          </div>
        </div>
        <div className="aif-actions">
          <button type="button" className="secondary" disabled={busy} onClick={run}>
            {busy ? 'Scanning...' : data ? 'Scan again' : 'Scan suspicious commands'}
          </button>
          {busy && (
            <button type="button" className="rv-btn" onClick={stop}>Stop</button>
          )}
          {data && !busy && (
            <button type="button" className="rv-btn" onClick={() => { setData(null); setStatusMsg('') }}>Clear</button>
          )}
          {onClose && (
            <button type="button" className="rv-btn" onClick={() => { stop(); onClose() }}>Close</button>
          )}
        </div>
      </div>
      {busy && (
        <div className="cell-sub" role="status" style={{ marginTop: 6 }}>
          Scanning process/sudo commands in SQL &amp; decoding Base64... ({elapsed}s)
        </div>
      )}
      {!busy && statusMsg && <div className="cell-sub" style={{ marginTop: 6 }}>{statusMsg}</div>}
      {error && <div className="aif-err">{error}</div>}
      {data && (
        <div className="aif-body">
          <div className="cell-sub">
            {fmtNum(data.stats.total_command_rows)} command rows → {fmtNum(data.stats.unique_templates)} unique →{' '}
            {fmtNum(data.stats.baseline_filtered)} routine filtered → <strong>{fmtNum(data.stats.rare_count)}</strong> suspicious detected.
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
export function CopilotPanel({ task, start, label, closedReason = '', onClose, onChanged }) {
  const { can, why } = useAccess()
  const mayReview = can('finding:review')
  const lockMsg = closedReason || why('finding:review')
  const [data, setData] = useState(null)
  const [busy, setBusy] = useState(false)
  const [confirmBusy, setConfirmBusy] = useState(false)
  const [statusMsg, setStatusMsg] = useState('')
  const [error, setError] = useState('')
  const [selected, setSelected] = useState(() => new Set())
  const [doneMsg, setDoneMsg] = useState('')
  const abortRef = useRef(null)
  const elapsed = useElapsed(busy)

  function stop() {
    abortRef.current?.abort()
  }

  useEffect(() => {
    const ctrl = new AbortController()
    abortRef.current = ctrl
    setBusy(true)
    setError('')
    setStatusMsg('')
    setDoneMsg('')
    setSelected(new Set())
    runCopilotInvestigate(task.company_id, task.project_id, start, { maxSteps: 6, useLlm: true, signal: ctrl.signal })
      .then((res) => {
        if (ctrl.signal.aborted) return
        setData(res)
        setSelected(new Set((res.proposed_chain || []).map((h) => h.step)))
      })
      .catch((err) => {
        if (err?.name === 'AbortError') setStatusMsg('Investigation stopped by analyst.')
        else if (!ctrl.signal.aborted) setError(err.message)
      })
      .finally(() => {
        if (abortRef.current === ctrl) abortRef.current = null
        setBusy(false)
      })
    return () => {
      ctrl.abort()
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
        <div className="aif-actions">
          {busy && <button type="button" className="rv-btn" onClick={stop}>Stop</button>}
          <button type="button" className="rv-btn" onClick={() => { stop(); onClose?.() }}>Close</button>
        </div>
      </div>
      {busy && <div className="cell-sub" role="status">Running read-only forensic tools... ({elapsed}s)</div>}
      {!busy && statusMsg && <div className="cell-sub">{statusMsg}</div>}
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
            <div className="aif-actions" title={lockMsg || undefined}>
              <button
                type="button"
                className="rv-btn rv-accept"
                disabled={confirmBusy || !selected.size || !mayReview || !!closedReason}
                onClick={confirmSelected}
              >
                {confirmBusy ? 'Confirming...' : `Confirm ${selected.size} selected hop(s) as Attack events`}
              </button>
              {lockMsg && <span className="cell-sub">{lockMsg}</span>}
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
export function ParserDraftPanel({ caseId, lockedReason = '', onApplied }) {
  const [data, setData] = useState(null)
  const [busy, setBusy] = useState(false)
  const [applyBusy, setApplyBusy] = useState(false)
  const [useLlm, setUseLlm] = useState(false)
  const [confirmExt, setConfirmExt] = useState(false)
  const [error, setError] = useState('')
  const [msg, setMsg] = useState('')

  async function draft() {
    setBusy(true)
    setError('')
    setMsg('')
    try {
      setData(await draftParserProfile(caseId, { useLlm, confirmExternalLlm: confirmExt }))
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
            Drafts a declarative CSV/JSON/regex profile deterministically (or with the active LLM after confirmation) and dry-runs it on 1,000 lines before you approve.
          </div>
        </div>
        <button
          type="button"
          className="secondary"
          disabled={busy || applyBusy || (useLlm && !confirmExt)}
          onClick={draft}
        >
          {busy ? 'Drafting & dry-running...' : data ? 'Draft again' : 'Draft parser profile'}
        </button>
      </div>
      <div className="cell-sub" style={{ marginTop: 6, display: 'flex', gap: 14, flexWrap: 'wrap' }}>
        <label style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
          <input
            type="checkbox"
            checked={useLlm}
            onChange={(e) => { setUseLlm(e.target.checked); if (!e.target.checked) setConfirmExt(false) }}
          />
          Use active LLM
        </label>
        {useLlm && (
          <label style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
            <input type="checkbox" checked={confirmExt} onChange={(e) => setConfirmExt(e.target.checked)} />
            Confirm sending 30 sample lines to external LLM
          </label>
        )}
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
          <div className="aif-actions" title={lockedReason || undefined}>
            <button
              type="button"
              className="rv-btn rv-accept"
              disabled={applyBusy || dr.parsed_rows === 0 || !!lockedReason}
              onClick={apply}
            >
              {applyBusy ? 'Saving...' : 'Save profile & Re-process'}
            </button>
            {lockedReason && <span className="cell-sub">{lockedReason}</span>}
          </div>
        </div>
      )}
    </div>
  )
}

const CANONICAL_ORDER = [
  'ts', 'srcip', 'dstip', 'dstport', 'username', 'action', 'verdict',
  'hostname', 'program', 'app', 'category', 'bytes_sent',
]

/** Universal Ingest: review, confirm, correct, ask-AI, or reject an `inferred` mapping (U8-U15). */
export function InferredMappingPanel({ caseId, manifest, canEdit, lockedReason = '', onUpdated }) {
  const items = (manifest?.members?.length
    ? manifest.members
        .filter((m) => (m.mapping?.basis || m.mapping?.method) === 'inferred')
        .map((m) => ({ member: m.name, mapping: m.mapping }))
    : ((manifest?.mapping?.basis || manifest?.mapping?.method) === 'inferred'
        ? [{ member: null, mapping: manifest.mapping }]
        : []))

  if (!items.length) return null

  return (
    <>
      {items.map(({ member, mapping }) => (
        <InferredItemCard
          key={member || 'single'}
          caseId={caseId}
          member={member}
          mapping={mapping}
          canEdit={canEdit}
          lockedReason={lockedReason}
          onUpdated={onUpdated}
        />
      ))}
    </>
  )
}

function InferredItemCard({ caseId, member, mapping, canEdit, lockedReason = '', onUpdated }) {
  const initFields = mapping.inferred_profile?.field_map || mapping.fields || {}
  const [editedMap, setEditedMap] = useState(() => {
    const out = {}
    for (const k of CANONICAL_ORDER) {
      const v = initFields[k]
      out[k] = Array.isArray(v) ? v.join(', ') : (v || '')
    }
    return out
  })
  const [editing, setEditing] = useState(false)
  const [confirmReject, setConfirmReject] = useState(false)
  const [busy, setBusy] = useState('')
  const [error, setError] = useState('')
  const [msg, setMsg] = useState('')
  const [confirmExt, setConfirmExt] = useState(false)
  const [aiResult, setAiResult] = useState(null)

  const conf = mapping.inferred_confidence || {}
  const ev = mapping.inferred_evidence || {}
  const low = mapping.low_candidates || {}
  const near = mapping.near_match
  const templates = mapping.templates || []
  const header = mapping.header || []
  const canCorrect = mapping.kind && ['csv', 'json', 'kv', 'xml'].includes(mapping.kind)

  async function doConfirm() {
    setBusy('confirm'); setError(''); setMsg('')
    try {
      await confirmInferredMapping(caseId, { member, saveForCustomer: true })
      setMsg('Mapping confirmed and saved for this customer.')
      onUpdated?.()
    } catch (err) {
      setError(err.message)
    } finally {
      setBusy('')
    }
  }

  async function doCorrect() {
    setBusy('correct'); setError(''); setMsg('')
    try {
      const field_map = {}
      for (const k of CANONICAL_ORDER) {
        const raw = (editedMap[k] || '').trim()
        if (!raw) continue
        const parts = raw.split(',').map((s) => s.trim()).filter(Boolean)
        field_map[k] = parts.length > 1 ? parts : parts[0]
      }
      const base = mapping.inferred_profile || { name: mapping.name, kind: mapping.kind }
      await correctInferredMapping(caseId, {
        member,
        profile: { ...base, field_map },
        saveForCustomer: true,
      })
      setMsg('Corrected mapping saved; re-processing started.')
      setEditing(false)
      onUpdated?.()
    } catch (err) {
      setError(err.message)
    } finally {
      setBusy('')
    }
  }

  async function doApplyNear() {
    if (!near?.profile_id) return
    setBusy('near'); setError(''); setMsg('')
    try {
      await correctInferredMapping(caseId, { member, profileId: near.profile_id })
      setMsg(`Applied customer profile "${near.name}"; re-processing started.`)
      onUpdated?.()
    } catch (err) {
      setError(err.message)
    } finally {
      setBusy('')
    }
  }

  async function doReject() {
    setBusy('reject'); setError(''); setMsg('')
    try {
      await rejectInferredMapping(caseId, { member, reason: 'Analyst rejected inferred mapping' })
      setConfirmReject(false)
      setMsg('Inferred mapping rejected; file kept as evidence without findings.')
      onUpdated?.()
    } catch (err) {
      setError(err.message)
    } finally {
      setBusy('')
    }
  }

  async function doAskAi() {
    setBusy('ai'); setError(''); setMsg('')
    try {
      const res = await askAiInferredMapping(caseId, { member, confirmExternalLlm: confirmExt })
      setAiResult(res)
      if (res.accepted && Object.keys(res.accepted).length) {
        setEditedMap((prev) => {
          const next = { ...prev }
          for (const [k, info] of Object.entries(res.accepted)) next[k] = info.column
          return next
        })
        setEditing(true)
      }
    } catch (err) {
      setError(err.message)
    } finally {
      setBusy('')
    }
  }

  const mappedEntries = CANONICAL_ORDER.filter((k) => initFields[k] != null)
  const lowEntries = Object.entries(low).filter(([, list]) => Array.isArray(list) && list.length > 0)

  return (
    <div className="panel aif-panel">
      <div className="aif-head">
        <div>
          <strong>
            Inferred mapping awaiting confirmation{member ? ` — ${member}` : ''}
          </strong>
          <div className="cell-sub">
            Structure: {(mapping.structure || mapping.kind || 'unknown').toUpperCase()}
            {mapping.log_class ? ` · class: ${mapping.log_class}` : ''}
            {' · '}Admiralty grade D until confirmed · Reports & exports blocked
          </div>
        </div>
      </div>

      {error && <div className="aif-err">{error}</div>}
      {msg && <div className="rv-chain ev-ok">{msg}</div>}

      {near && canEdit && (
        <div className="map-note" style={{ marginTop: 8, display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 10 }}>
          <span>
            Looks like existing customer profile <strong>{near.name}</strong> ({Math.round((near.similarity || 0) * 100)}% column match).
          </span>
          <button type="button" className="secondary" disabled={!!busy || !!lockedReason}
                  title={lockedReason || undefined} onClick={doApplyNear}>
            {busy === 'near' ? 'Applying...' : 'Use this profile'}
          </button>
        </div>
      )}

      <div className="aif-body">
        <div className="table-scroll">
          <table className="ov-table">
            <thead>
              <tr><th>Canonical field</th><th>Source column(s)</th><th>Confidence</th><th>Sample values</th></tr>
            </thead>
            <tbody>
              {mappedEntries.map((k) => {
                const col = Array.isArray(initFields[k]) ? initFields[k].join(' -> ') : initFields[k]
                const samples = ev[k]?.samples || []
                return (
                  <tr key={k}>
                    <td className="mono">{k}</td>
                    <td className="mono">{col}</td>
                    <td><span className="aif-pill">{conf[k] || 'medium'}</span></td>
                    <td className="cell-sub">{samples.slice(0, 3).join(', ') || '—'}</td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>

        {lowEntries.length > 0 && (
          <div style={{ marginTop: 8 }}>
            <div className="cell-sub"><strong>Unmapped / low-confidence candidates (never guessed):</strong></div>
            {lowEntries.map(([field, cands]) => (
              <div className="cell-sub" key={field}>
                <span className="mono">{field}</span>:{' '}
                {cands.map((c) => `${c.column} (${c.reason}${c.samples?.length ? `: ${c.samples.slice(0, 2).join(', ')}` : ''})`).join('; ')}
              </div>
            ))}
          </div>
        )}

        {templates.length > 0 && (
          <div style={{ marginTop: 8 }}>
            <div className="cell-sub"><strong>Top mined free-text templates ({templates.length}):</strong></div>
            {templates.slice(0, 5).map((t, i) => (
              <div className="cell-sub mono" key={i}>{t.count}x: {t.template}</div>
            ))}
          </div>
        )}

        {editing && canCorrect && (
          <div style={{ marginTop: 10, padding: 10, border: '1px solid var(--border)', borderRadius: 6 }}>
            <div className="cell-sub" style={{ marginBottom: 6 }}>
              <strong>Edit column mapping</strong> (pick from detected columns or comma-separate multiple columns for coalesce order)
              {header.length > 0 && <> · Available ({header.length}): <span className="mono">{header.slice(0, 25).join(', ')}{header.length > 25 ? ', …' : ''}</span></>}
            </div>
            {header.length > 0 && (
              <datalist id={`inf-cols-${member || 'single'}`}>
                {header.map((col) => (
                  <option key={col} value={col} />
                ))}
              </datalist>
            )}
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(220px, 1fr))', gap: 8 }}>
              {CANONICAL_ORDER.map((k) => (
                <label key={k} className="cell-sub" style={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
                  <span className="mono">{k}</span>
                  <input
                    type="text"
                    list={header.length > 0 ? `inf-cols-${member || 'single'}` : undefined}
                    value={editedMap[k] || ''}
                    onChange={(e) => setEditedMap((p) => ({ ...p, [k]: e.target.value }))}
                    placeholder="column name"
                  />
                </label>
              ))}
            </div>
          </div>
        )}

        {aiResult && (
          <div className="map-note" style={{ marginTop: 8 }}>
            <strong>AI disambiguation ({aiResult.ai_status}{aiResult.model ? ` · ${aiResult.model}` : ''}):</strong>{' '}
            {Object.keys(aiResult.accepted || {}).length
              ? `Suggested (medium): ${Object.entries(aiResult.accepted).map(([k, v]) => `${k} <- ${v.column}`).join(', ')}`
              : aiResult.ai_meta?.reason || 'No additional fields passed value verification.'}
            {(aiResult.dropped || []).length > 0 && (
              <div className="map-sub">
                Dropped by value/safety check: {aiResult.dropped.map((d) => `${d.field}<-${d.column} (${d.reason})`).join('; ')}
              </div>
            )}
          </div>
        )}

        {canEdit && (
          <div style={{ marginTop: 10, display: 'flex', flexDirection: 'column', gap: 8 }}>
            {lockedReason && <div className="map-note">{lockedReason}</div>}
            <div className="aif-actions" style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }} title={lockedReason || undefined}>
              <button type="button" className="rv-btn rv-accept" disabled={!!busy || !!lockedReason} onClick={doConfirm}>
                {busy === 'confirm' ? 'Confirming...' : 'Confirm mapping'}
              </button>
              {canCorrect && !editing && (
                <button type="button" className="secondary" disabled={!!busy || !!lockedReason} onClick={() => setEditing(true)}>
                  Correct columns
                </button>
              )}
              {editing && (
                <>
                  <button type="button" className="rv-btn rv-accept" disabled={!!busy || !!lockedReason} onClick={doCorrect}>
                    {busy === 'correct' ? 'Saving...' : 'Save correction & Re-process'}
                  </button>
                  <button type="button" className="secondary" disabled={!!busy} onClick={() => setEditing(false)}>
                    Cancel edit
                  </button>
                </>
              )}
              {!confirmReject ? (
                <button type="button" className="rv-btn rv-reject" disabled={!!busy || !!lockedReason}
                        onClick={() => setConfirmReject(true)}>
                  Reject (keep as evidence)
                </button>
              ) : (
                <>
                  <span className="cell-sub">
                    Drops inferred findings and keeps this file as evidence only. Re-process to recover.
                  </span>
                  <button type="button" className="rv-btn rv-reject" disabled={!!busy || !!lockedReason} onClick={doReject}>
                    {busy === 'reject' ? 'Rejecting...' : 'Confirm reject'}
                  </button>
                  <button type="button" className="secondary" disabled={!!busy} onClick={() => setConfirmReject(false)}>
                    Cancel
                  </button>
                </>
              )}
            </div>
            {!member && canCorrect && (
              <div className="cell-sub" style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
                <label style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                  <input type="checkbox" checked={confirmExt} onChange={(e) => setConfirmExt(e.target.checked)} />
                  Confirm sending up to 20 sample values per ambiguous column to the active external LLM
                </label>
                <button type="button" className="secondary" disabled={!!busy || !confirmExt} onClick={doAskAi}>
                  {busy === 'ai' ? 'Asking AI...' : 'Ask AI on ambiguous fields'}
                </button>
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  )
}
