import { useCallback, useEffect, useRef, useState } from 'react'
import { acceptReviewBatch, aiReviewAgain, getFindings, getTaskFindings, lookupEnrichment, postReview } from '../api.js'
import { LEVEL_EN, REVIEW_CLASS, eventTs, fmtNum, shortTs } from '../format.js'
import { Empty, FLAG_TEXT, MitreTags, RuleName } from './common.jsx'
import FindingEvents from './FindingEvents.jsx'
import RuleCard from './RuleCard.jsx'
import { useAccess } from '../permissions.js'
import AiReview from './AiReview.jsx'
import { ClusterTriagePanel, CopilotPanel, RareCommandsPanel } from './AiForensicPanels.jsx'
import { EnrichmentResultCard, QuickEnrichBar, isPublicIpv4 } from './EnrichmentPanel.jsx'
import FollowPanel from './FollowPanel.jsx'
import { Section } from './cards.jsx'

// Cards are no longer sorted "Unreviewed first" (NFR-9): the user chose on 2026-11-30 that a
// decided card stays in place - see the sort below.

/** The review unit is the collapsed finding (rid|srcip|username), not the
 *  row - one case has 20,063 finding rows and 4 reviewable findings, and
 *  reviewing rows one at a time is a requirement that cannot be met
 *  (CLAUDE.md gotcha #19). Decisions are append-only server-side. */
export default function ReviewPanel({ caseId, task = null, focus, onlyKey = null, relatedHref = null, onChanged = null }) {
  // `task` ({ company_id, project_id }): every suggestion of every case of the task
  // (docs/specs/task_flow.md). A key is a case's own, so on a task a suggestion is known by
  // its case and key, and each decision goes to the case it is in (the review log is per case).
  const idOf = (f) => (task ? `${f.case_id}|${f.key}` : f.key)
  const caseOf = (f) => f.case_id || caseId
  const [data, setData] = useState(null)
  const [error, setError] = useState('')
  const [rejecting, setRejecting] = useState(null) // finding key awaiting a reason
  // Reviewing is every role's case work (IAI-14, authz._CASE_WORK); the server is the gate.
  const { can, why } = useAccess()
  const mayReview = can('finding:review')
  const [reasonCode, setReasonCode] = useState('')
  const [reasonNote, setReasonNote] = useState('')
  const [busyKey, setBusyKey] = useState('')
  const [openRule, setOpenRule] = useState('') // finding key whose rule card is open
  const [openEvents, setOpenEvents] = useState(onlyKey || '') // finding key whose source events are open
  // Suggestions ticked to accept together (the user, 2026-11-04). Only ones not decided yet can be
  // ticked, so a tick never overturns an earlier decision.
  const [picked, setPicked] = useState(() => new Set())
  const [bulkBusy, setBulkBusy] = useState(false)
  const [bulkError, setBulkError] = useState('') // said in the bar, where the analyst is looking
  // The walk open from an accepted suggestion (FollowPanel, docs/specs/attack_tracking.md), or null.
  const [following, setFollowing] = useState(null)
  // The AI Copilot draft chain panel open from an accepted suggestion (docs/specs/ai_forensic_suite.md).
  const [copilotStart, setCopilotStart] = useState(null)
  // Per-card VirusTotal / AbuseIPDB enrichment results keyed by suggestion id.
  const [enriched, setEnriched] = useState({})
  async function enrichFinding(f, bypassCache = false) {
    const id = idOf(f)
    setEnriched((prev) => ({ ...prev, [id]: { ...(prev[id] || {}), busy: true, error: '' } }))
    try {
      const res = await lookupEnrichment(f.srcip, {
        caseId: caseOf(f),
        companyId: task?.company_id || null,
        bypassCache,
      })
      setEnriched((prev) => ({ ...prev, [id]: { busy: false, error: '', result: res } }))
    } catch (err) {
      setEnriched((prev) => ({ ...prev, [id]: { busy: false, error: err.message, result: null } }))
    }
  }
  const togglePick = (keys, on) => {
    setBulkError('')
    setPicked((prev) => {
      const next = new Set(prev)
      for (const k of keys) (on ? next.add(k) : next.delete(k))
      return next
    })
  }
  const single = onlyKey != null
  const isPickable = (f, d = data) =>
    !single && mayReview && !d?.decisions_locked && f.review?.status === 'Unreviewed'
  async function acceptPicked() {
    setBulkBusy(true)
    setBulkError('')
    try {
      // One request per case, all or nothing within each (the batch route is a case's).
      // Filter with isPickable so a suggestion decided individually (or refreshed meanwhile)
      // is never sent in the batch and cannot wedge Accept with repeated 409s.
      const byCase = new Map()
      for (const f of data.findings || []) {
        if (!picked.has(idOf(f)) || !isPickable(f)) continue
        if (!byCase.has(caseOf(f))) byCase.set(caseOf(f), [])
        byCase.get(caseOf(f)).push(f.key)
      }
      if (!byCase.size) {
        setPicked(new Set())
        return
      }
      for (const [cid, keys] of byCase) await acceptReviewBatch(cid, keys)
      setPicked(new Set())
      await load()
      onChanged?.()
    } catch (err) {
      // Someone may have decided one meanwhile, or closed the project (409): reloading prunes
      // what can no longer be ticked, so the next click only sends remaining undecided items.
      await load()
      const msg = err?.message || 'Could not accept the selected suggestions'
      setBulkError(
        err.status === 409
          ? `${msg[0].toUpperCase()}${msg.slice(1)}. The list was refreshed.`
          : msg,
      )
    } finally {
      setBulkBusy(false)
    }
  }

  const loadAbortRef = useRef(null)
  const flashTimerRef = useRef(null)

  const load = useCallback(async () => {
    loadAbortRef.current?.abort()
    const ac = new AbortController()
    loadAbortRef.current = ac
    try {
      const nextData = await (task
        ? getTaskFindings(task.company_id, task.project_id, { signal: ac.signal })
        : getFindings(caseId, { signal: ac.signal }))
      if (ac.signal.aborted) return
      setData(nextData)
      setError('')
      // Drop any previously ticked key that is no longer undecided (e.g. decided individually or
      // in another tab, or after a 409 refresh), so stale keys never stay stuck in `picked`.
      setPicked((prev) => {
        if (!prev.size) return prev
        const open = new Set(
          (nextData.findings || [])
            .filter((f) => f.review?.status === 'Unreviewed')
            .map((f) => (task ? `${f.case_id}|${f.key}` : f.key)),
        )
        const kept = new Set([...prev].filter((k) => open.has(k)))
        return kept.size === prev.size ? prev : kept
      })
    } catch (err) {
      if (err?.name !== 'AbortError') setError(err.message)
    }
  }, [caseId, task?.company_id, task?.project_id]) // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => {
    load()
    return () => loadAbortRef.current?.abort()
  }, [load])

  // The AI review runs after the case is ready (triage.py): while it does, its advice arrives
  // batch by batch, so the list is read again every 20 s until it is done (paused when tab hidden).
  const aiStatus = data?.ai_review?.status
  useEffect(() => {
    if (aiStatus !== 'queued' && aiStatus !== 'running') return undefined
    const t = setInterval(() => {
      if (!document.hidden) load()
    }, 20000)
    return () => clearInterval(t)
  }, [aiStatus, load])
  const [aiBusy, setAiBusy] = useState(false)
  async function reviewAgain() {
    setAiBusy(true)
    try {
      if (task) {
        // Each case whose suggestions lack an explanation is sent again on its own.
        const missing = new Set((data.findings || []).filter((f) => !f.ai_review?.what_happened).map(caseOf))
        for (const cid of missing) await aiReviewAgain(cid)
      } else {
        await aiReviewAgain(caseId)
      }
      await load()
    } catch (err) {
      setError(err.message)
    } finally {
      setAiBusy(false)
    }
  }

  // A narrative citation asked for this finding (Result.jsx): bring it into
  // view and mark it briefly. After a frame, because the tab it lives in is
  // made visible in the same render that set `focus`.
  const [flash, setFlash] = useState('')
  // Bring one finding of this case into view and mark it briefly - also for a
  // chip that names a related finding.
  const reveal = useCallback((key) => {
    scrollToItem(key)
    setFlash(key)
    clearTimeout(flashTimerRef.current)
    flashTimerRef.current = setTimeout(() => setFlash(''), 2500)
  }, [])
  useEffect(() => () => clearTimeout(flashTimerRef.current), [])
  useEffect(() => {
    if (!focus || !data) return undefined
    const raf = requestAnimationFrame(() => {
      scrollToItem(focus.key)
      setFlash(focus.key)
    })
    const t = setTimeout(() => setFlash(''), 2500)
    return () => {
      cancelAnimationFrame(raf)
      clearTimeout(t)
    }
  }, [focus, data])

  async function submit(f, action, extra = {}) {
    setBusyKey(idOf(f))
    setBulkError('')
    try {
      await postReview(caseOf(f), { finding_key: f.key, action, ...extra })
      togglePick([idOf(f)], false)
      setRejecting(null)
      setReasonCode('')
      setReasonNote('')
      await load()
      onChanged?.() // the case's step bar counts these decisions
    } catch (err) {
      setError(err.message)
    } finally {
      setBusyKey('')
    }
  }

  if (error && !data) return <Empty>{error}</Empty>
  if (!data) return <Empty>Loading...</Empty>

  // Not by the analyst's decision (the user, 2026-11-30): a card decided stays where it was
  // instead of dropping to the end of its rule. Work in progress first (Investigating /
  // Contained), then Open, then Resolved, then findings outside the workflow - none of which
  // a decision changes - and a fixed tie-break, so nothing jumps when the list reloads.
  // What is not decided yet is the badge on each card and "Select the N not decided".
  const flowRank = (f) =>
    !f.lifecycle?.tracked ? 3 : { Investigating: 0, Contained: 0, Open: 1, Resolved: 2 }[f.lifecycle.status] ?? 1
  const findings = (data.findings || []).slice().sort((a, b) => {
    return (
      flowRank(a) - flowRank(b) ||
      b.lvl - a.lvl ||
      b.cnt - a.cnt ||
      (idOf(a) < idOf(b) ? -1 : idOf(a) > idOf(b) ? 1 : 0)
    )
  })
  const reasonCodes = data.reason_codes || {}

  // One finding on its own page (FindingDetail): only that finding, without the
  // case-wide gate, history banner and workflow totals around it.
  const shown = single ? findings.filter((f) => f.key === onlyKey) : findings
  // A suggestion can be ticked when the analyst may decide it now and has not yet.
  const canPick = (f) => isPickable(f)
  const pickedNow = findings.filter((f) => picked.has(idOf(f)) && canPick(f)).map(idOf)
  // The tick on a rule's head: every suggestion of it not decided yet.
  const ruleTools = (items) => {
    const open = items.filter(canPick).map(idOf)
    if (open.length < 2) return null
    const all = open.every((k) => picked.has(k))
    return (
      <label className="rv-pick-all">
        <input type="checkbox" checked={all} onChange={(e) => togglePick(open, e.target.checked)} />
        Select the {open.length} not decided
      </label>
    )
  }
  if (single && !shown.length) return <Empty>This finding is not in the evidence (it may have been re-processed away).</Empty>

  return (
    <>
      {!single && (
        <>
      {/* The export gate is no longer repeated here: the case summary above the steps
          counts what the analyst decided, the step box what is left, and the Report
          step states the gate (the user, 2026-10-27: said twice already). */}
      {/* The AI explains every suggestion (docs/specs/ai_review_coverage.md). How far it is
          stands in the case summary's "AI explained" (the user, 2026-10-27: no second
          count here); this line is only for the ones without an explanation - a failed
          call, or advice written before the AI stopped suggesting decisions
          (docs/specs/ai_triage_verdicts.md) - and the Review again that sends them. */}
      {(() => {
        const missing = (data.findings || []).filter((f) => !f.ai_review?.what_happened).length
        // A case processed before the review ran in the background has no `ai_review`: shown
        // as stopped when suggestions lack advice, so Review again is offered for it too.
        const a = data.ai_review || (missing ? { status: 'failed', total: (data.findings || []).length } : null)
        // 'off': no LLM profile was active when the case was ready (docs/specs/manage_llm.md M-D9) -
        // said with its reason, and Review again sends it once one is.
        const short = a && (a.status === 'failed' || a.status === 'off' || (a.status === 'done' && missing > 0))
        if (!short || !missing) return null
        const why = a.status === 'off' ? a.reason : (a.error || a.reason)
        return (
          <div className="rv-chain rv-chain-warn">
            {`AI explanation on ${(a.total ?? 0) - missing} of ${a.total ?? '?'} suggestions; ${missing} without one` +
              (why ? ` (${why})` : '') + '.'}
            {can('case:reprocess') && (
              <button type="button" className="rv-btn" style={{ marginLeft: 8 }} disabled={aiBusy} onClick={reviewAgain}>
                {aiBusy ? 'Starting...' : 'Review again'}
              </button>
            )}
          </div>
        )
      })()}

      {/* The decisions above are only as good as their history: the review
          log is hash-chained (hashchain.py), and an edited or deleted
          decision shows here. Decisions made before chaining existed are
          sealed by the first chained one, and say so. */}
      {/* A task: each case keeps its own decision history; one altered is named here. */}
      {task && (data.cases || []).some((c) => c.review_chain && !c.review_chain.intact) && (
        <div className="rv-chain ev-bad">
          {(data.cases || []).filter((c) => c.review_chain && !c.review_chain.intact).map((c) => (
            <div key={c.case_id}>Decision history of {c.case_file || c.case_id} altered: {c.review_chain.problem}</div>
          ))}
        </div>
      )}
      {task && (data.cases || []).length > 0 && (data.cases || []).every((c) => !c.review_chain || c.review_chain.intact)
        && (data.cases || []).some((c) => c.review_chain?.entries > 0) && (
        <div className="rv-chain ev-ok">
          Decision history intact in every case: {fmtNum((data.cases || []).reduce((n, c) => n + (c.review_chain?.entries || 0), 0))} entries, hash-chained per case.
        </div>
      )}
      {data.review_chain && data.review_chain.entries > 0 && (
        <div
          className={`rv-chain ${
            !data.review_chain.intact
              ? 'ev-bad'
              : data.review_chain.entries === data.review_chain.sealed_legacy
                ? 'rv-chain-warn'
                : 'ev-ok'
          }`}
        >
          {!data.review_chain.intact
            ? `Decision history altered: ${data.review_chain.problem}`
            : data.review_chain.entries === data.review_chain.sealed_legacy
              ? `${data.review_chain.entries} decision(s) recorded before the history was hash-chained - ` +
                'not protected yet; the next decision seals them.'
              : `Decision history intact: ${data.review_chain.entries} entr${
                  data.review_chain.entries === 1 ? 'y' : 'ies'
                }, hash-chained` +
                (data.review_chain.sealed_legacy
                  ? ` (the first ${data.review_chain.sealed_legacy} predate chaining and are sealed by the next).`
                  : '.')}
        </div>
      )}

        </>
      )}

      {error && <Empty>{error}</Empty>}

      {!single && (
        <div className="aif-stack">
          {task && (
            <>
              <ClusterTriagePanel
                companyId={task.company_id}
                projectId={task.project_id}
                undecidedCount={findings.filter(canPick).length}
                onSelectIds={(ids) => togglePick(ids, true)}
              />
              <RareCommandsPanel
                companyId={task.company_id}
                projectId={task.project_id}
                onFollowEvent={(sample, label) =>
                  setFollowing({
                    query: { start: { events: [{ case_id: sample.case_id, row_id: sample.row_id }] }, direction: 'forward', side: 'all' },
                    label,
                  })
                }
              />
            </>
          )}
          <QuickEnrichBar caseId={caseId} companyId={task?.company_id || null} />
        </div>
      )}

      {single ? shown.map(item) : <ByArea findings={shown} areas={data.areas || []} item={item} ruleTools={ruleTools} />}

      {/* What is ticked and the one thing done with it - shown only while something is ticked.
          After the list, so `sticky; bottom` keeps it on screen while the analyst scrolls it. */}
      {following && (
        <FollowPanel task={task} start={following.query} label={following.label}
                     onClose={() => setFollowing(null)} onChanged={onChanged} />
      )}

      {copilotStart && task && (
        <CopilotPanel task={task} start={copilotStart.start} label={copilotStart.label}
                      onClose={() => setCopilotStart(null)} onChanged={onChanged} />
      )}

      {pickedNow.length > 0 && (
        <div className="rv-bulk" role="region" aria-label="Selected suggestions">
          <span>
            <strong>{fmtNum(pickedNow.length)}</strong> selected
          </span>
          <button type="button" className="rv-btn rv-accept" disabled={bulkBusy} onClick={acceptPicked}>
            {bulkBusy ? 'Accepting...' : `Accept ${fmtNum(pickedNow.length)} selected`}
          </button>
          <button type="button" className="rv-btn" disabled={bulkBusy} onClick={() => { setBulkError(''); setPicked(new Set()) }}>
            Clear
          </button>
          {bulkError && <span className="rv-bulk-error">{bulkError}</span>}
        </div>
      )}
    </>
  )

  function item(f) {
    const id = idOf(f)
    const st = f.review.status
    const busy = busyKey === id
    return (
      <div
        className={`rv-item ${REVIEW_CLASS[st] || ''} ${flash === id ? 'rv-flash' : ''}`}
        id={`rv-${id}`}
        key={id}
      >
        <div className="rv-head">
          {canPick(f) && (
            <input type="checkbox" className="rv-pick" aria-label="Select to accept with others"
                   checked={picked.has(id)} onChange={(e) => togglePick([id], e.target.checked)} />
          )}
          {f.fd && (
            <span className="rv-fd" title="Finding id (FD-year-number, numbered per customer)">
              {f.fd}
            </span>
          )}
          {task && (
            <span className="rv-file mono" title="The evidence file this suggestion comes from">
              {f.case_file || f.case_id}
            </span>
          )}
          {f.level && (
            <span
              className={`sev-tag sev-tag-${f.level}`}
              title={f.base_level && f.base_level !== f.level ? `Rule level: ${LEVEL_EN[f.base_level]}` : undefined}
            >
              {LEVEL_EN[f.level]}
            </span>
          )}
          <span className="rv-status">{st}</span>
          {/* Confidence in words; its Admiralty grade (confidence.py: letter = how far the
              log source as read can be trusted, number = how well-supported the finding is)
              and the reasons are on hover, so the grade can be checked rather than believed. */}
          <span
            className={`rv-conf rv-conf-${f.confidence}`}
            title={
              f.admiralty
                ? `Admiralty grade ${f.admiralty.code} (NATO 6x6)\n` +
                  `${f.admiralty.reliability.grade} - ${f.admiralty.reliability.name}: ` +
                  `${f.admiralty.reliability.why.join('; ')}\n` +
                  `${f.admiralty.credibility.grade} - ${f.admiralty.credibility.name}: ` +
                  `${f.admiralty.credibility.why.join('; ')}`
                : undefined
            }
          >
            Confidence: {f.confidence}
          </span>
          {f.mapping_basis === 'inferred' && (
            <span
              className="rv-flag"
              title="Read using an automatically inferred column mapping that has not been confirmed by an analyst yet (Admiralty grade D). Confirm or correct on the Evidence panel before reporting."
            >
              Inferred mapping
            </span>
          )}
          {(f.flags || []).map((x) => (
            <span className="rv-flag" key={x} title={FLAG_TEXT[x]?.[1] || x}>
              {FLAG_TEXT[x]?.[0] || x}
            </span>
          ))}
          <button
            type="button"
            className="rv-rid rv-rid-btn"
            title="What this rule detects, its false positives and blind spots"
            aria-expanded={openRule === id}
            onClick={() => setOpenRule(openRule === id ? '' : id)}
          >
<RuleName rid={f.rid} max={40} /> {openRule === id ? '▴' : '▾'}
          </button>
          <span className="rv-n">{fmtNum(f.cnt)} events</span>
        </div>
        <div className="rv-desc">
          {f.descr || ''} <MitreTags list={f.mitre} />
        </div>
        {openRule === id && <RuleCard rid={f.rid} />}
        <AiReview r={f.ai_review} state={f.ai_state} error={f.ai_error} />
        {/* Where the finding comes from (FR-4.1): the events behind it with
            their source file, and the other findings of the same attack
            chain (related.py: linked through pivot hosts, never through a
            shared final target). */}
        <div className="rv-trace">
          <button
            type="button"
            className="rv-rid rv-rid-btn"
            title="The events this finding stands for, and the file each came from"
            aria-expanded={openEvents === id}
            onClick={() => setOpenEvents(openEvents === id ? '' : id)}
          >
            Source events ({fmtNum(f.cnt)}) {openEvents === id ? '▴' : '▾'}
          </button>
          {isPublicIpv4(f.srcip) && (
            <button
              type="button"
              className="rv-rid rv-rid-btn"
              title={`Check public IP ${f.srcip} on VirusTotal and AbuseIPDB`}
              disabled={enriched[id]?.busy}
              onClick={() => enrichFinding(f, false)}
            >
              {enriched[id]?.busy ? 'Checking VT/AbuseIPDB...' : `Check VT / AbuseIPDB (${f.srcip})`}
            </button>
          )}
          {f.related_count > 0 && (
            <span className="rv-related">
              Same attack chain ({f.related_count}):
              {f.related.map((r) => (
                relatedHref ? (
                  <a
                    className="rv-chip"
                    key={r.key}
                    href={relatedHref(r.key)}
                    title={`Open ${r.rid} ${r.srcip || r.username || ''}`}
                  >
                    <RuleName rid={r.rid} max={30} /> {r.srcip || r.username}
                  </a>
                ) : (
                  <button
                    type="button"
                    className="rv-chip"
                    key={r.key}
                    title={`Go to ${r.rid} ${r.srcip || r.username || ''}`}
                    onClick={() => reveal(task ? `${f.case_id}|${r.key}` : r.key)}
                  >
                    <RuleName rid={r.rid} max={30} /> {r.srcip || r.username}
                  </button>
                )
              ))}
              {f.related_count > f.related.length && ` +${f.related_count - f.related.length} more`}
            </span>
          )}
        </div>
        {openEvents === id && <FindingEvents caseId={caseOf(f)} findingKey={f.key} />}
        {enriched[id]?.error && <div className="aif-err" style={{ marginTop: '6px' }}>{enriched[id].error}</div>}
        {enriched[id]?.result && (
          <div style={{ marginTop: '6px' }}>
            <EnrichmentResultCard
              result={enriched[id].result}
              refreshing={enriched[id].busy}
              onRefresh={() => enrichFinding(f, true)}
              onClose={() => setEnriched((prev) => {
                const next = { ...prev }
                delete next[id]
                return next
              })}
            />
          </div>
        )}
        {/* Why the level is above what the rule says on its own - an
            attack-path pattern (severity.py) - so the analyst can check
            the escalation instead of taking it on trust. */}
        {(f.escalation || []).map((e) => (
          <div className="rv-escalation" key={e.pattern}>
            Raised to {LEVEL_EN[e.level]}: {e.reason}
            {e.evidence?.length > 0 && (
              <>
                {' '}
                - {f.srcip ? `${f.srcip}: ` : ''}
                {e.evidence.map((r) => `${r.label} (${r.rid})`).join(' + ')}
              </>
            )}
          </div>
        ))}
        <div className="rv-meta"
             title={[f.ts_first, f.ts_last !== f.ts_first ? f.ts_last : null].filter(Boolean).join(' → ')}>
          {eventTs(f.ts_first)}
          {f.ts_last && f.ts_last !== f.ts_first ? ` → ${eventTs(f.ts_last)}` : ''}
        </div>
        {f.review.actor && (
          <div className="rv-who">
            {f.review.actor} · {shortTs(f.review.ts)}
            {f.review.reason_code ? ` · ${reasonCodes[f.review.reason_code] || f.review.reason_code}` : ''}
          </div>
        )}

        {/* No status workflow or assignee here since story 1: Respond was
            removed (case_flow_design.md revision 3) and the owner of a
            decision is the signed-in account (revision 2). The lifecycle
            log stays on disk as an audit record. */}

        {rejecting === id ? (
          // FR-4.6: a rejection carries a structured reason, so mapping
          // quality can be measured later instead of guessed at. The API
          // returns 400 without one, so it is collected here rather than
          // discovered at submit time.
          <form
            onSubmit={(e) => {
              e.preventDefault()
              if (!reasonCode) return
              submit(f, 'reject', { reason_code: reasonCode, note: reasonNote })
            }}
          >
            <label htmlFor={`reason-${id}`}>Reason for rejecting (required)</label>
            <select
              id={`reason-${id}`}
              value={reasonCode}
              onChange={(e) => setReasonCode(e.target.value)}
            >
              <option value="">- choose a reason -</option>
              {Object.entries(reasonCodes).map(([code, label]) => (
                <option value={code} key={code}>
                  {label}
                </option>
              ))}
            </select>
            <textarea
              placeholder="Note (optional)"
              value={reasonNote}
              onChange={(e) => setReasonNote(e.target.value)}
            />
            <div className="rv-actions">
              <button className="rv-btn rv-reject" type="submit" disabled={!reasonCode || busy}>
                Confirm rejection
              </button>
              <button
                className="rv-btn"
                type="button"
                onClick={() => {
                  setRejecting(null)
                  setReasonCode('')
                  setReasonNote('')
                }}
              >
                Cancel
              </button>
            </div>
          </form>
        ) : (
          <div className="rv-actions" title={why('finding:review') || data.decisions_locked || undefined}>
            <button
              className="rv-btn rv-accept"
              disabled={busy || !mayReview || !!data.decisions_locked}
              onClick={() => submit(f, 'accept')}
            >
              Accept
            </button>
            <button
              className="rv-btn rv-reject"
              disabled={busy || !mayReview || !!data.decisions_locked}
              onClick={() => setRejecting(id)}
            >
              Reject
            </button>
            {st !== 'Unreviewed' && (
              <button
                className="rv-btn rv-undo"
                disabled={busy || !mayReview || !!data.decisions_locked}
                onClick={() => submit(f, 'unreview')}
              >
                Undo
              </button>
            )}
            {/* Follow the attacker from a confirmed suggestion (attack_tracking.md AT-D1). */}
            {task && (st === 'Accepted' || st === 'Modified') && ['forward', 'backward'].map((d) => (
              <button
                key={d}
                className="rv-btn"
                onClick={() => setFollowing({
                  query: { start: { case_id: caseOf(f), key: f.key }, direction: d, side: 'all' },
                  label: `${f.fd ? `${f.fd} ` : ''}${f.rid} ${f.srcip || f.username || ''}`.trim(),
                })}
              >
                {d === 'forward' ? 'What happened next ▸' : '◂ How did it get here'}
              </button>
            ))}
            {task && (st === 'Accepted' || st === 'Modified') && (
              <button
                type="button"
                className="rv-btn"
                onClick={() => setCopilotStart({
                  start: { case_id: caseOf(f), key: f.key },
                  label: `${f.fd ? `${f.fd} ` : ''}${f.rid} ${f.srcip || f.username || ''}`.trim(),
                })}
              >
                Investigate chain
              </button>
            )}
            {!mayReview && <span className="cell-sub">{why('finding:review')}</span>}
            {/* The project is Closed: the server refuses a change (409), so say it before a click. */}
            {mayReview && data.decisions_locked && <span className="cell-sub">{data.decisions_locked}</span>}
          </div>
        )}
      </div>
    )
  }
}

/** Scroll one suggestion into view - unfolding its area's section first if the
 *  analyst folded it, since a hidden card cannot be scrolled to. */
function scrollToItem(key) {
  const el = document.getElementById(`rv-${key}`)
  if (!el) return
  const body = el.closest('.ui-section-body')
  if (body?.hidden) body.parentElement.querySelector('.ui-chevron')?.click()
  requestAnimationFrame(() => el.scrollIntoView({ behavior: 'smooth', block: 'center' }))
}

const LEVEL_TONE = { critical: 'danger', high: 'warn', medium: 'info' }
const LEVEL_RANK = ['critical', 'high', 'medium', 'low', 'informational']

/** Attack events grouped as the user approved (2026-10-27): one folding
 *  section per detection area, in areas.py's order, and inside it one block per
 *  rule, in the order of the list's own sort - so the rule with undecided
 *  suggestions comes first. Each suggestion keeps its whole card (the AI's
 *  explanation and the decision buttons): a section folds, a suggestion never
 *  hides behind a click. A rule outside every area goes under "Other rules". */
function ByArea({ findings, areas, item, ruleTools = () => null }) {
  const order = [...areas, { id: null, name: 'Other rules', about: 'Rules that belong to no detection area' }]
  return order.map((a) => {
    const fs = findings.filter((f) => (f.area ?? null) === a.id)
    if (!fs.length) return null
    const rules = []
    for (const f of fs) {
      const r = rules.find((x) => x.rid === f.rid)
      if (r) r.items.push(f)
      else rules.push({ rid: f.rid, items: [f] })
    }
    const top = LEVEL_RANK.find((l) => fs.some((f) => f.level === l))
    const decided = fs.filter((f) => f.review.status !== 'Unreviewed').length
    const explained = fs.filter((f) => f.ai_review?.what_happened).length
    const latest = fs.map((f) => (f.ts_last || f.ts_first || '').slice(0, 10)).sort().pop()
    return (
      <Section
        key={a.id || 'other'}
        icon={a.id || 'findings'}
        tone={LEVEL_TONE[top] || 'muted'}
        title={a.name}
        sub={a.about}
        stats={[
          { label: 'Suggestions', value: fmtNum(fs.length), tone: LEVEL_TONE[top] || 'text' },
          { label: 'Decided', value: `${fmtNum(decided)} / ${fmtNum(fs.length)}` },
          { label: 'Latest', value: latest || '—' },
        ]}
        pill={<span className="ui-pill tone-info">AI explained {fmtNum(explained)} / {fmtNum(fs.length)}</span>}
      >
        <div className="rv-area-body">
          {rules.map((r) => (
            <div key={r.rid}>
              <div className="rv-rule-chip">
                <span className={`ui-badge tone-${LEVEL_TONE[LEVEL_RANK.find((l) => r.items.some((f) => f.level === l))] || 'muted'}`}>
                  <RuleName rid={r.rid} /> · {r.items.length}
                </span>
                {ruleTools(r.items)}
              </div>
              {r.items.map(item)}
            </div>
          ))}
        </div>
      </Section>
    )
  })
}
