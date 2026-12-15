// Findings, analyst review decisions, detection rules, offline intel status, and lead tracking.
import { jsonOrThrow, projectUrl, sendJson } from './http.js'

export async function getFindings(caseId, { signal } = {}) {
  return jsonOrThrow(
    await fetch(`/api/cases/${encodeURIComponent(caseId)}/findings`, { signal }),
    'Could not load findings',
  )
}

export async function getFindingEvents(caseId, key, { limit = 25, offset = 0 } = {}) {
  const q = new URLSearchParams({ key, limit, offset })
  return jsonOrThrow(
    await fetch(`/api/cases/${encodeURIComponent(caseId)}/findings/events?${q}`),
    'Could not load the events behind this finding',
  )
}

export async function listFindings({ companyId, projectId, decision, severity, area, q, limit = 50, offset = 0, signal } = {}) {
  const p = new URLSearchParams({ limit, offset })
  if (companyId) p.set('company_id', companyId)
  if (companyId && projectId) p.set('project_id', projectId)
  if (decision) p.set('decision', decision)
  if (severity) p.set('severity', severity)
  if (area) p.set('area', area)
  if (q) p.set('q', q)
  return jsonOrThrow(await fetch(`/api/findings?${p}`, { signal }), 'Could not load findings')
}

const rulePromises = new Map()
export function getRule(rid) {
  if (!rulePromises.has(rid)) {
    rulePromises.set(
      rid,
      fetch(`/api/rules/${encodeURIComponent(rid)}`)
        .then((resp) => jsonOrThrow(resp, 'Could not load the detection rule'))
        .catch((err) => {
          rulePromises.delete(rid)
          throw err
        }),
    )
  }
  return rulePromises.get(rid)
}

/** Offline threat-intel feed inventory, counts by type, and staleness flag. */
export async function getIntelStatus() {
  return jsonOrThrow(await fetch('/api/rules/intel-status'), 'Could not load offline threat-intel status')
}

export async function postReview(caseId, body) {
  return sendJson(`/api/cases/${encodeURIComponent(caseId)}/review`, 'POST', body, 'Could not save the review decision')
}

export async function acceptReviewBatch(caseId, keys) {
  return sendJson(
    `/api/cases/${encodeURIComponent(caseId)}/review/batch`,
    'POST',
    { finding_keys: keys, action: 'accept' },
    'Could not accept the selected suggestions',
  )
}

export async function rejectReviewBatch(caseId, keys, { reasonCode, note = '' }) {
  return sendJson(
    `/api/cases/${encodeURIComponent(caseId)}/review/batch`,
    'POST',
    { finding_keys: keys, action: 'reject', reason_code: reasonCode, note },
    'Could not reject the selected suggestions',
  )
}

export async function getLeads(companyId, projectId, { start, direction = 'forward', side = 'all' }) {
  return sendJson(
    projectUrl(companyId, projectId, '/leads'),
    'POST',
    { start, direction, side },
    'Could not load the leads',
  )
}

export async function getLeadEvents(companyId, projectId, events) {
  return sendJson(
    projectUrl(companyId, projectId, '/leads/events'),
    'POST',
    { events },
    'Could not load the events of this lead',
  )
}

export async function postEventReview(caseId, rowIds, action, origin) {
  return sendJson(
    `/api/cases/${encodeURIComponent(caseId)}/events/review`,
    'POST',
    { row_ids: rowIds, action, origin },
    'Could not save the decision on these events',
  )
}
