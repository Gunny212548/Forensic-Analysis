// Findings, analyst review decisions, detection rules, offline intel status, and lead tracking.
import { jsonOrThrow, projectUrl } from './http.js'

export async function getFindings(caseId) {
  return jsonOrThrow(
    await fetch(`/api/cases/${encodeURIComponent(caseId)}/findings`),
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

export async function listFindings({ companyId, projectId, decision, severity, area, q, limit = 50, offset = 0 } = {}) {
  const p = new URLSearchParams({ limit, offset })
  if (companyId) p.set('company_id', companyId)
  if (companyId && projectId) p.set('project_id', projectId)
  if (decision) p.set('decision', decision)
  if (severity) p.set('severity', severity)
  if (area) p.set('area', area)
  if (q) p.set('q', q)
  return jsonOrThrow(await fetch(`/api/findings?${p}`), 'Could not load findings')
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
  const resp = await fetch(`/api/cases/${encodeURIComponent(caseId)}/review`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  })
  return jsonOrThrow(resp, 'Could not save the review decision')
}

export async function acceptReviewBatch(caseId, keys) {
  const resp = await fetch(`/api/cases/${encodeURIComponent(caseId)}/review/batch`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ finding_keys: keys, action: 'accept' }),
  })
  return jsonOrThrow(resp, 'Could not accept the selected suggestions')
}

export async function getLeads(companyId, projectId, { start, direction = 'forward', side = 'all' }) {
  return jsonOrThrow(
    await fetch(projectUrl(companyId, projectId, '/leads'), {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ start, direction, side }),
    }),
    'Could not load the leads',
  )
}

export async function getLeadEvents(companyId, projectId, events) {
  return jsonOrThrow(
    await fetch(projectUrl(companyId, projectId, '/leads/events'), {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ events }),
    }),
    'Could not load the events of this lead',
  )
}

export async function postEventReview(caseId, rowIds, action, origin) {
  const resp = await fetch(`/api/cases/${encodeURIComponent(caseId)}/events/review`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ row_ids: rowIds, action, origin }),
  })
  return jsonOrThrow(resp, 'Could not save the decision on these events')
}
