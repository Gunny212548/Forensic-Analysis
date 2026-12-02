// Every call the UI makes. Thin on purpose: the server already collapses,
// ranks and scores everything (see app/services/store/db.py), so the client's job
// is to render what it is handed, never to recompute it.

/** Any 401 means the session is gone (expired, logged out in another tab,
 *  account removed). App.jsx listens for this and shows the login page. */
export const AUTH_REQUIRED = 'auth-required'

function checkSession(resp) {
  if (resp.status === 401) window.dispatchEvent(new Event(AUTH_REQUIRED))
}

async function jsonOrThrow(resp, fallback) {
  checkSession(resp)
  let body = null
  try {
    body = await resp.json()
  } catch {
    // fall through - an empty or non-JSON body is still a failure to report
  }
  if (!resp.ok) {
    const err = new Error((body && body.detail) || fallback || `HTTP ${resp.status}`)
    err.status = resp.status
    err.retryAfter = resp.headers.get('Retry-After')
    throw err
  }
  return body
}

export async function getLoginConfig() {
  return jsonOrThrow(await fetch('/api/auth/config'), 'Could not load the sign-in page')
}

/** Returns null when nobody is signed in - the normal state on first load,
 *  so it is not reported as an error. */
export async function getMe() {
  const resp = await fetch('/api/auth/me')
  if (resp.status === 401) return null
  return jsonOrThrow(resp, 'Could not check the sign-in')
}

// Not through jsonOrThrow: a 401 here is a wrong password, not a lost session.
export async function login(email, password) {
  const resp = await fetch('/api/auth/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email, password }),
  })
  const body = await resp.json().catch(() => null)
  if (!resp.ok) throw new Error((body && body.detail) || 'Sign-in failed')
  return body
}

export async function logout() {
  await fetch('/api/auth/logout', { method: 'POST' })
}

/** The signed-in account changes its own password; returns the account (the session is
 *  re-issued, other sessions end). Not through jsonOrThrow: a 403 is a wrong current
 *  password, not a lost session. */
export async function changePassword(current, next) {
  const resp = await fetch('/api/auth/password', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ current, new: next }),
  })
  const body = await resp.json().catch(() => null)
  if (!resp.ok) throw new Error((body && body.detail) || 'Could not change the password')
  return body
}

/** Everything the Overview page shows, aggregated server-side over all cases
 *  (app/services/case/overview.py). */
/** All customers, or one customer's store when `companyId` is given - and one
 *  project of it with `projectId` (docs/specs/projects.md P2). */
export async function getOverview(companyId, projectId) {
  const p = new URLSearchParams()
  if (companyId) p.set('company_id', companyId)
  if (companyId && projectId) p.set('project_id', projectId)
  const q = p.toString() ? `?${p}` : ''
  return jsonOrThrow(await fetch(`/api/overview${q}`), 'Could not load the overview')
}

export async function listCases(companyId) {
  const q = companyId ? `?company_id=${encodeURIComponent(companyId)}` : ''
  return jsonOrThrow(await fetch(`/api/cases${q}`), 'Could not load the case list')
}

export async function listCompanies() {
  return jsonOrThrow(await fetch('/api/companies'), 'Could not load the customer list')
}

/** One customer's projects with their status and what their cases hold
 *  (projects.py), Open first, then the newest. */
export async function listProjects(companyId) {
  return jsonOrThrow(
    await fetch(`/api/companies/${encodeURIComponent(companyId)}/projects`),
    'Could not load the task list',
  )
}

/** Every customer's projects (tasks on screen) with their customer's name - the Tasks page. */
export async function listAllProjects() {
  return jsonOrThrow(await fetch('/api/projects'), 'Could not load the task list')
}

/** Close or reopen a project (`action` 'close' | 'reopen'; manager, admin). */
export async function changeProject(companyId, projectId, action) {
  return jsonOrThrow(
    await fetch(`/api/companies/${encodeURIComponent(companyId)}/projects/${encodeURIComponent(projectId)}/${action}`,
                { method: 'POST' }),
    `Could not ${action} the task`,
  )
}

function projectUrl(companyId, projectId, rest = '') {
  return `/api/companies/${encodeURIComponent(companyId)}/projects/${encodeURIComponent(projectId)}${rest}`
}

/** Rename a project - on it and on every case of it (manager, admin). */
export async function renameProject(companyId, projectId, name) {
  return jsonOrThrow(
    await fetch(projectUrl(companyId, projectId), {
      method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ name }),
    }),
    'Could not rename the task',
  )
}

/** Move one of the customer's cases into a project (manager, admin). */
export async function moveCase(companyId, projectId, caseId) {
  return jsonOrThrow(
    await fetch(projectUrl(companyId, projectId, '/cases'), {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ case_id: caseId }),
    }),
    'Could not move the case',
  )
}

/** What deleting the project would remove, and the cases that block it now. */
export async function getProjectDeletion(companyId, projectId) {
  return jsonOrThrow(await fetch(projectUrl(companyId, projectId, '/deletion')),
    'Could not read what the deletion would remove')
}

/** The project's attack timeline: every confirmed group of every case (P4). */
export async function getProjectTimeline(companyId, projectId) {
  return jsonOrThrow(await fetch(projectUrl(companyId, projectId, '/timeline')),
    'Could not load the task timeline')
}

/** The project's attack graph and risk ranking, its cases joined (P4). */
export async function getProjectGraph(companyId, projectId) {
  return jsonOrThrow(await fetch(projectUrl(companyId, projectId, '/graph')),
    'Could not load the task graph')
}

/** The task page (docs/specs/task_flow.md): the task's six steps over every case of it. */
export async function getTaskFlow(companyId, projectId) {
  return jsonOrThrow(await fetch(projectUrl(companyId, projectId, '/flow')), 'Could not load the task steps')
}

/** Every suggestion of every case of the task, each naming its case (`case_id`, `case_file`). */
export async function getTaskFindings(companyId, projectId) {
  return jsonOrThrow(await fetch(projectUrl(companyId, projectId, '/findings')), 'Could not load the suggestions')
}

/** The task's Timeline: the events of every case in event time, each naming its case. */
export async function getTaskEvents(companyId, projectId, { limit, offset, flagged = false, since = '', until = '' }) {
  const q = new URLSearchParams({ limit, offset, only_flagged: flagged })
  if (since) q.set('since', since)
  if (until) q.set('until', until)
  return jsonOrThrow(await fetch(projectUrl(companyId, projectId, `/events?${q}`)), 'Could not load events')
}

/** What happened on one edge of the task's attack path, over every case. */
export async function getTaskGraphEdge(companyId, projectId, src, dst) {
  const q = new URLSearchParams({ src, dst })
  return jsonOrThrow(await fetch(projectUrl(companyId, projectId, `/graph/edge?${q}`)),
    'Could not load the events on this edge')
}

/** Delete the project with every case in it, for good (admin, manager). */
export async function deleteProject(companyId, projectId) {
  return jsonOrThrow(await fetch(projectUrl(companyId, projectId), { method: 'DELETE' }),
    'Could not delete the task')
}

/** FR-6.1: case load per customer (app/services/case/overview.py customers()). */
export async function getCustomerSummary() {
  return jsonOrThrow(await fetch('/api/companies/summary'), 'Could not load customers')
}

export async function getCase(caseId) {
  return jsonOrThrow(await fetch(`/api/cases/${encodeURIComponent(caseId)}`), 'Case not found')
}

/** A behaviour profile (profiles.py): layer C facts. kind is "source" (an
 *  address) or "account". */
export async function getProfile(caseId, kind, value) {
  return jsonOrThrow(
    await fetch(
      `/api/cases/${encodeURIComponent(caseId)}/profiles/${kind}/${encodeURIComponent(value)}`,
    ),
    'Could not load the profile',
  )
}

/** `since` / `until`: an event-time window in GMT+7, YYYY-MM-DDTHH:MM[:SS] - both
 *  inclusive to the precision written (routers/cases.py _when). */
export async function getEvents(caseId, { limit, offset, flagged = true, order = 'row', since = '', until = '' }) {
  const q = new URLSearchParams({ limit, offset, only_flagged: flagged, order })
  if (since) q.set('since', since)
  if (until) q.set('until', until)
  return jsonOrThrow(
    await fetch(`/api/cases/${encodeURIComponent(caseId)}/events?${q}`),
    'Could not load events',
  )
}

export async function getFindings(caseId) {
  return jsonOrThrow(
    await fetch(`/api/cases/${encodeURIComponent(caseId)}/findings`),
    'Could not load findings',
  )
}

/** The events behind one finding, each with the file it came from (FR-4.1). */
export async function getFindingEvents(caseId, key, { limit = 25, offset = 0 } = {}) {
  const q = new URLSearchParams({ key, limit, offset })
  return jsonOrThrow(
    await fetch(`/api/cases/${encodeURIComponent(caseId)}/findings/events?${q}`),
    'Could not load the events behind this finding',
  )
}

/** Every finding in the status workflow, across cases (FR-4.4). `open_count`
 *  is what the Findings menu badge shows. */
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

/** One rule's documentation. The rule set never changes while the app runs, so each rule is
 *  fetched once - one at a time, since SigmaHQ's 1,500 rules joined the list (sigma_windows.md). */
const rulePromises = new Map()
export function getRule(rid) {
  if (!rulePromises.has(rid)) {
    rulePromises.set(
      rid,
      fetch(`/api/rules/${encodeURIComponent(rid)}`)
        .then((resp) => jsonOrThrow(resp, 'Could not load the detection rule'))
        .catch((err) => {
          rulePromises.delete(rid) // let a later open retry
          throw err
        }),
    )
  }
  return rulePromises.get(rid)
}

/** The case's VERIS record, or null when it has no high/critical finding
 *  (the server answers 409 then - nothing to classify, not an error). */
export async function getVeris(caseId) {
  const resp = await fetch(`/api/cases/${encodeURIComponent(caseId)}/veris`)
  if (resp.status === 409) return null
  return jsonOrThrow(resp, 'Could not load the VERIS classification')
}

export async function getCustody(caseId) {
  return jsonOrThrow(
    await fetch(`/api/cases/${encodeURIComponent(caseId)}/custody`),
    'Could not load the chain of custody',
  )
}

/** Re-hashes the preserved file server-side and records the check. */
/** The Ingest step's own facts (story 3): provenance per evidence
 *  item, time settings applied, duplicates, reproducibility record, warnings. */
export async function getIngest(caseId) {
  return jsonOrThrow(await fetch(`/api/cases/${encodeURIComponent(caseId)}/ingest`), 'Could not load the ingest record')
}

/** Send the suggestions that have no AI advice yet to the model again (triage.py, C-D4). */
export async function aiReviewAgain(caseId) {
  const resp = await fetch(`/api/cases/${encodeURIComponent(caseId)}/ai-review`, { method: 'POST' })
  return jsonOrThrow(resp, 'Could not start the AI review again')
}

export async function reprocessCase(caseId, reason) {
  const resp = await fetch(`/api/cases/${encodeURIComponent(caseId)}/reprocess`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ reason }),
  })
  return jsonOrThrow(resp, 'Could not re-process the case')
}

/** Delete the case and its evidence for good (admin, manager). */
export async function deleteCase(caseId) {
  return jsonOrThrow(
    await fetch(`/api/cases/${encodeURIComponent(caseId)}`, { method: 'DELETE' }),
    'Could not delete the case',
  )
}

/** What deleting the customer would remove, and the cases that block it now. */
export async function getCustomerDeletion(companyId) {
  return jsonOrThrow(
    await fetch(`/api/companies/${encodeURIComponent(companyId)}/deletion`),
    'Could not read what the deletion would remove',
  )
}

/** Delete the customer with every case it holds, for good (admin, manager). */
export async function deleteCustomer(companyId) {
  return jsonOrThrow(
    await fetch(`/api/companies/${encodeURIComponent(companyId)}`, { method: 'DELETE' }),
    'Could not delete the customer',
  )
}

export async function verifyEvidence(caseId) {
  return jsonOrThrow(
    await fetch(`/api/cases/${encodeURIComponent(caseId)}/verify`, { method: 'POST' }),
    'Could not verify the evidence',
  )
}

export async function postReview(caseId, body) {
  const resp = await fetch(`/api/cases/${encodeURIComponent(caseId)}/review`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  })
  return jsonOrThrow(resp, 'Could not save the review decision')
}

/** Accept several ticked suggestions at once - all or nothing, one log entry each. */
export async function acceptReviewBatch(caseId, keys) {
  const resp = await fetch(`/api/cases/${encodeURIComponent(caseId)}/review/batch`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ finding_keys: keys, action: 'accept' }),
  })
  return jsonOrThrow(resp, 'Could not accept the selected suggestions')
}

/** The leads from a starting point over every case of the task (docs/specs/attack_tracking.md):
 *  `start` is { case_id, key } (an accepted suggestion) or { events: [{ case_id, row_id }] };
 *  `direction` forward ("what happened next") or backward ("how did it get here"); `side` "peer"
 *  follows a lead from where it went. A read, sent as POST because a lead's events are many. */
export async function getLeads(companyId, projectId, { start, direction = 'forward', side = 'all' }) {
  return jsonOrThrow(
    await fetch(projectUrl(companyId, projectId, '/leads'), {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ start, direction, side }),
    }),
    'Could not load the leads',
  )
}

/** A page of a lead's events, described, each with the analyst's decision on it. */
export async function getLeadEvents(companyId, projectId, events) {
  return jsonOrThrow(
    await fetch(projectUrl(companyId, projectId, '/leads/events'), {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ events }),
    }),
    'Could not load the events of this lead',
  )
}

/** The analyst's decision on events of one case reached from a lead: action "attack",
 *  "unrelated" or "unreview"; `origin` says what was followed. */
export async function postEventReview(caseId, rowIds, action, origin) {
  const resp = await fetch(`/api/cases/${encodeURIComponent(caseId)}/events/review`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ row_ids: rowIds, action, origin }),
  })
  return jsonOrThrow(resp, 'Could not save the decision on these events')
}

/** FR-2.2 pre-flight. With no size: the limits, for display. With a size:
 *  throws the server's reason (413 too large / 507 no disk) before a byte of
 *  the file is sent - the upload itself can only refuse after the fact. */
export async function checkUpload(size) {
  const q = size ? `?size=${encodeURIComponent(size)}` : ''
  return jsonOrThrow(await fetch(`/api/upload/check${q}`), 'Upload check failed')
}

/** XMLHttpRequest, not fetch: fetch has no upload progress, and FR-2.5 wants
 *  a percentage for the upload itself. `onProgress(fraction)` follows the
 *  bytes sent; processing progress is on the case manifest afterwards. */
export function uploadFile({ file, note, companyId, companyName, projectId, projectName, onProgress }) {
  const fd = new FormData()
  // Text fields before the file, so the server has them before the big part.
  fd.append('note', note || '')
  if (companyName) fd.append('company_name', companyName)
  else if (companyId) fd.append('company_id', companyId)
  if (projectName) fd.append('project_name', projectName)
  else if (projectId) fd.append('project_id', projectId)
  fd.append('file', file)
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest()
    xhr.open('POST', '/api/upload')
    xhr.responseType = 'json'
    xhr.upload.onprogress = (e) => {
      if (e.lengthComputable && onProgress) onProgress(e.loaded / e.total)
    }
    xhr.onload = () => {
      const body = xhr.response
      if (xhr.status === 401) window.dispatchEvent(new Event(AUTH_REQUIRED))
      if (xhr.status >= 200 && xhr.status < 300) return resolve(body)
      const err = new Error((body && body.detail) || `Upload failed (HTTP ${xhr.status})`)
      err.status = xhr.status
      reject(err)
    }
    xhr.onerror = () => reject(new Error('Upload failed - the connection was interrupted'))
    xhr.send(fd)
  })
}

// --- Accounts (IAI-14): the Users page, admin only ---------------------------

async function sendJson(url, method, body, fallback) {
  const resp = await fetch(url, {
    method,
    headers: { 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  })
  return jsonOrThrow(resp, fallback)
}

export async function listUsers() {
  return jsonOrThrow(await fetch('/api/users'), 'Could not load the accounts')
}

export async function createUser(body) {
  return sendJson('/api/users', 'POST', body, 'Could not create the account')
}

export async function updateUser(email, body) {
  return sendJson(`/api/users/${encodeURIComponent(email)}`, 'PATCH', body, 'Could not change the account')
}

export async function resetUserPassword(email, password) {
  return sendJson(`/api/users/${encodeURIComponent(email)}/password`, 'POST', { password }, 'Could not reset the password')
}

export async function removeUser(email) {
  return sendJson(`/api/users/${encodeURIComponent(email)}`, 'DELETE', undefined, 'Could not remove the account')
}

export async function getAccountAudit() {
  return jsonOrThrow(await fetch('/api/users/audit'), 'Could not load the account history')
}

// --- The forensic report (docs/specs/forensic_report.md, IAI-72 / IAI-73) ---------

/** The report skeleton on Settings (admin): current, history, the tags it may use. */
export async function getReportSkeleton() {
  return jsonOrThrow(await fetch('/api/settings/report-skeleton'), 'Could not load the report skeleton')
}

/** Upload a skeleton. A refusal comes back as an Error whose `problems` names every reason. */
export async function uploadReportSkeleton(file) {
  const form = new FormData()
  form.append('file', file)
  const resp = await fetch('/api/settings/report-skeleton', { method: 'POST', body: form })
  checkSession(resp)
  let body = null
  try {
    body = await resp.json()
  } catch {
    // an empty body is still a failure to report
  }
  if (!resp.ok) {
    const d = body && body.detail
    const err = new Error((d && (d.message || (typeof d === 'string' ? d : ''))) || 'Could not upload the skeleton')
    err.problems = (d && d.problems) || []
    err.status = resp.status
    throw err
  }
  return body
}

/** A project's report: its gate, every draft and final with its digest. */
export async function getReport(companyId, projectId) {
  return jsonOrThrow(await fetch(projectUrl(companyId, projectId, '/report')), 'Could not load the report')
}

/** Make a draft. `fields` are the form's text fields; png / svg the attack path picture (Blobs). */
export async function makeReportDraft(companyId, projectId, fields, png, svg) {
  const form = new FormData()
  for (const [k, v] of Object.entries(fields)) form.append(k, v || '')
  if (png) form.append('png', png, 'attack-path.png')
  if (svg) form.append('svg', svg, 'attack-path.svg')
  return jsonOrThrow(await fetch(projectUrl(companyId, projectId, '/report/draft'), { method: 'POST', body: form }),
    'Could not make the draft')
}

/** Upload the analyst's final (.docx / .pdf) against a draft version - never required. */
export async function uploadReportFinal(companyId, projectId, version, file) {
  const form = new FormData()
  form.append('version', version)
  form.append('file', file)
  return jsonOrThrow(await fetch(projectUrl(companyId, projectId, '/report/final'), { method: 'POST', body: form }),
    'Could not upload the final')
}

/** Every draft and final of every project, newest first - the Reports page. */
export async function listReports() {
  return jsonOrThrow(await fetch('/api/reports'), 'Could not load the reports')
}

export function reportFileUrl(companyId, projectId, name) {
  return projectUrl(companyId, projectId, `/report/files/${encodeURIComponent(name)}`)
}

/** The LLM page (docs/specs/manage_llm.md, gotcha #89): the model profiles, which is active,
 *  none while the AI is off, the change log. A key is sent, never received. */
export async function getLlm() {
  return jsonOrThrow(await fetch('/api/llm'), 'Could not load the model profiles')
}

function llmCall(method, path, body, fallback) {
  return fetch(`/api/llm${path}`, {
    method,
    headers: body ? { 'Content-Type': 'application/json' } : undefined,
    body: body ? JSON.stringify(body) : undefined,
  }).then((resp) => jsonOrThrow(resp, fallback))
}

export const createLlmProfile = (body) => llmCall('POST', '/profiles', body, 'Could not create the profile')
/** A 409 when the active profile would move off this PC without `confirm_remote`. */
export const updateLlmProfile = (id, body) => llmCall('PUT', `/profiles/${encodeURIComponent(id)}`, body, 'Could not save the profile')
export const deleteLlmProfile = (id) => llmCall('DELETE', `/profiles/${encodeURIComponent(id)}`, null, 'Could not delete the profile')
/** A 409 for a profile off this PC without `confirm` - customer data would leave it. */
export const activateLlmProfile = (id, confirm) =>
  llmCall('POST', `/profiles/${encodeURIComponent(id)}/activate`, { confirm_remote: !!confirm }, 'Could not set it active')
/** No profile active: the AI is off (M-D9). */
export const turnLlmOff = () => llmCall('POST', '/off', null, 'Could not turn the AI off')
export const testLlm = (body) => llmCall('POST', '/test', body, 'Could not test the connection')
export const listLlmModels = (body) => llmCall('POST', '/models', body, 'Could not list the models')

/** AI Forensic Suite (docs/specs/ai_forensic_suite.md) - on-demand read-only helpers. */
export async function runPeerReview(companyId, projectId, useLlm = true) {
  return jsonOrThrow(
    await fetch(projectUrl(companyId, projectId, '/ai/peer-review'), {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ use_llm: useLlm }),
    }),
    'Could not run peer review',
  )
}

export async function analyzeRareCommands(companyId, projectId, { limit = 40, useLlm = true } = {}) {
  return jsonOrThrow(
    await fetch(projectUrl(companyId, projectId, '/ai/commands'), {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ limit, use_llm: useLlm }),
    }),
    'Could not analyze rare commands',
  )
}

export async function explainCommand(caseId, rowId, useLlm = true) {
  return jsonOrThrow(
    await fetch(`/api/cases/${encodeURIComponent(caseId)}/ai/explain-command`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ row_id: rowId, use_llm: useLlm }),
    }),
    'Could not explain the command',
  )
}

export async function runClusterTriage(companyId, projectId, useLlm = true) {
  return jsonOrThrow(
    await fetch(projectUrl(companyId, projectId, '/ai/clusters'), {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ use_llm: useLlm }),
    }),
    'Could not group undecided suggestions',
  )
}

export async function runRuleOptimize(companyId, rid, useLlm = true) {
  return jsonOrThrow(
    await fetch(`/api/companies/${encodeURIComponent(companyId)}/ai/rule-optimize`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ rid, use_llm: useLlm }),
    }),
    'Could not suggest rule filters',
  )
}

export async function runCopilotInvestigate(companyId, projectId, start, { maxSteps = 6, useLlm = true } = {}) {
  return jsonOrThrow(
    await fetch(projectUrl(companyId, projectId, '/ai/investigate'), {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ start, max_steps: maxSteps, use_llm: useLlm }),
    }),
    'Could not investigate attack chain',
  )
}

export async function draftParserProfile(caseId, { useLlm = false, confirmExternalLlm = false, profile = null } = {}) {
  return jsonOrThrow(
    await fetch(`/api/cases/${encodeURIComponent(caseId)}/parser/draft`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(
        profile ? { profile } : { use_llm: useLlm, confirm_external_llm: confirmExternalLlm },
      ),
    }),
    'Could not draft parser profile',
  )
}

export async function confirmInferredMapping(caseId, { member = null, name = null, saveForCustomer = true } = {}) {
  return jsonOrThrow(
    await fetch(`/api/cases/${encodeURIComponent(caseId)}/mapping/confirm`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ member, name, save_for_customer: saveForCustomer }),
    }),
    'Could not confirm inferred mapping',
  )
}

export async function correctInferredMapping(caseId, { member = null, profile = null, profileId = null, saveForCustomer = true } = {}) {
  return jsonOrThrow(
    await fetch(`/api/cases/${encodeURIComponent(caseId)}/mapping/correct`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ member, profile, profile_id: profileId, save_for_customer: saveForCustomer }),
    }),
    'Could not update mapping',
  )
}

export async function rejectInferredMapping(caseId, { member = null, reason = '' } = {}) {
  return jsonOrThrow(
    await fetch(`/api/cases/${encodeURIComponent(caseId)}/mapping/reject`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ member, reason }),
    }),
    'Could not reject inferred mapping',
  )
}

export async function askAiInferredMapping(caseId, { member = null, confirmExternalLlm = false } = {}) {
  return jsonOrThrow(
    await fetch(`/api/cases/${encodeURIComponent(caseId)}/mapping/ask-ai`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ member, confirm_external_llm: confirmExternalLlm }),
    }),
    'Could not ask AI to disambiguate fields',
  )
}

export async function listCustomerProfiles(companyId, { includeRevoked = false } = {}) {
  const q = includeRevoked ? '?include_revoked=true' : ''
  return jsonOrThrow(
    await fetch(`/api/companies/${encodeURIComponent(companyId)}/custom-profiles${q}`),
    'Could not load customer profiles',
  )
}

export async function revokeCustomerProfile(companyId, profileId, reason = '') {
  const q = reason ? `?reason=${encodeURIComponent(reason)}` : ''
  return jsonOrThrow(
    await fetch(`/api/companies/${encodeURIComponent(companyId)}/custom-profiles/${encodeURIComponent(profileId)}${q}`, {
      method: 'DELETE',
    }),
    'Could not revoke customer profile',
  )
}

export async function applyParserProfile(caseId, profile) {
  return jsonOrThrow(
    await fetch(`/api/cases/${encodeURIComponent(caseId)}/parser/apply`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ profile }),
    }),
    'Could not apply parser profile',
  )
}

export async function getEnrichmentStatus() {
  return jsonOrThrow(await fetch('/api/enrichment/status'), 'Could not load enrichment status')
}

export async function getEnrichmentSettings() {
  return jsonOrThrow(await fetch('/api/enrichment/settings'), 'Could not load enrichment settings')
}

export async function updateEnrichmentSettings(body) {
  return jsonOrThrow(
    await fetch('/api/enrichment/settings', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    }),
    'Could not save enrichment settings',
  )
}

export async function testEnrichmentProvider(provider, apiKey = null) {
  return jsonOrThrow(
    await fetch('/api/enrichment/test', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ provider, api_key: apiKey || null }),
    }),
    'Could not test provider key',
  )
}

export async function clearEnrichmentCache() {
  return jsonOrThrow(
    await fetch('/api/enrichment/cache/clear', { method: 'POST' }),
    'Could not clear enrichment cache',
  )
}

export async function lookupEnrichment(indicator, { caseId = null, companyId = null, bypassCache = false } = {}) {
  return jsonOrThrow(
    await fetch('/api/enrichment/lookup', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        indicator,
        case_id: caseId,
        company_id: companyId,
        bypass_cache: bypassCache,
      }),
    }),
    'Could not enrich indicator',
  )
}
