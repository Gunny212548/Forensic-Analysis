// Customers, projects/tasks, cases, uploads, events, graphs, and Universal Ingest mappings.
import { AUTH_REQUIRED, CSRF_HEADERS, extractDetail, formatHttpError, jsonOrThrow, projectUrl, sendJson } from './http.js'

export async function getOverview(companyId, projectId, { scope, signal } = {}) {
  const p = new URLSearchParams()
  if (companyId) p.set('company_id', companyId)
  if (companyId && projectId) p.set('project_id', projectId)
  else if (companyId && scope) p.set('scope', scope)
  const q = p.toString() ? `?${p}` : ''
  return jsonOrThrow(await fetch(`/api/overview${q}`, { signal }), 'Could not load the overview')
}

export async function listCases(companyId, { signal } = {}) {
  const q = companyId ? `?company_id=${encodeURIComponent(companyId)}` : ''
  return jsonOrThrow(await fetch(`/api/cases${q}`, { signal }), 'Could not load the case list')
}

export async function listCompanies({ signal } = {}) {
  return jsonOrThrow(await fetch('/api/companies', { signal }), 'Could not load the customer list')
}

export async function listProjects(companyId, { signal } = {}) {
  return jsonOrThrow(
    await fetch(`/api/companies/${encodeURIComponent(companyId)}/projects`, { signal }),
    'Could not load the task list',
  )
}

export async function listAllProjects({ signal } = {}) {
  return jsonOrThrow(await fetch('/api/projects', { signal }), 'Could not load the task list')
}

export async function changeProject(companyId, projectId, action, body = undefined) {
  return sendJson(
    `/api/companies/${encodeURIComponent(companyId)}/projects/${encodeURIComponent(projectId)}/${action}`,
    'POST',
    body,
    `Could not ${action} the task`,
  )
}

export async function renameProject(companyId, projectId, name) {
  return sendJson(projectUrl(companyId, projectId), 'PUT', { name }, 'Could not rename the task')
}

export async function moveCase(companyId, projectId, caseId) {
  return sendJson(projectUrl(companyId, projectId, '/cases'), 'POST', { case_id: caseId }, 'Could not move the case')
}

export async function getProjectDeletion(companyId, projectId) {
  return jsonOrThrow(await fetch(projectUrl(companyId, projectId, '/deletion')),
    'Could not read what the deletion would remove')
}

export async function getProjectTimeline(companyId, projectId) {
  return jsonOrThrow(await fetch(projectUrl(companyId, projectId, '/timeline')),
    'Could not load the task timeline')
}

export async function getProjectGraph(companyId, projectId) {
  return jsonOrThrow(await fetch(projectUrl(companyId, projectId, '/graph')),
    'Could not load the task graph')
}

export async function getTaskFlow(companyId, projectId, { signal } = {}) {
  return jsonOrThrow(await fetch(projectUrl(companyId, projectId, '/flow'), { signal }), 'Could not load the task steps')
}

export async function getTaskFindings(companyId, projectId, { signal } = {}) {
  return jsonOrThrow(await fetch(projectUrl(companyId, projectId, '/findings'), { signal }), 'Could not load the suggestions')
}

export async function getTaskEvents(companyId, projectId, { limit, offset, flagged = false, since = '', until = '', q = '', caseId = '' }) {
  const qs = new URLSearchParams({ limit, offset, only_flagged: flagged })
  if (since) qs.set('since', since)
  if (until) qs.set('until', until)
  if (q) qs.set('q', q)
  if (caseId) qs.set('case_id', caseId)
  return jsonOrThrow(await fetch(projectUrl(companyId, projectId, `/events?${qs}`)), 'Could not load events')
}

export async function getTaskGraphEdge(companyId, projectId, src, dst) {
  const q = new URLSearchParams({ src, dst })
  return jsonOrThrow(await fetch(projectUrl(companyId, projectId, `/graph/edge?${q}`)),
    'Could not load the events on this edge')
}

export async function getTaskIocs(companyId, projectId, { scope = 'confirmed', signal } = {}) {
  const q = new URLSearchParams({ scope })
  return jsonOrThrow(
    await fetch(projectUrl(companyId, projectId, `/iocs?${q}`), { signal }),
    'Could not load the task IOCs',
  )
}

export function taskIocsExportUrl(companyId, projectId, { format = 'csv', scope = 'confirmed', kind = '', defang = false } = {}) {
  const q = new URLSearchParams({ format, scope })
  if (kind) q.set('kind', kind)
  if (defang) q.set('defang', 'true')
  return projectUrl(companyId, projectId, `/iocs/export?${q}`)
}

export async function deleteProject(companyId, projectId) {
  return sendJson(projectUrl(companyId, projectId), 'DELETE', undefined, 'Could not delete the task')
}

export async function updateProjectRetention(companyId, projectId, body) {
  return sendJson(
    projectUrl(companyId, projectId, '/retention'),
    'PUT',
    body,
    'Could not update task retention policy',
  )
}

export async function getCustomerSummary({ signal } = {}) {
  return jsonOrThrow(await fetch('/api/companies/summary', { signal }), 'Could not load customers')
}

export async function getCase(caseId, { signal } = {}) {
  return jsonOrThrow(await fetch(`/api/cases/${encodeURIComponent(caseId)}`, { signal }), 'Case not found')
}

export async function getProfile(caseId, kind, value) {
  return jsonOrThrow(
    await fetch(
      `/api/cases/${encodeURIComponent(caseId)}/profiles/${kind}/${encodeURIComponent(value)}`,
    ),
    'Could not load the profile',
  )
}

export async function getEvents(caseId, { limit, offset, flagged = true, order = 'row', since = '', until = '', q = '' }) {
  const qs = new URLSearchParams({ limit, offset, only_flagged: flagged, order })
  if (since) qs.set('since', since)
  if (until) qs.set('until', until)
  if (q) qs.set('q', q)
  return jsonOrThrow(
    await fetch(`/api/cases/${encodeURIComponent(caseId)}/events?${qs}`),
    'Could not load events',
  )
}

export async function getVeris(caseId, { preview = false, signal } = {}) {
  const q = preview ? '?preview=1' : ''
  const resp = await fetch(`/api/cases/${encodeURIComponent(caseId)}/veris${q}`, { signal })
  if (resp.status === 409) return null
  return jsonOrThrow(resp, 'Could not load the VERIS classification')
}

export async function getCustody(caseId) {
  return jsonOrThrow(
    await fetch(`/api/cases/${encodeURIComponent(caseId)}/custody`),
    'Could not load the chain of custody',
  )
}

export async function getIngest(caseId, { signal } = {}) {
  return jsonOrThrow(await fetch(`/api/cases/${encodeURIComponent(caseId)}/ingest`, { signal }), 'Could not load the ingest record')
}

export async function saveProvenance(caseId, item, fields) {
  const q = item ? `?item=${encodeURIComponent(item)}` : ''
  return sendJson(`/api/cases/${encodeURIComponent(caseId)}/provenance${q}`, 'PUT', fields, 'Could not save provenance')
}

export async function aiReviewAgain(caseId) {
  return sendJson(`/api/cases/${encodeURIComponent(caseId)}/ai-review`, 'POST', undefined, 'Could not start the AI review again')
}

export async function stopAiReview(caseId) {
  return sendJson(`/api/cases/${encodeURIComponent(caseId)}/ai-review/stop`, 'POST', undefined, 'Could not stop the AI review')
}

export async function reprocessCase(caseId, reason) {
  return sendJson(`/api/cases/${encodeURIComponent(caseId)}/reprocess`, 'POST', { reason }, 'Could not re-process the case')
}

export async function deleteCase(caseId) {
  return sendJson(`/api/cases/${encodeURIComponent(caseId)}`, 'DELETE', undefined, 'Could not delete the case')
}

export async function getCustomerDeletion(companyId) {
  return jsonOrThrow(
    await fetch(`/api/companies/${encodeURIComponent(companyId)}/deletion`),
    'Could not read what the deletion would remove',
  )
}

export async function deleteCustomer(companyId) {
  return sendJson(`/api/companies/${encodeURIComponent(companyId)}`, 'DELETE', undefined, 'Could not delete the customer')
}

export async function verifyEvidence(caseId) {
  return sendJson(`/api/cases/${encodeURIComponent(caseId)}/verify`, 'POST', undefined, 'Could not verify the evidence')
}

export async function checkUpload(size, { signal } = {}) {
  const q = size ? `?size=${encodeURIComponent(size)}` : ''
  return jsonOrThrow(await fetch(`/api/upload/check${q}`, { signal }), 'Upload check failed')
}

export function uploadFile({ file, note, companyId, companyName, projectId, projectName, retentionDays, onProgress, signal }) {
  const fd = new FormData()
  fd.append('note', note || '')
  if (companyName) fd.append('company_name', companyName)
  else if (companyId) fd.append('company_id', companyId)
  if (projectName) fd.append('project_name', projectName)
  else if (projectId) fd.append('project_id', projectId)
  if (retentionDays != null && String(retentionDays).trim() !== '') {
    fd.append('retention_days', String(retentionDays).trim())
  }
  fd.append('file', file)
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      const err = new Error('Upload cancelled')
      err.name = 'AbortError'
      return reject(err)
    }
    const xhr = new XMLHttpRequest()
    xhr.open('POST', '/api/upload')
    xhr.responseType = 'json'
    for (const [k, v] of Object.entries(CSRF_HEADERS)) xhr.setRequestHeader(k, v)
    const onAbortSignal = () => xhr.abort()
    const cleanup = () => signal?.removeEventListener('abort', onAbortSignal)
    if (signal) signal.addEventListener('abort', onAbortSignal, { once: true })
    xhr.upload.onprogress = (e) => {
      if (e.lengthComputable && onProgress) onProgress(e.loaded / e.total)
    }
    xhr.onload = () => {
      cleanup()
      const body = xhr.response
      if (xhr.status === 401) window.dispatchEvent(new Event(AUTH_REQUIRED))
      if (xhr.status >= 200 && xhr.status < 300) return resolve(body)
      const retryAfter = xhr.getResponseHeader('Retry-After')
      const detail = extractDetail(body)
      const err = new Error(formatHttpError(xhr.status, detail, retryAfter, `Upload failed (HTTP ${xhr.status})`))
      err.status = xhr.status
      err.retryAfter = retryAfter
      reject(err)
    }
    xhr.onerror = () => {
      cleanup()
      reject(new Error('Upload failed - the connection was interrupted'))
    }
    xhr.onabort = () => {
      cleanup()
      const err = new Error('Upload cancelled')
      err.name = 'AbortError'
      reject(err)
    }
    xhr.ontimeout = () => {
      cleanup()
      reject(new Error('Upload timed out'))
    }
    xhr.send(fd)
  })
}

export async function draftParserProfile(caseId, { useLlm = false, confirmExternalLlm = false, profile = null } = {}) {
  return sendJson(
    `/api/cases/${encodeURIComponent(caseId)}/parser/draft`,
    'POST',
    profile ? { profile } : { use_llm: useLlm, confirm_external_llm: confirmExternalLlm },
    'Could not draft parser profile',
  )
}

export async function confirmInferredMapping(caseId, { member = null, name = null, saveForCustomer = true } = {}) {
  return sendJson(
    `/api/cases/${encodeURIComponent(caseId)}/mapping/confirm`,
    'POST',
    { member, name, save_for_customer: saveForCustomer },
    'Could not confirm inferred mapping',
  )
}

export async function correctInferredMapping(caseId, { member = null, profile = null, profileId = null, saveForCustomer = true } = {}) {
  return sendJson(
    `/api/cases/${encodeURIComponent(caseId)}/mapping/correct`,
    'POST',
    { member, profile, profile_id: profileId, save_for_customer: saveForCustomer },
    'Could not update mapping',
  )
}

export async function rejectInferredMapping(caseId, { member = null, reason = '' } = {}) {
  return sendJson(
    `/api/cases/${encodeURIComponent(caseId)}/mapping/reject`,
    'POST',
    { member, reason },
    'Could not reject inferred mapping',
  )
}

export async function askAiInferredMapping(caseId, { member = null, confirmExternalLlm = false } = {}) {
  return sendJson(
    `/api/cases/${encodeURIComponent(caseId)}/mapping/ask-ai`,
    'POST',
    { member, confirm_external_llm: confirmExternalLlm },
    'Could not ask AI to disambiguate fields',
  )
}

export async function applyParserProfile(caseId, profile) {
  return sendJson(
    `/api/cases/${encodeURIComponent(caseId)}/parser/apply`,
    'POST',
    { profile },
    'Could not apply parser profile',
  )
}
