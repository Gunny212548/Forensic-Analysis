// Customers, projects/tasks, cases, uploads, events, graphs, and Universal Ingest mappings.
import { AUTH_REQUIRED, jsonOrThrow, projectUrl } from './http.js'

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

export async function listProjects(companyId) {
  return jsonOrThrow(
    await fetch(`/api/companies/${encodeURIComponent(companyId)}/projects`),
    'Could not load the task list',
  )
}

export async function listAllProjects() {
  return jsonOrThrow(await fetch('/api/projects'), 'Could not load the task list')
}

export async function changeProject(companyId, projectId, action) {
  return jsonOrThrow(
    await fetch(`/api/companies/${encodeURIComponent(companyId)}/projects/${encodeURIComponent(projectId)}/${action}`,
                { method: 'POST' }),
    `Could not ${action} the task`,
  )
}

export async function renameProject(companyId, projectId, name) {
  return jsonOrThrow(
    await fetch(projectUrl(companyId, projectId), {
      method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ name }),
    }),
    'Could not rename the task',
  )
}

export async function moveCase(companyId, projectId, caseId) {
  return jsonOrThrow(
    await fetch(projectUrl(companyId, projectId, '/cases'), {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ case_id: caseId }),
    }),
    'Could not move the case',
  )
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

export async function getTaskFlow(companyId, projectId) {
  return jsonOrThrow(await fetch(projectUrl(companyId, projectId, '/flow')), 'Could not load the task steps')
}

export async function getTaskFindings(companyId, projectId) {
  return jsonOrThrow(await fetch(projectUrl(companyId, projectId, '/findings')), 'Could not load the suggestions')
}

export async function getTaskEvents(companyId, projectId, { limit, offset, flagged = false, since = '', until = '' }) {
  const q = new URLSearchParams({ limit, offset, only_flagged: flagged })
  if (since) q.set('since', since)
  if (until) q.set('until', until)
  return jsonOrThrow(await fetch(projectUrl(companyId, projectId, `/events?${q}`)), 'Could not load events')
}

export async function getTaskGraphEdge(companyId, projectId, src, dst) {
  const q = new URLSearchParams({ src, dst })
  return jsonOrThrow(await fetch(projectUrl(companyId, projectId, `/graph/edge?${q}`)),
    'Could not load the events on this edge')
}

export async function deleteProject(companyId, projectId) {
  return jsonOrThrow(await fetch(projectUrl(companyId, projectId), { method: 'DELETE' }),
    'Could not delete the task')
}

export async function getCustomerSummary() {
  return jsonOrThrow(await fetch('/api/companies/summary'), 'Could not load customers')
}

export async function getCase(caseId) {
  return jsonOrThrow(await fetch(`/api/cases/${encodeURIComponent(caseId)}`), 'Case not found')
}

export async function getProfile(caseId, kind, value) {
  return jsonOrThrow(
    await fetch(
      `/api/cases/${encodeURIComponent(caseId)}/profiles/${kind}/${encodeURIComponent(value)}`,
    ),
    'Could not load the profile',
  )
}

export async function getEvents(caseId, { limit, offset, flagged = true, order = 'row', since = '', until = '' }) {
  const q = new URLSearchParams({ limit, offset, only_flagged: flagged, order })
  if (since) q.set('since', since)
  if (until) q.set('until', until)
  return jsonOrThrow(
    await fetch(`/api/cases/${encodeURIComponent(caseId)}/events?${q}`),
    'Could not load events',
  )
}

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

export async function getIngest(caseId) {
  return jsonOrThrow(await fetch(`/api/cases/${encodeURIComponent(caseId)}/ingest`), 'Could not load the ingest record')
}

export async function saveProvenance(caseId, item, fields) {
  const q = item ? `?item=${encodeURIComponent(item)}` : ''
  return jsonOrThrow(
    await fetch(`/api/cases/${encodeURIComponent(caseId)}/provenance${q}`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(fields),
    }),
    'Could not save provenance',
  )
}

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

export async function deleteCase(caseId) {
  return jsonOrThrow(
    await fetch(`/api/cases/${encodeURIComponent(caseId)}`, { method: 'DELETE' }),
    'Could not delete the case',
  )
}

export async function getCustomerDeletion(companyId) {
  return jsonOrThrow(
    await fetch(`/api/companies/${encodeURIComponent(companyId)}/deletion`),
    'Could not read what the deletion would remove',
  )
}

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

export async function checkUpload(size) {
  const q = size ? `?size=${encodeURIComponent(size)}` : ''
  return jsonOrThrow(await fetch(`/api/upload/check${q}`), 'Upload check failed')
}

export function uploadFile({ file, note, companyId, companyName, projectId, projectName, onProgress }) {
  const fd = new FormData()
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
