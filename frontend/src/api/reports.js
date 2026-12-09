// Forensic report skeleton, drafts, finals, and file downloads.
import { CSRF_HEADERS, checkSession, extractDetail, formatHttpError, jsonOrThrow, projectUrl } from './http.js'

export async function getReportSkeleton() {
  return jsonOrThrow(await fetch('/api/settings/report-skeleton'), 'Could not load the report skeleton')
}

export async function uploadReportSkeleton(file, lang = 'th') {
  const form = new FormData()
  form.append('file', file)
  form.append('lang', lang)
  const resp = await fetch('/api/settings/report-skeleton', { method: 'POST', headers: CSRF_HEADERS, body: form })
  checkSession(resp)
  let body = null
  try {
    body = await resp.json()
  } catch {
    // an empty body is still a failure to report
  }
  if (!resp.ok) {
    const d = body && body.detail
    const retryAfter = resp.headers.get('Retry-After')
    const err = new Error(formatHttpError(resp.status, extractDetail(body), retryAfter, 'Could not upload the skeleton'))
    err.problems = (d && d.problems) || []
    err.status = resp.status
    err.retryAfter = retryAfter
    throw err
  }
  return body
}

export async function getReport(companyId, projectId) {
  return jsonOrThrow(await fetch(projectUrl(companyId, projectId, '/report')), 'Could not load the report')
}

export async function makeReportDraft(companyId, projectId, fields, png, svg) {
  const form = new FormData()
  for (const [k, v] of Object.entries(fields)) form.append(k, v || '')
  if (png) form.append('png', png, 'attack-path.png')
  if (svg) form.append('svg', svg, 'attack-path.svg')
  return jsonOrThrow(
    await fetch(projectUrl(companyId, projectId, '/report/draft'), { method: 'POST', headers: CSRF_HEADERS, body: form }),
    'Could not make the draft',
  )
}

export async function uploadReportFinal(companyId, projectId, version, file) {
  const form = new FormData()
  form.append('version', version)
  form.append('file', file)
  return jsonOrThrow(
    await fetch(projectUrl(companyId, projectId, '/report/final'), { method: 'POST', headers: CSRF_HEADERS, body: form }),
    'Could not upload the final',
  )
}

export async function listReports() {
  return jsonOrThrow(await fetch('/api/reports'), 'Could not load the reports')
}

export function reportFileUrl(companyId, projectId, name) {
  return projectUrl(companyId, projectId, `/report/files/${encodeURIComponent(name)}`)
}
