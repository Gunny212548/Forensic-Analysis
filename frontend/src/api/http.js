// Shared HTTP/session primitives for the domain API modules under frontend/src/api/.

/** Any 401 means the session is gone (expired, logged out in another tab,
 *  account removed). App.jsx listens for this and shows the login page. */
export const AUTH_REQUIRED = 'auth-required'

export function checkSession(resp) {
  if (resp.status === 401) window.dispatchEvent(new Event(AUTH_REQUIRED))
}

export async function jsonOrThrow(resp, fallback) {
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

export async function sendJson(url, method, body, fallback) {
  const resp = await fetch(url, {
    method,
    headers: { 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  })
  return jsonOrThrow(resp, fallback)
}

export function projectUrl(companyId, projectId, rest = '') {
  return `/api/companies/${encodeURIComponent(companyId)}/projects/${encodeURIComponent(projectId)}${rest}`
}
