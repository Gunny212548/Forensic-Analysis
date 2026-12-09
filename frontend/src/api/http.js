// Shared HTTP/session primitives for the domain API modules under frontend/src/api/.

/** Any 401 means the session is gone (expired, logged out in another tab,
 *  account removed). App.jsx listens for this and shows the login page. */
export const AUTH_REQUIRED = 'auth-required'

/** Custom header attached to all state-changing browser requests as CSRF defense-in-depth. */
export const CSRF_HEADERS = { 'X-Requested-With': 'fetch' }

export function checkSession(resp) {
  if (resp.status === 401) window.dispatchEvent(new Event(AUTH_REQUIRED))
}

/** Extract a human-readable error message from FastAPI error responses:
 *  - string `detail`
 *  - FastAPI 422 Pydantic validation `detail` array (`[{ loc, msg }]`)
 *  - structured object `{ message }`
 *  Never coerces an object/array to `"[object Object]"`. */
export function extractDetail(body, fallback = '') {
  if (body == null) return fallback
  const d = body.detail
  if (typeof d === 'string' && d.trim()) return d.trim()
  if (Array.isArray(d) && d.length > 0) {
    const parts = d
      .map((item) => {
        if (typeof item === 'string') return item.trim()
        if (!item || typeof item !== 'object') return ''
        const msg = typeof item.msg === 'string' ? item.msg.trim() : ''
        const loc = Array.isArray(item.loc)
          ? item.loc.filter((seg, idx) => !(idx === 0 && ['body', 'query', 'path'].includes(seg)))
          : []
        const field = loc.length ? loc.join('.') : ''
        return field && msg ? `${field}: ${msg}` : msg || field
      })
      .filter(Boolean)
    if (parts.length) return parts.join('; ')
  }
  if (d && typeof d === 'object' && typeof d.message === 'string' && d.message.trim()) {
    return d.message.trim()
  }
  if (typeof body.message === 'string' && body.message.trim()) return body.message.trim()
  return fallback
}

/** Build a user-facing HTTP error message, surfacing `Retry-After` seconds on 429s. */
export function formatHttpError(status, detail, retryAfter, fallback = '') {
  let msg = detail || fallback || `HTTP ${status}`
  if (status === 429 && retryAfter != null) {
    const raw = String(retryAfter).trim()
    if (raw && !/\b\d+\s*s(ec|econds?)?\b/i.test(msg)) {
      msg = /^\d+$/.test(raw) ? `${msg} (retry in ${raw}s)` : `${msg} (retry after ${raw})`
    }
  }
  return msg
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
    const retryAfter = resp.headers.get('Retry-After')
    const detail = extractDetail(body)
    const err = new Error(formatHttpError(resp.status, detail, retryAfter, fallback))
    err.status = resp.status
    err.retryAfter = retryAfter
    throw err
  }
  return body
}

export async function sendJson(url, method, body, fallback, { signal } = {}) {
  const headers = body === undefined
    ? { ...CSRF_HEADERS }
    : { 'Content-Type': 'application/json', ...CSRF_HEADERS }
  const resp = await fetch(url, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
    signal,
  })
  return jsonOrThrow(resp, fallback)
}

export function projectUrl(companyId, projectId, rest = '') {
  return `/api/companies/${encodeURIComponent(companyId)}/projects/${encodeURIComponent(projectId)}${rest}`
}
