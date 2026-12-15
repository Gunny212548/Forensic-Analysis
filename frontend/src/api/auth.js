// Authentication, session, and admin account management endpoints.
import { CSRF_HEADERS, checkSession, extractDetail, formatHttpError, jsonOrThrow, sendJson } from './http.js'

export async function getLoginConfig() {
  return jsonOrThrow(await fetch('/api/auth/config'), 'Could not load the sign-in page')
}

/** Returns null when nobody is signed in - the normal state on first load,
 *  so it is not reported as an error. */
export async function getMe({ signal } = {}) {
  const resp = await fetch('/api/auth/me', { signal })
  if (resp.status === 401) return null
  return jsonOrThrow(resp, 'Could not check the sign-in')
}

// Not through jsonOrThrow: a 401 here is a wrong password, not a lost session.
export async function login(email, password) {
  const resp = await fetch('/api/auth/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...CSRF_HEADERS },
    body: JSON.stringify({ email, password }),
  })
  const body = await resp.json().catch(() => null)
  if (!resp.ok) {
    const retryAfter = resp.headers.get('Retry-After')
    const err = new Error(formatHttpError(resp.status, extractDetail(body), retryAfter, 'Sign-in failed'))
    err.status = resp.status
    err.retryAfter = retryAfter
    throw err
  }
  return body
}

export async function logout() {
  await fetch('/api/auth/logout', { method: 'POST', headers: CSRF_HEADERS })
}

/** The signed-in account changes its own password; returns the account (the session is
 *  re-issued, other sessions end). Uses checkSession so a 401 expired session returns to
 *  login, while a 403 wrong current password stays on the form as an error. */
export async function changePassword(current, next) {
  const resp = await fetch('/api/auth/password', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...CSRF_HEADERS },
    body: JSON.stringify({ current, new: next }),
  })
  checkSession(resp)
  const body = await resp.json().catch(() => null)
  if (!resp.ok) {
    const retryAfter = resp.headers.get('Retry-After')
    const err = new Error(formatHttpError(resp.status, extractDetail(body), retryAfter, 'Could not change the password'))
    err.status = resp.status
    err.retryAfter = retryAfter
    throw err
  }
  return body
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

export async function getRetentionPolicy() {
  return jsonOrThrow(await fetch('/api/settings/retention'), 'Could not load the retention policy')
}

export async function updateRetentionPolicy(body) {
  return sendJson('/api/settings/retention', 'PUT', body, 'Could not update the retention policy')
}

export async function runRetentionSweep({ dryRun = false } = {}) {
  return sendJson('/api/settings/retention/sweep', 'POST', { dry_run: !!dryRun }, 'Could not run retention sweep')
}
