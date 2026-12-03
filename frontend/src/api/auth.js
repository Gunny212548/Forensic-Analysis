// Authentication, session, and admin account management endpoints.
import { jsonOrThrow, sendJson } from './http.js'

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
