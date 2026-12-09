import { useState } from 'react'
import { changePassword } from '../api.js'
import { useAccess } from '../permissions.js'

/** The signed-in account changes its own password (the user, 2026-11-30: an analyst had no
 *  way to). Inputs are uncontrolled and read at submit time, as on the login page: Chrome
 *  fills a saved password without firing input events. */
export default function Password({ onChanged }) {
  const { user } = useAccess()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [done, setDone] = useState(false)

  async function submit(e) {
    e.preventDefault()
    const form = e.currentTarget
    const f = form.elements
    const current = f.current.value
    const next = f.next.value
    if (!current || !next) return setError('Fill in both passwords.')
    if (next.length < 10) return setError('The new password must be at least 10 characters.')
    if (next !== f.again.value) return setError('The new password and its repeat differ.')
    setBusy(true)
    setError('')
    setDone(false)
    try {
      const account = await changePassword(current, next)
      form.reset()
      setDone(true)
      onChanged?.(account)
    } catch (err) {
      setError(err.message)
    } finally {
      setBusy(false)
    }
  }

  return (
    <section className="page">
      <div className="top-bar">
        <div>
          <h1>Change password</h1>
          <div className="subtitle">{user?.email}</div>
        </div>
      </div>
      <div className="panel">
        {user && user.has_password === false ? (
          <div className="muted">This account signs in with Google - it has no password here to change.</div>
        ) : (
          <form className="pw-form" onSubmit={submit}>
            <label htmlFor="pw-current">Current password</label>
            <input id="pw-current" name="current" type="password" autoComplete="current-password" />
            <label htmlFor="pw-next">New password</label>
            <input id="pw-next" name="next" type="password" autoComplete="new-password" />
            <label htmlFor="pw-again">New password again</label>
            <input id="pw-again" name="again" type="password" autoComplete="new-password" />
            <div className="field-hint">At least 10 characters. Your other sessions sign out; this one stays.</div>
            {error && <div className="status-line err" role="alert">{error}</div>}
            {done && !error && <div className="muted" role="status">The password is changed.</div>}
            <div>
              <button type="submit" disabled={busy}>{busy ? 'Changing...' : 'Change password'}</button>
            </div>
          </form>
        )}
      </div>
    </section>
  )
}
