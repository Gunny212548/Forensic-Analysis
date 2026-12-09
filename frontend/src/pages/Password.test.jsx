import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import Password from './Password.jsx'
import { UserContext } from '../permissions.js'

vi.mock('../api.js', () => ({
  changePassword: vi.fn(),
}))

import { changePassword } from '../api.js'

function renderPassword(onChanged = vi.fn()) {
  const user = { email: 'analyst@company.com', role: 'analyst', has_password: true, permissions: ['data:read'] }
  return render(
    <UserContext.Provider value={user}>
      <Password onChanged={onChanged} />
    </UserContext.Provider>,
  )
}

describe('Password page', () => {
  beforeEach(() => {
    vi.clearAllMocks()
  })

  it('enforces 10-character minimum validation client-side before calling the API', async () => {
    renderPassword()

    fireEvent.change(screen.getByLabelText('Current password'), { target: { value: 'old-password-123' } })
    fireEvent.change(screen.getByLabelText('New password'), { target: { value: 'short123' } })
    fireEvent.change(screen.getByLabelText('New password again'), { target: { value: 'short123' } })
    fireEvent.click(screen.getByRole('button', { name: 'Change password' }))

    expect(await screen.findByRole('alert')).toHaveTextContent('at least 10 characters')
    expect(changePassword).not.toHaveBeenCalled()
  })

  it('clears all password inputs after a successful submit', async () => {
    const onChanged = vi.fn()
    const updatedAccount = { email: 'analyst@company.com', role: 'analyst', has_password: true }
    changePassword.mockResolvedValueOnce(updatedAccount)

    renderPassword(onChanged)

    const cur = screen.getByLabelText('Current password')
    const next = screen.getByLabelText('New password')
    const again = screen.getByLabelText('New password again')

    fireEvent.change(cur, { target: { value: 'current-secret-123' } })
    fireEvent.change(next, { target: { value: 'new-strong-password-456' } })
    fireEvent.change(again, { target: { value: 'new-strong-password-456' } })
    fireEvent.click(screen.getByRole('button', { name: 'Change password' }))

    expect(await screen.findByRole('status')).toHaveTextContent('The password is changed.')
    expect(changePassword).toHaveBeenCalledWith('current-secret-123', 'new-strong-password-456')
    expect(onChanged).toHaveBeenCalledWith(updatedAccount)
    expect(cur.value).toBe('')
    expect(next.value).toBe('')
    expect(again.value).toBe('')
  })

  it('shows API error alert when changePassword rejects', async () => {
    changePassword.mockRejectedValueOnce(new Error('Current password is wrong'))

    renderPassword()

    fireEvent.change(screen.getByLabelText('Current password'), { target: { value: 'wrong-password' } })
    fireEvent.change(screen.getByLabelText('New password'), { target: { value: 'valid-new-password-123' } })
    fireEvent.change(screen.getByLabelText('New password again'), { target: { value: 'valid-new-password-123' } })
    fireEvent.click(screen.getByRole('button', { name: 'Change password' }))

    expect(await screen.findByRole('alert')).toHaveTextContent('Current password is wrong')
    await waitFor(() => expect(screen.getByRole('button', { name: 'Change password' })).toBeEnabled())
  })
})
