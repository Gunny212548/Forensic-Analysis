import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import RetentionPolicyPanel from './RetentionPolicyPanel.jsx'
import { UserContext } from '../permissions.js'

vi.mock('../api.js', () => ({
  getRetentionPolicy: vi.fn(),
  updateRetentionPolicy: vi.fn(),
  runRetentionSweep: vi.fn(),
}))

import { getRetentionPolicy, runRetentionSweep, updateRetentionPolicy } from '../api.js'

const ADMIN = {
  email: 'admin@x.test',
  role: 'admin',
  permissions: ['account:manage'],
  needs: {},
}

const SUPERADMIN = {
  email: 'super@x.test',
  role: 'superadmin',
  permissions: ['account:manage', 'customer:delete', 'data:read'],
  needs: {},
}

describe('RetentionPolicyPanel', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    getRetentionPolicy.mockResolvedValue({
      policy: { enabled: true, default_days: 30, updated_at: null, updated_by: null },
      limits: { min_days: 1, max_days: 3650 },
      audit: { entries: [], chain: { intact: true, entries: 0 } },
    })
  })

  it('loads default 30-day policy, saves updated days via preset, and hides sweep button for admin', async () => {
    updateRetentionPolicy.mockResolvedValueOnce({
      policy: { enabled: true, default_days: 90, updated_at: '2026-12-15T04:00:00Z', updated_by: 'admin@x.test' },
      limits: { min_days: 1, max_days: 3650 },
      audit: {
        entries: [{
          seq: 1, ts: '2026-12-15T04:00:00Z', actor: 'admin@x.test',
          action: 'retention_policy_updated',
          before: { enabled: true, default_days: 30 },
          after: { enabled: true, default_days: 90 },
        }],
        chain: { intact: true, entries: 1 },
      },
    })

    render(
      <UserContext.Provider value={ADMIN}>
        <RetentionPolicyPanel />
      </UserContext.Provider>,
    )

    const input = await screen.findByLabelText(/Default retention after Close Task/i)
    await waitFor(() => expect(input).toHaveValue(30))
    expect(screen.queryByRole('button', { name: 'Run retention sweep now' })).not.toBeInTheDocument()

    fireEvent.click(screen.getByRole('button', { name: '90d' }))
    expect(input).toHaveValue(90)
    fireEvent.click(screen.getByRole('button', { name: 'Save policy' }))

    await waitFor(() => expect(updateRetentionPolicy).toHaveBeenCalledWith({ enabled: true, default_days: 90 }))
    expect(await screen.findByText(/30d → 90d/)).toBeInTheDocument()
  })

  it('allows superadmin to trigger an on-demand retention sweep', async () => {
    runRetentionSweep.mockResolvedValueOnce({ checked: 5, due: [], purged: [{ project_id: 'pj-1' }], skipped: [] })

    render(
      <UserContext.Provider value={SUPERADMIN}>
        <RetentionPolicyPanel />
      </UserContext.Provider>,
    )

    const sweepBtn = await screen.findByRole('button', { name: 'Run retention sweep now' })
    await waitFor(() => expect(sweepBtn).toBeEnabled())
    fireEvent.click(sweepBtn)

    await waitFor(() => expect(runRetentionSweep).toHaveBeenCalledTimes(1))
    expect(await screen.findByText(/checked 5 task\(s\), purged 1, skipped 0/i)).toBeInTheDocument()
  })
})
