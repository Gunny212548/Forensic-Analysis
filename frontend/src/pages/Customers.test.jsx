import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import Customers from './Customers.jsx'
import CustomerDetail from './CustomerDetail.jsx'
import DeleteCustomer from '../components/DeleteCustomer.jsx'
import { UserContext } from '../permissions.js'

vi.mock('../api.js', () => ({
  getCustomerSummary: vi.fn(),
  getCustomerDeletion: vi.fn(),
  deleteCustomer: vi.fn(),
  listCompanies: vi.fn(),
  getOverview: vi.fn(),
  listCases: vi.fn(),
  listProjects: vi.fn(),
  listCustomerProfiles: vi.fn(),
  revokeCustomerProfile: vi.fn(),
  moveCase: vi.fn(),
}))

import {
  getCustomerDeletion,
  getCustomerSummary,
  getOverview,
  listCases,
  listCompanies,
  listCustomerProfiles,
  listProjects,
  revokeCustomerProfile,
} from '../api.js'

const MANAGER = {
  email: 'mgr@x.test',
  role: 'manager',
  permissions: ['data:read', 'customer:manage', 'customer:delete'],
  needs: {},
}

describe('Customers, DeleteCustomer and CustomerDetail', () => {
  beforeEach(() => {
    vi.clearAllMocks()
  })

  it('filters Customers by name and links directly to each customer Dashboard', async () => {
    getCustomerSummary.mockResolvedValueOnce({
      accounts: 2,
      total_cases: 3,
      customers: [
        { company_id: 'co1', name: 'Acme Corp', cases: 2, open: 1, closed: 1, open_severity: 'high', last_activity: '2026-12-10T01:00:00Z' },
        { company_id: 'co2', name: 'Beta Ltd', cases: 1, open: 0, closed: 1, open_severity: null, last_activity: '2026-12-09T01:00:00Z' },
      ],
    })

    render(
      <UserContext.Provider value={MANAGER}>
        <Customers />
      </UserContext.Provider>,
    )

    expect(await screen.findByText('Acme Corp')).toBeInTheDocument()
    const dashLinks = screen.getAllByRole('link', { name: 'Dashboard →' })
    expect(dashLinks[0]).toHaveAttribute('href', '#/dashboard/co1')

    fireEvent.change(screen.getByLabelText('Search customers'), { target: { value: 'beta' } })
    expect(screen.queryByText('Acme Corp')).not.toBeInTheDocument()
    expect(screen.getByText('Beta Ltd')).toBeInTheDocument()

    fireEvent.click(screen.getByRole('button', { name: 'Clear' }))
    expect(screen.getByText('Acme Corp')).toBeInTheDocument()
  })

  it('shows Retry and Cancel in DeleteCustomer when preview fails', async () => {
    getCustomerDeletion.mockRejectedValueOnce(new Error('Network error'))
    const onDone = vi.fn()

    render(
      <table>
        <tbody>
          <DeleteCustomer companyId="co1" colSpan={6} onDone={onDone} />
        </tbody>
      </table>,
    )

    expect(await screen.findByText('Network error')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Retry' })).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }))
    expect(onDone).toHaveBeenCalledWith(false)
  })

  it('uses Evidence heading and supports inline-confirmed Revoke of saved custom parser profiles', async () => {
    listCompanies.mockResolvedValue([{ company_id: 'co1', name: 'Acme Corp', created_at: '2026-12-01T00:00:00Z' }])
    getOverview.mockResolvedValue({
      totals: { cases: 1, ready: 1, processing: 0, failed: 0, reviewable: 2, unreviewed: 0, findings_critical: 0, findings_high: 2, findings_medium: 0, findings_low: 0 },
      recent: [],
      case_severity: { critical: 0, high: 1, medium: 0, low: 0 },
    })
    listCases.mockResolvedValue([
      { case_id: 'c1', company_id: 'co1', project_id: 'pj1', original_filename: 'app.csv', status: 'ready', flagged_count: 2, uploaded_at: '2026-12-02T00:00:00Z' },
    ])
    listProjects.mockResolvedValue([
      { project_id: 'pj1', name: 'IR-1', status: 'open', created_at: '2026-12-01T00:00:00Z', cases: 1, unreviewed: 0, reviewable: 2 },
    ])
    listCustomerProfiles.mockResolvedValue({
      profiles: [
        {
          profile_id: 'cp-111111111111',
          name: 'Custom App CSV',
          kind: 'csv',
          field_map: { ts: 'time', srcip: 'client_ip' },
          approved_at: '2026-12-02T01:00:00Z',
          approved_by: 'mgr@x.test',
        },
      ],
    })
    revokeCustomerProfile.mockResolvedValueOnce({ revoked: true })

    render(
      <UserContext.Provider value={MANAGER}>
        <CustomerDetail companyId="co1" />
      </UserContext.Provider>,
    )

    expect(await screen.findByText('Custom App CSV')).toBeInTheDocument()
    expect(screen.getByRole('heading', { name: /Evidence/ })).toBeInTheDocument()
    expect(screen.queryByRole('heading', { name: /Cases/ })).not.toBeInTheDocument()

    fireEvent.click(screen.getByRole('button', { name: 'Revoke' }))
    expect(revokeCustomerProfile).not.toHaveBeenCalled()
    fireEvent.click(screen.getByRole('button', { name: 'Confirm revoke' }))
    await waitFor(() => expect(revokeCustomerProfile).toHaveBeenCalledWith('co1', 'cp-111111111111', 'Revoked from customer profile'))
  })
})
