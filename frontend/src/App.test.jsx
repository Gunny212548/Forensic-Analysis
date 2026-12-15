import { act, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import App from './App.jsx'

vi.mock('./api.js', () => ({
  AUTH_REQUIRED: 'auth-required',
  getMe: vi.fn(),
  getCase: vi.fn(),
  listFindings: vi.fn(),
  logout: vi.fn(() => Promise.resolve()),
  getLoginConfig: vi.fn(),
  login: vi.fn(),
  getOverview: vi.fn(),
}))

vi.mock('./pages/TaskPage.jsx', () => ({
  default: ({ companyId, projectId, caseId }) => (
    <div data-testid="mock-task-page">
      {companyId}/{projectId}/{String(caseId)}
    </div>
  ),
}))

vi.mock('./pages/Users.jsx', () => ({
  default: () => <div data-testid="mock-users-page">Settings</div>,
}))

vi.mock('./pages/Llm.jsx', () => ({
  default: () => <div data-testid="mock-llm-page">LLM</div>,
}))

import { AUTH_REQUIRED, getLoginConfig, getMe, getOverview, listFindings, logout } from './api.js'

const ANALYST_USER = {
  email: 'analyst@company.com',
  name: 'Alice Analyst',
  role: 'analyst',
  has_password: true,
  permissions: ['data:read'],
}

const ADMIN_USER = {
  email: 'admin@company.com',
  name: 'System Admin',
  role: 'admin',
  has_password: true,
  permissions: ['account:manage'],
}

const SUPERADMIN_USER = {
  email: 'superadmin@gmail.com',
  name: 'Superadmin',
  role: 'superadmin',
  has_password: true,
  permissions: ['data:read', 'account:manage', 'customer:manage'],
}

describe('App session and routing safety', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    window.scrollTo = vi.fn()
    window.location.hash = '#/dashboard'
    logout.mockResolvedValue(undefined)
    getLoginConfig.mockResolvedValue({ it_contact_url: '', google: false })
    listFindings.mockResolvedValue({ undecided_count: 0 })
    getOverview.mockResolvedValue({ by_customer: [], coverage: [], task_stages: [], areas: [] })
  })

  it('redirects to #/login when session check returns null (401)', async () => {
    getMe.mockResolvedValueOnce(null)

    render(<App />)

    expect(await screen.findByRole('heading', { name: 'Sign in to your account' })).toBeInTheDocument()
    await waitFor(() => expect(window.location.hash).toBe('#/login'))
  })

  it('renders retryable error UI on 503/network error instead of silent login redirect, and recovers on retry', async () => {
    getMe.mockRejectedValueOnce(new Error('Service temporarily unavailable (503)'))
    getMe.mockResolvedValueOnce(ANALYST_USER)

    render(<App />)

    expect(await screen.findByRole('heading', { name: 'Unable to connect' })).toBeInTheDocument()
    expect(screen.getByText('Service temporarily unavailable (503)')).toBeInTheDocument()
    expect(window.location.hash).toBe('#/dashboard')

    fireEvent.click(screen.getByRole('button', { name: 'Retry' }))

    expect(await screen.findByRole('heading', { name: 'Dashboard' })).toBeInTheDocument()
  })

  it('shows Access Denied when a signed-in account lacks data:read permission and allows signing out', async () => {
    getMe.mockResolvedValueOnce({
      email: 'pending@company.com',
      name: 'Pending User',
      role: '',
      has_password: true,
      permissions: [],
    })

    render(<App />)

    expect(await screen.findByRole('heading', { name: 'Access denied' })).toBeInTheDocument()
    expect(listFindings).not.toHaveBeenCalled()

    fireEvent.click(screen.getByRole('button', { name: 'Log out' }))
    expect(await screen.findByRole('heading', { name: 'Sign in to your account' })).toBeInTheDocument()
    expect(logout).toHaveBeenCalledTimes(1)
  })

  it('transitions to #/login on AUTH_REQUIRED and hides Findings from main Work menu', async () => {
    getMe.mockResolvedValueOnce(ANALYST_USER)

    render(<App />)

    expect(await screen.findByRole('heading', { name: 'Dashboard' })).toBeInTheDocument()
    expect(screen.queryByRole('link', { name: 'Findings' })).not.toBeInTheDocument()

    await act(async () => {
      window.dispatchEvent(new Event(AUTH_REQUIRED))
    })

    expect(await screen.findByRole('heading', { name: 'Sign in to your account' })).toBeInTheDocument()
    await waitFor(() => expect(window.location.hash).toBe('#/login'))
  })

  it('does not crash on malformed percent-encoding in task case hash', async () => {
    window.location.hash = '#/tasks/co1/pj1/cases/%E0%A4%A'
    getMe.mockResolvedValueOnce(ANALYST_USER)

    render(<App />)

    expect(await screen.findByTestId('mock-task-page')).toHaveTextContent('co1/pj1/null')
  })

  it('renders an explicit Not Found page for unknown hash routes', async () => {
    window.location.hash = '#/does-not-exist/extra'
    getMe.mockResolvedValueOnce(ANALYST_USER)

    render(<App />)

    expect(await screen.findByRole('heading', { name: 'Page not found' })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Back to Dashboard' })).toHaveAttribute('href', '#/dashboard')
  })

  it('redirects Admin away from #/dashboard to #/settings and hides all customer navigation links', async () => {
    window.location.hash = '#/dashboard'
    getMe.mockResolvedValueOnce(ADMIN_USER)

    render(<App />)

    await waitFor(() => expect(window.location.hash).toBe('#/settings'))
    expect(screen.getByRole('link', { name: 'Settings' })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'LLM' })).toBeInTheDocument()
    expect(screen.queryByRole('link', { name: 'Dashboard' })).not.toBeInTheDocument()
    expect(screen.queryByRole('link', { name: 'Incident Tasks' })).not.toBeInTheDocument()
    expect(screen.queryByRole('link', { name: 'Reports' })).not.toBeInTheDocument()
    expect(screen.queryByRole('link', { name: 'Customers' })).not.toBeInTheDocument()
    expect(getOverview).not.toHaveBeenCalled()
    expect(listFindings).not.toHaveBeenCalled()
  })

  it('blocks Admin from opening direct customer URLs without calling customer APIs', async () => {
    window.location.hash = '#/customers'
    getMe.mockResolvedValueOnce(ADMIN_USER)

    render(<App />)

    expect(await screen.findByRole('heading', { name: 'Customer data restricted' })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Back to Settings' })).toHaveAttribute('href', '#/settings')
    expect(getOverview).not.toHaveBeenCalled()
    expect(listFindings).not.toHaveBeenCalled()
  })

  it('gives Superadmin access to both customer work and admin settings navigation', async () => {
    window.location.hash = '#/dashboard'
    getMe.mockResolvedValueOnce(SUPERADMIN_USER)

    render(<App />)

    expect(await screen.findByRole('heading', { name: 'Dashboard' })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Dashboard' })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Incident Tasks' })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Reports' })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Customers' })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'LLM' })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Settings' })).toBeInTheDocument()
  })
})
