import { fireEvent, render, screen } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import Overview, { TaskOverview } from './Overview.jsx'
import { UserContext } from '../permissions.js'

vi.mock('../api.js', () => ({
  getOverview: vi.fn(),
}))

import { getOverview } from '../api.js'

const ANALYST = {
  email: 'analyst@x.test',
  role: 'analyst',
  permissions: ['data:read', 'case:upload', 'project:create', 'finding:review'],
  needs: { 'customer:manage': ['superadmin', 'manager'] },
}

const MANAGER = {
  email: 'manager@x.test',
  role: 'manager',
  permissions: ['data:read', 'case:upload', 'project:create', 'finding:review', 'customer:manage'],
  needs: {},
}

const BASE_OVERVIEW = {
  generated_at: '2026-12-10T02:00:00Z',
  company_id: null,
  customer_options: [{ company_id: 'co1', name: 'Acme Corp' }],
  by_customer: [
    {
      company_id: 'co1',
      name: 'Acme Corp',
      cases: 3,
      ready: 2,
      unreviewed: 5,
      reviewable: 10,
      open_cases: 1,
      highest: 'critical',
      areas: { auth: 4, scan: 6 },
      confirmed: 3,
      last_upload: '2026-12-10T01:00:00Z',
      tasks: 2,
      open_tasks: 1,
      task_stages: { deciding: 1, closed: 1 },
      failed_cases: 1,
      inferred_files: 2,
      attention_count: 0,
    },
  ],
  task_stages: [
    { id: 'deciding', name: 'Deciding attack events', tasks: 1 },
    { id: 'closed', name: 'Closed', tasks: 1 },
  ],
  areas: [
    { id: 'auth', name: 'Authentication', about: 'Sign-ins', total: { critical: 1, high: 3, medium: 0, low: 0 }, undecided: 2, trend: [4], case_id: 'c1', cases: 1 },
  ],
  coverage: [
    { company_id: 'co1', customer: 'Acme Corp', product: 'windows', product_name: 'Windows', files: 1, first: '2026-12-01 00:00:00', last: '2026-12-02 00:00:00', days: 2, span_days: 2, gap_days: 0 },
  ],
  totals: {
    cases: 3, ready: 2, processing: 0, failed: 1, failed_cases: 1,
    unreviewed: 5, reviewable: 10, confirmed: 3, open_tasks: 1, tasks: 2,
    open_cases: 1, critical_undecided: 1, awaiting_review: 1,
    inferred_files: 2, attention_files: 2, last_upload: '2026-12-10T01:00:00Z',
  },
  decisions: { accepted: 3, modified: 0, rejected: 2, undecided: 5 },
  trend_days: ['2026-12-01'],
  trend_levels: { critical: [1], high: [3], medium: [0], low: [0] },
  attention: [],
  attention_files: [
    { case_id: 'c1', customer: 'Acme Corp', file: 'custom.csv', reason: 'mapping inferred - confirm before reporting', inferred: true },
  ],
  failed_case: 'c2',
  top_entities: [],
  tactics: [
    { id: 'credential-access', ta: 'TA0006', name: 'Credential Access', suggestions: 4 },
    { id: 'exfiltration', ta: 'TA0010', name: 'Exfiltration', suggestions: 0 },
  ],
  top_rules: [
    { rid: 'R2000', label: 'Brute force', suggestions: 4, accepted: 2, modified: 0, rejected: 1, benign_tp: 1, false_positive: 0, precision: 0.67, behaviour_accuracy: 1.0, undecided: 1, case_id: 'c1' },
  ],
  by_project: [
    {
      project_id: 'pj1',
      name: 'RDS01 intrusion',
      status: 'open',
      created_at: '2026-12-01T00:00:00Z',
      unreviewed: 5,
      reviewable: 10,
      highest: 'critical',
      cases: 2,
      areas: { auth: 4 },
      coverage: [],
    },
  ],
  project_options: [
    { project_id: 'pj1', name: 'RDS01 intrusion', status: 'open', unreviewed: 5, highest: 'critical' },
    { project_id: 'pj2', name: 'Old phishing', status: 'closed', unreviewed: 0, highest: null },
  ],
  task_scope: 'open',
  urgent: [{ fd: 'FD-2026-0001', key: 'R2000|1.2.3.4|root', case_id: 'c1', company_name: 'Acme Corp', name: 'Brute force', host: 'srv01', level: 'critical', detected: '2026-12-01' }],
  recent: [{ ts: '2026-12-10T01:00:00Z', kind: 'upload', case_id: 'c1', text: 'custom.csv uploaded', customer: 'Acme Corp' }],
  cases: [
    { case_id: 'c1', company_id: 'co1', project_id: 'pj1', original_filename: 'custom.csv', status: 'ready' },
    { case_id: 'c2', company_id: 'co1', project_id: 'pj1', original_filename: 'bad.csv', status: 'failed' },
  ],
}

describe('Dashboard declutter, blockers and role gates', () => {
  beforeEach(() => {
    vi.clearAllMocks()
  })

  it('shows compact CustomerCard with blockers (without verbose Areas/Evidence) and allows + New task for Analyst', async () => {
    getOverview.mockResolvedValueOnce(BASE_OVERVIEW)
    render(
      <UserContext.Provider value={ANALYST}>
        <Overview companyId={null} />
      </UserContext.Provider>,
    )

    expect(await screen.findByText('Acme Corp')).toBeInTheDocument()
    expect(screen.getByText(/2 mappings to confirm · 1 file failed/)).toBeInTheDocument()
    expect(screen.queryByText('Areas')).not.toBeInTheDocument()
    expect(screen.queryByText('Evidence')).not.toBeInTheDocument()

    expect(screen.getByRole('link', { name: '+ New task' })).toHaveAttribute('href', '#/tasks/new')
  })

  it('renders Concept A Command Center: Hero card, unified attention bar, Tasks panel, compact ATT&CK and folded Top rules', async () => {
    getOverview.mockResolvedValueOnce({ ...BASE_OVERVIEW, company_id: 'co1' })
    render(
      <UserContext.Provider value={MANAGER}>
        <Overview companyId="co1" />
      </UserContext.Provider>,
    )

    expect(await screen.findByText(/inferred mapping to confirm/)).toBeInTheDocument()
    expect(screen.getByText(/custom.csv/)).toBeInTheDocument()
    expect(screen.getByText('RDS01 intrusion')).toBeInTheDocument()
    expect(screen.getByText('Credential Access')).toBeInTheDocument()
    expect(screen.getByText('1 tactic not reached')).toBeInTheDocument()
    expect(screen.getByRole('link', { name: '+ New task' })).toHaveAttribute('href', '#/tasks/new')

    // Top rules section is collapsed by default; clicking expands the rule row.
    const topRulesHeading = screen.getByText('Top rules')
    const sectionBtn = topRulesHeading.closest('.ui-section-head').querySelector('button')
    expect(sectionBtn).toHaveAttribute('aria-expanded', 'false')
    fireEvent.click(sectionBtn)
    expect(sectionBtn).toHaveAttribute('aria-expanded', 'true')
    expect(screen.getByText('R2000')).toBeInTheDocument()
  })

  it('shows compact TaskOverview strip and omits redundant sections inside Task analytics', async () => {
    getOverview.mockResolvedValueOnce({ ...BASE_OVERVIEW, company_id: 'co1', project_id: 'pj1' })
    render(
      <UserContext.Provider value={MANAGER}>
        <TaskOverview companyId="co1" projectId="pj1" />
      </UserContext.Provider>,
    )

    const toggle = await screen.findByRole('button', { name: /Task analytics/ })
    expect(toggle).toHaveAttribute('aria-expanded', 'false')
    fireEvent.click(toggle)
    expect(toggle).toHaveAttribute('aria-expanded', 'true')

    expect(screen.getByText('Evidence coverage')).toBeInTheDocument()
    expect(screen.queryByText('Most urgent findings')).not.toBeInTheDocument()
    expect(screen.queryByText('Recent activity')).not.toBeInTheDocument()
    expect(screen.queryByText('Top rules')).not.toBeInTheDocument()
  })

  it('shows separate per-task cards (never combined charts) on Open tasks when 2+ open tasks exist, and isolated charts on 1-click task tab', async () => {
    const multiOpen = {
      ...BASE_OVERVIEW,
      company_id: 'co1',
      task_scope: 'open',
      project_options: [
        { project_id: 'pj1', name: 'RDS01 intrusion', status: 'open', unreviewed: 5, highest: 'critical' },
        { project_id: 'pj3', name: 'Web breach', status: 'open', unreviewed: 2, highest: 'high' },
        { project_id: 'pj2', name: 'Old phishing', status: 'closed', unreviewed: 0, highest: null },
      ],
      by_project: [
        ...BASE_OVERVIEW.by_project,
        {
          project_id: 'pj3',
          name: 'Web breach',
          status: 'open',
          created_at: '2026-12-05T00:00:00Z',
          unreviewed: 2,
          reviewable: 4,
          highest: 'high',
          cases: 1,
          ready: 1,
          areas: { scan: 4 },
          coverage: [],
        },
      ],
    }
    getOverview
      .mockResolvedValueOnce(multiOpen)
      .mockResolvedValueOnce({ ...multiOpen, project_id: 'pj1', task_scope: 'task', by_project: [] })
      .mockResolvedValueOnce({ ...multiOpen, project_id: 'pj2', task_scope: 'task', by_project: [] })

    render(
      <UserContext.Provider value={MANAGER}>
        <Overview companyId="co1" />
      </UserContext.Provider>,
    )

    // Lands on "Open tasks" tab showing separate cards — NO combined charts across tasks!
    const openTab = await screen.findByRole('tab', { name: /Open tasks/ })
    expect(openTab).toHaveAttribute('aria-selected', 'true')
    expect(screen.queryByText('Suggestions by day')).not.toBeInTheDocument()
    expect(screen.queryByText('Top affected hosts & accounts')).not.toBeInTheDocument()
    expect(screen.queryByRole('tab', { name: /^All/ })).not.toBeInTheDocument()
    expect(screen.getAllByRole('button', { name: 'View dashboard' })).toHaveLength(2)

    // 1 click on a task tab shows isolated dashboard charts for that 1 task + Open workspace link
    fireEvent.click(screen.getByRole('tab', { name: /RDS01 intrusion/ }))
    expect(await screen.findByText('Suggestions by day')).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Open workspace →' })).toHaveAttribute('href', '#/tasks/co1/pj1')
    expect(getOverview).toHaveBeenLastCalledWith('co1', 'pj1', expect.objectContaining({ scope: undefined }))

    // 1 click on Closed task tab shows that closed task's isolated dashboard
    fireEvent.click(screen.getByRole('tab', { name: /Old phishing/ }))
    expect(await screen.findByRole('link', { name: 'Open workspace →' })).toHaveAttribute('href', '#/tasks/co1/pj2')
    expect(getOverview).toHaveBeenLastCalledWith('co1', 'pj2', expect.objectContaining({ scope: undefined }))
  })
})
