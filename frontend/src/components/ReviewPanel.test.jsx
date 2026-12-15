import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import ReviewPanel from './ReviewPanel.jsx'
import { UserContext } from '../permissions.js'

vi.mock('../api.js', () => ({
  acceptReviewBatch: vi.fn(),
  rejectReviewBatch: vi.fn(),
  aiReviewAgain: vi.fn(),
  getFindings: vi.fn(),
  getRule: vi.fn(() => Promise.resolve({ title: '' })),
  getTaskFindings: vi.fn(),
  lookupEnrichment: vi.fn(),
  postReview: vi.fn(),
  runClusterTriage: vi.fn(),
}))

import { getTaskFindings, rejectReviewBatch, runClusterTriage } from '../api.js'

const ANALYST = {
  email: 'analyst@x.test',
  role: 'analyst',
  permissions: ['data:read', 'finding:review'],
  needs: {},
}

const TASK = { company_id: 'co1', project_id: 'pj1', name: 'IR-1' }

const PAYLOAD = {
  findings: [
    {
      case_id: 'c1',
      case_file: 'fw.csv',
      key: 'R2002|198.51.100.1|',
      rid: 'R2002',
      fd: 'FD-2026-0001',
      srcip: '198.51.100.1',
      username: '',
      lvl: 10,
      level: 'high',
      cnt: 50,
      descr: 'Port scan from scanner',
      area: 'scan',
      confidence: 'high',
      review: { status: 'Unreviewed' },
      mitre: ['T1046'],
      related: [{ key: 'R2000|203.0.113.5|admin', rid: 'R2000', srcip: '203.0.113.5', username: 'admin' }],
      related_count: 1,
    },
    {
      case_id: 'c1',
      case_file: 'fw.csv',
      key: 'R2002|198.51.100.2|',
      rid: 'R2002',
      fd: 'FD-2026-0002',
      srcip: '198.51.100.2',
      username: '',
      lvl: 10,
      level: 'high',
      cnt: 30,
      descr: 'Port scan from backup',
      area: 'scan',
      confidence: 'high',
      review: { status: 'Unreviewed' },
      mitre: ['T1046'],
      related: [{ key: 'R2000|203.0.113.5|admin', rid: 'R2000', srcip: '203.0.113.5', username: 'admin' }],
      related_count: 1,
    },
    {
      case_id: 'c1',
      case_file: 'auth.log',
      key: 'R2000|203.0.113.5|admin',
      rid: 'R2000',
      fd: 'FD-2026-0003',
      srcip: '203.0.113.5',
      username: 'admin',
      lvl: 12,
      level: 'critical',
      cnt: 80,
      descr: 'Brute force on admin',
      area: 'auth',
      confidence: 'high',
      review: { status: 'Accepted', actor: 'analyst@x.test', ts: '2026-12-10T01:00:00Z' },
      mitre: ['T1110'],
      related: [],
      related_count: 0,
    },
  ],
  areas: [
    { id: 'auth', name: 'Authentication', about: 'Sign-in attacks' },
    { id: 'scan', name: 'Scanning & policy', about: 'Scans' },
  ],
  reason_codes: {
    benign_true_positive: 'Authorised or harmless (benign true positive)',
    other: 'Other',
  },
  cases: [{ case_id: 'c1', case_file: 'fw.csv', review_chain: { intact: true, entries: 1 } }],
}

describe('ReviewPanel in-page filter and bulk reject', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    getTaskFindings.mockResolvedValue(PAYLOAD)
    rejectReviewBatch.mockResolvedValue({ recorded: 2, entries: [] })
  })

  it('filters by Not decided and search text', async () => {
    render(
      <UserContext.Provider value={ANALYST}>
        <ReviewPanel task={TASK} />
      </UserContext.Provider>,
    )

    expect(await screen.findByText('Brute force on admin')).toBeInTheDocument()
    expect(screen.getByText('Port scan from scanner')).toBeInTheDocument()

    fireEvent.click(screen.getByRole('button', { name: /Not decided/ }))
    expect(screen.queryByText('Brute force on admin')).not.toBeInTheDocument()
    expect(screen.getByText('Port scan from scanner')).toBeInTheDocument()

    fireEvent.click(screen.getByRole('button', { name: /Accepted/ }))
    expect(screen.getByText('Brute force on admin')).toBeInTheDocument()
    expect(screen.queryByText('Port scan from scanner')).not.toBeInTheDocument()

    fireEvent.click(screen.getByRole('button', { name: /Rejected/ }))
    expect(screen.getByText('No suggestion matches these filters.')).toBeInTheDocument()

    fireEvent.click(screen.getByRole('button', { name: /Not decided/ }))
    fireEvent.change(screen.getByLabelText('Filter suggestions'), { target: { value: 'backup' } })
    expect(screen.queryByText('Port scan from scanner')).not.toBeInTheDocument()
    expect(screen.getByText('Port scan from backup')).toBeInTheDocument()
  })

  it('requires a reason_code and calls rejectReviewBatch on bulk reject', async () => {
    const onChanged = vi.fn()
    render(
      <UserContext.Provider value={ANALYST}>
        <ReviewPanel task={TASK} onChanged={onChanged} />
      </UserContext.Provider>,
    )

    const selectAll = await screen.findByLabelText(/Select the 2 not decided/)
    fireEvent.click(selectAll)

    fireEvent.click(screen.getByRole('button', { name: 'Reject 2 selected' }))
    const confirmBtn = screen.getByRole('button', { name: 'Confirm reject (2)' })
    expect(confirmBtn).toBeDisabled()

    fireEvent.change(screen.getByLabelText('Reason for rejecting selected suggestions'), {
      target: { value: 'benign_true_positive' },
    })
    fireEvent.change(screen.getByLabelText('Bulk rejection note'), {
      target: { value: 'Known internal scanner' },
    })
    expect(confirmBtn).toBeEnabled()

    fireEvent.click(confirmBtn)
    await waitFor(() => expect(rejectReviewBatch).toHaveBeenCalledTimes(1))
    expect(rejectReviewBatch).toHaveBeenCalledWith(
      'c1',
      ['R2002|198.51.100.1|', 'R2002|198.51.100.2|'],
      { reasonCode: 'benign_true_positive', note: 'Known internal scanner' },
    )
    expect(onChanged).toHaveBeenCalledTimes(1)
  })

  it('clears active filters when clicking a Same attack chain chip targeting a filtered-out finding', async () => {
    render(
      <UserContext.Provider value={ANALYST}>
        <ReviewPanel task={TASK} />
      </UserContext.Provider>,
    )

    expect(await screen.findByText('Brute force on admin')).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: /Not decided/ }))
    expect(screen.queryByText('Brute force on admin')).not.toBeInTheDocument()

    // Click the Same attack chain chip pointing to the Accepted finding (hidden by Not decided)
    fireEvent.click(screen.getAllByRole('button', { name: /R2000 203\.0\.113\.5/ })[0])
    expect(await screen.findByText('Brute force on admin')).toBeInTheDocument()
  })

  it('shows active Selected state and toggles selection when clicking Select in ClusterTriagePanel', async () => {
    runClusterTriage.mockResolvedValue({
      stats: { undecided_suggestions: 2, clusters: 1, call_reduction_pct: 50 },
      clusters: [
        {
          cluster_id: 'CL-01',
          rid: 'R2002',
          rule_label: 'Port scan',
          level: 'high',
          size: 2,
          total_events: 80,
          member_ids: ['c1|R2002|198.51.100.1|', 'c1|R2002|198.51.100.2|'],
        },
      ],
    })

    render(
      <UserContext.Provider value={ANALYST}>
        <ReviewPanel task={TASK} />
      </UserContext.Provider>,
    )

    expect(await screen.findByText('Port scan from scanner')).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: /Cluster 2 undecided/i }))
    fireEvent.click(screen.getByRole('button', { name: /Group 2 undecided/i }))

    const selectBtn = await screen.findByRole('button', { name: 'Select 2' })
    expect(selectBtn).toHaveAttribute('aria-pressed', 'false')

    fireEvent.click(selectBtn)
    const activeBtn = screen.getByRole('button', { name: '✓ Selected (2)' })
    expect(activeBtn).toHaveAttribute('aria-pressed', 'true')
    expect(activeBtn).toHaveClass('aif-btn-selected')
    expect(activeBtn.closest('.aif-card')).toHaveClass('aif-card-selected')
    expect(screen.getByText(/✓ 2 selected — use the bar below/i)).toBeInTheDocument()

    // Clicking again deselects the cluster
    fireEvent.click(activeBtn)
    expect(screen.getByRole('button', { name: 'Select 2' })).toHaveAttribute('aria-pressed', 'false')
  })

  it('collapses decided cards by default and toggles full details with Details / Compact', async () => {
    render(
      <UserContext.Provider value={ANALYST}>
        <ReviewPanel task={TASK} />
      </UserContext.Provider>,
    )

    expect(await screen.findByText('Brute force on admin')).toBeInTheDocument()
    const detailsBtn = screen.getByRole('button', { name: 'Details ▾' })
    expect(detailsBtn).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Source events (80) ▾' })).not.toBeInTheDocument()

    fireEvent.click(detailsBtn)
    expect(screen.getByRole('button', { name: 'Source events (80) ▾' })).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Compact ▴' }))
    expect(screen.queryByRole('button', { name: 'Source events (80) ▾' })).not.toBeInTheDocument()
  })
})
