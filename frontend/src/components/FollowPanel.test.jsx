import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import FollowPanel from './FollowPanel.jsx'
import { UserContext } from '../permissions.js'

vi.mock('../api.js', () => ({
  getLeads: vi.fn(),
  getLeadEvents: vi.fn(),
  postEventReview: vi.fn(),
}))

import { getLeadEvents, getLeads, postEventReview } from '../api.js'

const ANALYST = {
  email: 'analyst@x.test',
  role: 'analyst',
  permissions: ['data:read', 'finding:review'],
  needs: {},
}

const TASK = { company_id: 'co1', project_id: 'pj1' }

describe('FollowPanel in-panel Back navigation', () => {
  beforeEach(() => {
    vi.clearAllMocks()
  })

  it('pushes steps onto history and returns to the previous step via Back', async () => {
    const startQuery = { start: { case_id: 'c1', key: 'R2000|1.1.1.1|adm' }, direction: 'forward', side: 'all' }
    getLeads
      .mockResolvedValueOnce({
        start: { hosts: ['rds01'], addresses: ['10.0.0.5'], accounts: ['adm'], first: '2026-12-01 10:00:00', last: '2026-12-01 10:05:00' },
        total: 1,
        leads: [
          {
            kind: 'L2',
            from: 'rds01',
            to: 'fs01',
            port: 3389,
            account: 'adm',
            count: 1,
            first: '2026-12-01 10:06:00',
            last: '2026-12-01 10:06:00',
            facts: [],
            decided: { attack: 1, unrelated: 0 },
            events: [{ case_id: 'c1', row_id: 99, status: 'Attack event' }],
          },
        ],
      })
      .mockResolvedValueOnce({
        start: { hosts: ['fs01'], addresses: [], accounts: ['adm'], first: '2026-12-01 10:06:00', last: '2026-12-01 10:06:00' },
        total: 0,
        leads: [],
      })
      .mockResolvedValueOnce({
        start: { hosts: ['rds01'], addresses: ['10.0.0.5'], accounts: ['adm'], first: '2026-12-01 10:00:00', last: '2026-12-01 10:05:00' },
        total: 1,
        leads: [],
      })

    render(
      <UserContext.Provider value={ANALYST}>
        <FollowPanel task={TASK} start={startQuery} label="FD-1 R2000 1.1.1.1" onClose={vi.fn()} />
      </UserContext.Provider>,
    )

    expect(await screen.findByText(/From FD-1 R2000 1\.1\.1\.1/)).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: '← Back' })).not.toBeInTheDocument()

    fireEvent.click(screen.getByRole('button', { name: /What happened next/ }))

    expect(await screen.findByText(/Follow · Step 2/)).toBeInTheDocument()
    expect(screen.getByText(/From Sign-in rds01 -> fs01/)).toBeInTheDocument()

    fireEvent.click(screen.getByRole('button', { name: '← Back' }))
    await waitFor(() => expect(getLeads).toHaveBeenCalledTimes(3))
    expect(screen.queryByRole('button', { name: '← Back' })).not.toBeInTheDocument()
    expect(screen.getByText(/From FD-1 R2000 1\.1\.1\.1/)).toBeInTheDocument()
  })

  it('disables action buttons and shows lock note when closedReason is set', async () => {
    const startQuery = { start: { events: [{ case_id: 'c1', row_id: 7 }] }, direction: 'forward', side: 'all' }
    getLeads.mockResolvedValueOnce({
      start: { hosts: ['h1'], addresses: [], accounts: [], first: '2026-12-01 10:00:00', last: '2026-12-01 10:00:00' },
      total: 1,
      leads: [
        {
          kind: 'L1',
          from: '10.0.0.1',
          to: '10.0.0.2',
          port: 445,
          account: '',
          count: 1,
          first: '2026-12-01 10:01:00',
          last: '2026-12-01 10:01:00',
          facts: [],
          decided: { attack: 0, unrelated: 0 },
          events: [{ case_id: 'c1', row_id: 8, status: null }],
        },
      ],
    })
    getLeadEvents.mockResolvedValueOnce({ events: [{ case_id: 'c1', row_id: 7, status: null }] })

    render(
      <UserContext.Provider value={ANALYST}>
        <FollowPanel
          task={TASK}
          start={startQuery}
          label="row 7"
          closedReason="This task is closed - reopen it to make changes."
          onClose={vi.fn()}
        />
      </UserContext.Provider>,
    )

    expect(await screen.findByText('This task is closed - reopen it to make changes.')).toBeInTheDocument()
    for (const btn of screen.getAllByRole('button', { name: 'Attack event' })) {
      expect(btn).toBeDisabled()
    }
    expect(screen.getByRole('button', { name: 'Not related' })).toBeDisabled()
  })

  it('shows starting row status and updates it after marking Attack event', async () => {
    const startQuery = { start: { events: [{ case_id: 'c1', row_id: 12 }] }, direction: 'forward', side: 'all' }
    getLeads.mockResolvedValue({
      start: { hosts: ['h1'], addresses: [], accounts: [], first: '2026-12-01 10:00:00', last: '2026-12-01 10:00:00' },
      total: 0,
      leads: [],
    })
    getLeadEvents
      .mockResolvedValueOnce({ events: [{ case_id: 'c1', row_id: 12, status: null }] })
      .mockResolvedValueOnce({ events: [{ case_id: 'c1', row_id: 12, status: 'Attack event' }] })
    postEventReview.mockResolvedValueOnce({ entry: {} })

    render(
      <UserContext.Provider value={ANALYST}>
        <FollowPanel task={TASK} start={startQuery} label="row 12" onClose={vi.fn()} />
      </UserContext.Provider>,
    )

    expect(await screen.findByText('Not marked')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Undo' })).toBeDisabled()

    fireEvent.click(screen.getByRole('button', { name: 'Attack event' }))
    await waitFor(() => expect(postEventReview).toHaveBeenCalledTimes(1))
    expect(await screen.findByText('Attack event', { selector: '.rv-status' })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Undo' })).toBeEnabled()
  })
})
