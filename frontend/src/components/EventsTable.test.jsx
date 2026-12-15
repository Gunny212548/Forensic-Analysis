import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import EventsTable from './EventsTable.jsx'

vi.mock('../api.js', () => ({
  getEvents: vi.fn(),
  getTaskEvents: vi.fn(),
}))

import { getTaskEvents } from '../api.js'

const TASK = { company_id: 'co1', project_id: 'pj1' }

const PAGE = {
  events: [
    {
      case_id: 'c1',
      case_file: 'fw.csv',
      row_id: 1,
      ts: '2026-12-01 10:00:00+07:00',
      hostname: 'fw01',
      srcip: '198.51.100.5',
      dstip: '10.0.0.10',
      username: 'alice',
      event: 'Connection opened',
      verdict: 'allow',
      raw: 'raw line 1',
    },
  ],
  total: 1,
  total_rows: 1,
  flagged_count: 0,
  ts_first: '2026-12-01 10:00:00+07:00',
  ts_last: '2026-12-02 10:00:00+07:00',
  cases: [
    { case_id: 'c1', case_file: 'fw.csv' },
    { case_id: 'c2', case_file: 'auth.log' },
  ],
}

describe('EventsTable search and file filter', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    globalThis.ResizeObserver = class {
      observe() {}
      disconnect() {}
    }
    getTaskEvents.mockResolvedValue(PAGE)
  })

  it('passes search query q and caseId file filter to getTaskEvents and resets with Clear', async () => {
    render(<EventsTable task={TASK} order="time" />)

    await waitFor(() => expect(getTaskEvents).toHaveBeenCalledTimes(1))
    expect(await screen.findByLabelText('Evidence file')).toBeInTheDocument()
    const fileLink = await screen.findByRole('link', { name: 'fw.csv' })
    expect(fileLink).toHaveAttribute('href', '#/tasks/co1/pj1/cases/c1')

    fireEvent.change(screen.getByLabelText('Evidence file'), { target: { value: 'c2' } })
    await waitFor(() =>
      expect(getTaskEvents).toHaveBeenLastCalledWith(
        'co1',
        'pj1',
        expect.objectContaining({ caseId: 'c2', q: '' }),
      ),
    )

    fireEvent.change(screen.getByLabelText('Search events'), { target: { value: '198.51.100.5' } })
    fireEvent.click(screen.getByRole('button', { name: 'Filter' }))
    await waitFor(() =>
      expect(getTaskEvents).toHaveBeenLastCalledWith(
        'co1',
        'pj1',
        expect.objectContaining({ caseId: 'c2', q: '198.51.100.5' }),
      ),
    )

    fireEvent.click(screen.getByRole('button', { name: 'Clear' }))
    await waitFor(() =>
      expect(getTaskEvents).toHaveBeenLastCalledWith(
        'co1',
        'pj1',
        expect.objectContaining({ caseId: '', q: '', since: '', until: '' }),
      ),
    )
  })

  it('anchors + and − adjustments on From and shifts the window with ‹ / ›', async () => {
    render(<EventsTable task={TASK} order="time" />)
    await waitFor(() => expect(getTaskEvents).toHaveBeenCalledTimes(1))

    // Step dropdown displays plain durations without ±
    expect(screen.getByRole('option', { name: '15m' })).toBeInTheDocument()
    expect(screen.getByRole('option', { name: '1h' })).toBeInTheDocument()

    // From = 06:00, To empty, +15m -> From stays 06:00, To becomes 06:15
    fireEvent.change(screen.getByLabelText('From'), { target: { value: '2026-12-01T06:00:00' } })
    fireEvent.click(screen.getByRole('button', { name: 'Add time step' }))
    await waitFor(() =>
      expect(getTaskEvents).toHaveBeenLastCalledWith(
        'co1',
        'pj1',
        expect.objectContaining({ since: '2026-12-01T06:00:00', until: '2026-12-01T06:15:00' }),
      ),
    )

    // Click +15m again -> cumulative on To: 06:00 to 06:30
    fireEvent.click(screen.getByRole('button', { name: 'Add time step' }))
    await waitFor(() =>
      expect(getTaskEvents).toHaveBeenLastCalledWith(
        'co1',
        'pj1',
        expect.objectContaining({ since: '2026-12-01T06:00:00', until: '2026-12-01T06:30:00' }),
      ),
    )

    // Subtract 15m -> 06:00 to 06:15
    fireEvent.click(screen.getByRole('button', { name: 'Subtract time step' }))
    await waitFor(() =>
      expect(getTaskEvents).toHaveBeenLastCalledWith(
        'co1',
        'pj1',
        expect.objectContaining({ since: '2026-12-01T06:00:00', until: '2026-12-01T06:15:00' }),
      ),
    )

    // Subtract 15m again -> To reaches From (06:00 to 06:00)
    fireEvent.click(screen.getByRole('button', { name: 'Subtract time step' }))
    await waitFor(() =>
      expect(getTaskEvents).toHaveBeenLastCalledWith(
        'co1',
        'pj1',
        expect.objectContaining({ since: '2026-12-01T06:00:00', until: '2026-12-01T06:00:00' }),
      ),
    )

    // Subtract 15m when To == From -> steps back before From: 05:45 to 06:00
    fireEvent.click(screen.getByRole('button', { name: 'Subtract time step' }))
    await waitFor(() =>
      expect(getTaskEvents).toHaveBeenLastCalledWith(
        'co1',
        'pj1',
        expect.objectContaining({ since: '2026-12-01T05:45:00', until: '2026-12-01T06:00:00' }),
      ),
    )

    // Shift later by 1h -> 06:45 to 07:00
    fireEvent.change(screen.getByLabelText('Time range step'), { target: { value: '3600' } })
    fireEvent.click(screen.getByRole('button', { name: 'Shift time range later' }))
    await waitFor(() =>
      expect(getTaskEvents).toHaveBeenLastCalledWith(
        'co1',
        'pj1',
        expect.objectContaining({ since: '2026-12-01T06:45:00', until: '2026-12-01T07:00:00' }),
      ),
    )

    // Clear To, set From = 06:00, +1h -> 06:00 to 07:00
    fireEvent.change(screen.getByLabelText('From'), { target: { value: '2026-12-01T06:00:00' } })
    fireEvent.change(screen.getByLabelText('To'), { target: { value: '' } })
    fireEvent.click(screen.getByRole('button', { name: 'Add time step' }))
    await waitFor(() =>
      expect(getTaskEvents).toHaveBeenLastCalledWith(
        'co1',
        'pj1',
        expect.objectContaining({ since: '2026-12-01T06:00:00', until: '2026-12-01T07:00:00' }),
      ),
    )

    // Clear To, From = 06:00, −1h -> 05:00 to 06:00
    fireEvent.change(screen.getByLabelText('To'), { target: { value: '' } })
    fireEvent.click(screen.getByRole('button', { name: 'Subtract time step' }))
    await waitFor(() =>
      expect(getTaskEvents).toHaveBeenLastCalledWith(
        'co1',
        'pj1',
        expect.objectContaining({ since: '2026-12-01T05:00:00', until: '2026-12-01T06:00:00' }),
      ),
    )
  })
})
