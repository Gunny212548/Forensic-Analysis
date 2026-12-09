import { act, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import Findings from './Findings.jsx'

vi.mock('../api.js', () => ({
  listCompanies: vi.fn(),
  listFindings: vi.fn(),
  listProjects: vi.fn(),
}))

import { listCompanies, listFindings, listProjects } from '../api.js'

function deferred() {
  let resolve
  let reject
  const promise = new Promise((res, rej) => {
    resolve = res
    reject = rej
  })
  return { promise, resolve, reject }
}

function makePayload(findingName) {
  return {
    total: 1,
    offset: 0,
    limit: 50,
    scope_total: 1,
    undecided_count: 1,
    by_severity: { critical: 1, high: 0 },
    by_decision: { Unreviewed: 1, Accepted: 0, Modified: 0, Rejected: 0 },
    areas: [],
    rows: [
      {
        case_id: 'c1',
        key: findingName,
        fd: 'FD-2026-0001',
        name: findingName,
        descr: findingName,
        host: 'srv01',
        company_name: 'Acme',
        project_name: 'IR-1',
        level: 'critical',
        review: 'Unreviewed',
        log_type: 'Windows',
        source_file: 'sec.evtx',
        detected: '2026-12-01 10:00:00+07:00',
      },
    ],
  }
}

describe('Findings async race guard', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    listCompanies.mockResolvedValue([{ company_id: 'co1', name: 'Acme' }])
    listProjects.mockResolvedValue([])
  })

  it('aborts the superseded request with AbortError without showing an error alert, keeping fresh results', async () => {
    const initial = deferred()
    listFindings.mockReturnValueOnce(initial.promise)

    render(<Findings param={null} />)

    await waitFor(() => expect(listFindings).toHaveBeenCalledTimes(1))
    await act(async () => {
      initial.resolve(makePayload('Initial finding'))
    })
    expect(await screen.findByText('Initial finding')).toBeInTheDocument()

    // Simulate two rapid filter clicks where the first request rejects with AbortError
    // as real fetch() does when its AbortSignal fires.
    const fastReq = deferred()
    const filterSignals = []
    listFindings.mockImplementation(({ signal }) => {
      filterSignals.push(signal)
      if (filterSignals.length === 1) {
        return new Promise((_res, rej) => {
          signal?.addEventListener(
            'abort',
            () => {
              const err = new Error('The operation was aborted')
              err.name = 'AbortError'
              rej(err)
            },
            { once: true },
          )
        })
      }
      return fastReq.promise
    })

    fireEvent.click(screen.getByTitle('Show only Critical findings'))
    await waitFor(() => expect(filterSignals).toHaveLength(1))

    fireEvent.click(screen.getByTitle('Show only High findings'))
    await waitFor(() => expect(filterSignals).toHaveLength(2))

    expect(filterSignals[0].aborted).toBe(true)
    expect(filterSignals[1].aborted).toBe(false)

    await act(async () => {
      fastReq.resolve(makePayload('Fresh High Finding'))
    })

    expect(await screen.findByText('Fresh High Finding')).toBeInTheDocument()
    expect(screen.queryByRole('alert')).not.toBeInTheDocument()
  })
})
