import { fireEvent, render, screen } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import Reports from './Reports.jsx'

vi.mock('../api.js', () => ({
  listReports: vi.fn(),
  reportFileUrl: vi.fn((co, pj, f) => `/api/companies/${co}/projects/${pj}/report/files/${f}`),
}))

import { listReports } from '../api.js'

const FILES = [
  {
    company_id: 'co1',
    company_name: 'Acme Corp',
    project_id: 'pj1',
    project_name: 'RDS01 intrusion',
    version: 'v0.1',
    kind: 'draft',
    lang: 'th',
    file: 'v0.1-draft.docx',
    ts: '2026-12-10T01:00:00Z',
    actor_name: 'Alice',
    bytes: 12000,
    sha256: 'aaaa',
  },
  {
    company_id: 'co2',
    company_name: 'Beta Logistics',
    project_id: 'pj2',
    project_name: 'VPN spray',
    version: 'v1.0',
    kind: 'final',
    file: 'v1.0-final.pdf',
    original_name: 'Signed-Report.pdf',
    ts: '2026-12-09T01:00:00Z',
    actor_name: 'Bob',
    bytes: 25000,
    sha256: 'bbbb',
  },
]

describe('Reports filtering', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    listReports.mockResolvedValue({ files: FILES })
  })

  it('filters by customer, kind and search query and clears filters', async () => {
    render(<Reports />)

    expect(await screen.findByText('RDS01 intrusion')).toBeInTheDocument()
    expect(screen.getByText('VPN spray')).toBeInTheDocument()

    fireEvent.change(screen.getByLabelText('Customer'), { target: { value: 'co1' } })
    expect(screen.getByText('RDS01 intrusion')).toBeInTheDocument()
    expect(screen.queryByText('VPN spray')).not.toBeInTheDocument()

    fireEvent.change(screen.getByLabelText('Report kind'), { target: { value: 'final' } })
    expect(screen.getByText('No report matches these filters.')).toBeInTheDocument()

    fireEvent.click(screen.getByRole('button', { name: 'Clear' }))
    expect(screen.getByText('RDS01 intrusion')).toBeInTheDocument()
    expect(screen.getByText('VPN spray')).toBeInTheDocument()

    fireEvent.change(screen.getByLabelText('Search reports'), { target: { value: 'Signed-Report' } })
    expect(screen.queryByText('RDS01 intrusion')).not.toBeInTheDocument()
    expect(screen.getByText('VPN spray')).toBeInTheDocument()
  })
})
