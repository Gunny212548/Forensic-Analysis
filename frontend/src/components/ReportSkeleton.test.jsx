import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import ReportSkeleton from './ReportSkeleton.jsx'

vi.mock('../api.js', () => ({
  getReportSkeleton: vi.fn(),
  uploadReportSkeleton: vi.fn(),
}))

import { getReportSkeleton, uploadReportSkeleton } from '../api.js'

const TH_ENTRY = {
  seq: 1,
  lang: 'th',
  file: 'forensic-report-template-th.docx',
  sha256: '1111111111111111111111111111111111111111111111111111111111111111',
  bytes: 53361,
  ts: '2026-12-09T03:00:00Z',
  actor: 'admin@company.com',
}

const EN_ENTRY = {
  seq: 2,
  lang: 'en',
  file: 'forensic-report-template-en.docx',
  sha256: '2222222222222222222222222222222222222222222222222222222222222222',
  bytes: 50646,
  ts: '2026-12-09T03:05:00Z',
  actor: 'admin@company.com',
}

describe('ReportSkeleton (TH & EN slots)', () => {
  beforeEach(() => {
    vi.clearAllMocks()
  })

  it('renders both TH and EN slots and uploads an EN template with lang="en"', async () => {
    getReportSkeleton
      .mockResolvedValueOnce({
        current: TH_ENTRY,
        by_lang: { th: TH_ENTRY, en: null },
        languages: ['th', 'en'],
        history: [TH_ENTRY],
        tags: { customer: 'Customer name' },
        required: ['customer'],
        max_bytes: 20 * 1024 * 1024,
      })
      .mockResolvedValueOnce({
        current: EN_ENTRY,
        by_lang: { th: TH_ENTRY, en: EN_ENTRY },
        languages: ['th', 'en'],
        history: [EN_ENTRY, TH_ENTRY],
        tags: { customer: 'Customer name' },
        required: ['customer'],
        max_bytes: 20 * 1024 * 1024,
      })
    uploadReportSkeleton.mockResolvedValueOnce(EN_ENTRY)

    render(<ReportSkeleton />)

    expect(await screen.findByText('Thai (TH)')).toBeInTheDocument()
    expect(screen.getByText('English (EN)')).toBeInTheDocument()
    expect(screen.getByText('In use')).toBeInTheDocument()
    expect(screen.getByText('Not uploaded')).toBeInTheDocument()
    expect(screen.getAllByText('forensic-report-template-th.docx').length).toBeGreaterThanOrEqual(1)

    const enInput = screen.getByLabelText('Upload English (EN) skeleton')
    const file = new File(['docx-bytes'], 'forensic-report-template-en.docx', {
      type: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
    })
    fireEvent.change(enInput, { target: { files: [file] } })
    fireEvent.click(screen.getByRole('button', { name: 'Upload EN' }))

    await waitFor(() => expect(uploadReportSkeleton).toHaveBeenCalledWith(file, 'en'))
    expect(await screen.findByRole('status')).toHaveTextContent(
      'forensic-report-template-en.docx is now the active English (EN) skeleton',
    )

    // Both slots are now active and both entries appear in history with TH/EN badges.
    await waitFor(() => expect(screen.getAllByText('In use')).toHaveLength(2))
    expect(screen.getByText('Skeleton history (2)')).toBeInTheDocument()
    expect(screen.getByText('TH')).toBeInTheDocument()
    expect(screen.getByText('EN')).toBeInTheDocument()
  })
})
