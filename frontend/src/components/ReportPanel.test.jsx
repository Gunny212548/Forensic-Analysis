import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import ReportPanel from './ReportPanel.jsx'
import { UserContext } from '../permissions.js'

vi.mock('../api.js', () => ({
  getProjectGraph: vi.fn(),
  getReport: vi.fn(),
  makeReportDraft: vi.fn(),
  reportFileUrl: vi.fn((co, pj, name) => `/api/companies/${co}/projects/${pj}/report/files/${name}`),
  uploadReportFinal: vi.fn(),
}))

import { getProjectGraph, getReport, makeReportDraft } from '../api.js'

const PROJECT = { company_id: 'co1', project_id: 'pj1', name: 'IR-2026-01' }
const ANALYST = {
  email: 'analyst@company.com',
  role: 'analyst',
  permissions: ['data:read', 'case:analyze'],
  needs: {},
}

function renderPanel(user = ANALYST) {
  return render(
    <UserContext.Provider value={user}>
      <ReportPanel project={PROJECT} />
    </UserContext.Provider>,
  )
}

describe('ReportPanel language selection & badges', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    getProjectGraph.mockResolvedValue({ graph: { edges: [] } })
  })

  it('switches language to EN, sends lang="en" to makeReportDraft, and renders TH/EN badges on drafts', async () => {
    const initialReport = {
      gate: { open: true, confirmed: 3, reasons: [] },
      skeletons: { th: { file: 'th.docx' }, en: { file: 'en.docx' } },
      available_langs: ['th', 'en'],
      next_version: 'v0.3',
      drafts: [
        {
          version: 'v0.1',
          lang: 'th',
          file: 'v0.1-draft.docx',
          sha256: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
          ts: '2026-12-09T01:00:00Z',
          actor: 'analyst@company.com',
          summary: { kept: 2, refused: 0 },
          people: {},
        },
        {
          version: 'v0.2',
          lang: 'en',
          file: 'v0.2-draft.docx',
          sha256: 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
          ts: '2026-12-09T02:00:00Z',
          actor: 'analyst@company.com',
          summary: { kept: 3, refused: 0 },
          people: {},
        },
      ],
      finals: [],
    }
    getReport.mockResolvedValue(initialReport)
    makeReportDraft.mockResolvedValueOnce({ version: 'v0.3', lang: 'en', file: 'v0.3-draft.docx' })

    renderPanel()

    const thRadio = await screen.findByRole('radio', { name: 'ไทย (TH)' })
    const enRadio = screen.getByRole('radio', { name: 'English (EN)' })
    expect(thRadio).toBeEnabled()
    expect(enRadio).toBeEnabled()
    expect(thRadio).toHaveAttribute('aria-checked', 'true')

    // Latest draft (v0.2, EN) and earlier draft (v0.1, TH) both display language badges.
    expect(screen.getByText('EN')).toBeInTheDocument()
    expect(screen.getByText('TH')).toBeInTheDocument()

    // Switch to English and submit Make draft.
    fireEvent.click(enRadio)
    expect(enRadio).toHaveAttribute('aria-checked', 'true')

    fireEvent.click(screen.getByRole('button', { name: 'Make draft v0.3' }))

    await waitFor(() => expect(makeReportDraft).toHaveBeenCalledTimes(1))
    expect(makeReportDraft).toHaveBeenCalledWith(
      'co1',
      'pj1',
      expect.objectContaining({ lang: 'en' }),
      null,
      null,
    )
  })

  it('auto-selects available language and disables unavailable language with helper text', async () => {
    getReport.mockResolvedValueOnce({
      gate: { open: true, confirmed: 2, reasons: [] },
      skeletons: { th: null, en: { file: 'en.docx' } },
      available_langs: ['en'],
      next_version: 'v0.1',
      drafts: [],
      finals: [],
    })

    renderPanel()

    const thRadio = await screen.findByRole('radio', { name: 'ไทย (TH)' })
    const enRadio = screen.getByRole('radio', { name: 'English (EN)' })

    expect(thRadio).toBeDisabled()
    expect(enRadio).toBeEnabled()
    await waitFor(() => expect(enRadio).toHaveAttribute('aria-checked', 'true'))
    expect(screen.getByText(/Thai \(TH\) — upload template in Settings/)).toBeInTheDocument()
  })
})
