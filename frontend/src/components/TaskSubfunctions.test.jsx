import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import Evidence from './Evidence.jsx'
import ProfilePanel from './ProfilePanel.jsx'
import Reprocess from './Reprocess.jsx'
import ReportPanel from './ReportPanel.jsx'
import { RiskTables } from './RiskTables.jsx'
import RuleCard from './RuleCard.jsx'
import { InferredMappingPanel, PeerReviewPanel, RareCommandsPanel } from './AiForensicPanels.jsx'
import { UserContext } from '../permissions.js'

vi.mock('../api.js', () => ({
  getCustody: vi.fn(),
  getProfile: vi.fn(),
  getRule: vi.fn(() => Promise.resolve({ title: '' })),
  verifyEvidence: vi.fn(),
  reprocessCase: vi.fn(),
  getReport: vi.fn(),
  getProjectGraph: vi.fn(),
  makeReportDraft: vi.fn(),
  reportFileUrl: vi.fn(() => '/api/report/file'),
  uploadReportFinal: vi.fn(),
  confirmInferredMapping: vi.fn(),
  correctInferredMapping: vi.fn(),
  rejectInferredMapping: vi.fn(),
  askAiInferredMapping: vi.fn(),
  analyzeRareCommands: vi.fn(),
  tagRareCommands: vi.fn(),
  explainSingleCommand: vi.fn(),
  applyParserProfile: vi.fn(),
  draftParserProfile: vi.fn(),
  postEventReview: vi.fn(),
  runClusterTriage: vi.fn(),
  runCopilotInvestigate: vi.fn(),
  runPeerReview: vi.fn(),
  runRuleOptimize: vi.fn(),
}))

import {
  analyzeRareCommands,
  explainSingleCommand,
  getCustody,
  getProfile,
  getProjectGraph,
  getReport,
  getRule,
  makeReportDraft,
  rejectInferredMapping,
  tagRareCommands,
} from '../api.js'

const ANALYST = {
  email: 'analyst@x.test',
  role: 'analyst',
  permissions: ['data:read', 'case:analyze', 'case:reprocess', 'evidence:verify', 'finding:review'],
  needs: {},
}

describe('Task sub-function fixes', () => {
  beforeEach(() => {
    vi.clearAllMocks()
  })

  it('renders readable labels and details for newer custody actions in Evidence', async () => {
    getCustody.mockResolvedValueOnce({
      evidence: { sha256: 'abc123', bytes: 1024, recorded_at: '2026-12-10T01:00:00Z', recorded_by: 'a@x.test' },
      chain_intact: true,
      standards: [],
      entries: [
        { seq: 1, ts: '2026-12-10T01:00:00Z', action: 'mapping_confirmed', actor: 'a@x.test', profile_name: 'Custom App CSV', fields: ['ts', 'srcip'] },
        { seq: 2, ts: '2026-12-10T01:01:00Z', action: 'custom_parser_applied', actor: 'a@x.test', profile_name: 'Nginx JSON', kind: 'json' },
        { seq: 3, ts: '2026-12-10T01:02:00Z', action: 'moved', actor: 'm@x.test', from_name: 'Old Task', to_name: 'New Task' },
        { seq: 4, ts: '2026-12-10T01:03:00Z', action: 'requeued', actor: 'system', attempts: 1, reason: 'restart' },
      ],
    })

    render(
      <UserContext.Provider value={ANALYST}>
        <Evidence caseId="c1" />
      </UserContext.Provider>,
    )

    expect(await screen.findByText('Mapping confirmed')).toBeInTheDocument()
    expect(screen.getByText('Custom App CSV · 2 fields')).toBeInTheDocument()
    expect(screen.getByText('Custom parser profile applied')).toBeInTheDocument()
    expect(screen.getByText('Nginx JSON · json')).toBeInTheDocument()
    expect(screen.getByText('Moved between tasks')).toBeInTheDocument()
    expect(screen.getByText('Old Task → New Task')).toBeInTheDocument()
    expect(screen.getByText('Re-queued after restart')).toBeInTheDocument()
  })

  it('requires inline confirmation before rejecting an inferred mapping and respects lockedReason', async () => {
    rejectInferredMapping.mockResolvedValueOnce({ reprocessed: false })
    const manifest = {
      mapping: {
        basis: 'inferred',
        kind: 'csv',
        name: 'custom.csv',
        fields: { ts: 'time' },
      },
    }

    const { rerender } = render(
      <UserContext.Provider value={ANALYST}>
        <InferredMappingPanel caseId="c1" manifest={manifest} canEdit onUpdated={vi.fn()} />
      </UserContext.Provider>,
    )

    fireEvent.click(screen.getByRole('button', { name: 'Reject (keep as evidence)' }))
    expect(rejectInferredMapping).not.toHaveBeenCalled()
    expect(screen.getByText(/Drops inferred findings/)).toBeInTheDocument()

    fireEvent.click(screen.getByRole('button', { name: 'Confirm reject' }))
    await waitFor(() => expect(rejectInferredMapping).toHaveBeenCalledTimes(1))

    rerender(
      <UserContext.Provider value={ANALYST}>
        <InferredMappingPanel
          caseId="c1"
          manifest={manifest}
          canEdit
          lockedReason="This task is closed - reopen it to make changes."
          onUpdated={vi.fn()}
        />
      </UserContext.Provider>,
    )
    expect(screen.getByRole('button', { name: 'Confirm mapping' })).toBeDisabled()
    expect(screen.getByRole('button', { name: 'Reject (keep as evidence)' })).toBeDisabled()
  })

  it('disables Reprocess when closedReason is set', () => {
    render(
      <UserContext.Provider value={ANALYST}>
        <Reprocess
          caseId="c1"
          ingest={{ status: 'ready' }}
          closedReason="This task is closed - reopen it to make changes."
          onReprocessed={vi.fn()}
        />
      </UserContext.Provider>,
    )
    expect(screen.getByRole('button', { name: 'Re-process' })).toBeDisabled()
  })

  it('notifies parent via onChanged after making a draft and reloads when version changes', async () => {
    const onChanged = vi.fn()
    getReport.mockResolvedValue({
      gate: { open: true, confirmed: 2, reasons: [] },
      available_langs: ['en'],
      next_version: '1.0',
      drafts: [],
      finals: [],
    })
    getProjectGraph.mockResolvedValue({ graph: { edges: [] } })
    makeReportDraft.mockResolvedValueOnce({ version: '1.0', lang: 'en' })

    const project = { company_id: 'co1', project_id: 'pj1', name: 'IR-1' }
    const { rerender } = render(
      <UserContext.Provider value={ANALYST}>
        <ReportPanel project={project} version={0} onChanged={onChanged} />
      </UserContext.Provider>,
    )

    const makeBtn = await screen.findByRole('button', { name: 'Make draft 1.0' })
    await waitFor(() => expect(makeBtn).toBeEnabled())
    fireEvent.click(makeBtn)
    await waitFor(() => expect(makeReportDraft).toHaveBeenCalledTimes(1))
    await waitFor(() => expect(onChanged).toHaveBeenCalledTimes(1))

    const callsBefore = getReport.mock.calls.length
    rerender(
      <UserContext.Provider value={ANALYST}>
        <ReportPanel project={project} version={1} onChanged={onChanged} />
      </UserContext.Provider>,
    )
    await waitFor(() => expect(getReport.mock.calls.length).toBeGreaterThan(callsBefore))
  })

  it('omits duplicate Report Section heading when embedded and displays file name in ProfilePanel', async () => {
    getReport.mockResolvedValueOnce({
      gate: { open: true, confirmed: 1, reasons: [] },
      available_langs: ['en'],
      next_version: '1.0',
      drafts: [],
      finals: [],
    })
    getProjectGraph.mockResolvedValueOnce({ graph: { edges: [] } })
    getProfile.mockResolvedValueOnce({
      events: 5,
      first_seen: '2026-12-01 10:00:00',
      last_seen: '2026-12-01 10:05:00',
      days_active: 1,
      hours_active: [10],
      sign_ins: 'No sign-in events',
      traffic: 'No traffic events',
    })

    const project = { company_id: 'co1', project_id: 'pj1', name: 'IR-1' }
    render(
      <UserContext.Provider value={ANALYST}>
        <ReportPanel project={project} embedded />
        <ProfilePanel caseId="c1" caseFile="fw.csv" kind="source" value="198.51.100.5" onClose={vi.fn()} />
      </UserContext.Provider>,
    )

    expect(await screen.findByRole('button', { name: 'Make draft 1.0' })).toBeInTheDocument()
    expect(screen.queryByRole('heading', { name: 'Report' })).not.toBeInTheDocument()
    expect(await screen.findByText('fw.csv')).toBeInTheDocument()
  })

  it('shows truncation count in RiskTables, disables PeerReviewPanel when no confirmed findings, and resets RuleCard on rid change', async () => {
    const sources = Array.from({ length: 8 }, (_, i) => ({
      entity: `198.51.100.${i + 1}`,
      score: 100 - i,
      findings: 3,
      rules: ['R2000'],
    }))
    let resolveSecond
    getRule.mockImplementation((rid) => {
      if (rid === 'SIGMA-1') {
        return Promise.resolve({
          origin: 'SigmaHQ',
          rid: 'SIGMA-1',
          id: '1',
          title: 'First rule',
          status: 'stable',
          level: 'high',
          description: 'First desc',
          falsepositives: [],
          tags: [],
          references: [],
        })
      }
      if (rid === 'SIGMA-2') return new Promise((r) => { resolveSecond = r })
      return Promise.resolve({ title: '' })
    })

    const { rerender } = render(
      <UserContext.Provider value={ANALYST}>
        <RiskTables risk={{ sources }} />
        <PeerReviewPanel companyId="co1" projectId="pj1" hasConfirmed={false} />
        <RuleCard rid="SIGMA-1" />
      </UserContext.Provider>,
    )

    expect(screen.getByText(/top 6 of 8/)).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Run peer review' })).toBeDisabled()
    expect(screen.getByText(/Confirm at least one attack event/)).toBeInTheDocument()
    expect(await screen.findByText('First rule')).toBeInTheDocument()

    rerender(
      <UserContext.Provider value={ANALYST}>
        <RiskTables risk={{ sources }} />
        <PeerReviewPanel companyId="co1" projectId="pj1" hasConfirmed={false} />
        <RuleCard rid="SIGMA-2" />
      </UserContext.Provider>,
    )
    expect(screen.queryByText('First rule')).not.toBeInTheDocument()
    expect(screen.getByText('Loading rule...')).toBeInTheDocument()
    resolveSecond({
      origin: 'SigmaHQ',
      rid: 'SIGMA-2',
      id: '2',
      title: 'Second rule',
      status: 'stable',
      level: 'high',
      description: 'Second desc',
      falsepositives: [],
      tags: [],
      references: [],
    })
    expect(await screen.findByText('Second rule')).toBeInTheDocument()
  })

  it('detects suspicious & decoded commands deterministically without invoking AI', async () => {
    const onFollowEvent = vi.fn()
    analyzeRareCommands.mockResolvedValueOnce({
      stats: { total_command_rows: 100, unique_templates: 2, baseline_filtered: 0, rare_count: 2 },
      commands: [
        {
          template_id: 'C1',
          image: 'powershell.exe',
          sample_command: 'powershell -enc d2hvYW1p',
          decoded_command: 'whoami /all',
          total_count: 1,
          host_count: 1,
          day_count: 1,
          hosts: ['WS01'],
          accounts: ['alice'],
          first_ts: '2026-10-01 03:00:00',
          has_finding: true,
          samples: [{ case_id: 'case-1', row_id: 10 }],
        },
      ],
      ai_meta: { status: 'skipped' },
    })

    render(
      <UserContext.Provider value={ANALYST}>
        <RareCommandsPanel companyId="co1" projectId="pj1" onFollowEvent={onFollowEvent} />
      </UserContext.Provider>,
    )

    fireEvent.click(screen.getByRole('button', { name: 'Scan suspicious commands' }))
    expect(await screen.findByText('Decoded: whoami /all')).toBeInTheDocument()
    expect(analyzeRareCommands).toHaveBeenCalledTimes(1)
    expect(analyzeRareCommands).toHaveBeenCalledWith('co1', 'pj1', expect.objectContaining({ useLlm: false }))
    expect(tagRareCommands).not.toHaveBeenCalled()
    expect(explainSingleCommand).not.toHaveBeenCalled()
    expect(screen.queryByRole('button', { name: /Explain \(AI\)/i })).not.toBeInTheDocument()

    fireEvent.click(screen.getByRole('button', { name: 'Follow from here ▸' }))
    expect(onFollowEvent).toHaveBeenCalledWith({ case_id: 'case-1', row_id: 10 }, 'C1 WS01')
  })
})
