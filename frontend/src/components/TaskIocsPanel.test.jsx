import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'

vi.mock('../api.js', async (importOriginal) => {
  const actual = await importOriginal()
  return {
    ...actual,
    getTaskIocs: vi.fn(),
    lookupEnrichment: vi.fn(),
  }
})

import { getTaskIocs, lookupEnrichment } from '../api.js'
import TaskIocsPanel from './TaskIocsPanel.jsx'

const PROJECT = { company_id: 'co-1', project_id: 'pj-1', name: 'Q3 Breach' }
const hrefOf = (step) => `#/tasks/co-1/pj-1/${step}`

const CONFIRMED_DATA = {
  company_id: 'co-1',
  project_id: 'pj-1',
  project_name: 'Q3 Breach',
  scope: 'confirmed',
  total: 3,
  counts: { ip: 1, domain: 1, url: 0, hash: 1, account: 0, host: 0 },
  intel_matches: 1,
  undecided: 2,
  confirmed_findings: 1,
  confirmed_leads: 0,
  inferred_files: [],
  iocs: [
    {
      type: 'ip',
      value: '1.2.3.4',
      defanged: '1[.]2[.]3[.]4',
      subtype: 'external',
      roles: ['source'],
      ports: [443],
      events: 5,
      files: [{ case_id: 'c-1', case_file: 'fw.log' }],
      file_count: 1,
      first_seen: '2026-06-01 08:00:00',
      last_seen: '2026-06-01 08:10:00',
      rules: ['R3001'],
      fds: ['FD-001'],
      from_lead: false,
      intel: { source: 'feodo', note: 'C2 botnet' },
      enrichable: true,
    },
    {
      type: 'domain',
      value: 'c2.badhost.net',
      defanged: 'c2[.]badhost[.]net',
      subtype: 'external',
      roles: [],
      ports: [],
      events: 2,
      files: [{ case_id: 'c-1', case_file: 'fw.log' }],
      file_count: 1,
      first_seen: '2026-06-01 08:05:00',
      last_seen: '2026-06-01 08:05:00',
      rules: ['R3001'],
      fds: ['FD-001'],
      from_lead: false,
      intel: null,
      enrichable: true,
    },
    {
      type: 'hash',
      value: 'a'.repeat(64),
      defanged: 'a'.repeat(64),
      subtype: 'SHA256',
      roles: [],
      ports: [],
      events: 1,
      files: [{ case_id: 'c-2', case_file: 'sysmon.evtx' }],
      file_count: 1,
      first_seen: '2026-06-01 08:06:00',
      last_seen: '2026-06-01 08:06:00',
      rules: [],
      fds: [],
      from_lead: true,
      intel: null,
      enrichable: true,
    },
  ],
}

const FLAGGED_DATA = {
  ...CONFIRMED_DATA,
  scope: 'flagged',
  total: 4,
  counts: { ip: 2, domain: 1, url: 0, hash: 1, account: 0, host: 0 },
  iocs: [
    ...CONFIRMED_DATA.iocs,
    {
      type: 'ip',
      value: '10.0.0.50',
      defanged: '10[.]0[.]0[.]50',
      subtype: 'internal',
      roles: ['destination'],
      ports: [22],
      events: 3,
      files: [{ case_id: 'c-1', case_file: 'fw.log' }],
      file_count: 1,
      first_seen: '2026-06-01 09:00:00',
      last_seen: '2026-06-01 09:01:00',
      rules: ['R2002'],
      fds: ['FD-002'],
      from_lead: false,
      intel: null,
      enrichable: false,
    },
  ],
}

describe('TaskIocsPanel', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    getTaskIocs.mockImplementation((_co, _pj, { scope }) =>
      Promise.resolve(scope === 'flagged' ? FLAGGED_DATA : CONFIRMED_DATA),
    )
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText: vi.fn().mockResolvedValue(undefined) },
      configurable: true,
    })
  })

  it('renders confirmed IOCs without Actions column, copies on indicator click, and supports defang, kind filter, and export links', async () => {
    render(<TaskIocsPanel project={PROJECT} hrefOf={hrefOf} />)

    const ipBtn = await screen.findByRole('button', { name: '1.2.3.4' })
    expect(screen.queryByRole('columnheader', { name: 'Actions' })).not.toBeInTheDocument()
    expect(screen.getByText(/Offline feed: feodo/)).toBeInTheDocument()
    expect(screen.getByText('c2.badhost.net')).toBeInTheDocument()
    expect(screen.getByText('Lead')).toBeInTheDocument()

    // Clicking the IP directly copies it and shows ✓ Copied feedback
    fireEvent.click(ipBtn)
    await waitFor(() => {
      expect(navigator.clipboard.writeText).toHaveBeenCalledWith('1.2.3.4')
    })
    expect(screen.getByText('✓ Copied')).toBeInTheDocument()

    // Defang toggle updates displayed values and export URLs
    fireEvent.click(screen.getByLabelText(/Defang/i))
    expect(screen.getByRole('button', { name: '1[.]2[.]3[.]4' })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'c2[.]badhost[.]net' })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Export CSV' })).toHaveAttribute(
      'href',
      '/api/companies/co-1/projects/pj-1/iocs/export?format=csv&scope=confirmed&defang=true',
    )
    expect(screen.getByRole('link', { name: 'STIX 2.1' })).toHaveAttribute(
      'href',
      '/api/companies/co-1/projects/pj-1/iocs/export?format=stix&scope=confirmed',
    )

    // Copy list copies defanged values
    fireEvent.click(screen.getByRole('button', { name: /Copy list \(3\)/i }))
    await waitFor(() => {
      expect(navigator.clipboard.writeText).toHaveBeenCalledWith(
        `1[.]2[.]3[.]4\nc2[.]badhost[.]net\n${'a'.repeat(64)}`,
      )
    })

    // Kind filter narrows rows and updates TXT export href
    fireEvent.click(screen.getByRole('button', { name: /^Domain/i }))
    expect(screen.queryByRole('button', { name: '1[.]2[.]3[.]4' })).not.toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'c2[.]badhost[.]net' })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Export TXT' })).toHaveAttribute(
      'href',
      '/api/companies/co-1/projects/pj-1/iocs/export?format=txt&scope=confirmed&kind=domain&defang=true',
    )

    // Clear resets kind & search
    fireEvent.click(screen.getByRole('button', { name: 'Clear' }))
    expect(screen.getByRole('button', { name: '1[.]2[.]3[.]4' })).toBeInTheDocument()
  })

  it('switches to All flagged scope and runs on-demand VT/AbuseIPDB enrichment', async () => {
    lookupEnrichment.mockResolvedValue({
      indicator: '1.2.3.4',
      kind: 'ip',
      status: 'ok',
      summary: { risk: 'malicious' },
      providers: {
        virustotal: { status: 'ok', malicious: 12, total_engines: 90, country: 'NL' },
      },
    })

    render(<TaskIocsPanel project={PROJECT} hrefOf={hrefOf} />)
    expect(await screen.findByText('1.2.3.4')).toBeInTheDocument()

    // Undecided banner offers quick switch to All flagged
    fireEvent.click(screen.getByRole('button', { name: 'Preview all flagged' }))
    expect(await screen.findByText('10.0.0.50')).toBeInTheDocument()
    expect(getTaskIocs).toHaveBeenCalledWith('co-1', 'pj-1', expect.objectContaining({ scope: 'flagged' }))

    // Trigger inline enrichment on first row
    const enrichBtns = screen.getAllByRole('button', { name: 'Check VT / AbuseIPDB' })
    expect(enrichBtns).toHaveLength(3) // internal IP 10.0.0.50 is not enrichable
    fireEvent.click(enrichBtns[0])

    expect(await screen.findByText('Malicious')).toBeInTheDocument()
    expect(screen.getByText(/12\/90/)).toBeInTheDocument()
    expect(lookupEnrichment).toHaveBeenCalledWith('1.2.3.4', {
      companyId: 'co-1',
      caseId: 'c-1',
      bypassCache: false,
    })
  })
})
