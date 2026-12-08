import { useCallback, useEffect, useState } from 'react'
import { getCase, getIngest, saveProvenance } from '../api.js'
import { fmtNum, fmtTime, statusOf } from '../format.js'
import { Empty, SeverityPill } from './common.jsx'
import { Section } from './cards.jsx'
import EventsTable from './EventsTable.jsx'
import MappingNote, { filesByLogSource } from './Mapping.jsx'
import Evidence from './Evidence.jsx'
import Reprocess, { Method } from './Reprocess.jsx'
import { Detection, Lines, Periods, Sigma } from './Period.jsx'
import Veris from './Veris.jsx'
import DeleteCase from './DeleteCase.jsx'
import { InferredMappingPanel, ParserDraftPanel } from './AiForensicPanels.jsx'
import { useAccess } from '../permissions.js'

// While a file is processed the panel polls its manifest.
const POLL_MS = 4000

/** One evidence file of a task, in a panel that slides in from the right
 *  (docs/specs/task_flow.md Q-T4, 2026-11-23: there is no case page - a file's details
 *  open here, from the task's Cases step, at #/tasks/<co>/<pj>/cases/<case_id>).
 *  What the case page's Ingest step held: how the file was read, its digest and chain
 *  of custody, the period it covers, the rules per product, the method with Re-process,
 *  its events in file order, its exports, and Delete. Its analysis is the task's. */
export default function EvidencePanel({ caseId, onClose, onChanged }) {
  const { can } = useAccess()
  const [manifest, setManifest] = useState(null)
  const [error, setError] = useState('')

  const reload = useCallback(async () => {
    try {
      setManifest(await getCase(caseId))
      setError('')
    } catch (err) {
      setError(err.message)
    }
  }, [caseId])
  useEffect(() => {
    reload()
  }, [reload])
  const processing = manifest && !['ready', 'failed'].includes(manifest.status)
  useEffect(() => {
    if (!processing) return undefined
    const t = setInterval(reload, POLL_MS)
    return () => clearInterval(t)
  }, [processing, reload])
  // The task's list shows the status too: tell it when the file finishes.
  const status = manifest?.status
  useEffect(() => {
    if (status) onChanged?.()
  }, [status]) // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => {
    const onKey = (e) => e.key === 'Escape' && onClose()
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [onClose])

  const ready = manifest?.status === 'ready'
  const [statusLabel] = statusOf(manifest?.status)
  const files = manifest?.members?.length || 1
  const sources = ready ? filesByLogSource(manifest) : []

  return (
    <div className="up-layer">
      <div className="up-scrim" onClick={onClose} aria-hidden="true" />
      <aside className="up-sheet ev-sheet" role="dialog" aria-modal="true" aria-labelledby="ev-title">
        <header className="up-head">
          <div>
            <div className="ui-kicker">Evidence</div>
            <h2 id="ev-title" className="ev-title">{manifest ? manifest.original_filename : caseId}</h2>
            {manifest && (
              <div className="cell-sub">
                <code>{manifest.case_id}</code> · uploaded {fmtTime(manifest.uploaded_at)} · {statusLabel}
                {manifest.note ? ` · ${manifest.note}` : ''}
              </div>
            )}
          </div>
          <button type="button" className="up-close" aria-label="Close" onClick={onClose}>×</button>
        </header>
        <div className="up-body">
          {error && <Empty>Could not load the file: {error}</Empty>}
          {!error && !manifest && <Empty>Loading...</Empty>}
          {manifest && (
            <div className="ing-sections">
              {manifest.status === 'failed' && <Empty>Processing failed: {manifest.error || 'unknown cause'}</Empty>}
              {processing && (
                <Empty>
                  Processing{manifest.progress?.pct != null
                    ? ` (${manifest.progress.estimated ? '~' : ''}${manifest.progress.pct}%)` : ''}...
                </Empty>
              )}
              {ready && (
                <Section icon="cases" tone="info" title="Files read"
                         sub={sources.map(([name, n]) => `${name} ${fmtNum(n)}`).join(' · ')}
                         stats={[
                           { label: 'Files', value: fmtNum(files) },
                           { label: 'Events', value: fmtNum(manifest.total_rows) },
                           { label: 'Flagged', value: fmtNum(manifest.flagged_count) },
                         ]}
                         pill={<SeverityPill severity={manifest.severity} />}>
                  <div className="ing-body"><MappingNote manifest={manifest} /></div>
                </Section>
              )}
              {ready && (
                <InferredMappingPanel
                  caseId={caseId}
                  manifest={manifest}
                  canEdit={can('case:reprocess')}
                  onUpdated={() => { reload(); onChanged?.() }}
                />
              )}
              {ready && manifest.file_kind !== 'zip'
                && (manifest.mapping?.method === 'unrecognised' || manifest.mapping?.method === 'no_reader')
                && manifest.mapping?.basis !== 'inferred'
                && can('case:reprocess') && (
                <ParserDraftPanel caseId={caseId} onApplied={() => { reload(); onChanged?.() }} />
              )}
              <IngestRecord caseId={caseId} manifest={manifest} status={manifest.status} reload={reload} />
              {ready && (
                <Section icon="dashboard" tone="muted" title="Events, in file order" defaultOpen={false} lazy
                         sub="Every event as it stands in the file"
                         stats={[{ label: 'Events', value: fmtNum(manifest.total_rows) }]}>
                  <div className="ing-body"><EventsTable caseId={caseId} /></div>
                </Section>
              )}
              {ready && <Exports caseId={caseId} manifest={manifest} />}
              <div className="ev-delete">
                <DeleteCase manifest={manifest} onDeleted={() => { onChanged?.(); onClose() }} />
              </div>
            </div>
          )}
        </div>
      </aside>
    </div>
  )
}

/** Minimal inline date-order selector (W5, Q53): rendered only when a Windows CSV
 *  item has an unresolved date order or an analyst-declared one. Never brings back
 *  the removed Provenance form on ordinary files. */
function DateOrderControl({ caseId, manifest, items, onSaved }) {
  const { can, why } = useAccess()
  const members = manifest?.members?.length
    ? manifest.members.map((m) => ({ name: m.name, mapping: m.mapping }))
    : [{ name: manifest?.original_filename || '', mapping: manifest?.mapping }]
  const byName = Object.fromEntries((items || []).map((it) => [it.item, it.provenance?.date_order || '']))
  const needing = members.filter((m) => {
    const d = m.mapping?.windows?.date_order
    return (d && !d.order) || Boolean(byName[m.name])
  })
  const [drafts, setDrafts] = useState({})
  const [busy, setBusy] = useState('')
  const [error, setError] = useState('')

  if (!needing.length) return null

  async function save(name) {
    setBusy(name)
    setError('')
    try {
      const value = drafts[name] !== undefined ? drafts[name] : (byName[name] || '')
      await saveProvenance(caseId, members.length > 1 ? name : null, { date_order: value })
      onSaved()
    } catch (err) {
      setError(err.message)
    } finally {
      setBusy('')
    }
  }

  return (
    <div className="map-note">
      {needing.map((m) => {
        const cur = drafts[m.name] !== undefined ? drafts[m.name] : (byName[m.name] || '')
        return (
          <div key={m.name} className="lc-actions" style={{ marginTop: 4 }}>
            <label htmlFor={`do-${m.name}`}>
              {members.length > 1 ? <strong>{m.name}</strong> : 'Date order'}
              {members.length > 1 ? ' date order' : ''}:
            </label>
            <select
              id={`do-${m.name}`}
              value={cur}
              disabled={!can('evidence:provenance') || busy === m.name}
              title={why('evidence:provenance')}
              onChange={(e) => setDrafts((prev) => ({ ...prev, [m.name]: e.target.value }))}
            >
              <option value="">Not stated</option>
              <option value="day-first">Day first (31/12/2026)</option>
              <option value="month-first">Month first (12/31/2026)</option>
            </select>
            <button
              type="button"
              className="secondary"
              disabled={!can('evidence:provenance') || busy === m.name}
              title={why('evidence:provenance')}
              onClick={() => save(m.name)}
            >
              {busy === m.name ? 'Saving...' : 'Save'}
            </button>
          </div>
        )
      })}
      {error && <div className="lc-error">{error}</div>}
    </div>
  )
}

/** The file's warnings, its custody, the period it covers, the rules per product, the
 *  lines drawn, SigmaHQ and the method with Re-process - the case page's Ingest record. */
function IngestRecord({ caseId, manifest, status, reload }) {
  const [data, setData] = useState(null)
  const [error, setError] = useState('')
  const [version, setVersion] = useState(0)
  const load = useCallback(async () => {
    try {
      setData(await getIngest(caseId))
      setError('')
    } catch (err) {
      setError(err.message)
    }
  }, [caseId])
  useEffect(() => {
    load()
  }, [load, status])
  const saved = useCallback(() => {
    load()
    reload()
    setVersion((v) => v + 1)
  }, [load, reload])

  if (error) return <Empty>{error}</Empty>
  if (!data) return <Empty>Loading...</Empty>
  const periods = data.periods || []
  const firsts = periods.map((p) => p.first).filter(Boolean).sort()
  const lasts = periods.map((p) => p.last).filter(Boolean).sort()
  const lineRules = Object.keys(data.lines || {})
  const warnings = data.warnings
  return (
    <>
      {warnings.length > 0 && (
        <div className="map-note map-warn">
          {warnings.map((w) => (
            <div key={w}>{w}</div>
          ))}
        </div>
      )}
      <DateOrderControl caseId={caseId} manifest={manifest} items={data.items} onSaved={saved} />
      <Section icon="shield-alert" tone="ok" title="Evidence and chain of custody"
               sub="The file's digest, checked before every run, and every action on it">
        <div className="ing-body" key={`${version}-${status}`}><Evidence caseId={caseId} /></div>
      </Section>
      <Section icon="clock" tone="muted" title="Period the file covers" defaultOpen={false}
               sub="First and last event, gaps and events per day"
               stats={[
                 { label: 'Files', value: fmtNum(periods.length) },
                 { label: 'From', value: firsts[0]?.slice(0, 10) || '—' },
                 { label: 'To', value: lasts[lasts.length - 1]?.slice(0, 10) || '—' },
               ]}>
        <div className="ing-body"><Periods periods={data.periods} /></div>
      </Section>
      {data.detection && (
        <Section icon="dashboard" tone="muted" title="Rules per product and area" defaultOpen={false}
                 sub="Which rules ran on each product's rows, area by area, or why none applies"
                 stats={[{ label: 'Products', value: fmtNum(data.detection.length) }]}>
          <div className="ing-body"><Detection detection={data.detection} /></div>
        </Section>
      )}
      {lineRules.length > 0 && (
        <Section icon="settings" tone="muted" title="How each line was drawn" defaultOpen={false}
                 sub="Where each threshold rule took its line from on this evidence"
                 stats={[{ label: 'Rules', value: fmtNum(lineRules.length) }]}>
          <div className="ing-body"><Lines lines={data.lines} /></div>
        </Section>
      )}
      {data.sigma?.status === 'ran' && (
        <Section icon="settings" tone="muted" title="SigmaHQ rules" defaultOpen={false}
                 sub="The community rule set run beside ours, and what could not run on this evidence"
                 stats={[{ label: 'Ran', value: fmtNum(data.sigma.ran) }]}>
          <div className="ing-body"><Sigma sigma={data.sigma} /></div>
        </Section>
      )}
      <Section icon="upload" tone="muted" title="Method of the last run"
               sub="Versions and settings, to run it again the same way">
        <div className="ing-body">
          <Method method={data.method} />
          <Reprocess caseId={caseId} ingest={data} onReprocessed={saved} />
        </div>
      </Section>
    </>
  )
}

/** The file's own exports: VERIS, the ATT&CK Navigator layer and the STIX bundle. */
function Exports({ caseId, manifest }) {
  return (
    <Section icon="threat-intel" tone="muted" title="Exports of this file" defaultOpen={false}
             sub="VERIS classification, ATT&CK Navigator layer, STIX 2.1 bundle">
      <div className="ing-body">
        <Veris caseId={caseId} />
        {manifest.flagged_count > 0 && (
          <div className="meta-line">
            {/* Same-origin link, so the session cookie goes with it. */}
            <a href={`/api/cases/${encodeURIComponent(caseId)}/attack-layer`} download>
              Download ATT&amp;CK Navigator layer
            </a>{' '}
            - this file&apos;s techniques, scored by severity, for the MITRE ATT&amp;CK Navigator
            <br />
            <a href={`/api/cases/${encodeURIComponent(caseId)}/stix`} download>
              Download STIX 2.1 bundle
            </a>{' '}
            - findings as sightings of ATT&amp;CK techniques, for a threat-intel platform or SIEM
          </div>
        )}
      </div>
    </Section>
  )
}
