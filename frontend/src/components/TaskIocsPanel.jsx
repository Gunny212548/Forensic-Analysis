import { Fragment, useEffect, useMemo, useRef, useState } from 'react'
import { getTaskIocs, lookupEnrichment, taskIocsExportUrl } from '../api.js'
import { fmtNum } from '../format.js'
import { Empty } from './common.jsx'
import { EnrichmentResultCard } from './EnrichmentPanel.jsx'

const KIND_TABS = [
  { id: '', label: 'All' },
  { id: 'ip', label: 'IP' },
  { id: 'domain', label: 'Domain' },
  { id: 'url', label: 'URL' },
  { id: 'hash', label: 'Hash' },
  { id: 'account', label: 'Account' },
  { id: 'host', label: 'Host' },
]

const KIND_LABEL = {
  ip: 'IP',
  domain: 'Domain',
  url: 'URL',
  hash: 'Hash',
  account: 'Account',
  host: 'Host',
}

const SUBTYPE_LABEL = {
  external: 'External',
  internal: 'Internal',
  MD5: 'MD5',
  SHA1: 'SHA1',
  SHA256: 'SHA256',
}

function rowIdOf(x) {
  return `${x.type}:${x.value}`
}

function matchesQuery(x, needle) {
  if (!needle) return true
  const hay = [
    x.value,
    x.defanged,
    x.type,
    x.subtype,
    ...(x.rules || []),
    ...(x.fds || []),
    ...(x.files || []).map((f) => f.case_file),
    x.intel?.source || '',
    x.intel?.note || '',
  ].join(' ').toLowerCase()
  return hay.includes(needle)
}

/** Per-task Indicator of Compromise (IOC) workbench: SQL-extracted observables across all
 *  ready evidence files of this task, with scope toggle, type filters, offline threat-intel
 *  matches, on-demand VT/AbuseIPDB enrichment, defang toggle, clipboard copy, and CSV / TXT /
 *  STIX 2.1 downloads. */
export default function TaskIocsPanel({ project, version = 0, hrefOf }) {
  const co = project.company_id
  const pj = project.project_id
  const [scope, setScope] = useState('confirmed')
  const [kind, setKind] = useState('')
  const [query, setQuery] = useState('')
  const [defang, setDefang] = useState(false)
  const [data, setData] = useState(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [copiedKey, setCopiedKey] = useState('')
  const [copyError, setCopyError] = useState('')
  const [enrich, setEnrich] = useState({})
  const copyTimerRef = useRef(null)

  useEffect(() => () => {
    if (copyTimerRef.current) clearTimeout(copyTimerRef.current)
  }, [])

  useEffect(() => {
    const ac = new AbortController()
    setLoading(true)
    setError('')
    getTaskIocs(co, pj, { scope, signal: ac.signal })
      .then((res) => {
        if (!ac.signal.aborted) {
          setData(res)
          setLoading(false)
        }
      })
      .catch((err) => {
        if (err?.name === 'AbortError' || ac.signal.aborted) return
        setError(err.message)
        setLoading(false)
      })
    return () => ac.abort()
  }, [co, pj, scope, version])

  const visible = useMemo(() => {
    const list = data?.iocs || []
    const needle = query.trim().toLowerCase()
    return list.filter((x) => {
      if (kind && x.type !== kind) return false
      return matchesQuery(x, needle)
    })
  }, [data, kind, query])

  const markCopied = (key) => {
    setCopiedKey(key)
    setCopyError('')
    if (copyTimerRef.current) clearTimeout(copyTimerRef.current)
    copyTimerRef.current = setTimeout(() => setCopiedKey(''), 2000)
  }

  const copyText = async (key, text) => {
    try {
      if (!navigator.clipboard?.writeText) throw new Error('Clipboard API unavailable')
      await navigator.clipboard.writeText(text)
      markCopied(key)
    } catch {
      setCopyError('Could not copy to clipboard — use Export TXT instead.')
    }
  }

  const copyVisible = () => {
    if (!visible.length) return
    const text = visible.map((x) => (defang ? x.defanged : x.value)).join('\n')
    copyText('list', text)
  }

  const runEnrich = async (x, bypassCache = false) => {
    const id = rowIdOf(x)
    setEnrich((prev) => ({
      ...prev,
      [id]: { ...(prev[id] || {}), busy: true, error: '' },
    }))
    try {
      const res = await lookupEnrichment(x.value, {
        companyId: co,
        caseId: x.files?.[0]?.case_id || null,
        bypassCache,
      })
      setEnrich((prev) => ({ ...prev, [id]: { busy: false, result: res, error: '' } }))
    } catch (err) {
      setEnrich((prev) => ({ ...prev, [id]: { busy: false, result: prev[id]?.result || null, error: err.message } }))
    }
  }

  const closeEnrich = (id) => {
    setEnrich((prev) => {
      const next = { ...prev }
      delete next[id]
      return next
    })
  }

  if (error && !data) return <Empty>Could not load task IOCs: {error}</Empty>
  if (!data) return <Empty>Loading...</Empty>

  const counts = data.counts || {}
  const csvHref = taskIocsExportUrl(co, pj, { format: 'csv', scope, kind, defang })
  const txtHref = taskIocsExportUrl(co, pj, { format: 'txt', scope, kind, defang })
  const stixHref = taskIocsExportUrl(co, pj, { format: 'stix', scope, kind })

  return (
    <div className="ioc-panel">
      {data.inferred_files?.length > 0 && (
        <div className="map-note map-warn">
          Inferred field mapping has not been confirmed yet on {data.inferred_files.join(', ')} — verify in{' '}
          <a href={hrefOf('cases')}>Evidence</a> before sharing these indicators externally.
        </div>
      )}

      {scope === 'confirmed' && data.undecided > 0 && (
        <div className="ioc-banner">
          <span>
            <strong>{fmtNum(data.undecided)}</strong> {data.undecided === 1 ? 'suggestion is' : 'suggestions are'} still
            undecided in <a href={hrefOf('attack-events')}>Attack events</a>. Confirmed IOCs only include decided
            findings and marked lead events.
          </span>
          <button type="button" className="rv-btn" onClick={() => setScope('flagged')}>
            Preview all flagged
          </button>
        </div>
      )}

      <div className="ioc-toolbar">
        <div className="ioc-scope" role="group" aria-label="Indicator scope">
          <button
            type="button"
            className={`ioc-seg-btn${scope === 'confirmed' ? ' is-active' : ''}`}
            aria-pressed={scope === 'confirmed'}
            onClick={() => setScope('confirmed')}
          >
            Confirmed only
          </button>
          <button
            type="button"
            className={`ioc-seg-btn${scope === 'flagged' ? ' is-active' : ''}`}
            aria-pressed={scope === 'flagged'}
            onClick={() => setScope('flagged')}
          >
            All flagged
          </button>
        </div>

        <div className="ioc-actions">
          <label className="ioc-defang">
            <input type="checkbox" checked={defang} onChange={(e) => setDefang(e.target.checked)} />
            <span>Defang</span>
          </label>
          <button type="button" className="secondary" disabled={!visible.length} onClick={copyVisible}>
            {copiedKey === 'list' ? `Copied ${fmtNum(visible.length)}` : `Copy list (${fmtNum(visible.length)})`}
          </button>
          <a className="btn-secondary ioc-dl" href={csvHref} download>Export CSV</a>
          <a className="btn-secondary ioc-dl" href={txtHref} download>Export TXT</a>
          <a className="btn-secondary ioc-dl" href={stixHref} download>STIX 2.1</a>
        </div>
      </div>

      <div className="ioc-filters">
        <div className="ioc-kinds" role="group" aria-label="Filter by indicator type">
          {KIND_TABS.map((t) => {
            const n = t.id ? (counts[t.id] || 0) : data.total
            const active = kind === t.id
            return (
              <button
                key={t.id || 'all'}
                type="button"
                className={`ioc-kind-chip${active ? ' is-active' : ''}`}
                aria-pressed={active}
                onClick={() => setKind(t.id)}
              >
                <span>{t.label}</span>
                <span className="mono ioc-kind-n">{fmtNum(n)}</span>
              </button>
            )
          })}
        </div>

        <div className="ioc-search-wrap">
          <input
            type="search"
            className="ioc-search"
            placeholder="Search indicator, file, rule, FD..."
            aria-label="Search indicators"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
          {(query || kind) && (
            <button
              type="button"
              className="rv-btn"
              onClick={() => {
                setQuery('')
                setKind('')
              }}
            >
              Clear
            </button>
          )}
        </div>
      </div>

      <div className="ioc-meta-line">
        <span className="cell-sub">
          Showing <strong>{fmtNum(visible.length)}</strong> of {fmtNum(data.total)} unique indicator
          {data.total === 1 ? '' : 's'} ({scope === 'confirmed' ? 'confirmed' : 'all flagged'})
          {' · Click any indicator to copy'}
          {loading ? ' · refreshing...' : ''}
        </span>
        {data.intel_matches > 0 && (
          <span className="ioc-intel-pill">
            {fmtNum(data.intel_matches)} offline feed match{data.intel_matches === 1 ? '' : 'es'}
          </span>
        )}
      </div>

      {error && <div className="lc-error" role="alert">{error}</div>}
      {copyError && <div className="lc-error" role="alert">{copyError}</div>}

      {data.total === 0 ? (
        scope === 'confirmed' && data.undecided > 0 ? (
          <Empty>
            No confirmed IOCs yet — decide suggestions in <a href={hrefOf('attack-events')}>Attack events</a> or{' '}
            <button type="button" className="link-button" onClick={() => setScope('flagged')}>
              preview all flagged indicators
            </button>
            .
          </Empty>
        ) : (
          <Empty>
            No indicators were extracted in this scope.
            {scope === 'confirmed' && ' Confirm attack events or switch to All flagged to inspect rule hits.'}
          </Empty>
        )
      ) : visible.length === 0 ? (
        <Empty>
          No indicators match the current filter.{' '}
          <button
            type="button"
            className="link-button"
            onClick={() => {
              setQuery('')
              setKind('')
            }}
          >
            Clear filters
          </button>
        </Empty>
      ) : (
        <div className="table-scroll">
          <table className="ov-table ioc-table">
            <thead>
              <tr>
                <th>Type</th>
                <th>Indicator</th>
                <th>Activity</th>
                <th>Sources</th>
              </tr>
            </thead>
            <tbody>
              {visible.map((x) => {
                const id = rowIdOf(x)
                const shown = defang ? x.defanged : x.value
                const st = enrich[id]
                const span = x.first_seen && x.last_seen && x.first_seen !== x.last_seen
                  ? `${x.first_seen} → ${x.last_seen}`
                  : (x.first_seen || x.last_seen || '—')
                return (
                  <Fragment key={id}>
                    <tr className={x.intel ? 'ioc-row-hit' : undefined}>
                      <td>
                        <div className="ioc-type-cell">
                          <span className={`ioc-type-badge ioc-t-${x.type}`}>
                            {KIND_LABEL[x.type] || x.type}
                          </span>
                          {x.subtype && (
                            <span className={`ioc-sub-badge${x.subtype === 'external' ? ' is-ext' : ''}`}>
                              {SUBTYPE_LABEL[x.subtype] || x.subtype}
                            </span>
                          )}
                        </div>
                      </td>
                      <td>
                        <div className="ioc-val-row">
                          <button
                            type="button"
                            className="mono ioc-val-btn"
                            title="Click to copy"
                            onClick={() => copyText(id, shown)}
                          >
                            {shown}
                          </button>
                          {copiedKey === id && <span className="ioc-copied-badge">✓ Copied</span>}
                        </div>
                        {x.intel && (
                          <div className="cell-sub">
                            <span className="ioc-intel-hit">
                              Offline feed: {x.intel.source}
                              {x.intel.note ? ` — ${x.intel.note}` : ''}
                            </span>
                          </div>
                        )}
                        {(x.roles?.length > 0 || x.ports?.length > 0 || x.enrichable) && (
                          <div className="cell-sub ioc-val-meta">
                            {x.roles?.length > 0 && <span>Role: {x.roles.join(', ')}</span>}
                            {x.ports?.length > 0 && <span>Ports: {x.ports.join(', ')}</span>}
                            {x.enrichable && (
                              <button
                                type="button"
                                className="ioc-vt-link"
                                disabled={!!st?.busy}
                                onClick={() => runEnrich(x, false)}
                              >
                                {st?.busy ? 'Checking VT...' : st?.result ? 'Re-check VT' : 'Check VT / AbuseIPDB'}
                              </button>
                            )}
                          </div>
                        )}
                      </td>
                      <td>
                        <div className="mono">{fmtNum(x.events)} {x.events === 1 ? 'event' : 'events'}</div>
                        <div className="cell-sub mono">{span}</div>
                      </td>
                      <td>
                        <div className="ioc-tags">
                          {(x.fds || []).map((fd) => (
                            <span key={fd} className="mono ioc-tag">{fd}</span>
                          ))}
                          {(x.rules || []).map((rid) => (
                            <span key={rid} className="mono ioc-tag ioc-tag-rule">{rid}</span>
                          ))}
                          {x.from_lead && <span className="ioc-tag ioc-tag-lead">Lead</span>}
                        </div>
                        <div className="ioc-files">
                          {(x.files || []).map((f, idx) => (
                            <Fragment key={f.case_id}>
                              {idx > 0 && ', '}
                              <a className="table-link" href={`${hrefOf('cases')}/${encodeURIComponent(f.case_id)}`}>
                                {f.case_file}
                              </a>
                            </Fragment>
                          ))}
                        </div>
                      </td>
                    </tr>
                    {(st?.result || st?.error) && (
                      <tr className="ioc-enrich-row">
                        <td colSpan={4}>
                          {st.error && <div className="aif-err">{st.error}</div>}
                          {st.result && (
                            <EnrichmentResultCard
                              result={st.result}
                              refreshing={!!st.busy}
                              onRefresh={() => runEnrich(x, true)}
                              onClose={() => closeEnrich(id)}
                            />
                          )}
                        </td>
                      </tr>
                    )}
                  </Fragment>
                )
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  )
}
