import { useCallback, useEffect, useRef, useState } from 'react'
import {
  clearEnrichmentCache,
  getEnrichmentSettings,
  lookupEnrichment,
  testEnrichmentProvider,
  updateEnrichmentSettings,
} from '../api.js'
import { fmtTime, safeExternalUrl } from '../format.js'

const IPV4_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/

/** Quick client-side check for public IPv4 so UI buttons only show on public IPs
 *  (the server always enforces the authoritative RFC1918/CGNAT/internal guard). */
export function isPublicIpv4(value) {
  const m = IPV4_RE.exec(String(value || '').trim())
  if (!m) return false
  const [a, b, c, d] = m.slice(1).map(Number)
  if ([a, b, c, d].some((x) => x > 255)) return false
  if (a === 0 || a === 10 || a === 127 || a >= 224) return false
  if (a === 169 && b === 254) return false
  if (a === 172 && b >= 16 && b <= 31) return false
  if (a === 192 && (b === 168 || (b === 0 && (c === 0 || c === 2)))) return false
  if (a === 198 && (b === 18 || b === 19 || (b === 51 && c === 100))) return false
  if (a === 203 && b === 0 && c === 113) return false
  if (a === 100 && b >= 64 && b <= 127) return false
  return true
}

const RISK_LABEL = {
  malicious: 'Malicious',
  suspicious: 'Suspicious',
  clean: 'Clean',
  unknown: 'Unknown',
}

/** Compact card displaying VirusTotal + AbuseIPDB enrichment results for one IOC. */
export function EnrichmentResultCard({ result, onRefresh = null, refreshing = false, onClose = null }) {
  if (!result) return null
  const risk = result.summary?.risk || 'unknown'
  const vt = result.providers?.virustotal
  const ab = result.providers?.abuseipdb
  const anyCached = Boolean(vt?.cached || ab?.cached)

  return (
    <div className="aif-card aif-enrich-card">
      <div className="aif-card-head">
        <span className={`aif-pill ${risk === 'malicious' || risk === 'suspicious' ? 'aif-pill-warn' : ''}`}>
          {RISK_LABEL[risk] || risk}
        </span>
        <strong className="mono">{result.indicator}</strong>
        <span className="aif-pill">{result.kind}</span>
        {anyCached && <span className="cell-sub">cached</span>}
        <span style={{ marginLeft: 'auto', display: 'inline-flex', gap: '6px' }}>
          {onRefresh && (
            <button type="button" className="rv-btn" disabled={refreshing} onClick={onRefresh}>
              {refreshing ? 'Refreshing...' : 'Refresh'}
            </button>
          )}
          {onClose && (
            <button type="button" className="rv-btn" onClick={onClose}>Close</button>
          )}
        </span>
      </div>

      {result.status === 'off' ? (
        <div className="cell-sub">{result.summary?.headline}</div>
      ) : (
        <div className="aif-list" style={{ marginTop: '6px' }}>
          {vt && (
            <div className="cell-sub">
              <strong>VirusTotal:</strong>{' '}
              {vt.status === 'ok' ? (
                <>
                  <strong>{vt.malicious}/{vt.total_engines}</strong> malicious
                  {vt.suspicious ? `, ${vt.suspicious} suspicious` : ''}
                  {vt.as_owner ? ` · ASN ${vt.asn || ''} (${vt.as_owner})` : ''}
                  {vt.country ? ` · ${vt.country}` : ''}
                  {vt.threat_label ? ` · ${vt.threat_label}` : ''}
                  {vt.meaningful_name ? ` · ${vt.meaningful_name}` : ''}
                  {vt.last_analysis_date ? ` · analyzed ${vt.last_analysis_date}` : ''}
                </>
              ) : vt.status === 'not_found' ? (
                'Not found in VirusTotal'
              ) : (
                <span className="aif-err">{vt.error || vt.reason || vt.status}</span>
              )}
              {safeExternalUrl(vt.gui_url) && (
                <>
                  {' · '}
                  <a href={safeExternalUrl(vt.gui_url)} target="_blank" rel="noreferrer noopener">Open on VirusTotal ↗</a>
                </>
              )}
            </div>
          )}
          {ab && (
            <div className="cell-sub">
              <strong>AbuseIPDB:</strong>{' '}
              {ab.status === 'ok' ? (
                <>
                  <strong>{ab.abuse_confidence_score}%</strong> confidence ({ab.total_reports} reports from{' '}
                  {ab.num_distinct_users} users)
                  {ab.isp ? ` · ${ab.isp}` : ''}
                  {ab.country_code ? ` · ${ab.country_code}` : ''}
                  {ab.usage_type ? ` · ${ab.usage_type}` : ''}
                  {ab.is_tor ? ' · Tor exit node' : ''}
                </>
              ) : ab.status === 'unsupported_kind' ? (
                ab.reason
              ) : (
                <span className="aif-err">{ab.error || ab.reason || ab.status}</span>
              )}
              {safeExternalUrl(ab.gui_url) && (
                <>
                  {' · '}
                  <a href={safeExternalUrl(ab.gui_url)} target="_blank" rel="noreferrer noopener">Open on AbuseIPDB ↗</a>
                </>
              )}
            </div>
          )}
        </div>
      )}
    </div>
  )
}

/** Quick on-demand lookup bar (IP / MD5 / SHA1 / SHA256 / external domain) for Attack Events. */
export function QuickEnrichBar({ caseId = null, companyId = null, defaultOpen = false, onClose = null }) {
  const [open, setOpen] = useState(defaultOpen)
  const [query, setQuery] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [result, setResult] = useState(null)

  async function run(bypassCache = false) {
    const val = query.trim()
    if (!val) return
    setBusy(true)
    setError('')
    try {
      setResult(await lookupEnrichment(val, { caseId, companyId, bypassCache }))
    } catch (err) {
      setError(err.message)
      setResult(null)
    } finally {
      setBusy(false)
    }
  }

  if (!open) {
    return (
      <button type="button" className="rv-btn" onClick={() => setOpen(true)}>
        Lookup IOC (VT / AbuseIPDB)
      </button>
    )
  }

  return (
    <div className="panel aif-panel">
      <div className="aif-head">
        <div>
          <strong>Threat Intelligence Lookup (VirusTotal &amp; AbuseIPDB)</strong>
          <div className="cell-sub">
            Checks bare public IPs, file hashes (MD5/SHA1/SHA256), or external domains only. Private IPs and internal hostnames are blocked.
          </div>
        </div>
        <button type="button" className="rv-btn" onClick={() => { setOpen(false); onClose?.() }}>Close</button>
      </div>
      <form
        className="aif-actions"
        onSubmit={(e) => {
          e.preventDefault()
          run(false)
        }}
      >
        <input
          type="text"
          className="mono"
          style={{ flex: 1, minWidth: '240px' }}
          placeholder="Public IP, SHA-256 / MD5 hash, or external domain..."
          value={query}
          onChange={(e) => setQuery(e.target.value)}
        />
        <button type="submit" className="rv-btn rv-accept" disabled={busy || !query.trim()}>
          {busy ? 'Checking...' : 'Check'}
        </button>
      </form>
      {error && <div className="aif-err">{error}</div>}
      {result && (
        <div style={{ marginTop: '8px' }}>
          <EnrichmentResultCard result={result} refreshing={busy} onRefresh={() => run(true)} />
        </div>
      )}
    </div>
  )
}

/** Admin configuration panel embedded on the LLM Settings page (`pages/Llm.jsx`). */
export function EnrichmentSettingsSection() {
  const [data, setData] = useState(null)
  const [ttl, setTtl] = useState(24)
  const [enabled, setEnabled] = useState({ virustotal: false, abuseipdb: false })
  const [busy, setBusy] = useState('')
  const [error, setError] = useState('')
  const [note, setNote] = useState('')
  const [confirmRemote, setConfirmRemote] = useState(false)
  const [testOut, setTestOut] = useState({})
  const formRef = useRef(null)

  const mountedRef = useRef(true)
  useEffect(() => {
    mountedRef.current = true
    return () => {
      mountedRef.current = false
    }
  }, [])

  const load = useCallback(async () => {
    try {
      const res = await getEnrichmentSettings()
      if (!mountedRef.current) return
      setData(res)
      setError('')
      setTtl(res.cache_ttl_hours || 24)
      setEnabled({
        virustotal: !!res.providers?.virustotal?.enabled,
        abuseipdb: !!res.providers?.abuseipdb?.enabled,
      })
    } catch (err) {
      if (mountedRef.current) setError(err.message)
    }
  }, [])

  useEffect(() => {
    load()
  }, [load])

  const readKeys = () => {
    const el = formRef.current?.elements
    return {
      virustotal: {
        enabled: enabled.virustotal,
        api_key: el?.vt_key?.value?.trim() || null,
        clear_key: Boolean(el?.vt_clear?.checked),
      },
      abuseipdb: {
        enabled: enabled.abuseipdb,
        api_key: el?.ab_key?.value?.trim() || null,
        clear_key: Boolean(el?.ab_clear?.checked),
      },
    }
  }

  async function save(confirm = false) {
    setBusy('save')
    setError('')
    setNote('')
    setConfirmRemote(false)
    try {
      const body = {
        cache_ttl_hours: Number(ttl) || 24,
        providers: readKeys(),
        confirm_remote: confirm,
      }
      await updateEnrichmentSettings(body)
      if (formRef.current) {
        if (formRef.current.elements.vt_key) formRef.current.elements.vt_key.value = ''
        if (formRef.current.elements.ab_key) formRef.current.elements.ab_key.value = ''
        if (formRef.current.elements.vt_clear) formRef.current.elements.vt_clear.checked = false
        if (formRef.current.elements.ab_clear) formRef.current.elements.ab_clear.checked = false
      }
      await load()
      setNote('Threat enrichment settings saved.')
    } catch (err) {
      if (err.status === 409) setConfirmRemote(true)
      setError(err.message)
    } finally {
      setBusy('')
    }
  }

  async function runTest(pid) {
    setBusy(`test:${pid}`)
    setError('')
    setTestOut((prev) => ({ ...prev, [pid]: { pending: true } }))
    try {
      const inputEl = formRef.current?.querySelector(`input[name="${pid === 'virustotal' ? 'vt_key' : 'ab_key'}"]`)
      const key = inputEl?.value?.trim() || null
      const res = await testEnrichmentProvider(pid, key)
      setTestOut((prev) => ({ ...prev, [pid]: res }))
    } catch (err) {
      setTestOut((prev) => ({ ...prev, [pid]: { ok: false, error: err.message } }))
    } finally {
      setBusy('')
    }
  }

  async function wipeCache() {
    setBusy('cache')
    setError('')
    setNote('')
    try {
      const res = await clearEnrichmentCache()
      setNote(`Cleared ${res.cleared} cached lookup(s).`)
      await load()
    } catch (err) {
      setError(err.message)
    } finally {
      setBusy('')
    }
  }

  if (!data) {
    if (!error) return null
    return (
      <div className="panel">
        <div className="aif-head">
          <h2>External Threat Enrichment (VirusTotal &amp; AbuseIPDB)</h2>
          <button type="button" className="secondary" onClick={load}>Retry</button>
        </div>
        <div className="aif-err" role="alert" style={{ marginTop: '8px' }}>
          Could not load enrichment settings: {error}
        </div>
      </div>
    )
  }
  const vt = data.providers.virustotal
  const ab = data.providers.abuseipdb

  return (
    <div className="panel">
      <div className="aif-head">
        <div>
          <h2>External Threat Enrichment (VirusTotal &amp; AbuseIPDB)</h2>
          <div className="cell-sub">
            Optional external IOC lookups for Forensic Copilot (<code>enrich_ioc</code>) and Attack Events buttons.
            Private IPs, internal hostnames, and raw logs are strictly blocked from leaving this machine.
          </div>
        </div>
        <span className={`aif-pill ${data.any_enabled ? '' : 'aif-pill-warn'}`}>
          {data.any_enabled ? 'Active' : 'Off (air-gap safe)'}
        </span>
      </div>

      {note && <div className="cell-sub" style={{ marginTop: '8px', color: 'var(--ok, #16a34a)' }}>{note}</div>}
      {error && <div className="aif-err" style={{ marginTop: '8px' }}>{error}</div>}

      <form
        ref={formRef}
        onSubmit={(e) => {
          e.preventDefault()
          save(false)
        }}
        style={{ marginTop: '12px', display: 'grid', gap: '12px' }}
      >
        {/* VirusTotal */}
        <div className="aif-card">
          <div className="aif-card-head">
            <label style={{ display: 'inline-flex', alignItems: 'center', gap: '6px', cursor: 'pointer' }}>
              <input
                type="checkbox"
                checked={enabled.virustotal}
                onChange={(e) => setEnabled((prev) => ({ ...prev, virustotal: e.target.checked }))}
              />
              <strong>{vt.name}</strong>
            </label>
            <span className="aif-pill">IP · Hash · Domain</span>
            <span className="cell-sub mono">{vt.host}</span>
            {vt.has_key && <span className="aif-pill">Key saved</span>}
          </div>
          <div className="aif-actions" style={{ marginTop: '8px' }}>
            <input
              name="vt_key"
              type="password"
              autoComplete="off"
              style={{ flex: 1, minWidth: '220px' }}
              placeholder={vt.has_key ? 'Leave blank to keep saved VirusTotal API key' : 'Paste VirusTotal v3 API key'}
            />
            {vt.has_key && (
              <label className="cell-sub" style={{ display: 'inline-flex', alignItems: 'center', gap: '4px' }}>
                <input name="vt_clear" type="checkbox" /> Remove key
              </label>
            )}
            <button
              type="button"
              className="secondary"
              disabled={busy === 'test:virustotal'}
              onClick={() => runTest('virustotal')}
            >
              {busy === 'test:virustotal' ? 'Testing...' : 'Test key'}
            </button>
          </div>
          {testOut.virustotal && (
            <div
              className={`status-line ${testOut.virustotal.pending ? 'muted' : testOut.virustotal.ok ? 'ok' : 'err'}`}
              role={testOut.virustotal.ok === false ? 'alert' : 'status'}
              style={{ marginTop: '6px' }}
            >
              {testOut.virustotal.pending
                ? 'Testing connection to VirusTotal...'
                : testOut.virustotal.ok
                  ? `✓ OK (${testOut.virustotal.seconds}s): ${testOut.virustotal.sample}`
                  : `✗ Failed: ${testOut.virustotal.error || testOut.virustotal.status}`}
            </div>
          )}
        </div>

        {/* AbuseIPDB */}
        <div className="aif-card">
          <div className="aif-card-head">
            <label style={{ display: 'inline-flex', alignItems: 'center', gap: '6px', cursor: 'pointer' }}>
              <input
                type="checkbox"
                checked={enabled.abuseipdb}
                onChange={(e) => setEnabled((prev) => ({ ...prev, abuseipdb: e.target.checked }))}
              />
              <strong>{ab.name}</strong>
            </label>
            <span className="aif-pill">Public IP</span>
            <span className="cell-sub mono">{ab.host}</span>
            {ab.has_key && <span className="aif-pill">Key saved</span>}
          </div>
          <div className="aif-actions" style={{ marginTop: '8px' }}>
            <input
              name="ab_key"
              type="password"
              autoComplete="off"
              style={{ flex: 1, minWidth: '220px' }}
              placeholder={ab.has_key ? 'Leave blank to keep saved AbuseIPDB API key' : 'Paste AbuseIPDB v2 API key'}
            />
            {ab.has_key && (
              <label className="cell-sub" style={{ display: 'inline-flex', alignItems: 'center', gap: '4px' }}>
                <input name="ab_clear" type="checkbox" /> Remove key
              </label>
            )}
            <button
              type="button"
              className="secondary"
              disabled={busy === 'test:abuseipdb'}
              onClick={() => runTest('abuseipdb')}
            >
              {busy === 'test:abuseipdb' ? 'Testing...' : 'Test key'}
            </button>
          </div>
          {testOut.abuseipdb && (
            <div
              className={`status-line ${testOut.abuseipdb.pending ? 'muted' : testOut.abuseipdb.ok ? 'ok' : 'err'}`}
              role={testOut.abuseipdb.ok === false ? 'alert' : 'status'}
              style={{ marginTop: '6px' }}
            >
              {testOut.abuseipdb.pending
                ? 'Testing connection to AbuseIPDB...'
                : testOut.abuseipdb.ok
                  ? `✓ OK (${testOut.abuseipdb.seconds}s): ${testOut.abuseipdb.sample}`
                  : `✗ Failed: ${testOut.abuseipdb.error || testOut.abuseipdb.status}`}
            </div>
          )}
        </div>

        <div className="aif-actions" style={{ alignItems: 'center' }}>
          <label className="cell-sub" style={{ display: 'inline-flex', alignItems: 'center', gap: '6px' }}>
            Cache TTL (hours):
            <input
              type="number"
              min={1}
              max={168}
              value={ttl}
              onChange={(e) => setTtl(e.target.value)}
              style={{ width: '72px' }}
            />
          </label>
          <button type="submit" disabled={busy === 'save'}>
            {busy === 'save' ? 'Saving...' : 'Save enrichment settings'}
          </button>
          {confirmRemote && (
            <button type="button" className="danger" disabled={busy === 'save'} onClick={() => save(true)}>
              Confirm external API access &amp; enable
            </button>
          )}
          <button type="button" className="secondary" disabled={busy === 'cache'} onClick={wipeCache}>
            {busy === 'cache' ? 'Clearing...' : 'Clear cache'}
          </button>
        </div>
      </form>

      {(data.history || []).length > 0 && (
        <div className="table-scroll" style={{ marginTop: '12px' }}>
          <table className="ov-table">
            <thead>
              <tr><th>When</th><th>Who</th><th>Event</th></tr>
            </thead>
            <tbody>
              {data.history.slice(0, 12).map((h) => (
                <tr key={h.seq}>
                  <td className="mono cell-sub">{fmtTime(h.ts)}</td>
                  <td>{h.actor}</td>
                  <td className="cell-sub">
                    {h.kind === 'enrichment_lookup'
                      ? <>Lookup <span className="mono">{h.indicator}</span> ({h.ioc_kind}) → <strong>{h.risk}</strong>{h.live_calls?.length ? ` · live: ${h.live_calls.join(', ')}` : ' · cached'}</>
                      : h.kind}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  )
}
