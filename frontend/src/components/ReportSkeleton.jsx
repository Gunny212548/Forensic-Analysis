import { useCallback, useEffect, useRef, useState } from 'react'
import { getReportSkeleton, uploadReportSkeleton } from '../api.js'
import { fmtBytes, fmtTime } from '../format.js'

const LANG_SLOTS = [
  { id: 'th', label: 'Thai (TH)', short: 'TH', desc: 'Thai forensic report layout' },
  { id: 'en', label: 'English (EN)', short: 'EN', desc: 'English forensic report layout' },
]

/** Settings - the report skeletons (docs/specs/forensic_report.md R-D11): the provider's Word
 *  layouts (Thai and English) every report draft is filled into. An administrator downloads
 *  a template, edits it in Word and uploads it again; every version is kept and the newest per
 *  language is used. The server refuses a skeleton that misses a tag, uses an unknown one or
 *  links anything outside the file, and says why. */
export default function ReportSkeleton() {
  const [data, setData] = useState(null)
  const [error, setError] = useState('')
  const [problems, setProblems] = useState([])
  const [busyLang, setBusyLang] = useState('')
  const [done, setDone] = useState('')
  const [showTags, setShowTags] = useState(false)
  const mountedRef = useRef(true)
  useEffect(() => {
    mountedRef.current = true
    return () => {
      mountedRef.current = false
    }
  }, [])

  const load = useCallback(async () => {
    try {
      const next = await getReportSkeleton()
      if (!mountedRef.current) return
      setData(next)
      setError('')
    } catch (err) {
      if (mountedRef.current) setError(err.message)
    }
  }, [])
  useEffect(() => {
    load()
  }, [load])

  async function upload(e, slot) {
    e.preventDefault()
    const form = e.currentTarget
    const fileInput = form?.elements?.file
    const file = fileInput?.files?.[0]
    if (!file) {
      setError(`Choose a ${slot.label} skeleton (.docx)`)
      return
    }
    setBusyLang(slot.id)
    setError('')
    setProblems([])
    setDone('')
    try {
      const line = await uploadReportSkeleton(file, slot.id)
      if (!mountedRef.current) return
      setDone(`${line.file} is now the active ${slot.label} skeleton`)
      if (fileInput) fileInput.value = ''
      await load()
    } catch (err) {
      if (!mountedRef.current) return
      setError(err.message)
      setProblems(err.problems || [])
    } finally {
      if (mountedRef.current) setBusyLang('')
    }
  }

  const byLang = data?.by_lang || { th: data?.current || null, en: null }
  const anyUploaded = Boolean(byLang.th || byLang.en)
  const activeShas = new Set([byLang.th?.sha256, byLang.en?.sha256].filter(Boolean))
  const href = (sha) => `/api/settings/report-skeleton/${sha}`
  return (
    <div className="panel">
      <h2>Report skeletons</h2>
      <p className="cell-sub">
        Word layouts (.docx) filled into report drafts — upload Thai and English templates independently so
        analysts can pick the report language per draft without re-uploading. Every earlier version is kept.
      </p>
      {data && !anyUploaded && (
        <div className="rv-gate blocked">
          No report skeleton uploaded yet - upload at least one (.docx) below before making a report draft.
        </div>
      )}
      <div className="rp-skel-grid">
        {LANG_SLOTS.map((slot) => {
          const cur = byLang[slot.id] || null
          return (
            <div key={slot.id} className="rp-skel-card">
              <div className="rp-skel-head">
                <div>
                  <strong>{slot.label}</strong>
                  <div className="cell-sub">{slot.desc}</div>
                </div>
                <span className={`ui-badge ${cur ? 'tone-ok' : 'tone-muted'}`}>
                  {cur ? 'In use' : 'Not uploaded'}
                </span>
              </div>
              {cur ? (
                <dl className="cp-dl">
                  <dt>File</dt>
                  <dd>
                    <a href={href(cur.sha256)} download>{cur.file || 'skeleton.docx'}</a>{' '}
                    <span className="cell-sub">{fmtBytes(cur.bytes)}</span>
                  </dd>
                  <dt>Uploaded</dt>
                  <dd>{fmtTime(cur.ts)} by {cur.actor}</dd>
                  <dt>SHA-256</dt>
                  <dd className="mono cell-sub" title={cur.sha256}>{cur.sha256?.slice(0, 16)}…</dd>
                </dl>
              ) : (
                <div className="cell-sub">No {slot.label} template uploaded yet.</div>
              )}
              <form className="lc-form rp-skel-form" onSubmit={(e) => upload(e, slot)}>
                <label>
                  Upload {slot.label} (.docx, max {data ? fmtBytes(data.max_bytes) : '20 MB'})
                  <input type="file" name="file" accept=".docx" aria-label={`Upload ${slot.label} skeleton`} />
                </label>
                <div className="lc-actions">
                  <button type="submit" disabled={!!busyLang}>
                    {busyLang === slot.id ? 'Checking...' : cur ? `Replace ${slot.short}` : `Upload ${slot.short}`}
                  </button>
                </div>
              </form>
            </div>
          )
        })}
      </div>
      {error && <div className="lc-error" role="alert">{error}</div>}
      {problems.length > 0 && (
        <ul className="lc-error">
          {problems.map((p) => <li key={p}>{p}</li>)}
        </ul>
      )}
      {done && <div className="status-line ok" role="status">{done}</div>}

      {data && (
        <>
          <div className="section-label">
            Tags a skeleton may use{' '}
            <button type="button" className="secondary" onClick={() => setShowTags(!showTags)}>
              {showTags ? 'Hide' : `Show ${Object.keys(data.tags).length}`}
            </button>
          </div>
          {showTags && (
            <div className="table-scroll">
              <table className="ov-table">
                <thead>
                  <tr>
                    <th>Tag</th>
                    <th>Holds</th>
                    <th>Required</th>
                  </tr>
                </thead>
                <tbody>
                  {Object.entries(data.tags).map(([tag, what]) => (
                    <tr key={tag}>
                      <td className="mono">{`{{ ${tag} }}`}</td>
                      <td className="cell-sub">{what}</td>
                      <td>{data.required.includes(tag) ? 'required' : ''}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
              <p className="cell-sub">
                A row tag repeats a table row: put <span className="mono">{'{%tr for e in evidence %}'}</span> in
                the row above and <span className="mono">{'{%tr endfor %}'}</span> in the row below. An item tag
                repeats a paragraph the same way with <span className="mono">{'{%p for x in limitations %}'}</span>.
              </p>
            </div>
          )}
          {(data.history || []).length > 0 && (
            <>
              <div className="section-label">Skeleton history ({data.history.length})</div>
              <div className="table-scroll">
                <table className="ov-table">
                  <thead>
                    <tr>
                      <th>Lang</th>
                      <th>Uploaded</th>
                      <th>By</th>
                      <th>File</th>
                      <th>SHA-256</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.history.map((e) => {
                      const entryLang = (e.lang || 'th').toLowerCase()
                      const isActive = activeShas.has(e.sha256) && byLang[entryLang]?.sha256 === e.sha256
                      return (
                        <tr key={e.seq ?? `${entryLang}-${e.sha256}-${e.ts}`}>
                          <td>
                            <span className="rp-lang-badge">{entryLang.toUpperCase()}</span>
                            {isActive && <span className="cell-sub"> active</span>}
                          </td>
                          <td className="cell-sub">{fmtTime(e.ts)}</td>
                          <td className="mono">{e.actor}</td>
                          <td><a href={href(e.sha256)} download>{e.file || 'skeleton.docx'}</a></td>
                          <td className="mono cell-sub" title={e.sha256}>{e.sha256.slice(0, 16)}</td>
                        </tr>
                      )
                    })}
                  </tbody>
                </table>
              </div>
            </>
          )}
        </>
      )}
    </div>
  )
}
