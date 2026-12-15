import { useEffect, useRef, useState } from 'react'
import { checkUpload, listCompanies, listProjects, uploadFile } from '../api.js'
import { useAccess } from '../permissions.js'
import { fmtBytes } from '../format.js'

// FR-2.6: the formats a file is identified as and read (app/services/ingest/identify.py,
// logsources.py, winevent.py, checkpoint_le.py). Anything else is still accepted, but
// kept as evidence and not analysed - no column is guessed (gotcha #53). Keep this list
// in step with identify.py when a reader is added. (Moved here from the Upload page,
// 2026-11-23.)
const SUPPORTED_FORMATS = [
  { group: 'Firewall', items: ['Palo Alto PAN-OS traffic CSV', 'Check Point SmartConsole CSV',
    'Check Point Log Exporter (in a ManageEngine export)', 'FortiGate traffic log'] },
  { group: 'Windows', items: ['Security / Sysmon / System / Application, incl. Defender',
    '.evtx', 'event XML', 'Winlogbeat / NXLog JSON', 'Splunk WinEventLog text'] },
  { group: 'Linux / ESXi', items: ['OpenSSH sshd', 'Linux-PAM', 'VMware ESXi auth.log'] },
  { group: 'Cloud & Web', items: ['Entra ID sign-in CSV / JSON', 'Exchange Online message trace CSV',
    'Supabase HTTP / Storage CSV'] },
  { group: 'Universal Ingest', items: ['Structured CSV / TSV', 'JSON / NDJSON', 'KV / XML',
    'ECS / CEF / LEEF', 'Splunk / Wazuh / Elastic / Graylog envelopes', 'Syslog / text (inferred & confirmed)'] },
  // FR-2.3: any of the above, compressed. A multi-file .zip becomes one case.
  { group: 'Compressed', items: ['.gz', '.zip (every file in it -> one evidence item)'] },
]

const RETENTION_PRESETS = [7, 14, 30, 60, 90, 180, 365]

let nextId = 1

/** The upload, as a panel that slides in from the right (the user, 2026-11-23, after ARTEX's
 *  "New task"). `mode` 'new' makes a task - a project of a customer - from its first file;
 *  'add' puts more evidence into `task` (a projects.summary row). Each file is one case, sent
 *  one after another, each with its own progress. The server decides who may do what: a new
 *  customer or task is a manager's, an upload an analyst's too (IAI-14). */
export default function UploadPanel({ mode, task, onClose, onDone }) {
  const isNew = mode === 'new'
  const { can, why } = useAccess()
  const fileRef = useRef(null)
  const firstRef = useRef(null)
  const uploadAbortRef = useRef(null)
  const createdIdsRef = useRef(null)
  const mountedRef = useRef(true)
  const [companies, setCompanies] = useState([])
  const [companyId, setCompanyId] = useState('')
  const [newCompany, setNewCompany] = useState('')
  const [taskNames, setTaskNames] = useState([])
  const [name, setName] = useState('')
  const [retentionDays, setRetentionDays] = useState('30')
  const retentionTouchedRef = useRef(false)
  const [note, setNote] = useState('')
  const [files, setFiles] = useState([]) // {id, file, pct, state: waiting|uploading|done|refused, msg}
  const [limits, setLimits] = useState(null)
  const [dragging, setDragging] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [result, setResult] = useState(null) // {href, done, refused} once the files have been sent

  useEffect(() => {
    mountedRef.current = true
    return () => {
      mountedRef.current = false
      uploadAbortRef.current?.abort()
    }
  }, [])

  useEffect(() => {
    const ac = new AbortController()
    if (isNew) {
      listCompanies({ signal: ac.signal })
        .then((list) => {
          if (!ac.signal.aborted) setCompanies(list)
        })
        .catch(() => {})
    }
    checkUpload(undefined, { signal: ac.signal })
      .then((info) => {
        if (!ac.signal.aborted) {
          setLimits(info)
          if (info?.default_retention_days != null && !retentionTouchedRef.current) {
            setRetentionDays(String(info.default_retention_days))
          }
        }
      })
      .catch(() => {})
    firstRef.current?.focus()
    return () => ac.abort()
  }, [isNew])

  // A new task's name must not be one the customer has: the server would file the
  // evidence into that task without a word (the upload finds a task by its name).
  useEffect(() => {
    if (!isNew || !companyId || companyId === '__new__') return setTaskNames([])
    const ac = new AbortController()
    listProjects(companyId, { signal: ac.signal })
      .then((ps) => {
        if (!ac.signal.aborted) setTaskNames(ps.map((p) => p.name.trim().toLowerCase()))
      })
      .catch((err) => {
        if (!ac.signal.aborted && err?.name !== 'AbortError') setTaskNames([])
      })
    return () => ac.abort()
  }, [isNew, companyId])

  useEffect(() => {
    const onKey = (e) => e.key === 'Escape' && !busy && onClose()
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [busy, onClose])

  const mayCreateCustomer = can('customer:manage')
  const mayUpload = can('case:upload')
  const tooBig = (f) => limits && f.size > limits.max_bytes

  function addFiles(list) {
    if (!list || !list.length) return
    // Copied now: a FileList is live, and clearing the input below empties it before React
    // runs the update - the files chosen with Browse would vanish.
    const added = [...list].map((file) => ({ id: nextId++, file, pct: 0, state: 'waiting', msg: '' }))
    setError('')
    setFiles((prev) => [...prev, ...added])
    if (fileRef.current) fileRef.current.value = ''
  }

  const update = (id, patch) => setFiles((prev) => prev.map((f) => (f.id === id ? { ...f, ...patch } : f)))

  function check() {
    if (isNew && !createdIdsRef.current) {
      if (!companyId) return 'Choose a customer, or add a new one'
      if (companyId === '__new__' && !newCompany.trim()) return 'Name the new customer'
      if (!name.trim()) return 'Give the task a name'
      if (taskNames.includes(name.trim().toLowerCase()))
        return `${companies.find((c) => c.company_id === companyId)?.name || 'This customer'} already has a task named "${name.trim()}" - open it and use Add evidence`
      if (retentionDays.trim() !== '') {
        const d = Number.parseInt(retentionDays, 10)
        if (!Number.isInteger(d) || d < 1 || d > 3650) {
          return 'Data retention after close must be between 1 and 3,650 days'
        }
      }
    }
    const pending = files.filter((f) => f.state !== 'done')
    if (!pending.length) return isNew ? 'Add at least one evidence file - a task starts with its first evidence' : 'Add at least one file'
    const big = pending.find((f) => tooBig(f.file))
    if (big) return `${big.file.name} is ${fmtBytes(big.file.size)} - the limit is ${fmtBytes(limits.max_bytes)} per file`
    return ''
  }

  async function submit(e) {
    e.preventDefault()
    const problem = check()
    if (problem) return setError(problem)
    setError('')
    setBusy(true)
    const ac = new AbortController()
    uploadAbortRef.current = ac
    // The first upload makes the customer and the task when they are new; the rest (and any
    // retry after a partial failure) go to the ids it answered with.
    let ids = isNew ? createdIdsRef.current : { companyId: task.company_id, projectId: task.project_id }
    let done = files.filter((f) => f.state === 'done').length
    let refused = 0
    let cancelled = false
    for (const f of files) {
      if (f.state === 'done') continue
      if (ac.signal.aborted) {
        cancelled = true
        break
      }
      update(f.id, { state: 'uploading', pct: 0, msg: '' })
      try {
        // FR-2.2: size and free disk space before a byte is sent.
        await checkUpload(f.file.size, { signal: ac.signal })
        const data = await uploadFile({
          file: f.file,
          note,
          companyId: ids ? ids.companyId : companyId === '__new__' ? '' : companyId,
          companyName: ids ? '' : companyId === '__new__' ? newCompany.trim() : '',
          projectId: ids ? ids.projectId : '',
          projectName: ids ? '' : name.trim(),
          retentionDays: !ids && isNew && retentionDays.trim() ? Number.parseInt(retentionDays, 10) : undefined,
          onProgress: (p) => mountedRef.current && update(f.id, { pct: Math.round(p * 100) }),
          signal: ac.signal,
        })
        if (!mountedRef.current) return
        ids = { companyId: data.company_id, projectId: data.project_id }
        if (isNew) createdIdsRef.current = ids
        update(f.id, { state: 'done', pct: 100, msg: data.case_id })
        done += 1
      } catch (err) {
        if (!mountedRef.current) return
        if (err?.name === 'AbortError') {
          update(f.id, { state: 'waiting', pct: 0, msg: '' })
          cancelled = true
          break
        }
        update(f.id, { state: 'refused', msg: err.message })
        refused += 1
      }
    }
    uploadAbortRef.current = null
    if (!mountedRef.current) return
    setBusy(false)
    if (cancelled) {
      setError('Upload cancelled.')
      if (done > 0 && ids) setResult({ href: `#/tasks/${ids.companyId}/${ids.projectId}`, done, refused })
      return
    }
    const href = ids ? `#/tasks/${ids.companyId}/${ids.projectId}` : null
    // Everything went: open the task (a new one) or show it again with its new cases. A file
    // refused keeps the panel open, so the analyst sees which one and why.
    if (!refused && href) return onDone(href)
    setResult({ href, done, refused })
  }

  const left = files.filter((f) => f.state !== 'done').length
  const label = isNew
    ? `Create task${files.length ? ` and upload ${files.length} file${files.length > 1 ? 's' : ''}` : ''}`
    : `Upload ${left || ''} file${left === 1 ? '' : 's'}`
  const blockedWhy = isNew ? (why('project:create') || why('case:upload')) : why('case:upload')

  return (
    <div className="up-layer">
      <div className="up-scrim" onClick={() => !busy && onClose()} aria-hidden="true" />
      <form className="up-sheet" role="dialog" aria-modal="true" aria-labelledby="up-title" onSubmit={submit} noValidate>
        <header className="up-head">
          <div>
            <h2 id="up-title">{isNew ? 'New task' : 'Add evidence'}</h2>
            <div className="subtitle">
              {isNew
                ? 'One investigation of a customer, and its evidence files.'
                : <>To <strong>{task.name}</strong> · {task.company_name}</>}
            </div>
          </div>
          <button type="button" className="up-close" aria-label="Close" disabled={busy} onClick={onClose}>×</button>
        </header>

        <div className="up-body">
          {blockedWhy && <div className="status-line err">{blockedWhy}.</div>}

          {isNew && (
            <>
              <div className="up-field">
                <label htmlFor="up-customer">Customer</label>
                <select id="up-customer" ref={firstRef} value={companyId} disabled={busy}
                        onChange={(e) => setCompanyId(e.target.value)}>
                  <option value="" disabled>Select a customer</option>
                  {companies.map((c) => (
                    <option key={c.company_id} value={c.company_id}>{c.name}</option>
                  ))}
                  <option value="__new__" disabled={!mayCreateCustomer}>+ New customer...{mayCreateCustomer ? '' : ' (Manager)'}</option>
                </select>
                {!mayCreateCustomer && companies.length === 0 && (
                  <span className="field-hint">No customers exist yet — ask a manager to add the first customer.</span>
                )}
                {companyId === '__new__' && (
                  <input type="text" placeholder="New customer name" aria-label="New customer name" value={newCompany}
                         disabled={busy} onChange={(e) => setNewCompany(e.target.value)} />
                )}
              </div>
              <div className="up-field">
                <label htmlFor="up-name">Task name</label>
                <input id="up-name" type="text" placeholder="e.g. RDS01 intrusion" value={name} disabled={busy}
                       onChange={(e) => setName(e.target.value)} />
                <span className="field-hint">How the team will find it in Tasks</span>
              </div>
              <div className="up-field">
                <label htmlFor="up-retention">Data retention after Close Task (days)</label>
                <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                  <input
                    id="up-retention"
                    type="number"
                    min={1}
                    max={3650}
                    step={1}
                    value={retentionDays}
                    disabled={busy}
                    onChange={(e) => { retentionTouchedRef.current = true; setRetentionDays(e.target.value) }}
                    style={{ width: 88 }}
                  />
                  {RETENTION_PRESETS.map((p) => (
                    <button
                      key={p}
                      type="button"
                      className="rv-btn"
                      disabled={busy}
                      onClick={() => { retentionTouchedRef.current = true; setRetentionDays(String(p)) }}
                    >
                      {p}d
                    </button>
                  ))}
                </div>
                <span className="field-hint">
                  Agreed with customer — auto-deletes all task data this many days after closing (default {limits?.default_retention_days ?? 30} days; can also be adjusted when closing)
                </span>
              </div>
            </>
          )}

          <div className="up-field">
            <label htmlFor="up-note">Note <span className="muted">(optional)</span></label>
            <input id="up-note" type="text" value={note} disabled={busy} onChange={(e) => setNote(e.target.value)}
                   ref={isNew ? undefined : firstRef} placeholder="Where the files came from, who handed them over" />
          </div>

          <div className="up-field">
            <span className="up-label">Evidence files</span>
            <div
              className={`dropzone up-drop${dragging ? ' drag' : ''}`}
              onClick={() => !busy && fileRef.current?.click()}
              onDragEnter={(e) => { e.preventDefault(); setDragging(true) }}
              onDragOver={(e) => { e.preventDefault(); setDragging(true) }}
              onDragLeave={(e) => { e.preventDefault(); setDragging(false) }}
              onDrop={(e) => { e.preventDefault(); setDragging(false); if (!busy) addFiles(e.dataTransfer.files) }}
            >
              <div className="drop-title">Drag and drop log files here</div>
              <div className="drop-sub">or <button type="button" className="link-btn" disabled={busy}>browse</button> - each file is one evidence item</div>
              <div className="drop-hint">max {limits ? fmtBytes(limits.max_bytes) : '10 GB'} per file, uncompressed</div>
              <input type="file" multiple ref={fileRef} onChange={(e) => addFiles(e.target.files)} />
            </div>
            {files.length > 0 && (
              <ul className="up-files">
                {files.map((f) => (
                  <li key={f.id} className={`up-file up-${f.state}`}>
                    <div className="up-file-top">
                      <span className="up-file-name" title={f.file.name}>{f.file.name}</span>
                      <span className="muted">{fmtBytes(f.file.size)}</span>
                      {(f.state === 'waiting' || f.state === 'refused') && !busy && (
                        <button type="button" className="up-x" aria-label={`Remove ${f.file.name}`}
                                onClick={() => setFiles((prev) => prev.filter((x) => x.id !== f.id))}>×</button>
                      )}
                    </div>
                    {f.state === 'uploading' && (
                      <span className="progress-track" role="progressbar" aria-label={`Upload of ${f.file.name}`}
                            aria-valuenow={f.pct} aria-valuemin={0} aria-valuemax={100}>
                        <span className="progress-fill" style={{ width: `${f.pct}%` }} />
                      </span>
                    )}
                    {f.state === 'done' && <span className="up-ok">Uploaded · <span className="mono">{f.msg}</span> · processing</span>}
                    {f.state === 'refused' && <span className="up-err">Not uploaded: {f.msg}</span>}
                    {f.state === 'waiting' && tooBig(f.file) && (
                      <span className="up-err">Over the limit of {fmtBytes(limits.max_bytes)} per file</span>
                    )}
                  </li>
                ))}
              </ul>
            )}
          </div>

          <details className="up-formats">
            <summary>Supported formats</summary>
            <p className="muted">
              Built-in formats run with product rules; other structured logs enter Universal Ingest (inferred and confirmed
              before reporting). Binary or unstructured files are kept as evidence without analysis.
            </p>
            {SUPPORTED_FORMATS.map((g) => (
              <div className="format-group" key={g.group}>
                <span className="format-group-label">{g.group}</span>
                <div className="format-chips">
                  {g.items.map((it) => <span className="chip" key={it}>{it}</span>)}
                </div>
              </div>
            ))}
          </details>

          {error && <div className="status-line err" role="alert">{error}</div>}
          {result && (
            <div className="status-line" role="status">
              {result.done} uploaded, {result.refused} not uploaded.
              {result.href && <> <a href={result.href} onClick={() => onDone(result.href)}>Open the task</a></>}
            </div>
          )}
        </div>

        <footer className="up-foot">
          {busy ? (
            <button type="button" className="btn-secondary" onClick={() => uploadAbortRef.current?.abort()}>
              Cancel upload
            </button>
          ) : (
            <button type="button" className="btn-secondary" onClick={onClose}>
              {result ? 'Close' : 'Cancel'}
            </button>
          )}
          <button type="submit" className="btn-primary" title={blockedWhy || undefined}
                  disabled={busy || !!blockedWhy || (!isNew && !left) || !mayUpload}>
            {busy ? 'Uploading...' : label}
          </button>
        </footer>
      </form>
    </div>
  )
}
