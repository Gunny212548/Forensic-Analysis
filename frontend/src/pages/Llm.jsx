import { useCallback, useEffect, useRef, useState } from 'react'
import {
  activateLlmProfile, createLlmProfile, deleteLlmProfile, getLlm, listLlmModels, testLlm, turnLlmOff, updateLlmProfile,
} from '../api.js'
import { ago, fmtNum, fmtTime } from '../format.js'
import { ROLE_NAMES, useAccess } from '../permissions.js'
import { EnrichmentSettingsSection } from '../components/EnrichmentPanel.jsx'

/** The LLM page (docs/specs/manage_llm.md, gotcha #89), like ARTEX's manager (the user,
 *  2026-11-24: "อยากได้ตัวจัดการแบบ ARTEX" - profiles, no pool or retry tab): a card per model
 *  profile, the active one starred, its health from its last test or call; a card opens its
 *  editor in a side sheet. One model for both of the AI's uses - explaining every suggestion
 *  and the report's Thai summary. No profile active: the AI is off - no AI runs on this PC
 *  (M-D9, the user, 2026-11-27). Activating a profile off this PC asks first: customer log
 *  lines would be sent there (the user: warn and confirm). */
export default function Llm() {
  const { user, can, why } = useAccess()
  const isAdmin = can('account:manage')
  const [data, setData] = useState(null)
  const [error, setError] = useState('')
  const [editing, setEditing] = useState(null)   // a profile, {} for a new one, or null
  const [asking, setAsking] = useState(null)     // the off-PC profile waiting for a yes
  const [busy, setBusy] = useState('')
  const [note, setNote] = useState('')

  const load = useCallback(async () => {
    try {
      setData(await getLlm())
      setError('')
    } catch (err) {
      setError(err.message)
    }
  }, [])
  useEffect(() => {
    if (isAdmin) load()
  }, [isAdmin, load])

  async function act(key, fn, done) {
    setBusy(key)
    setError('')
    setNote('')
    try {
      await fn()
      await load()
      if (done) setNote(done)
    } catch (err) {
      setError(err.message)
    } finally {
      setBusy('')
    }
  }

  const head = (
    <div className="top-bar">
      <div>
        <h1>LLM</h1>
        <div className="subtitle">
          The model that explains suggestions, assists forensic analysis, and drafts report summaries (TH / EN).
          It explains and never decides. Click a card to edit it; the starred card is the one in use.
        </div>
      </div>
      {isAdmin && (
        <div className="actions">
          <button type="button" className="btn-primary" onClick={() => setEditing({})}>+ Create</button>
        </div>
      )}
    </div>
  )
  if (!isAdmin) {
    return (
      <section className="page">
        {head}
        <div className="panel empty">
          {why('account:manage')}. Signed in as {user?.email} ({ROLE_NAMES[user?.role] || 'no role'}).
        </div>
      </section>
    )
  }
  if (!data) return <section className="page">{head}<div className="empty">{error || 'Loading...'}</div></section>

  const activate = (p, confirm) => act(`on-${p.id}`, async () => {
    await activateLlmProfile(p.id, confirm)
    setAsking(null)
  }, `${p.name} is in use - from the next request`)
  return (
    <section className="page llm-page">
      {head}

      {data.in_use ? (
        <div className={`llm-inuse${data.in_use.remote ? ' llm-inuse-remote' : ''}`}>
          <span className="llm-inuse-label">In use</span>
          <strong className="mono">{data.in_use.model}</strong>
          <span className="muted">{data.in_use.kind_name} · {data.in_use.host}</span>
          {data.in_use.remote ? <span className="llm-tag llm-tag-remote">Off this PC</span>
            : <span className="llm-tag">On this PC / network</span>}
          <span className="muted">profile &quot;{data.in_use.name}&quot;</span>
          <button type="button" className="secondary llm-env" disabled={!!busy}
                  title="No model is called until a profile is set active again"
                  onClick={() => act('off', turnLlmOff, 'The AI is off - evidence is processed without its explanations')}>
            Turn the AI off
          </button>
        </div>
      ) : (
        <div className="llm-inuse">
          <span className="llm-inuse-label">In use</span>
          <strong>None - the AI is off</strong>
          <span className="muted">
            Evidence is processed and its suggestions wait without an explanation; set a profile active, then Review again
            on the task.
          </span>
        </div>
      )}

      {asking && (
        <div className="llm-remote" role="alert">
          <strong>{asking.host} is not on this PC or its network.</strong> While &quot;{asking.name}&quot; is in use, every
          suggestion&apos;s log lines - addresses, accounts, computer names, commands - and the report&apos;s confirmed
          events are sent to {asking.host} and kept under that provider&apos;s terms.
          <div className="llm-remote-actions">
            <button type="button" onClick={() => activate(asking, true)} disabled={!!busy}>
              Send customer data to {asking.host} - use it
            </button>
            <button type="button" className="secondary" onClick={() => setAsking(null)}>Cancel</button>
          </div>
        </div>
      )}
      {error && <div className="lc-error" role="alert">{error}</div>}
      {note && <div className="status-line ok" role="status">{note}</div>}

      <div className="llm-cards">
        {data.profiles.map((p) => (
          <ProfileCard key={p.id} p={p} active={data.active === p.id} busy={busy}
                       onOpen={() => setEditing(p)}
                       onActivate={() => (p.remote ? setAsking(p) : activate(p, false))}
                       onDelete={() => act(`del-${p.id}`, () => deleteLlmProfile(p.id), `${p.name} deleted`)} />
        ))}
        {data.profiles.length === 0 && (
          <div className="llm-none">
            No model profile yet - the AI is off until one is created and set active. Click &quot;+ Create&quot; to add
            the first one.
          </div>
        )}
      </div>

      <EnrichmentSettingsSection />

      {data.history.length > 0 && (
        <div className="panel">
          <h2>Changes</h2>
          <div className="table-scroll">
            <table className="ov-table">
              <thead><tr><th>When</th><th>Who</th><th>What</th></tr></thead>
              <tbody>
                {data.history.map((h) => (
                  <tr key={h.seq}>
                    <td className="mono cell-sub">{fmtTime(h.ts)}</td>
                    <td>{h.actor}</td>
                    <td>
                      {h.action} {h.name && <strong>{h.name}</strong>}
                      {h.model && <> · <span className="mono">{h.model}</span></>}
                      {h.key_changed ? (h.key_set ? ' · key set' : ' · key removed') : ''}
                      {h.remote_confirmed && <span className="llm-tag llm-tag-remote">off this PC, confirmed</span>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {editing && (
        <ProfileSheet profile={editing} kinds={data.kinds} active={data.active === editing.id}
                      onClose={() => setEditing(null)} onTested={load}
                      onSaved={async (msg) => {
                        setEditing(null)
                        await load()
                        setNote(msg)
                      }} />
      )}
    </section>
  )
}

/** A profile's health, ARTEX's way: No key (a hosted endpoint without one), Working / Failing
 *  from its last test or call, else Not tried. */
function healthOf(p) {
  if (p.kind !== 'ollama' && p.remote && !p.key_set) return { label: 'No key', cls: 'muted', hint: 'A hosted endpoint usually needs an API key' }
  const h = p.health
  if (!h) return { label: 'Not tried', cls: 'muted', hint: 'Test it in its editor' }
  const when = `${h.by === 'test' ? 'tested' : 'last call'} ${ago(h.at)}`
  if (h.ok) return { label: 'Working', cls: 'ok', hint: `${when}${h.seconds != null ? ` · ${h.seconds} s` : ''}` }
  return { label: 'Failing', cls: 'bad', hint: `${when} · ${h.error}` }
}

function ProfileCard({ p, active, busy, onOpen, onActivate, onDelete }) {
  const [sure, setSure] = useState(false)
  const h = healthOf(p)
  const stop = (fn) => (e) => {
    e.stopPropagation()
    fn()
  }
  return (
    <div className={`llm-card${active ? ' llm-card-on' : ''}`} role="button" tabIndex={0} onClick={onOpen}
         onKeyDown={(e) => {
           if (e.key === 'Enter' || e.key === ' ') {
             e.preventDefault()
             onOpen()
           }
         }}>
      <div className="llm-card-head">
        <span className={`llm-star${active ? ' on' : ''}`} aria-label={active ? 'in use' : undefined}>{active ? '★' : '☆'}</span>
        <span className="llm-card-name">{p.name}</span>
        <span className="llm-tag llm-kind" title={p.kind_name}>{p.kind.toUpperCase()}</span>
        <span className={`llm-health llm-health-${h.cls}`} title={h.hint}>{h.label}</span>
      </div>
      <div className="mono llm-card-model">{p.model}</div>
      <div className="llm-card-facts">
        <span className="mono">{p.host}</span>
        {p.remote ? <span className="llm-tag llm-tag-remote">Off this PC</span> : <span>on this PC / network</span>}
        {p.effective_num_ctx && <span>{fmtNum(p.effective_num_ctx / 1024)}K context</span>}
        <span>{fmtNum(p.effective_max_tokens)} tokens out</span>
        {p.key_set && <span>key set</span>}
        {p.think && <span>thinking on</span>}
      </div>
      {h.cls === 'bad' && <div className="llm-card-error" title={p.health.error}>{p.health.error}</div>}
      <div className="llm-card-actions">
        <button type="button" className={active ? 'secondary' : ''} disabled={active || !!busy} onClick={stop(onActivate)}>
          {active ? 'In use' : 'Set as active'}
        </button>
        {sure ? (
          <>
            <button type="button" className="danger" disabled={!!busy} onClick={stop(onDelete)}>Delete</button>
            <button type="button" className="secondary" onClick={stop(() => setSure(false))}>Keep</button>
          </>
        ) : (
          <button type="button" className="secondary" disabled={active || !!busy} aria-label={`Delete ${p.name}`}
                  title={active ? 'In use - make another one active, or turn the AI off, first' : 'Delete this profile'}
                  onClick={stop(() => setSure(true))}>
            Delete
          </button>
        )}
      </div>
    </div>
  )
}

/** The three formats, as ARTEX names them (the user, 2026-11-26: choose the format, the rest
 *  automatic). The server fills a blank base URL with the format's own and trims a pasted endpoint
 *  path (llm_settings.normalize_base_url), so a URL copied from ARTEX works as it is. */
const KIND_LABEL = { ollama: 'Ollama', openai: 'OpenAI', anthropic: 'Anthropic' }
const KIND_HINT = {
  ollama: 'On a server, behind its URL',
  openai: 'Chat Completions: OpenAI, Groq, OpenRouter, LM Studio',
  anthropic: 'Claude, Messages API',
}
const URL_HINT = {
  ollama: 'Required: the server it runs on. A URL ending in /v1 or /api/chat (as ARTEX writes it) works - the path is trimmed.',
  openai: 'Blank: OpenAI. For Groq, OpenRouter or a local server paste its URL - a trailing /chat/completions is trimmed.',
  anthropic: 'Blank: Anthropic’s API. A URL ending in /v1/messages works - the path is trimmed.',
}
const MODEL_HINT = { ollama: 'qwen3.5:9b', openai: 'qwen/qwen3.8-27b', anthropic: 'claude-sonnet-5-5' }

/** A profile's editor, sliding in from the right as the upload panel does. The key is read
 *  from the form when a button is pressed, never kept in state (Chrome fills it without an
 *  input event - CLAUDE.md, UI rules); a saved key is never shown. */
function ProfileSheet({ profile, kinds, active, onClose, onSaved, onTested }) {
  const isNew = !profile.id
  const [f, setF] = useState({
    name: profile.name || '', kind: profile.kind || 'ollama', base_url: profile.base_url || '',
    model: profile.model || '', num_ctx: profile.num_ctx || '', max_tokens: profile.max_tokens || '',
    think: !!profile.think,
  })
  const [models, setModels] = useState([])
  const [modelsError, setModelsError] = useState('')   // shown under the model field, where the click was
  const [busy, setBusy] = useState('')
  const [error, setError] = useState('')
  const [tested, setTested] = useState(null)
  const [confirmMove, setConfirmMove] = useState(false)
  const formRef = useRef(null)
  const bodyRef = useRef(null)
  const set = (k) => (e) => setF({ ...f, [k]: e.target.type === 'checkbox' ? e.target.checked : e.target.value })
  useEffect(() => setTested(null), [f.kind, f.base_url, f.model])
  useEffect(() => {
    setModels([])
    setModelsError('')
    setConfirmMove(false)
  }, [f.kind, f.base_url])
  // A test's result and an error are written at the foot of the sheet, under its scroll: bring
  // them into view, or a click on Test or Save in the footer seemed to do nothing.
  useEffect(() => {
    const el = bodyRef.current
    if (el && (tested || error)) el.scrollTo({ top: el.scrollHeight, behavior: 'smooth' })
  }, [tested, error])
  useEffect(() => {
    const onKey = (e) => {
      if (e.key === 'Escape' && !busy) onClose()
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [busy, onClose])

  const parseOptionalInt = (raw, label, min) => {
    const s = String(raw ?? '').trim()
    if (!s) return null
    const n = Number(s)
    if (!Number.isInteger(n) || n < min) {
      throw new Error(`${label} must be a whole number of at least ${min}`)
    }
    return n
  }
  const typed = () => {
    const el = formRef.current.elements
    return {
      ...f,
      num_ctx: f.kind === 'ollama' ? parseOptionalInt(f.num_ctx, 'Context window', 2048) : null,
      max_tokens: parseOptionalInt(f.max_tokens, 'Max tokens out', 64),
      api_key: el.api_key.value || null,
      clear_key: el.clear_key ? el.clear_key.checked : false,
      profile_id: profile.id || null,
    }
  }
  async function run(what, fn) {
    setBusy(what)
    setError('')
    if (what === 'save') setConfirmMove(false)
    if (what === 'models') setModelsError('')
    try {
      await fn()
    } catch (err) {
      if (err.status === 409 && what === 'save') setConfirmMove(true)
      if (what === 'models') setModelsError(err.message)
      else setError(err.message)
    } finally {
      setBusy('')
    }
  }
  const defaultUrl = (kinds.find((k) => k.id === f.kind) || {}).default_base_url || ''
  const sameEndpoint = !isNew && f.base_url.trim().replace(/\/+$/, '') === profile.base_url
  const save = (e, confirm = false) => {
    e?.preventDefault()
    return run('save', async () => {
      const body = { ...typed(), confirm_remote: confirm }
      const p = isNew ? await createLlmProfile(body) : await updateLlmProfile(profile.id, body)
      await onSaved(isNew ? `${p.name} created - set it active to use it` : `${p.name} saved${active ? ' - in use from the next request' : ''}`)
    })
  }
  return (
    <div className="up-layer">
      <div className="up-scrim" onClick={() => !busy && onClose()} aria-hidden="true" />
      <form ref={formRef} className="up-sheet llm-sheet" role="dialog" aria-modal="true" aria-labelledby="llm-title"
            onSubmit={save} autoComplete="off" noValidate>
        <header className="up-head">
          <div>
            <h2 id="llm-title">{isNew ? 'New model profile' : profile.name}</h2>
            <div className="subtitle">{isNew ? 'Choose the format - the rest is filled in for you' : active ? 'In use' : 'Not in use'}</div>
          </div>
          <button type="button" className="up-close" aria-label="Close" disabled={!!busy} onClick={onClose}>×</button>
        </header>
        <div className="up-body" ref={bodyRef}>
          <section className="llm-sec" aria-labelledby="llm-sec-endpoint">
            <h3 className="llm-sec-title" id="llm-sec-endpoint">Endpoint</h3>
            <div className="llm-kinds" role="radiogroup" aria-label="Format">
              {kinds.map((k) => (
                <button key={k.id} type="button" role="radio" aria-checked={f.kind === k.id}
                        className={`llm-kind-opt${f.kind === k.id ? ' on' : ''}`}
                        title={k.name} onClick={() => setF({ ...f, kind: k.id })}>
                  <strong>{KIND_LABEL[k.id] || k.name}</strong>
                  <span>{KIND_HINT[k.id]}</span>
                </button>
              ))}
            </div>
            <div className="up-field">
              <label htmlFor="llm-url">Base URL {defaultUrl && <span className="cell-sub">(optional)</span>}</label>
              <input id="llm-url" type="text" className="mono" value={f.base_url} onChange={set('base_url')}
                     placeholder={defaultUrl || 'https://ollama.example.com'} spellCheck={false} />
              <span className="field-hint">{URL_HINT[f.kind]}</span>
            </div>
            <div className="up-field">
              <label htmlFor="llm-key">API key</label>
              <input id="llm-key" name="api_key" type="password" autoComplete="new-password" spellCheck={false}
                     placeholder={profile.key_set && sameEndpoint ? 'leave blank to keep the saved key'
                       : f.kind === 'ollama' ? 'only if a proxy in front of it asks for one' : 'the provider’s key'} />
              {profile.key_set && sameEndpoint && (
                <label className="llm-check"><input type="checkbox" name="clear_key" /> Remove the saved key</label>
              )}
            </div>
          </section>

          <section className="llm-sec" aria-labelledby="llm-sec-model">
            <h3 className="llm-sec-title" id="llm-sec-model">Model</h3>
            <div className="up-field">
              <label htmlFor="llm-model">Model id</label>
              <div className="llm-row">
                <input id="llm-model" type="text" className="mono" list="llm-models" value={f.model} onChange={set('model')}
                       placeholder={MODEL_HINT[f.kind]} spellCheck={false} />
                <button type="button" className="secondary" disabled={!!busy}
                        title="Load the endpoint's own list of models"
                        onClick={() => run('models', async () => setModels((await listLlmModels(typed())).models))}>
                  {busy === 'models' ? 'Loading...' : 'Load models'}
                </button>
              </div>
              <datalist id="llm-models">{models.map((m) => <option key={m} value={m} />)}</datalist>
              {models.length > 0 && <span className="field-hint">{models.length} models on that endpoint - pick one above</span>}
              {modelsError && <span className="field-hint llm-field-err" role="alert">{modelsError}</span>}
            </div>
            <div className="up-field">
              <label htmlFor="llm-name">Profile name</label>
              <input id="llm-name" type="text" value={f.name} onChange={set('name')} placeholder="the model's name if left blank" />
            </div>
          </section>

          <section className="llm-sec" aria-labelledby="llm-sec-limits">
            <h3 className="llm-sec-title" id="llm-sec-limits">Limits</h3>
            <div className="llm-two">
              {f.kind === 'ollama' && (
                <div className="up-field">
                  <label htmlFor="llm-ctx">Context window</label>
                  <input id="llm-ctx" type="number" min="2048" step="1024" value={f.num_ctx} onChange={set('num_ctx')}
                         placeholder="16384" />
                  <span className="field-hint">tokens the model reads</span>
                </div>
              )}
              <div className="up-field">
                <label htmlFor="llm-max">Max tokens out</label>
                <input id="llm-max" type="number" min="64" value={f.max_tokens} onChange={set('max_tokens')}
                       placeholder={f.kind === 'openai' ? '950' : '3000'} />
                <span className="field-hint">the longest answer</span>
              </div>
            </div>
            {f.kind === 'ollama' && (
              <label className="llm-option">
                <input type="checkbox" checked={f.think} onChange={set('think')} />
                <span>
                  Thinking
                  <small>The model reasons before it answers - slower, and the reasoning counts against Max tokens out.</small>
                </span>
              </label>
            )}
          </section>

          {confirmMove && (
            <div className="llm-remote" role="alert">
              This profile is in use: saving it with an endpoint off this PC sends customer log lines there from the next
              request.
              <div className="llm-remote-actions">
                <button type="button" disabled={!!busy} onClick={(e) => save(e, true)}>Send customer data there - save</button>
              </div>
            </div>
          )}
          {tested && (
            <div className={`status-line ${tested.ok ? 'ok' : 'err'}`}>
              {tested.ok ? `Connected - answered "${tested.reply}" in ${tested.seconds} s` : `Not connected - ${tested.error}`}
            </div>
          )}
          {error && !confirmMove && <div className="status-line err" role="alert">{error}</div>}
        </div>
        <footer className="up-foot">
          <button type="button" className="btn-secondary" disabled={!!busy || !f.model}
                  onClick={() => run('test', async () => {
                    setTested(await testLlm(typed()))
                    if (profile.id) onTested()   // a saved profile's test is its health on its card
                  })}>
            {busy === 'test' ? 'Testing...' : 'Test connection'}
          </button>
          <button type="submit" className="btn-primary" disabled={!!busy || !f.model.trim()}>
            {busy === 'save' ? 'Saving...' : 'Save'}
          </button>
        </footer>
      </form>
    </div>
  )
}
