import { Suspense, lazy, useCallback, useEffect, useRef, useState } from 'react'
import { AUTH_REQUIRED, getCase, getMe, logout } from './api.js'
import Overview from './pages/Overview.jsx'
import Tasks from './pages/Tasks.jsx'
import Customers from './pages/Customers.jsx'
import Findings from './pages/Findings.jsx'
import CustomerDetail from './pages/CustomerDetail.jsx'
import Reports from './pages/Reports.jsx'
import FindingDetail from './pages/FindingDetail.jsx'
import Login from './pages/Login.jsx'
import Password from './pages/Password.jsx'
import Sidebar, { NAV_GROUPS } from './components/Sidebar.jsx'
import ErrorBoundary from './components/ErrorBoundary.jsx'
import { ROLE_NAMES, UserContext } from './permissions.js'

const CHUNK_RELOAD_KEY = 'fa_chunk_reload'

/** Wrap React.lazy() so a stale hashed chunk after a deploy triggers one
 *  sessionStorage-guarded page reload instead of caching a rejected import
 *  promise forever; clears the guard once a lazy chunk loads cleanly. */
function lazyWithRetry(importer, key) {
  return lazy(() =>
    importer()
      .then((mod) => {
        try {
          sessionStorage.removeItem(CHUNK_RELOAD_KEY)
        } catch {
          // storage disabled
        }
        return mod
      })
      .catch((err) => {
        let alreadyReloaded
        try {
          alreadyReloaded = sessionStorage.getItem(CHUNK_RELOAD_KEY) === key
          if (!alreadyReloaded) sessionStorage.setItem(CHUNK_RELOAD_KEY, key)
        } catch {
          alreadyReloaded = true
        }
        if (!alreadyReloaded) {
          window.location.reload()
          return new Promise(() => {})
        }
        throw err
      }),
  )
}

// Lazy-load heavy routes (TaskPage brings in @xyflow/react; Llm/Users are admin-only)
// so unauthenticated login and lightweight pages stay fast.
const TaskPage = lazyWithRetry(() => import('./pages/TaskPage.jsx'), 'TaskPage')
const Llm = lazyWithRetry(() => import('./pages/Llm.jsx'), 'Llm')
const Users = lazyWithRetry(() => import('./pages/Users.jsx'), 'Users')

const MENU = NAV_GROUPS.flatMap((g) => g.items)
// The case page's older addresses, kept so links pasted into tickets still open.
// #/upload: the Upload page became the Tasks page's upload panel (2026-11-23).
// #/case and #/cases: there is no case page or case list since 2026-11-23 - the work happens on
// the task, and a case's address opens its task (docs/specs/task_flow.md).
const LEGACY = ['result', 'reports', 'timeline', 'attack-graph', 'upload', 'cases']
const PAGES = [...MENU.map((it) => it.route), 'case', 'finding', 'findings', 'password', ...LEGACY]

// Where each tab of the old Reports page lives now (docs/specs/case_flow_design.md R13).
const REPORTS_TAB_STEP = {
  overview: 'report',
  chain: 'report',
  recs: 'report',
  events: 'ingest',
  evidence: 'ingest',
  findings: 'attack-events',
}

// A case step's address -> the task step holding its content (docs/specs/task_flow.md);
// revision 1's case steps (IAI-89) too. Ingest, or none, opens the file's evidence panel.
const CASE_STEP_TO_TASK = {
  triage: 'attack-events',
  investigate: 'attack-path',
  respond: 'attack-events',
  analyse: 'report',
  timeline: 'timeline',
  'attack-events': 'attack-events',
  'attack-timeline': 'attack-timeline',
  'attack-path': 'attack-path',
  report: 'report',
}

function safeDecode(value) {
  if (!value) return null
  try {
    return decodeURIComponent(value) || null
  } catch {
    return null
  }
}

/** Where an old case address goes: its task's step, or the file's evidence panel; a case in
 *  no task (before Q112) has nowhere to be analysed, so its customer's page, to move it. */
async function caseAddress(caseId, step) {
  try {
    const m = await getCase(caseId)
    if (!m.project_id) return m.company_id ? `#/customers/${m.company_id}` : '#/tasks'
    const base = `#/tasks/${m.company_id}/${m.project_id}`
    const to = CASE_STEP_TO_TASK[step]
    return to ? `${base}/${to}` : `${base}/cases/${encodeURIComponent(caseId)}`
  } catch {
    return '#/tasks'
  }
}

function parseHash() {
  const h = window.location.hash.replace(/^#\/?/, '')
  if (!h) return { page: 'dashboard', param: '' }
  const [page, ...rest] = h.split('/')
  if (page === 'login') return { page: 'login', param: '' }
  if (!PAGES.includes(page)) return { page: 'not-found', param: h }
  return {
    page,
    param: rest.join('/'),
  }
}

/** Hash routing, kept rather than swapped for a router library: it needs no
 *  dependency and no server rewrite rule. A case is #/case/<case_id>/<step>;
 *  every older case address (#/result, #/reports/<case>, #/timeline, #/attack-graph)
 *  redirects to its step, so links an analyst pasted into a ticket still open
 *  the same case. #/reports alone is the Reports menu page since 2026-11-04. */
function useHashRoute() {
  const [route, setRoute] = useState(parseHash)
  useEffect(() => {
    const onChange = () => setRoute(parseHash())
    window.addEventListener('hashchange', onChange)
    if (!window.location.hash) window.location.hash = '#/dashboard'
    return () => window.removeEventListener('hashchange', onChange)
  }, [])
  return route
}

/** undefined while the session is being checked, null when signed out (401).
 *  Distinguishes 5xx/503/network errors from unauthenticated state so server
 *  outages show a retryable error instead of silently redirecting to #/login. */
function useSession() {
  const [user, setUser] = useState(undefined)
  const [sessionError, setSessionError] = useState('')
  const abortRef = useRef(null)

  const check = useCallback(() => {
    abortRef.current?.abort()
    const ac = new AbortController()
    abortRef.current = ac
    setSessionError('')
    setUser(undefined)
    getMe({ signal: ac.signal })
      .then((u) => {
        if (ac.signal.aborted) return
        setUser(u)
      })
      .catch((err) => {
        if (ac.signal.aborted || err?.name === 'AbortError') return
        setSessionError(err?.message || 'Could not reach the server to verify your session')
      })
  }, [])

  useEffect(() => {
    check()
    const expired = () => {
      abortRef.current?.abort()
      setSessionError('')
      setUser(null)
    }
    window.addEventListener(AUTH_REQUIRED, expired)
    return () => {
      abortRef.current?.abort()
      window.removeEventListener(AUTH_REQUIRED, expired)
    }
  }, [check])

  return { user, setUser, sessionError, retry: check }
}

/** #/finding/<case id>/<finding key, URL-encoded>. The old #/result/<case> and
 *  #/result/<case>/<key> have the same shape and still open: a case lands on
 *  its current step, a finding on its own page (see the redirect below). */
function splitResult(param) {
  const i = param.indexOf('/')
  if (i < 0) return { caseId: param, findingKey: null }
  return { caseId: param.slice(0, i), findingKey: safeDecode(param.slice(i + 1)) }
}

function NotFound({ path, homeHash = '#/dashboard', homeLabel = 'Back to Dashboard' }) {
  return (
    <section className="page">
      <div className="panel">
        <h1>Page not found</h1>
        <p className="subtitle" style={{ marginTop: 8 }}>
          No page exists at <code className="mono">#/{path}</code>.
        </p>
        <div style={{ marginTop: 14 }}>
          <a className="btn-primary" href={homeHash}>{homeLabel}</a>
        </div>
      </div>
    </section>
  )
}

const ADMIN_ALLOWED_PAGES = new Set(['settings', 'llm', 'password', 'not-found'])

export default function App() {
  const { page, param } = useHashRoute()
  const { user, setUser, sessionError, retry } = useSession()
  const perms = user?.permissions || []
  const canRead = Boolean(user && perms.includes('data:read'))
  const canManageAccounts = Boolean(user && perms.includes('account:manage'))
  const hasConsoleAccess = canRead || canManageAccounts
  const defaultHash = canRead ? '#/dashboard' : '#/settings'
  const defaultLabel = canRead ? 'Back to Dashboard' : 'Back to Settings'

  // Signed out, the address says so: #/login. Signing in lands on the Overview
  // for investigators/managers, or Settings for admin (who has no customer-data
  // access). replace() keeps the login step out of the Back history.
  useEffect(() => {
    if (user === null && page !== 'login') window.location.replace('#/login')
    if (user && page === 'login') window.location.replace(defaultHash)
    if (user && !canRead && canManageAccounts && page === 'dashboard') {
      window.location.replace('#/settings')
    }
  }, [user, page, canRead, canManageAccounts, defaultHash])

  // A new page opens at its top. The document is one scroll container
  // shared by every route, so without this a page opened from halfway down
  // another one started halfway down too (the old Upload page showed only its table).
  useEffect(() => {
    window.scrollTo(0, 0)
  }, [page, param])

  // The older case addresses. Links pasted into tickets still work: a finding
  // opens its page, a case opens the matching step (or the one it is on); no
  // case is a dead end. replace() keeps the old address out of Back.
  useEffect(() => {
    if (!user || !canRead) return undefined
    const go = (hash) => window.location.replace(hash)
    if (page === 'result') {
      const { caseId, findingKey } = splitResult(param)
      if (!caseId) go('#/tasks')
      else if (findingKey) go(`#/finding/${caseId}/${encodeURIComponent(findingKey)}`)
      else go(`#/case/${caseId}`)
    }
    if ((page === 'reports' && param) || page === 'timeline' || page === 'attack-graph') {
      const [caseId, tab] = param.split('/')
      const step =
        page === 'reports' ? REPORTS_TAB_STEP[tab] : page === 'timeline' ? 'timeline' : 'attack-path'
      go(caseId ? `#/case/${caseId}${step ? `/${step}` : ''}` : '#/tasks')
    }
    if (page === 'cases') go('#/tasks')
    if (page === 'case' && !param) go('#/tasks')
    let dead = false
    if (page === 'case' && param) {
      const [caseId, step] = param.split('/')
      caseAddress(caseId, step).then((hash) => !dead && go(hash))
    }
    // A task's page was #/customers/<co>/projects/<pj>, and its figures #/dashboard/<co>/<pj>.
    const parts = param.split('/')
    if (page === 'customers' && parts[1] === 'projects' && parts[2]) go(`#/tasks/${parts[0]}/${parts[2]}`)
    if (page === 'dashboard' && parts[1]) go(`#/tasks/${parts[0]}/${parts[1]}`)
    if (page === 'finding' && !splitResult(param).findingKey) go('#/findings')
    if (page === 'upload') go('#/tasks/new')
    return () => {
      dead = true
    }
  }, [user, canRead, page, param])

  async function signOut() {
    await logout().catch(() => {})
    setUser(null)
  }

  if (sessionError) {
    return (
      <section className="page" role="alert">
        <div className="panel" style={{ maxWidth: 560, margin: '64px auto' }}>
          <h1>Unable to connect</h1>
          <p className="subtitle" style={{ marginTop: 8 }}>
            The server could not verify your session right now.
          </p>
          <div className="status-line err" style={{ marginTop: 12 }}>{sessionError}</div>
          <div className="lc-actions" style={{ marginTop: 16 }}>
            <button type="button" className="btn-primary" onClick={retry}>Retry</button>
          </div>
        </div>
      </section>
    )
  }

  // Nothing renders until the session check answers, so a signed-out user
  // never sees the shell flash, and a signed-in one never sees the login form.
  if (user === undefined) return null
  if (user === null) return <Login onLogin={setUser} />
  if (page === 'login') return null

  if (!hasConsoleAccess) {
    return (
      <UserContext.Provider value={user}>
        <div className="app">
          <main className="layout">
            {page === 'password' && user.has_password !== false ? (
              <Password onChanged={setUser} />
            ) : (
              <section className="page">
                <div className="panel" style={{ maxWidth: 560, margin: '48px auto' }}>
                  <h1>Access denied</h1>
                  <p className="subtitle" style={{ marginTop: 8 }}>
                    Signed in as <strong>{user.email}</strong> ({ROLE_NAMES[user.role] || 'no role'}). Your account has
                    no role that may use this console — ask an administrator to assign one.
                  </p>
                  <div className="lc-actions" style={{ marginTop: 16 }}>
                    {user.has_password !== false && (
                      <a className="btn-secondary" href="#/password">Change password</a>
                    )}
                    <button type="button" className="secondary" onClick={signOut}>Log out</button>
                  </div>
                </div>
              </section>
            )}
          </main>
        </div>
      </UserContext.Provider>
    )
  }

  const customerPageBlocked = !canRead && !ADMIN_ALLOWED_PAGES.has(page)

  return (
    <UserContext.Provider value={user}>
    <div className="app">
      <Sidebar
        active={page === 'finding' ? 'tasks' : page}
        user={user}
        onLogout={signOut}
      />

      <main className="layout">
        <ErrorBoundary resetKey={`${page}/${param}`}>
          <Suspense fallback={<div className="empty">Loading...</div>}>
            {customerPageBlocked && (
              <section className="page">
                <div className="panel" style={{ maxWidth: 560, margin: '48px auto' }}>
                  <h1>Customer data restricted</h1>
                  <p className="subtitle" style={{ marginTop: 8 }}>
                    Signed in as <strong>{user.email}</strong> ({ROLE_NAMES[user.role] || user.role}). This role
                    manages accounts and system settings only and has no access to customer data.
                  </p>
                  <div className="lc-actions" style={{ marginTop: 16 }}>
                    <a className="btn-primary" href="#/settings">Back to Settings</a>
                  </div>
                </div>
              </section>
            )}
            {canRead && page === 'dashboard' && (
              // #/dashboard or #/dashboard/<customer>; a task's figures are on its page (Q-T1).
              <Overview companyId={param.split('/')[0] || null} />
            )}
            {canRead && page === 'tasks' && (!param || param === 'new') && <Tasks openNew={param === 'new'} key={param} />}
            {canRead && page === 'tasks' && param && param !== 'new' && (() => {
              // #/tasks/<customer>/<project>[/<step>[/<case id>]]: keyed by the task only, so moving
              // between steps, or opening a file's panel, keeps the page in place.
              const [co, pj, step, cid] = param.split('/')
              return (
                <TaskPage companyId={co} projectId={pj} stepId={step || null}
                          caseId={step === 'cases' ? safeDecode(cid) : null} key={`${co}/${pj}`} />
              )
            })()}
            {canRead && page === 'findings' && <Findings param={param || null} key={param} />}
            {canRead && page === 'customers' && !param && <Customers />}
            {canRead && page === 'customers' && param && !param.includes('/projects/') && (
              <CustomerDetail companyId={param.split('/')[0]} key={param} />
            )}
            {canRead && page === 'reports' && !param && <Reports />}
            {canRead && page === 'finding' && splitResult(param).findingKey && (
              <FindingDetail {...splitResult(param)} key={param} />
            )}
            {page === 'settings' && <Users />}
            {page === 'llm' && <Llm />}
            {page === 'password' && <Password onChanged={setUser} />}
            {page === 'not-found' && <NotFound path={param} homeHash={defaultHash} homeLabel={defaultLabel} />}
          </Suspense>
        </ErrorBoundary>
      </main>
    </div>
    </UserContext.Provider>
  )
}
