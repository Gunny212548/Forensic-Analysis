import { useEffect, useState } from 'react'
import { AUTH_REQUIRED, getCase, getMe, listFindings, logout } from './api.js'
import Overview from './pages/Overview.jsx'
import Tasks from './pages/Tasks.jsx'
import Customers from './pages/Customers.jsx'
import Findings from './pages/Findings.jsx'
import CustomerDetail from './pages/CustomerDetail.jsx'
import TaskPage from './pages/TaskPage.jsx'
import Reports from './pages/Reports.jsx'
import FindingDetail from './pages/FindingDetail.jsx'
import Placeholder from './pages/Placeholder.jsx'
import Login from './pages/Login.jsx'
import Llm from './pages/Llm.jsx'
import Password from './pages/Password.jsx'
import Users from './pages/Users.jsx'
import Sidebar, { NAV_GROUPS } from './components/Sidebar.jsx'
import { UserContext } from './permissions.js'

const MENU = NAV_GROUPS.flatMap((g) => g.items)
// The case page's older addresses, kept so links pasted into tickets still open.
// #/upload: the Upload page became the Tasks page's upload panel (2026-11-23).
// #/case and #/cases: there is no case page or case list since 2026-11-23 - the work happens on
// the task, and a case's address opens its task (docs/specs/task_flow.md).
const LEGACY = ['result', 'reports', 'timeline', 'attack-graph', 'upload', 'cases']
const PAGES = [...MENU.map((it) => it.route), 'case', 'finding', 'password', ...LEGACY]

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
  const [page, ...rest] = h.split('/')
  if (page === 'login') return { page: 'login', param: '' }
  return {
    page: PAGES.includes(page) ? page : 'dashboard',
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

/** undefined while the session is being checked, null when signed out. */
function useSession() {
  const [user, setUser] = useState(undefined)
  useEffect(() => {
    getMe()
      .then(setUser)
      .catch(() => setUser(null))
    const expired = () => setUser(null)
    window.addEventListener(AUTH_REQUIRED, expired)
    return () => window.removeEventListener(AUTH_REQUIRED, expired)
  }, [])
  return [user, setUser]
}

/** The count beside the Findings menu item (FR-0.2): high and critical findings
 *  the analyst has not decided (since 2026-10-27; it was the status workflow's
 *  not-Resolved, which nothing on screen moves any more). null - no badge at all -
 *  until the server has answered, so an unknown count is never shown as 0. It is
 *  asked again when the page changes, because a decision on a case page changes it. */
function useOpenFindings(user, page, param) {
  const [open, setOpen] = useState(null)
  useEffect(() => {
    if (!user) return undefined
    let dead = false
    listFindings({ limit: 1 })
      // Nothing waiting is no badge, not a red 0: the badge is a call to act (UX audit, 2026-11-04).
      .then((r) => !dead && setOpen(r.undecided_count || null))
      .catch(() => !dead && setOpen(null))
    return () => {
      dead = true
    }
  }, [user, page, param])
  return open
}

/** #/finding/<case id>/<finding key, URL-encoded>. The old #/result/<case> and
 *  #/result/<case>/<key> have the same shape and still open: a case lands on
 *  its current step, a finding on its own page (see the redirect below). */
function splitResult(param) {
  const i = param.indexOf('/')
  if (i < 0) return { caseId: param, findingKey: null }
  let findingKey = null
  try {
    findingKey = decodeURIComponent(param.slice(i + 1)) || null
  } catch {
    // a malformed key just opens the case without a target
  }
  return { caseId: param.slice(0, i), findingKey }
}

export default function App() {
  const { page, param } = useHashRoute()
  const [user, setUser] = useSession()
  const openFindings = useOpenFindings(user, page, param)

  // Signed out, the address says so: #/login. Signing in always lands on
  // the Overview (the user's call, 2026-10-16) - not on the page a link
  // pointed to. replace() keeps the login step out of the Back history.
  useEffect(() => {
    if (user === null && page !== 'login') window.location.replace('#/login')
    if (user && page === 'login') window.location.replace('#/dashboard')
  }, [user, page])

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
  }, [page, param])

  const placeholder = MENU.find((it) => it.route === page && it.ready === false)

  async function signOut() {
    await logout().catch(() => {})
    setUser(null)
  }

  // Nothing renders until the session check answers, so a signed-out user
  // never sees the shell flash, and a signed-in one never sees the login form.
  if (user === undefined) return null
  if (user === null) return <Login onLogin={setUser} />
  if (page === 'login') return null

  return (
    <UserContext.Provider value={user}>
    <div className="app">
      <Sidebar
        active={page === 'finding' ? 'findings' : page}
        counts={{ findings: openFindings }}
        user={user}
        onLogout={signOut}
      />

      <main className="layout">
        {page === 'dashboard' && (
          // #/dashboard or #/dashboard/<customer>; a task's figures are on its page (Q-T1).
          <Overview companyId={param.split('/')[0] || null} />
        )}
        {page === 'tasks' && (!param || param === 'new') && <Tasks openNew={param === 'new'} key={param} />}
        {page === 'tasks' && param && param !== 'new' && (() => {
          // #/tasks/<customer>/<project>[/<step>[/<case id>]]: keyed by the task only, so moving
          // between steps, or opening a file's panel, keeps the page in place.
          const [co, pj, step, cid] = param.split('/')
          return (
            <TaskPage companyId={co} projectId={pj} stepId={step || null}
                      caseId={step === 'cases' && cid ? decodeURIComponent(cid) : null} key={`${co}/${pj}`} />
          )
        })()}
        {page === 'findings' && <Findings param={param || null} key={param} />}
        {page === 'customers' && !param && <Customers />}
        {page === 'customers' && param && !param.includes('/projects/') && (
          <CustomerDetail companyId={param.split('/')[0]} key={param} />
        )}
        {page === 'reports' && !param && <Reports />}
        {page === 'finding' && splitResult(param).findingKey && (
          <FindingDetail {...splitResult(param)} key={param} />
        )}
        {page === 'settings' && <Users />}
        {page === 'llm' && <Llm />}
        {page === 'password' && <Password onChanged={setUser} />}
        {placeholder && <Placeholder title={placeholder.label} />}
      </main>
    </div>
    </UserContext.Provider>
  )
}
