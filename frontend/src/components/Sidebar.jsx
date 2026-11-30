import { useState } from 'react'
import { ROLE_NAMES } from '../permissions.js'
import { saveTheme, storedTheme } from '../theme.js'
import Icon from './icons.jsx'

/** Menu groups from FR-0.1. `route` is the hash page; `ready: false` marks a
 *  page that is still a placeholder, so the menu says so instead of the
 *  analyst finding out by clicking.
 *
 *  The Dashboard (called Overview until 2026-11-24, the user: "Overview ในความหมายของผมคือ
 *  Dashboard") keeps the #/dashboard URL; the code still names it Overview. */
export const NAV_GROUPS = [
  // In the order of the work (docs/specs/case_flow_design.md, D4): Timeline, Attack
  // Graph and ATT&CK Map are steps of a case now, not menu pages. Reports came back on
  // 2026-11-04 as the list of every project's report files to download (the user);
  // a draft is still made on its project's page.
  {
    label: 'Work',
    tone: 'accent',
    items: [
      { route: 'dashboard', label: 'Dashboard' },
      // A task is a project of a customer; uploading happens in its panel (2026-11-23).
      { route: 'tasks', label: 'Tasks' },
      { route: 'findings', label: 'Findings' },
      { route: 'reports', label: 'Reports' },
    ],
  },
  {
    label: 'Manage',
    tone: 'info',
    items: [
      { route: 'customers', label: 'Customers' },
      // The AI's model profiles, admin (the user, 2026-11-24: a manager like ARTEX's).
      // `need`: shown only to a role that may use the page (the user, 2026-11-30 - an
      // analyst used to open both and find only "needs Admin").
      { route: 'llm', label: 'LLM', need: 'account:manage' },
      { route: 'settings', label: 'Settings', need: 'account:manage' },
    ],
  },
]

/** `counts` maps a route to a number shown beside it (FR-0.2). A route with
 *  no number - null or absent - shows no badge at all, rather than a 0 that
 *  would claim nothing is open. */
export default function Sidebar({ active, counts = {}, user, onLogout }) {
  const [theme, setTheme] = useState(storedTheme)
  const next = theme === 'dark' ? 'light' : 'dark'
  const toggle = () => {
    saveTheme(next)
    setTheme(next)
  }

  return (
    <aside className="sidebar">
      <div className="sidebar-brand">
        <div className="brand-mark" aria-hidden="true">S</div>
        <div className="sidebar-brand-text">
          <div className="brand-name">SENTRY-IR</div>
          <div className="brand-sub">Finding Response Console</div>
        </div>
        <button type="button" className="theme-toggle" onClick={toggle}
                aria-label={`Switch to ${next} theme`} title={`Switch to ${next} theme`}>
          <Icon name={theme === 'dark' ? 'sun' : 'moon'} />
        </button>
      </div>

      <nav className="sidebar-nav">
        {NAV_GROUPS.map((g) => (
          <div className="sidebar-group" key={g.label}>
            <div className={`sidebar-group-label tone-${g.tone}`}>{g.label}</div>
            {g.items.filter((it) => !it.need || (user.permissions || []).includes(it.need)).map((it) => (
              <a
                key={it.route}
                href={`#/${it.route}`}
                className={[
                  it.route === active ? 'active' : '',
                  it.ready === false ? 'pending' : '',
                ].join(' ').trim()}
                aria-current={it.route === active ? 'page' : undefined}
                title={it.ready === false ? 'Not available yet' : undefined}
              >
                <Icon name={it.route} />
                <span className="sidebar-label">{it.label}</span>
                {counts[it.route] != null && (
                  <span className="sidebar-count">{counts[it.route]}</span>
                )}
              </a>
            ))}
          </div>
        ))}
      </nav>

      {/* FR-0.3. The role decides what the account may do (IAI-14,
          app/services/access/authz.py). */}
      <div className="sidebar-user">
        <div className="avatar" aria-hidden="true">{initials(user.name)}</div>
        <div>
          <div className="sidebar-user-name" title={user.email}>{user.name}</div>
          <div className="sidebar-user-role">{ROLE_NAMES[user.role] || user.role}</div>
          {user.has_password !== false && (
            <a className="link-button sidebar-password" href="#/password">Change password</a>
          )}
          <button type="button" className="link-button" onClick={onLogout}>
            Log out
          </button>
        </div>
      </div>
    </aside>
  )
}

/** "Kristichai Raksanit" -> "KR"; a one-word name or an email gives one letter.
 *  Thai leading vowels (เ แ โ ใ ไ) are skipped, so "เอก" gives "อ", not "เ". */
function initials(name) {
  const words = (name || '').replace(/@.*/, '').split(/\s+/).filter(Boolean)
  const first = (w) => ([...w].find((c) => !'เแโใไ'.includes(c)) || w[0]).toUpperCase()
  return words.slice(0, 2).map(first).join('') || '?'
}
