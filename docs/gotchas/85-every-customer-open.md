# Gotcha #85

**85. Every signed-in account sees every customer - on purpose**

The user's decision of 2026-11-23, taken again after the system review of the same day put it
first among the things to fix. It confirms Q58 (`docs/specs/IAI-14_rbac.md`): every customer is
open to every role.

What the review found, and what stays as it is:

1. `authz.can(user, action, company_id)` reads the role only; `company_id` is passed by every
   route and ignored (`app/services/access/authz.py`). An analyst or a manager reads, reviews and
   reports on every customer's cases.
2. With Sign in with Google configured (gotcha #82), anyone whose ID token's `hd` is in
   `GOOGLE_ALLOWED_DOMAINS` gets an analyst account at first sign-in - so everyone in that domain
   reads every customer. Removing an account is not a ban; disabling it is.

The options offered and declined: accounts tied to the customers an admin assigns (every route,
the Overview, Findings, Reports and MCP filtered by it), and Google signing in only accounts an
admin made beforehand. The team works every customer, so neither was wanted.

**Do not propose either again unless the user raises it.** If it comes back - another team, a
customer's own analyst, a contractor - the seam is already there: `authz.can` takes `company_id`,
so a per-customer check goes in one place, and the store is already one folder per customer
(gotcha #40). What would then have to follow it is everything that lists across customers:
`overview.py`, `findings_index.py`, `GET /api/reports`, `GET /api/cases` with no `company_id`, and
the MCP server's `list_cases` (every other MCP tool names a case).
