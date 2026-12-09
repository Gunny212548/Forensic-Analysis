// Formatting helpers, ported from the pre-React page.
//
// Note what is NOT here: escapeHtml(). The old page built every row by
// concatenating innerHTML, so each interpolation of a filename, a company
// name or a rule description had to be escaped by hand - the discipline was
// actually held throughout, but it was one forgotten call away from an
// injection. JSX escapes text nodes for us, so the whole class of mistake is
// gone rather than guarded.

const STATUS_MAP = {
  queued: ['Queued', 'count-0'],
  processing: ['Processing...', 'count-0'],
  ready: ['Ready', 'count-n'],
  failed: ['Failed', 'count-fail'],
}

export const SEV_LABEL = {
  critical: 'Critical',
  high: 'High',
  medium: 'Medium',
  low: 'Low',
  none: 'None',
}

export const SEV_CLASS = {
  critical: 'sev-critical',
  high: 'sev-high',
  medium: 'sev-medium',
  low: 'sev-low',
  informational: 'sev-informational',
}

// Sigma levels (app/services/detection/severity.py), worst first.
export const LEVEL_EN = {
  critical: 'Critical',
  high: 'High',
  medium: 'Medium',
  low: 'Low',
  informational: 'Info',
}

export const REVIEW_CLASS = {
  Unreviewed: 'rv-unreviewed',
  Accepted: 'rv-accepted',
  Modified: 'rv-modified',
  Rejected: 'rv-rejected',
}

export function statusOf(status) {
  return STATUS_MAP[status] || [status, 'count-0']
}

export function fmtBytes(n) {
  if (n == null) return ''
  if (n < 1024) return `${n} B`
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`
  if (n < 1024 ** 3) return `${(n / 1024 / 1024).toFixed(1)} MB`
  return `${(n / 1024 ** 3).toFixed(1)} GB`
}

/** A system timestamp (upload, review, custody - stored in UTC) shown in
 *  GMT+7 with the zone written out, like every event time (CLAUDE.md gotcha
 *  #21). It used to use the browser's locale and zone - a Thai-calendar date
 *  in whatever zone the analyst's machine was set to, next to event times in
 *  GMT+7. Asia/Bangkok has no DST, so a fixed offset is exact. */
export function fmtTime(iso) {
  if (!iso) return ''
  const t = new Date(iso)
  if (Number.isNaN(t.getTime())) return String(iso)
  return `${new Date(t.getTime() + 7 * 3600e3).toISOString().slice(0, 19).replace('T', ' ')} +07:00`
}

/** Trim an event time to minutes for the narrow spots (chain nodes, review
 *  footers). Event times arrive already normalised to GMT+7 and carrying
 *  their offset (CLAUDE.md gotcha #21), so this only shortens - it never
 *  reinterprets a zone. */
export function shortTs(ts) {
  if (!ts) return ''
  return String(ts).replace('T', ' ').slice(0, 16)
}

/** An event time to the second, its zone kept: "2026-09-17 02:04:13.907856+07:00" reads
 *  "2026-09-17 02:04:13 +07:00". Only the display is trimmed - put the full value in the
 *  element's title, since sub-second order can matter in evidence (UX audit, 2026-11-04). */
export function eventTs(ts) {
  if (!ts) return ''
  const m = String(ts).replace('T', ' ').match(/^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)(?:\.\d+)?\s*(Z|[+-]\d\d:?\d\d)?$/)
  return m ? `${m[1]}${m[2] ? ` ${m[2]}` : ''}` : String(ts)
}

/** "14 min ago" - the Figma's relative times, in English like the shell. */
export function ago(iso) {
  if (!iso) return ''
  const ms = new Date(iso).getTime()
  if (Number.isNaN(ms)) return ''
  const s = Math.max(0, (Date.now() - ms) / 1000)
  if (s < 60) return 'just now'
  if (s < 3600) return `${Math.floor(s / 60)} min ago`
  if (s < 86400) return `${Math.floor(s / 3600)} hr ago`
  return `${Math.floor(s / 86400)} days ago`
}

export function fmtNum(n) {
  return (n || 0).toLocaleString('en-US')
}

export function severityBucket(sev) {
  if (!sev) return null
  if (sev.critical > 0) return 'critical'
  if (sev.high > 0) return 'high'
  if (sev.medium > 0) return 'medium'
  if (sev.low > 0) return 'low'
  return 'none'
}

/** Validate an external URL before placing it in `<a href>` so untrusted data
 *  (rule metadata, enrichment URLs, env config) can never execute `javascript:`
 *  or `data:` URIs on click. Returns the trimmed URL if safe, or `''`. */
export function safeExternalUrl(url, { allowMailto = false } = {}) {
  if (!url) return ''
  const raw = String(url).trim()
  if (!raw) return ''
  try {
    const parsed = new URL(raw)
    if (parsed.protocol === 'http:' || parsed.protocol === 'https:') return parsed.href
    if (allowMailto && parsed.protocol === 'mailto:' && parsed.pathname.trim().length > 0) return parsed.href
    return ''
  } catch {
    return ''
  }
}
