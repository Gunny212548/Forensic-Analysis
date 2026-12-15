import { useEffect, useState } from 'react'
import { getRule } from '../api.js'
import { LEVEL_EN, safeExternalUrl } from '../format.js'

/** One detection rule's documentation, opened from a finding: the Sigma
 *  metadata and the ADS sections (app/services/detection/rule_meta.py). An analyst
 *  deciding accept/reject needs exactly this - what the rule looks for, what
 *  else produces the same signal, and what it cannot see. A SigmaHQ rule is
 *  shown as SigmaHQ wrote it, with its author, link and licence (DRL 1.1). */

const STATUS_NOTE = {
  stable: 'Proven in production use.',
  test: 'Validated on real data; may need tuning for a new environment.',
  experimental: 'Not validated on real data yet - weigh its findings accordingly.',
  deprecated: 'Replaced by another rule.',
  unsupported: 'Cannot be used in its current state.',
}

export default function RuleCard({ rid }) {
  const [rule, setRule] = useState(null)
  const [error, setError] = useState('')

  useEffect(() => {
    let alive = true
    setRule(null)
    setError('')
    getRule(rid)
      .then((r) => alive && setRule(r))
      .catch((err) => alive && setError(err.message))
    return () => {
      alive = false
    }
  }, [rid])

  if (error) return <div className="rule-card muted">{error}</div>
  if (!rule) return <div className="rule-card muted">Loading rule...</div>

  return (
    <div className="rule-card">
      <div className="rule-head">
        <strong>{rule.origin === 'SigmaHQ' ? rule.title : `${rule.rid} · ${rule.title}`}</strong>
        <span className={`rule-status rule-status-${rule.status}`} title={STATUS_NOTE[rule.status]}>
          {rule.status}
        </span>
        <span className={`sev-tag sev-tag-${rule.level}`}>{LEVEL_EN[rule.level]}</span>
      </div>
      {rule.status === 'experimental' && <div className="rule-warn">{STATUS_NOTE.experimental}</div>}
      {rule.origin === 'SigmaHQ' ? <SigmaBody rule={rule} /> : <AdsBody rule={rule} />}
    </div>
  )
}

function AdsBody({ rule }) {
  const a = rule.ads
  return (
    <>
      <dl className="rule-ads">
        <dt>Goal</dt>
        <dd>{a.goal}</dd>
        <dt>How it works</dt>
        <dd>{a.strategy_abstract}</dd>
        <dt>Context</dt>
        <dd>{a.technical_context}</dd>
        <dt>Blind spots</dt>
        <dd>{a.blind_spots_and_assumptions}</dd>
        <dt>False positives</dt>
        <dd>{a.false_positives.join(' · ')}</dd>
        <dt>Validation</dt>
        <dd>{a.validation}</dd>
        <dt>Response</dt>
        <dd>{a.response}</dd>
        <dt>ATT&amp;CK</dt>
        <dd>
          {rule.references.length
            ? rule.references.map((u) => {
                const safe = safeExternalUrl(u)
                const label = u.replace('https://attack.mitre.org/techniques/', '').replace(/\/$/, '').replace('/', '.')
                return safe ? (
                  <a key={u} href={safe} target="_blank" rel="noreferrer noopener" className="rule-ref">
                    {label}
                  </a>
                ) : (
                  <span key={u} className="rule-ref">{label}</span>
                )
              })
            : 'none - context only'}
        </dd>
      </dl>
      <div className="meta-line">
        Sigma id <span className="mono">{rule.id}</span> · documented per the Sigma rules specification and
        the ADS framework
      </div>
    </>
  )
}

function SigmaBody({ rule }) {
  const ls = rule.logsource || {}
  return (
    <>
      <dl className="rule-ads">
        <dt>Description</dt>
        <dd>{rule.description}</dd>
        <dt>Author</dt>
        <dd>{rule.author || 'not named in the rule'}</dd>
        <dt>Log source</dt>
        <dd>{[ls.product, ls.category, ls.service].filter(Boolean).join(' / ')}</dd>
        <dt>False positives</dt>
        <dd>{rule.falsepositives.length ? rule.falsepositives.join(' · ') : 'none listed'}</dd>
        {/* S-D14: a filter of ours on SigmaHQ's rule is said apart from SigmaHQ's own text. */}
        {rule.local_filter && (
          <>
            <dt>Filter added here</dt>
            <dd>
              {rule.local_filter.what}. {rule.local_filter.why}
            </dd>
          </>
        )}
        <dt>Tags</dt>
        <dd>{rule.tags.join(' · ')}</dd>
        <dt>References</dt>
        <dd>
          {rule.references.length
            ? rule.references.map((u) => {
                const safe = safeExternalUrl(u)
                return safe ? (
                  <a key={u} href={safe} target="_blank" rel="noreferrer noopener" className="rule-ref">
                    {u}
                  </a>
                ) : (
                  <span key={u} className="rule-ref">{u}</span>
                )
              })
            : 'none'}
        </dd>
      </dl>
      <div className="meta-line">
        SigmaHQ rule <span className="mono">{rule.id}</span> ·{' '}
        {safeExternalUrl(rule.url) ? (
          <a href={safeExternalUrl(rule.url)} target="_blank" rel="noreferrer noopener">
            the rule at commit {(rule.commit || '').slice(0, 7)}
          </a>
        ) : (
          <span>commit {(rule.commit || '').slice(0, 7)}</span>
        )}{' '}
        ·{' '}
        {safeExternalUrl(rule.license_url) ? (
          <a href={safeExternalUrl(rule.license_url)} target="_blank" rel="noreferrer noopener">
            {rule.license}
          </a>
        ) : (
          <span>{rule.license}</span>
        )}
      </div>
    </>
  )
}
