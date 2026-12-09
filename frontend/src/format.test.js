import { describe, expect, it } from 'vitest'
import { ago, safeExternalUrl } from './format.js'

describe('safeExternalUrl', () => {
  it('allows http and https URLs', () => {
    expect(safeExternalUrl('https://example.com/path?a=1#h')).toBe('https://example.com/path?a=1#h')
    expect(safeExternalUrl('  http://intranet.local:8080/doc  ')).toBe('http://intranet.local:8080/doc')
  })

  it('blocks javascript, data, vbscript, protocol-relative, and invalid URLs', () => {
    expect(safeExternalUrl('javascript:alert(1)')).toBe('')
    expect(safeExternalUrl('JAVASCRIPT:alert(1)')).toBe('')
    expect(safeExternalUrl('data:text/html,<script>alert(1)</script>')).toBe('')
    expect(safeExternalUrl('vbscript:msgbox(1)')).toBe('')
    expect(safeExternalUrl('//evil.example/phish')).toBe('')
    expect(safeExternalUrl('ftp://files.example.com/a')).toBe('')
    expect(safeExternalUrl('')).toBe('')
    expect(safeExternalUrl(null)).toBe('')
    expect(safeExternalUrl('not a url')).toBe('')
  })

  it('only allows non-empty mailto when allowMailto is explicitly enabled', () => {
    expect(safeExternalUrl('mailto:soc@company.com')).toBe('')
    expect(safeExternalUrl('mailto:soc@company.com', { allowMailto: true })).toBe('mailto:soc@company.com')
    expect(safeExternalUrl('mailto:', { allowMailto: true })).toBe('')
    expect(safeExternalUrl('mailto:   ', { allowMailto: true })).toBe('')
    expect(safeExternalUrl('javascript:alert(1)', { allowMailto: true })).toBe('')
  })
})

describe('ago', () => {
  it('returns empty string for invalid or empty timestamps and formats valid ones', () => {
    expect(ago('')).toBe('')
    expect(ago(null)).toBe('')
    expect(ago('not-a-timestamp')).toBe('')
    expect(ago(new Date().toISOString())).toBe('just now')
  })
})
