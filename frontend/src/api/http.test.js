import { afterEach, describe, expect, it, vi } from 'vitest'
import { AUTH_REQUIRED, extractDetail, formatHttpError, jsonOrThrow } from './http.js'
import { uploadFile } from './cases.js'

describe('extractDetail and formatHttpError', () => {
  it('formats string, FastAPI 422 array, object message, and fallback cleanly', () => {
    expect(extractDetail({ detail: 'Invalid credentials' }, 'fallback')).toBe('Invalid credentials')
    expect(
      extractDetail({
        detail: [
          { type: 'string_too_long', loc: ['query', 'q'], msg: 'String should have at most 200 characters' },
          { type: 'int_parsing', loc: ['body', 'num_ctx'], msg: 'Input should be a valid integer' },
        ],
      }),
    ).toBe('q: String should have at most 200 characters; num_ctx: Input should be a valid integer')
    expect(extractDetail({ detail: { message: 'Missing required tag' } })).toBe('Missing required tag')
    expect(extractDetail(null, 'Fallback error')).toBe('Fallback error')
  })

  it('appends Retry-After seconds on 429 errors without duplicating existing seconds', () => {
    expect(formatHttpError(429, 'Too many requests; please retry shortly', '45')).toBe(
      'Too many requests; please retry shortly (retry in 45s)',
    )
    expect(formatHttpError(429, 'Rate limited, wait 30s', '30')).toBe('Rate limited, wait 30s')
    expect(formatHttpError(500, 'Internal error', '45')).toBe('Internal error')
  })

  it('jsonOrThrow surfaces 422 array details, 429 Retry-After, and dispatches AUTH_REQUIRED on 401', async () => {
    const resp422 = new Response(
      JSON.stringify({ detail: [{ loc: ['query', 'offset'], msg: 'Input should be less than or equal to 500000' }] }),
      { status: 422, headers: { 'Content-Type': 'application/json' } },
    )
    await expect(jsonOrThrow(resp422, 'Fallback')).rejects.toThrow(
      'offset: Input should be less than or equal to 500000',
    )

    const resp429 = new Response(
      JSON.stringify({ detail: 'Too many requests; please retry shortly' }),
      { status: 429, headers: { 'Content-Type': 'application/json', 'Retry-After': '12' } },
    )
    await expect(jsonOrThrow(resp429, 'Fallback')).rejects.toMatchObject({
      status: 429,
      retryAfter: '12',
      message: 'Too many requests; please retry shortly (retry in 12s)',
    })

    const onAuth = vi.fn()
    window.addEventListener(AUTH_REQUIRED, onAuth)
    try {
      const resp401 = new Response(JSON.stringify({ detail: 'Sign-in required' }), {
        status: 401,
        headers: { 'Content-Type': 'application/json' },
      })
      await expect(jsonOrThrow(resp401, 'Fallback')).rejects.toThrow('Sign-in required')
      expect(onAuth).toHaveBeenCalledTimes(1)
    } finally {
      window.removeEventListener(AUTH_REQUIRED, onAuth)
    }
  })
})

describe('uploadFile XHR error handling', () => {
  const OrigXHR = globalThis.XMLHttpRequest

  afterEach(() => {
    globalThis.XMLHttpRequest = OrigXHR
  })

  it('sends X-Requested-With header and surfaces 429 Retry-After on upload failure', async () => {
    const headersSet = {}
    globalThis.XMLHttpRequest = class MockXHR {
      constructor() {
        this.upload = {}
        this.status = 429
        this.response = { detail: 'Too many requests; please retry shortly' }
      }
      open() {}
      setRequestHeader(k, v) {
        headersSet[k] = v
      }
      getResponseHeader(name) {
        return name.toLowerCase() === 'retry-after' ? '30' : null
      }
      send() {
        queueMicrotask(() => this.onload?.())
      }
      abort() {
        this.onabort?.()
      }
    }

    const file = new File(['hello'], 'sample.log', { type: 'text/plain' })
    await expect(uploadFile({ file, companyId: 'co1', projectId: 'pj1' })).rejects.toMatchObject({
      status: 429,
      retryAfter: '30',
      message: 'Too many requests; please retry shortly (retry in 30s)',
    })
    expect(headersSet['X-Requested-With']).toBe('fetch')
  })
})
