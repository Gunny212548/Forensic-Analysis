import { act, fireEvent, render, waitFor } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { useVirtualRows } from './useVirtualRows.js'

const TOTAL_ROWS = 10_000
const PAGE_SIZE = 200
const ROW_H = 36

function Harness({ fetchPage }) {
  const v = useVirtualRows(fetchPage, (r) => r.rows, 'case-1', {
    page: PAGE_SIZE,
    overscan: 0,
    rowHeight: ROW_H,
  })
  return (
    <div data-testid="box" ref={v.box} onScroll={v.onScroll} style={{ height: 360, overflow: 'auto' }}>
      <span data-testid="range">{v.start}-{v.end}</span>
      <span data-testid="first-row">{v.rowAt(v.start)?.id ?? 'loading'}</span>
    </div>
  )
}

describe('useVirtualRows LRU eviction', () => {
  let origRO
  let origRAF
  let origCAF

  beforeEach(() => {
    origRO = globalThis.ResizeObserver
    origRAF = globalThis.requestAnimationFrame
    origCAF = globalThis.cancelAnimationFrame
    globalThis.ResizeObserver = class {
      observe() {}
      disconnect() {}
    }
    globalThis.requestAnimationFrame = (cb) => {
      queueMicrotask(() => cb(0))
      return 1
    }
    globalThis.cancelAnimationFrame = () => {}
  })

  afterEach(() => {
    globalThis.ResizeObserver = origRO
    globalThis.requestAnimationFrame = origRAF
    globalThis.cancelAnimationFrame = origCAF
  })

  it('evicts the least-recently-used page (keeping touched page 0 alive over untouched page 1)', async () => {
    const requestedPages = []
    const fetchPage = vi.fn(async (offset, limit) => {
      const pageIdx = Math.floor(offset / limit)
      requestedPages.push(pageIdx)
      return {
        total: TOTAL_ROWS,
        rows: Array.from({ length: limit }, (_, i) => ({ id: offset + i })),
      }
    })

    const { getByTestId } = render(<Harness fetchPage={fetchPage} />)
    const box = getByTestId('box')
    Object.defineProperty(box, 'clientHeight', { value: 360, configurable: true })

    // Load page 0, then pages 1..39 (filling cache to exact MAX_CACHED_PAGES = 40).
    await waitFor(() => expect(fetchPage).toHaveBeenCalledWith(0, PAGE_SIZE))
    for (let p = 1; p <= 39; p++) {
      await act(async () => {
        box.scrollTop = p * PAGE_SIZE * ROW_H
        fireEvent.scroll(box)
      })
      await waitFor(() => expect(requestedPages).toContain(p))
    }

    const callsAtFull = fetchPage.mock.calls.length

    // Scroll back to page 0 so rowAt(0) touches page 0 as MRU without triggering a fetch.
    await act(async () => {
      box.scrollTop = 0
      fireEvent.scroll(box)
    })
    expect(getByTestId('first-row').textContent).toBe('0')
    expect(fetchPage.mock.calls.length).toBe(callsAtFull)

    // Load page 40 -> cache overflows 40 and must evict LRU page 1, NOT recently touched page 0.
    await act(async () => {
      box.scrollTop = 40 * PAGE_SIZE * ROW_H
      fireEvent.scroll(box)
    })
    await waitFor(() => expect(requestedPages).toContain(40))
    const callsAfter40 = fetchPage.mock.calls.length

    // Page 0 must still be cached (no refetch).
    await act(async () => {
      box.scrollTop = 0
      fireEvent.scroll(box)
    })
    expect(getByTestId('first-row').textContent).toBe('0')
    expect(fetchPage.mock.calls.length).toBe(callsAfter40)

    // Page 1 was the LRU entry and must have been evicted -> scrolling to page 1 refetches it.
    await act(async () => {
      box.scrollTop = 1 * PAGE_SIZE * ROW_H
      fireEvent.scroll(box)
    })
    await waitFor(() => expect(fetchPage.mock.calls.length).toBeGreaterThan(callsAfter40))
    expect(fetchPage).toHaveBeenLastCalledWith(1 * PAGE_SIZE, PAGE_SIZE)
  })
})
