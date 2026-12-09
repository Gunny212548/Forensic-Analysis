import { fireEvent, render, screen } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import ErrorBoundary from './ErrorBoundary.jsx'

function Boom({ explode }) {
  if (explode) throw new Error('Simulated render crash')
  return <div>Healthy child content</div>
}

describe('ErrorBoundary', () => {
  let errSpy

  beforeEach(() => {
    errSpy = vi.spyOn(console, 'error').mockImplementation(() => {})
  })

  afterEach(() => {
    errSpy.mockRestore()
  })

  it('catches child render errors, renders recovery UI, and resets when resetKey changes', () => {
    const { rerender } = render(
      <ErrorBoundary resetKey="route-a">
        <Boom explode />
      </ErrorBoundary>,
    )

    expect(screen.getByRole('alert')).toBeInTheDocument()
    expect(screen.getByText('Something went wrong')).toBeInTheDocument()
    expect(screen.getByText('Simulated render crash')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Back to Dashboard' })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Reload page' })).toBeInTheDocument()

    rerender(
      <ErrorBoundary resetKey="route-b">
        <Boom explode={false} />
      </ErrorBoundary>,
    )

    expect(screen.getByText('Healthy child content')).toBeInTheDocument()
    expect(screen.queryByText('Something went wrong')).not.toBeInTheDocument()
  })

  it('navigates to #/dashboard from another route, reloads when already on #/dashboard, and Reload page calls reload', () => {
    const origLocation = window.location
    const reloadFn = vi.fn()
    Object.defineProperty(window, 'location', {
      configurable: true,
      value: { hash: '#/tasks', reload: reloadFn },
    })

    try {
      const { rerender } = render(
        <ErrorBoundary resetKey="tasks">
          <Boom explode />
        </ErrorBoundary>,
      )

      fireEvent.click(screen.getByRole('button', { name: 'Back to Dashboard' }))
      expect(window.location.hash).toBe('#/dashboard')
      expect(reloadFn).not.toHaveBeenCalled()

      // Now already on #/dashboard -> Back to Dashboard reloads instead of looping.
      rerender(
        <ErrorBoundary resetKey="dashboard">
          <Boom explode />
        </ErrorBoundary>,
      )
      fireEvent.click(screen.getByRole('button', { name: 'Back to Dashboard' }))
      expect(reloadFn).toHaveBeenCalledTimes(1)

      fireEvent.click(screen.getByRole('button', { name: 'Reload page' }))
      expect(reloadFn).toHaveBeenCalledTimes(2)
    } finally {
      Object.defineProperty(window, 'location', { configurable: true, value: origLocation })
    }
  })
})
