import { fireEvent, render, screen } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'

const mockFitView = vi.fn()

vi.mock('@xyflow/react/dist/style.css', () => ({}))
vi.mock('@xyflow/react', async () => {
  const React = await import('react')
  return {
    Background: () => null,
    BackgroundVariant: { Dots: 'dots' },
    BaseEdge: () => null,
    Controls: () => null,
    Handle: () => null,
    MarkerType: { ArrowClosed: 'arrowclosed' },
    MiniMap: () => null,
    Panel: ({ children }) => <div>{children}</div>,
    Position: { Left: 'left', Right: 'right' },
    ReactFlowProvider: ({ children }) => <div>{children}</div>,
    ReactFlow: ({ nodes = [], edges = [], onNodeClick, children }) => (
      <div data-testid="rf-canvas" data-nodes={nodes.length} data-edges={edges.length}>
        {nodes.map((n) => (
          <button key={n.id} type="button" onClick={(ev) => onNodeClick?.(ev, n)}>
            {n.id}
          </button>
        ))}
        {children}
      </div>
    ),
    useInternalNode: () => null,
    useNodesState: (initial) => {
      const [nodes, setNodes] = React.useState(initial)
      return [nodes, setNodes, () => {}]
    },
    useReactFlow: () => ({ fitView: mockFitView }),
  }
})

import AttackGraphExplore from './AttackGraphExplore.jsx'

const GRAPH = {
  nodes: [
    { id: '203.0.113.9', kind: 'address', external: true, about: 'external address' },
    { id: '10.0.0.20', kind: 'address', external: false, about: 'internal address' },
    { id: 'dc01.corp', kind: 'host', external: false, about: 'host' },
  ],
  edges: [
    { from: '203.0.113.9', to: '10.0.0.20', max_lvl: 16, level: 'critical', rules: ['R3001'], mitre: ['T1110'], count: 10 },
    { from: '10.0.0.20', to: 'dc01.corp', max_lvl: 4, level: 'medium', rules: ['WIN-LAT-1'], mitre: ['T1021'], count: 2 },
  ],
  gaps: [],
}

describe('AttackGraphExplore filters', () => {
  it('filters nodes and links by severity, external only, role, and search text', () => {
    render(<AttackGraphExplore graph={GRAPH} />)

    expect(screen.getByText(/Showing 3 of 3 nodes · 2 of 2 links/)).toBeInTheDocument()

    // Severity filter (Critical)
    fireEvent.click(screen.getByRole('button', { name: /Critical/i }))
    expect(screen.getByText(/Showing 2 of 3 nodes · 1 of 2 links/)).toBeInTheDocument()

    // Clear resets back to all
    fireEvent.click(screen.getByRole('button', { name: 'Clear' }))
    expect(screen.getByText(/Showing 3 of 3 nodes · 2 of 2 links/)).toBeInTheDocument()

    // Text search by MITRE technique
    fireEvent.change(screen.getByLabelText('Search attack path'), { target: { value: 'T1021' } })
    expect(screen.getByText(/Showing 2 of 3 nodes · 1 of 2 links/)).toBeInTheDocument()

    // External only combined with T1021 (internal -> internal) yields empty state
    fireEvent.click(screen.getByLabelText(/External only/i))
    expect(screen.getByText(/No nodes or links match the current filter/i)).toBeInTheDocument()

    fireEvent.click(screen.getByRole('button', { name: 'Clear filters' }))
    expect(screen.getByText(/Showing 3 of 3 nodes · 2 of 2 links/)).toBeInTheDocument()
  })

  it('renders the clicked node detail panel outside the graph canvas frame', () => {
    const { container } = render(<AttackGraphExplore graph={GRAPH} />)
    fireEvent.click(screen.getByRole('button', { name: '203.0.113.9' }))

    const wrap = container.querySelector('.agx-wrap')
    const panel = screen.getByRole('complementary', { name: '203.0.113.9' })
    expect(wrap).toBeTruthy()
    expect(panel).toBeInTheDocument()
    expect(wrap.contains(panel)).toBe(false)
  })
})
