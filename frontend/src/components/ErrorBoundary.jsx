import { Component } from 'react'

/** Catches unexpected runtime render errors anywhere in the subtree so one bad
 *  view never white-screens the whole console. Resets cleanly when its `resetKey`
 *  changes (e.g. route navigation) or when the user chooses to recover. */
export default class ErrorBoundary extends Component {
  constructor(props) {
    super(props)
    this.state = { error: null }
  }

  static getDerivedStateFromError(error) {
    return { error }
  }

  componentDidUpdate(prevProps) {
    if (this.state.error && prevProps.resetKey !== this.props.resetKey) {
      this.setState({ error: null })
    }
  }

  handleBack = () => {
    const h = window.location.hash.replace(/^#\/?/, '')
    if (!h || h === 'dashboard') {
      window.location.reload()
      return
    }
    this.setState({ error: null })
    window.location.hash = '#/dashboard'
  }

  handleReload = () => {
    window.location.reload()
  }

  render() {
    const { error } = this.state
    if (!error) return this.props.children

    const message = error?.message || 'An unexpected error occurred while rendering this view.'
    return (
      <section className="page" role="alert">
        <div className="panel" style={{ maxWidth: 640, margin: '40px auto' }}>
          <h1>Something went wrong</h1>
          <p className="subtitle" style={{ marginTop: 8 }}>
            This page ran into an unexpected error and could not be displayed.
          </p>
          <div className="status-line err" style={{ marginTop: 12 }}>
            {message}
          </div>
          <div className="lc-actions" style={{ marginTop: 16 }}>
            <button type="button" className="btn-primary" onClick={this.handleBack}>
              Back to Dashboard
            </button>
            <button type="button" className="secondary" onClick={this.handleReload}>
              Reload page
            </button>
          </div>
        </div>
      </section>
    )
  }
}
