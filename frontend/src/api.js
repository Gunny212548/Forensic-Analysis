// Barrel re-export for domain-grouped API modules under frontend/src/api/.
// Thin on purpose: the server collapses, ranks, and scores everything.
export { AUTH_REQUIRED } from './api/http.js'
export * from './api/auth.js'
export * from './api/cases.js'
export * from './api/findings.js'
export * from './api/reports.js'
export * from './api/ai.js'
