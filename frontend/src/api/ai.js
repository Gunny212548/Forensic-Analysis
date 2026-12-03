// LLM profiles, AI Forensic Suite helpers, and admin-configured external threat enrichment.
import { jsonOrThrow, projectUrl } from './http.js'

export async function getLlm() {
  return jsonOrThrow(await fetch('/api/llm'), 'Could not load the model profiles')
}

function llmCall(method, path, body, fallback) {
  return fetch(`/api/llm${path}`, {
    method,
    headers: body ? { 'Content-Type': 'application/json' } : undefined,
    body: body ? JSON.stringify(body) : undefined,
  }).then((resp) => jsonOrThrow(resp, fallback))
}

export const createLlmProfile = (body) => llmCall('POST', '/profiles', body, 'Could not create the profile')
export const updateLlmProfile = (id, body) => llmCall('PUT', `/profiles/${encodeURIComponent(id)}`, body, 'Could not save the profile')
export const deleteLlmProfile = (id) => llmCall('DELETE', `/profiles/${encodeURIComponent(id)}`, null, 'Could not delete the profile')
export const activateLlmProfile = (id, confirm) =>
  llmCall('POST', `/profiles/${encodeURIComponent(id)}/activate`, { confirm_remote: !!confirm }, 'Could not set it active')
export const turnLlmOff = () => llmCall('POST', '/off', null, 'Could not turn the AI off')
export const testLlm = (body) => llmCall('POST', '/test', body, 'Could not test the connection')
export const listLlmModels = (body) => llmCall('POST', '/models', body, 'Could not list the models')

export async function runPeerReview(companyId, projectId, useLlm = true) {
  return jsonOrThrow(
    await fetch(projectUrl(companyId, projectId, '/ai/peer-review'), {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ use_llm: useLlm }),
    }),
    'Could not run peer review',
  )
}

export async function analyzeRareCommands(companyId, projectId, { limit = 40, useLlm = true } = {}) {
  return jsonOrThrow(
    await fetch(projectUrl(companyId, projectId, '/ai/commands'), {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ limit, use_llm: useLlm }),
    }),
    'Could not analyze rare commands',
  )
}

export async function explainCommand(caseId, rowId, useLlm = true) {
  return jsonOrThrow(
    await fetch(`/api/cases/${encodeURIComponent(caseId)}/ai/explain-command`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ row_id: rowId, use_llm: useLlm }),
    }),
    'Could not explain the command',
  )
}

export async function runClusterTriage(companyId, projectId, useLlm = true) {
  return jsonOrThrow(
    await fetch(projectUrl(companyId, projectId, '/ai/clusters'), {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ use_llm: useLlm }),
    }),
    'Could not group undecided suggestions',
  )
}

export async function runRuleOptimize(companyId, rid, useLlm = true) {
  return jsonOrThrow(
    await fetch(`/api/companies/${encodeURIComponent(companyId)}/ai/rule-optimize`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ rid, use_llm: useLlm }),
    }),
    'Could not suggest rule filters',
  )
}

export async function runCopilotInvestigate(companyId, projectId, start, { maxSteps = 6, useLlm = true } = {}) {
  return jsonOrThrow(
    await fetch(projectUrl(companyId, projectId, '/ai/investigate'), {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ start, max_steps: maxSteps, use_llm: useLlm }),
    }),
    'Could not investigate attack chain',
  )
}

export async function getEnrichmentStatus() {
  return jsonOrThrow(await fetch('/api/enrichment/status'), 'Could not load enrichment status')
}

export async function getEnrichmentSettings() {
  return jsonOrThrow(await fetch('/api/enrichment/settings'), 'Could not load enrichment settings')
}

export async function updateEnrichmentSettings(body) {
  return jsonOrThrow(
    await fetch('/api/enrichment/settings', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    }),
    'Could not save enrichment settings',
  )
}

export async function testEnrichmentProvider(provider, apiKey = null) {
  return jsonOrThrow(
    await fetch('/api/enrichment/test', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ provider, api_key: apiKey || null }),
    }),
    'Could not test provider key',
  )
}

export async function clearEnrichmentCache() {
  return jsonOrThrow(
    await fetch('/api/enrichment/cache/clear', { method: 'POST' }),
    'Could not clear enrichment cache',
  )
}

export async function lookupEnrichment(indicator, { caseId = null, companyId = null, bypassCache = false } = {}) {
  return jsonOrThrow(
    await fetch('/api/enrichment/lookup', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        indicator,
        case_id: caseId,
        company_id: companyId,
        bypass_cache: bypassCache,
      }),
    }),
    'Could not enrich indicator',
  )
}
