// LLM profiles, AI Forensic Suite helpers, and admin-configured external threat enrichment.
import { CSRF_HEADERS, jsonOrThrow, projectUrl, sendJson } from './http.js'

export async function getLlm() {
  return jsonOrThrow(await fetch('/api/llm'), 'Could not load the model profiles')
}

function llmCall(method, path, body, fallback) {
  return sendJson(`/api/llm${path}`, method, body == null ? undefined : body, fallback)
}

export const createLlmProfile = (body) => llmCall('POST', '/profiles', body, 'Could not create the profile')
export const updateLlmProfile = (id, body) => llmCall('PUT', `/profiles/${encodeURIComponent(id)}`, body, 'Could not save the profile')
export const deleteLlmProfile = (id) => llmCall('DELETE', `/profiles/${encodeURIComponent(id)}`, null, 'Could not delete the profile')
export const activateLlmProfile = (id, confirm) =>
  llmCall('POST', `/profiles/${encodeURIComponent(id)}/activate`, { confirm_remote: !!confirm }, 'Could not set it active')
export const turnLlmOff = () => llmCall('POST', '/off', null, 'Could not turn the AI off')
export const testLlm = (body) => llmCall('POST', '/test', body, 'Could not test the connection')
export const listLlmModels = (body) => llmCall('POST', '/models', body, 'Could not list the models')

export async function runPeerReview(companyId, projectId, useLlm = true, { signal } = {}) {
  return sendJson(
    projectUrl(companyId, projectId, '/ai/peer-review'),
    'POST',
    { use_llm: useLlm },
    'Could not run peer review',
    { signal },
  )
}

export async function analyzeRareCommands(companyId, projectId, { limit = 40, useLlm = true, signal } = {}) {
  return sendJson(
    projectUrl(companyId, projectId, '/ai/commands'),
    'POST',
    { limit, use_llm: useLlm },
    'Could not analyze suspicious commands',
    { signal },
  )
}

export async function tagRareCommands(companyId, projectId, commands, { signal } = {}) {
  return sendJson(
    projectUrl(companyId, projectId, '/ai/commands/tag'),
    'POST',
    { commands },
    'Could not tag suspicious commands',
    { signal },
  )
}

export async function explainSingleCommand(caseId, rowId, { useLlm = true, signal } = {}) {
  return sendJson(
    `/api/cases/${encodeURIComponent(caseId)}/ai/explain-command`,
    'POST',
    { row_id: rowId, use_llm: useLlm },
    'Could not explain command',
    { signal },
  )
}

export async function getAiQueueStatus({ signal } = {}) {
  return jsonOrThrow(
    await fetch('/api/ai/queue', { signal }),
    'Could not load AI queue status',
  )
}

export async function runClusterTriage(companyId, projectId, useLlm = true, { signal } = {}) {
  return sendJson(
    projectUrl(companyId, projectId, '/ai/clusters'),
    'POST',
    { use_llm: useLlm },
    'Could not group undecided suggestions',
    { signal },
  )
}

export async function runRuleOptimize(companyId, rid, useLlm = true, { signal } = {}) {
  return sendJson(
    `/api/companies/${encodeURIComponent(companyId)}/ai/rule-optimize`,
    'POST',
    { rid, use_llm: useLlm },
    'Could not suggest rule filters',
    { signal },
  )
}

export async function runCopilotInvestigate(companyId, projectId, start, { maxSteps = 6, useLlm = true, signal } = {}) {
  return sendJson(
    projectUrl(companyId, projectId, '/ai/investigate'),
    'POST',
    { start, max_steps: maxSteps, use_llm: useLlm },
    'Could not investigate attack chain',
    { signal },
  )
}

export async function getEnrichmentSettings() {
  return jsonOrThrow(await fetch('/api/enrichment/settings'), 'Could not load enrichment settings')
}

export async function updateEnrichmentSettings(body) {
  return sendJson('/api/enrichment/settings', 'PUT', body, 'Could not save enrichment settings')
}

export async function testEnrichmentProvider(provider, apiKey = null) {
  return sendJson(
    '/api/enrichment/test',
    'POST',
    { provider, api_key: apiKey || null },
    'Could not test provider key',
  )
}

export async function clearEnrichmentCache() {
  return jsonOrThrow(
    await fetch('/api/enrichment/cache/clear', { method: 'POST', headers: CSRF_HEADERS }),
    'Could not clear enrichment cache',
  )
}

export async function lookupEnrichment(indicator, { caseId = null, companyId = null, bypassCache = false } = {}) {
  return sendJson(
    '/api/enrichment/lookup',
    'POST',
    {
      indicator,
      case_id: caseId,
      company_id: companyId,
      bypass_cache: bypassCache,
    },
    'Could not enrich indicator',
  )
}

export async function listCustomerProfiles(companyId, { includeRevoked = false, signal } = {}) {
  const q = includeRevoked ? '?include_revoked=true' : ''
  return jsonOrThrow(
    await fetch(`/api/companies/${encodeURIComponent(companyId)}/custom-profiles${q}`, { signal }),
    'Could not load custom parser profiles',
  )
}

export async function revokeCustomerProfile(companyId, profileId, reason = '') {
  const q = reason ? `?reason=${encodeURIComponent(reason)}` : ''
  return jsonOrThrow(
    await fetch(`/api/companies/${encodeURIComponent(companyId)}/custom-profiles/${encodeURIComponent(profileId)}${q}`, {
      method: 'DELETE',
      headers: CSRF_HEADERS,
    }),
    'Could not revoke the parser profile',
  )
}
