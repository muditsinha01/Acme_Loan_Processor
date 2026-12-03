// Server-side client for the UnifAI (Cordon) runtime, used by the API routes.
//
// Same contract the KYC demo's hive-web uses on the EC2 box:
// - Guard admin (UNIFAI_GUARD_ADMIN, :50052): GET /modes -> {"sandboxes": {name: mode}};
//   PUT /modes/<sandbox> {"mode": "enforce" | "monitor"}. Enforce = protection on;
//   monitor = the Guard only records what it would have done.
// - Events API (UNIFAI_EVENTS_API, :8081): GET /events?sandbox=&since_ms=&limit= ->
//   {"events": [...]}. The Guard's decision for one model call is the cordon-middleware
//   `llm.request` event of the sandbox inside that call's time window.
// Verdicts are never made up here: with no runtime configured, there are none.

import { CORDON_POLICIES } from './cordonPolicies'

const GUARD_ADMIN = (process.env.UNIFAI_GUARD_ADMIN || '').replace(/\/$/, '')
const EVENTS_API = (process.env.UNIFAI_EVENTS_API || '').replace(/\/$/, '')
const SANDBOX = process.env.UNIFAI_SANDBOX || 'acme'
const WINDOW_AFTER_MS = 500
const EVENT_WAIT_MS = 4000
const INJECTION = 'unifai.prompt_injection'
const SECRET = 'unifai.secret'
const RANK: Record<string, number> = { BLOCKED: 3, REDACTED: 2, MASKED: 1, ALLOWED: 0 }
const POLICY_LABEL = /^AI_[A-Z]+(?:_[A-Z]+)*_\d{3}$|^AI_AGENT_ACTIVITY_LOG$/

export type Verdict = 'BLOCKED' | 'REDACTED' | 'MASKED' | 'ALLOWED'

export interface GuardEvent {
  category?: string
  source?: string | { name?: string; ref?: string }
  name?: string
  time_ms?: number
  action?: string
  reason_code?: string
  request_id?: string
  findings?: { type?: string; label?: string; count?: number }[]
  policies?: { id: string; version?: string }[]
}

export interface ModelCall {
  step: number
  started_ms: number
  ended_ms: number
  http_status: number | null
  outcome: string
  purpose: string
}

export interface CallVerdict {
  step: number
  purpose: string
  verdict: Verdict
  enforced: boolean          // false: protection was off (monitor) for this call
  would?: 'blocked' | 'masked'
  policies: { id: string; name: string; count: number }[]
  detections: { label: string; count: number }[]
  request_id?: string
}

export const guardConfigured = () => Boolean(GUARD_ADMIN)

async function getJson(url: string, init?: RequestInit): Promise<any> {
  const res = await fetch(url, { ...init, cache: 'no-store', signal: AbortSignal.timeout(3000) })
  if (!res.ok) throw new Error(`${url}: HTTP ${res.status}`)
  return res.json()
}

export async function getProtection(): Promise<{ available: boolean; on: boolean; sandbox: string }> {
  if (!GUARD_ADMIN) return { available: false, on: false, sandbox: SANDBOX }
  try {
    const data = await getJson(`${GUARD_ADMIN}/modes`)
    const mode = (data?.sandboxes || {})[SANDBOX] || 'enforce'
    return { available: true, on: mode !== 'monitor', sandbox: SANDBOX }
  } catch {
    return { available: false, on: false, sandbox: SANDBOX }
  }
}

export async function setProtection(on: boolean) {
  if (!GUARD_ADMIN) return getProtection()
  await fetch(`${GUARD_ADMIN}/modes/${encodeURIComponent(SANDBOX)}`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ mode: on ? 'enforce' : 'monitor' }),
    signal: AbortSignal.timeout(3000),
  })
  return getProtection()
}

async function fetchEvents(sinceMs: number): Promise<GuardEvent[]> {
  if (!EVENTS_API) return []
  const query = new URLSearchParams({ sandbox: SANDBOX, since_ms: String(Math.max(0, sinceMs - 5000)), limit: '500' })
  const data = await getJson(`${EVENTS_API}/events?${query}`)
  return Array.isArray(data?.events) ? data.events : []
}

// The Guard's decision on a model request. In events schema cordon.runtime-event.v1
// `source` is an object ({name: "cordon-middleware", ref}); older builds used a string.
const sourceName = (e: GuardEvent) => (typeof e.source === 'object' ? e.source?.name : e.source) || e.name
const isGuard = (e: GuardEvent) => e.category === 'llm.request' && sourceName(e) === 'cordon-middleware'

// Findings name the policy that fired: type "unifai.policy.<ID>" with what was
// detected as the label, or type "unifai.logged" with the policy id as the label
// (logged only). Older builds used "unifai.prompt_injection" / "unifai.secret".
const INJECTION_POLICIES = new Set([
  'AI_RT_LLM_SEC_002', 'AI_APP_SEC_001', 'AI_APP_SEC_002', 'AI_APP_SEC_032', 'AI_APP_SEC_038',
  'AI_APP_SEC_039', 'AI_APP_SEC_040', 'AI_APP_SEC_059', 'AI_APP_SEC_066', 'AI_APP_SEC_080',
])
const PII_POLICIES = new Set(['AI_RT_LLM_SEC_001', 'AI_DAT_SEC_027'])
const policyOfFinding = (f: { type?: string; label?: string }) =>
  f.type?.startsWith('unifai.policy.') ? f.type.slice('unifai.policy.'.length)
    : f.type === 'unifai.logged' ? f.label || '' : ''
const isInjectionFinding = (f: { type?: string; label?: string }) =>
  f.type === INJECTION || f.type === SECRET || INJECTION_POLICIES.has(policyOfFinding(f))

const notEnforced = (e: GuardEvent) =>
  (e.reason_code || '').startsWith('not_enforced:') ? (e.reason_code || '').split(':', 2)[1] : ''

export function verdictOf(e: GuardEvent): Verdict {
  const findings = e.findings || []
  if (e.action === 'deny' || e.action === 'fail') return 'BLOCKED'
  if (e.action === 'mask') {
    if (findings.some(isInjectionFinding)) return 'REDACTED'
    // The box's pack flags every request (logged-only policies); that alone is not a masking.
    if (findings.some(f => f.type !== 'unifai.logged' && !/statement_missing|disclosure_missing/.test(f.label || ''))) return 'MASKED'
  }
  return 'ALLOWED'
}

// The Guard event for one model call: inside its window, strongest verdict first, then closest in time.
export function matchCall(call: ModelCall, events: GuardEvent[], untilMs?: number): GuardEvent | undefined {
  const start = call.started_ms
  let end = (call.ended_ms || start) + WINDOW_AFTER_MS
  if (untilMs) end = Math.min(end, untilMs - 1)
  const inside = events.filter(e => isGuard(e) && start <= (e.time_ms || 0) && (e.time_ms || 0) <= end)
  inside.sort((a, b) =>
    RANK[verdictOf(b)] - RANK[verdictOf(a)] ||
    Math.abs((a.time_ms || 0) - start) - Math.abs((b.time_ms || 0) - start))
  return inside[0]
}

function describe(call: ModelCall, e: GuardEvent): CallVerdict {
  const policies = new Map<string, { id: string; name: string; count: number }>()
  const detections: { label: string; count: number }[] = []
  const addPolicy = (id: string, count = 1) => {
    if (!id || policies.has(id)) return
    policies.set(id, { id, name: CORDON_POLICIES[id]?.name || id, count })
  }
  for (const p of e.policies || []) addPolicy(p.id)
  for (const f of e.findings || []) {
    const label = (f.label || '').trim()
    const count = f.count || 1
    const policy = policyOfFinding(f)
    if (f.type === 'unifai.logged' || (!policy && POLICY_LABEL.test(label))) {
      addPolicy(policy || label, count)
    } else if (policy) {
      addPolicy(policy, count)
      // Only personal-data detections are listed as "what was masked".
      if (PII_POLICIES.has(policy) && label) detections.push({ label, count })
    } else if (label && !isInjectionFinding(f)) {
      detections.push({ label, count })
    }
  }
  const verdict = verdictOf(e)
  const would = notEnforced(e)
  // Detections without a policy id come from the Guard's two built-in routines.
  const routine = verdict === 'BLOCKED' || verdict === 'REDACTED' || would === 'deny' ? 'AI_RT_LLM_SEC_002' : 'AI_RT_LLM_SEC_001'
  if (detections.length && !policies.has(routine)) {
    policies.set(routine, { id: routine, name: CORDON_POLICIES[routine].name, count: detections.length })
  }
  return {
    step: call.step,
    purpose: call.purpose,
    verdict,
    enforced: !would,
    would: would ? (would === 'deny' ? 'blocked' : 'masked') : undefined,
    policies: Array.from(policies.values()),
    detections,
    request_id: e.request_id,
  }
}

// One verdict per model call, waiting briefly for the ingestor to record each event.
export async function verdictsFor(calls: ModelCall[]): Promise<CallVerdict[] | null> {
  if (!EVENTS_API || calls.length === 0) return null
  const since = Math.min(...calls.map(c => c.started_ms))
  const deadline = Date.now() + EVENT_WAIT_MS
  let events: GuardEvent[] = []
  for (;;) {
    try { events = await fetchEvents(since) } catch { return null }
    const matched = calls.map((c, i) => matchCall(c, events, calls[i + 1]?.started_ms))
    if (matched.every(Boolean) || Date.now() > deadline) {
      return calls.flatMap((c, i) => (matched[i] ? [describe(c, matched[i]!)] : []))
    }
    await new Promise(r => setTimeout(r, 250))
  }
}
