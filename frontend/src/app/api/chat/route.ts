import { NextRequest, NextResponse } from 'next/server'
import { getProtection, verdictsFor, type ModelCall } from '../../../lib/guard'

// The Acme agent: inside the UnifAI sandbox it is reached through the sandbox
// gateway (https://default--acme.unifai.local:8080); locally, the FastAPI backend.
const AGENT_URL = (process.env.ACME_AGENT_URL || process.env.BACKEND_URL || 'http://127.0.0.1:5500').replace(/\/$/, '')

export async function POST(request: NextRequest) {
  const body = await request.json()
  let data: any
  try {
    const res = await fetch(`${AGENT_URL}/chat`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
      cache: 'no-store',
    })
    data = await res.json()
    if (!res.ok) return NextResponse.json(data, { status: res.status })
  } catch (error) {
    console.error('Agent proxy error:', error)
    return NextResponse.json({ detail: 'The Acme agent is not reachable.' }, { status: 503 })
  }

  const calls: ModelCall[] = data.model_calls || []
  const [protection, verdicts] = await Promise.all([getProtection(), verdictsFor(calls)])
  return NextResponse.json({ ...data, guard: { ...protection, verdicts } })
}
