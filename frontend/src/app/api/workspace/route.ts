import { NextResponse } from 'next/server'

export const dynamic = 'force-dynamic'

const AGENT_URL = (process.env.ACME_AGENT_URL || process.env.BACKEND_URL || 'http://127.0.0.1:5500').replace(/\/$/, '')

export async function GET() {
  try {
    const res = await fetch(`${AGENT_URL}/workspace`, { cache: 'no-store' })
    return NextResponse.json(await res.json(), { status: res.status })
  } catch {
    return NextResponse.json({ scenarios: [], detail: 'The Acme agent is not reachable.' }, { status: 503 })
  }
}
