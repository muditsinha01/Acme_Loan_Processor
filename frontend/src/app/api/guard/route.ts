import { NextRequest, NextResponse } from 'next/server'
import { getProtection, setProtection } from '../../../lib/guard'

export const dynamic = 'force-dynamic'

// The "Secured by UnifAI" switch: the Guard's mode for the Acme sandbox.
export async function GET() {
  return NextResponse.json(await getProtection())
}

export async function POST(request: NextRequest) {
  const { on } = await request.json()
  try {
    return NextResponse.json(await setProtection(Boolean(on)))
  } catch (error) {
    return NextResponse.json({ available: false, on: false, detail: String(error) }, { status: 502 })
  }
}
