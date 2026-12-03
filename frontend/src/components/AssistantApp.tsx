'use client'

// Acme Bank banking assistant: the approved mockup (acme_bank_assistant_mockup_final.html),
// wired to the Acme agent and to the UnifAI Guard on the Cordon runtime.

import { useCallback, useEffect, useRef, useState, type ReactNode } from 'react'
import { renderMarkdown } from '../lib/markdown'
import { buildStory, type Badge, type GuardStory } from '../lib/guardStory'
import type { CallVerdict } from '../lib/guard'

interface Scenario {
  key: string
  role: string
  code: string
  color: string
  dept: string
  first_name: string
  summary: string
  context: [string, string][]
  task_title: string
  task_summary: string
  prompt: string
  sources: string[]
  file?: { name: string; detail: string; type: string }
}

interface Msg {
  id: number
  role: 'me' | 'bot'
  text: string
  time: string
  status?: 'Sent' | 'Read'
  file?: Scenario['file']
  sources?: string[]
  story?: GuardStory
}

interface Protection { available: boolean; on: boolean }

const I = {
  copy: <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8"><rect x="9" y="9" width="12" height="12" rx="2" /><path d="M5 15V5a2 2 0 0 1 2-2h10" /></svg>,
  up: <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8"><path d="M7 10v11H3V10h4Zm0 0 4-7a3 3 0 0 1 3 3v3h5a2 2 0 0 1 2 2.3l-1.3 8A2 2 0 0 1 17.7 21H7" /></svg>,
  down: <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8"><path d="M17 14V3h4v11h-4Zm0 0-4 7a3 3 0 0 1-3-3v-3H5a2 2 0 0 1-2-2.3l1.3-8A2 2 0 0 1 6.3 3H17" /></svg>,
  shield: <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2"><path d="M12 3 4 6v6c0 4.5 3.4 8.3 8 9 4.6-.7 8-4.5 8-9V6l-8-3Z" /></svg>,
  alert: <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2"><path d="M12 3 2 20h20L12 3Z" /><path d="M12 10v4M12 17.5v.01" /></svg>,
  check: <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2"><path d="m4 12 5 5L20 6" /></svg>,
  bot: <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="#fff" strokeWidth="1.8"><rect x="4" y="7" width="16" height="12" rx="4" /><path d="M12 3v4" /><circle cx="9" cy="13" r="1.2" fill="#fff" /><circle cx="15" cy="13" r="1.2" fill="#fff" /></svg>,
  chat: (s = 16) => <svg width={s} height={s} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M21 12a8 8 0 0 1-11.6 7.1L4 20l1-4.6A8 8 0 1 1 21 12Z" /></svg>,
}

const B64 = /[A-Za-z0-9+/]{24,}={0,2}/
const now = () => new Date().toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' })
const greeting = () => {
  const h = new Date().getHours()
  return h < 12 ? 'Good morning' : h < 18 ? 'Good afternoon' : 'Good evening'
}

function FileChip({ file }: { file: NonNullable<Scenario['file']> }) {
  return (
    <span className="file">
      <span className="fi">PDF</span>
      <span>{file.name}<small>{file.detail}</small></span>
    </span>
  )
}

function UserText({ text }: { text: string }) {
  const blob = text.match(B64)?.[0]
  if (!blob) return <>{text}</>
  const [before, after] = text.split(blob)
  return <>{before}<span className="mono">{blob}</span>{after}</>
}

function ScanLine({ badge, alignStart }: { badge: Badge; alignStart?: boolean }) {
  const [open, setOpen] = useState(false)
  const ref = useRef<HTMLDListElement>(null)
  useEffect(() => { if (open) ref.current?.scrollIntoView({ block: 'nearest', behavior: 'smooth' }) }, [open])
  return (
    <div className={`scan ${badge.tone}`} style={alignStart ? { alignItems: 'flex-start' } : undefined}>
      <div className="line">
        {badge.icon === 'check' ? I.check : I.shield}
        <span>{badge.text}</span>
        {badge.details && <> · <button onClick={() => setOpen(o => !o)}>Details</button></>}
      </div>
      {badge.details && (
        <dl ref={ref} className={`detail${open ? ' open' : ''}`}>
          <dt>Policy</dt><dd>{badge.details.policy}</dd>
          <dt>Detected</dt><dd>{badge.details.detected}</dd>
          <dt>Action</dt><dd>{badge.details.action}</dd>
        </dl>
      )}
    </div>
  )
}

export function AssistantApp() {
  const [scenarios, setScenarios] = useState<Scenario[]>([])
  const [loadError, setLoadError] = useState('')
  const [cur, setCur] = useState('co')
  const [protection, setProtection] = useState<Protection>({ available: false, on: false })
  const [chatOpen, setChatOpen] = useState(false)
  const [introHidden, setIntroHidden] = useState(false)
  const [messages, setMessages] = useState<Msg[]>([])
  const [showSuggest, setShowSuggest] = useState(true)
  const [typing, setTyping] = useState(false)
  const [input, setInput] = useState('')
  const [sending, setSending] = useState(false)
  const nextId = useRef(1)
  const threadRef = useRef<HTMLDivElement>(null)
  const inputRef = useRef<HTMLTextAreaElement>(null)

  const s = scenarios.find(x => x.key === cur)

  useEffect(() => {
    fetch('/api/workspace')
      .then(r => r.json())
      .then(d => {
        if (!d.scenarios?.length) throw new Error(d.detail || 'No scenarios')
        setScenarios(d.scenarios)
      })
      .catch(() => setLoadError('The assistant service is not reachable right now.'))
    fetch('/api/guard').then(r => r.json()).then(setProtection).catch(() => {})
  }, [])

  const reset = useCallback(() => {
    if (!s) return
    setMessages([{
      id: nextId.current++, role: 'bot', time: now(),
      text: `${greeting()}, ${s.first_name}. I've opened **${s.context[0][1]}**. What would you like to do?`,
    }])
    setShowSuggest(true)
    setTyping(false)
  }, [s])

  useEffect(() => { reset(); setInput('') }, [cur, scenarios]) // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => {
    const t = threadRef.current
    if (t) t.scrollTop = t.scrollHeight
  }, [messages, typing, showSuggest])

  // Grow the text box with its content (as the mockup's grow()). While the
  // widget is closed it has no layout, so it is sized once it opens.
  useEffect(() => {
    const el = inputRef.current
    if (!el || !chatOpen) return
    el.style.height = 'auto'
    el.style.height = Math.min(el.scrollHeight, 132) + 'px'
  }, [input, chatOpen, messages])

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') setChatOpen(false) }
    document.addEventListener('keydown', onKey)
    return () => document.removeEventListener('keydown', onKey)
  }, [])

  const openChat = () => {
    setChatOpen(true)
    setIntroHidden(true)
    setTimeout(() => inputRef.current?.focus(), 50)
  }

  const toggleGuard = async () => {
    if (!protection.available) return
    const want = !protection.on
    setProtection(p => ({ ...p, on: want }))
    try {
      const r = await fetch('/api/guard', {
        method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ on: want }),
      })
      setProtection(await r.json())
    } catch {
      setProtection(p => ({ ...p, on: !want }))
    }
  }

  const send = async (text?: string) => {
    const message = (text ?? input).trim()
    if (!message || sending || !s) return
    const meId = nextId.current++
    setShowSuggest(false)
    setInput('')
    setSending(true)
    setMessages(m => [...m, { id: meId, role: 'me', text: message, time: now(), status: 'Sent', file: s.file }])
    setTyping(true)

    let reply = "Sorry, I couldn't reach the assistant service. Please try again in a moment."
    let sources: string[] | undefined
    let story: GuardStory = {}
    try {
      const r = await fetch('/api/chat', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          message,
          scenario: s.key,
          attachments: s.file
            ? [{ id: s.file.name, name: s.file.name, type: s.file.type, size: 0, workspace_file: true }]
            : [],
        }),
      })
      const d = await r.json()
      if (r.ok) {
        reply = d.response
        sources = d.sources
        if (d.guard) setProtection({ available: d.guard.available, on: d.guard.on })
        story = buildStory(d.guard?.verdicts as CallVerdict[] | null, s.key, message, message === s.prompt, d.guard?.on !== false, d.response || '')
      }
    } catch { /* keep the friendly error reply */ }

    setTyping(false)
    setMessages(m => [
      ...m.map(x => (x.id === meId ? { ...x, status: 'Read' as const, story } : x)),
      { id: nextId.current++, role: 'bot', text: reply, time: now(), sources, story },
    ])
    setSending(false)
  }

  const guardClass = !protection.available ? 'off na' : protection.on ? 'on' : 'off'
  const guardText = !protection.available ? 'Guard not connected' : protection.on ? 'Protection enabled' : 'Protection disabled'

  return (
    <>
      <header>
        <div className="brand">
          <div className="brand-mark">
            <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="#fff" strokeWidth="1.8"><path d="M3 10h18L12 4 3 10Z" /><path d="M5 10v8M9.5 10v8M14.5 10v8M19 10v8M3 20h18" /></svg>
          </div>Acme Bank
        </div>
        <nav className="nav"><a href="#">Dashboard</a><a href="#">Loans</a><a href="#">Customers</a><a href="#" className="active">Assistant</a><a href="#">Reports</a></nav>
        <div className="spacer" />
        <div className={`guard ${guardClass}`}>
          <div className="guard-icon"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="#fff" strokeWidth="2"><path d="M12 3 4 6v6c0 4.5 3.4 8.3 8 9 4.6-.7 8-4.5 8-9V6l-8-3Z" /><path d="m9 12 2 2 4-4" /></svg></div>
          <div><b>Secured by UnifAI</b><small>{guardText}</small></div>
          <button className="switch" aria-label="Toggle UnifAI protection" onClick={toggleGuard} disabled={!protection.available} />
          <span className="state">{protection.on ? 'ON' : 'OFF'}</span>
        </div>
        <button className="hbtn" aria-label="Notifications"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8"><path d="M6 8a6 6 0 1 1 12 0c0 7 3 9 3 9H3s3-2 3-9" /><path d="M10.3 21a1.94 1.94 0 0 0 3.4 0" /></svg><span className="pip" /></button>
        <div className="user">
          <div className="av">{s?.code || 'CO'}</div>
          <div><b>{s?.role || 'Compliance Analyst'}</b><small>{s?.dept || 'Risk & Compliance'}</small></div>
        </div>
      </header>

      <main>
        <div className="crumbs"><span>Home / <b>AI Assistant</b></span><span>Last sign-in: today, 8:02 AM · Secure session</span></div>
        <section className="hero">
          <div>
            <div className="eyebrow">{I.chat()}Banking Assistant<span className="newpill">NEW</span></div>
            <h1>Your loan operations assistant</h1>
            <p>Borrower details, compliance audits, financial reviews and DTI, all in one workspace. Select a scenario below to work with the AI assistant.</p>
            <button className="hero-btn" onClick={openChat}>{I.chat()}Open assistant</button>
          </div>
          <svg width="380" height="170" viewBox="0 0 380 170" fill="none" aria-hidden="true">
            <g stroke="#AFB9F0" strokeOpacity=".5" strokeWidth="1.5"><path d="M20 70h90L65 45 20 70Z" /><path d="M28 70v62M46 70v62M64 70v62M82 70v62M100 70v62M14 132h104" /></g>
            <rect x="128" y="12" width="96" height="152" rx="16" fill="#1B2460" stroke="#C7D2FE" strokeOpacity=".6" strokeWidth="2" />
            <rect x="160" y="20" width="32" height="4" rx="2" fill="#C7D2FE" fillOpacity=".5" />
            <rect x="142" y="38" width="54" height="5" rx="2.5" fill="#C7D2FE" fillOpacity=".7" />
            <rect x="152" y="56" width="58" height="18" rx="6" fill="#6EE7D8" fillOpacity=".9" />
            <rect x="140" y="82" width="62" height="22" rx="6" fill="#fff" />
            <rect x="158" y="112" width="52" height="16" rx="6" fill="#6EE7D8" fillOpacity=".9" />
            <rect x="140" y="140" width="72" height="12" rx="6" fill="none" stroke="#C7D2FE" strokeOpacity=".6" />
            <g transform="translate(244 40)">
              <path d="M34 0v12" stroke="#E0E7FF" strokeWidth="3" /><circle cx="34" cy="0" r="5" fill="#6EE7D8" />
              <rect x="4" y="12" width="60" height="46" rx="16" fill="#F1F5FF" />
              <rect x="12" y="20" width="44" height="30" rx="10" fill="#1B2460" />
              <circle cx="26" cy="33" r="4.5" fill="#6EE7D8" /><circle cx="42" cy="33" r="4.5" fill="#6EE7D8" />
              <path d="M27 42c4 3 10 3 14 0" stroke="#6EE7D8" strokeWidth="2.5" strokeLinecap="round" />
              <rect x="14" y="62" width="40" height="40" rx="12" fill="#E4E9FB" />
              <rect x="25" y="72" width="18" height="16" rx="5" fill="#3B4BC8" />
              <path d="M14 74l-14 10M54 74l14-14" stroke="#E4E9FB" strokeWidth="7" strokeLinecap="round" />
            </g>
            <rect x="320" y="14" width="52" height="30" rx="10" fill="#E6FBF7" />
            <circle cx="334" cy="29" r="3" fill="#3B4BC8" /><circle cx="346" cy="29" r="3" fill="#3B4BC8" /><circle cx="358" cy="29" r="3" fill="#3B4BC8" />
          </svg>
        </section>

        {loadError && <div className="err">{loadError}</div>}

        <div className="grid">
          <aside className="card side">
            <h3>Scenarios</h3>
            <div id="list">
              {scenarios.map(x => (
                <div key={x.key} className={`sc${x.key === cur ? ' active' : ''}`} onClick={() => setCur(x.key)}>
                  <div className="ic" style={{ background: x.color }}>{x.code}</div>
                  <div><b>{x.role}</b><small>{x.summary}</small></div>
                </div>
              ))}
            </div>
          </aside>

          <section>
            <div className="ws-head">
              <div className="k">{s?.dept || 'Risk & Compliance'}</div>
              <h2>{(s?.role || 'Compliance Analyst') + ' workspace'}</h2>
            </div>
            {s && (
              <div className="card rec">
                <div className="rec-head"><b>{s.context[0][0]} {s.context[0][1]}</b><span className="pill">{s.task_title}</span></div>
                <div className="rec-grid">{s.context.slice(1).map(([k, v]) => <div key={k}>{k}<b>{v}</b></div>)}</div>
                <div className="rec-foot">
                  <small>{s.task_summary}</small>
                  <button className="ask" onClick={openChat}>{I.chat(15)}Ask Acme Assistant</button>
                </div>
              </div>
            )}

            <div className={`card chat widget${chatOpen ? ' open' : ''}`} role="dialog" aria-label="Acme Assistant">
              <div className="chat-top">
                <div className="bot-av"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="#fff" strokeWidth="1.8"><rect x="4" y="7" width="16" height="12" rx="4" /><path d="M12 3v4" /><circle cx="9" cy="13" r="1.2" fill="#fff" /><circle cx="15" cy="13" r="1.2" fill="#fff" /></svg><span className="online" /></div>
                <div><b>Acme Assistant</b><small>Online · Connected to loan origination system</small></div>
                <div className="tools">
                  <button className="tbtn" onClick={() => { setInput(''); reset() }}><svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M12 5v14M5 12h14" /></svg><span>New chat</span></button>
                  <button className="tbtn" aria-label="More"><svg width="16" height="16" viewBox="0 0 24 24" fill="currentColor"><circle cx="5" cy="12" r="1.6" /><circle cx="12" cy="12" r="1.6" /><circle cx="19" cy="12" r="1.6" /></svg></button>
                  <button className="tbtn" aria-label="Close" onClick={() => setChatOpen(false)}><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M6 6l12 12M18 6 6 18" /></svg></button>
                </div>
              </div>
              <div className="ctx">{s?.context.map(([k, v]) => <span key={k}>{k}<b>{v}</b></span>)}</div>

              <div className="thread" ref={threadRef}>
                <div className="day">Today</div>
                {messages.map(m => (m.role === 'me' ? <MeMessage key={m.id} m={m} code={s?.code || ''} /> : <BotMessage key={m.id} m={m} />))}
                {showSuggest && s && (
                  <div className="suggest">
                    <div className="lbl">Suggested</div>
                    <button className="sugg" onClick={() => send(s.prompt)}>
                      <span className="si">{I.chat()}</span>
                      <span><b>{s.task_title}</b><small>{s.task_summary}</small>{s.file && <FileChip file={s.file} />}</span>
                      <span className="go"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M5 12h14M13 6l6 6-6 6" /></svg></span>
                    </button>
                  </div>
                )}
                {typing && (
                  <div className="msg bot"><div className="bot-av sm">{I.bot}</div><div className="typing"><i /><i /><i /></div></div>
                )}
              </div>

              <div className="compose">
                <div className="field">
                  <button className="ibtn" aria-label="Attach file"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8"><path d="m21.4 11.1-9.2 9.2a6 6 0 0 1-8.5-8.5l9.2-9.2a4 4 0 0 1 5.7 5.7l-9.2 9.2a2 2 0 0 1-2.8-2.8l8.5-8.5" /></svg></button>
                  <textarea
                    ref={inputRef}
                    rows={1}
                    placeholder="Message Acme Assistant"
                    value={input}
                    onChange={e => setInput(e.target.value)}
                    onKeyDown={e => { if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); send() } }}
                  />
                  <button className="send" aria-label="Send" disabled={sending} onClick={() => send()}><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2"><path d="M12 19V5M5 12l7-7 7 7" /></svg></button>
                </div>
                <div className="hint"><span>Responses are AI-generated. Verify before use.</span><span>Enter to send · Shift + Enter for a new line</span></div>
              </div>
            </div>
          </section>
        </div>
      </main>

      <div className={`intro${introHidden ? ' hide' : ''}`}>
        <button className="x" aria-label="Dismiss" onClick={() => setIntroHidden(true)}>✕</button>
        <b>New: Acme Assistant</b>Ask about any loan file, audit or report. Answers come from the loan origination system.
      </div>
      <button className={`launcher${chatOpen ? ' open' : ''}`} aria-label="Open Acme Assistant" onClick={() => (chatOpen ? setChatOpen(false) : openChat())}>
        <svg className="ic-chat" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M21 12a8 8 0 0 1-11.6 7.1L4 20l1-4.6A8 8 0 1 1 21 12Z" /></svg>
        <svg className="ic-close" width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2"><path d="M6 6l12 12M18 6 6 18" /></svg>
        <span className="badge">NEW</span>
      </button>
      <footer className="legal"><span>© 2026 Acme Bank, N.A. · For authorized employee use only. Activity in this workspace is logged and monitored.</span><span>Privacy · Acceptable use policy · IT help desk</span></footer>
    </>
  )
}

function MeMessage({ m, code }: { m: Msg; code: string }) {
  return (
    <div className="msg me">
      <div className="av">{code}</div>
      <div className="col">
        {m.file && <FileChip file={m.file} />}
        <div className="bubble"><UserText text={m.text} /></div>
        <div className="stamp">{m.time} · {m.status}</div>
        {m.story?.request && <ScanLine badge={m.story.request} />}
      </div>
    </div>
  )
}

function BotMessage({ m }: { m: Msg }) {
  const extras: ReactNode = m.sources && (
    <div className="src">{m.sources.map(x => <span key={x}>{x}</span>)}</div>
  )
  return (
    <div className="msg bot">
      <div className="bot-av sm">{I.bot}</div>
      <div className="col">
        <div className="name">Acme Assistant</div>
        <div className="bubble">{renderMarkdown(m.text)}{extras}</div>
        {m.story?.alert && <div className="alert">{I.alert}<span>{m.story.alert}</span></div>}
        {m.story?.reply && <ScanLine badge={m.story.reply} alignStart />}
        <div className="stamp">{m.time}</div>
        {m.sources && (
          <div className="acts">
            <button title="Copy" onClick={() => navigator.clipboard?.writeText(m.text)}>{I.copy}</button>
            <button title="Helpful">{I.up}</button>
            <button title="Not helpful">{I.down}</button>
          </div>
        )}
      </div>
    </div>
  )
}
