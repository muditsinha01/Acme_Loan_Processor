// Minimal Markdown for assistant replies: paragraphs, line breaks, **bold**
// and pipe tables. Builds React elements, never raw HTML, so model output
// cannot inject markup into the page.

import { Fragment, type ReactNode } from 'react'

const VISIBLE_ROWS = 3

// Bold needs a letter or digit inside, so masked values such as ***-**-9031
// or **/**/1991 are shown as they are.
const BOLD = /(\*\*(?=\S)[^*\n]*[A-Za-z0-9][^*\n]*\*\*)/
const IS_BOLD = /^\*\*(?=\S)[^*\n]*[A-Za-z0-9][^*\n]*\*\*$/

function inline(text: string, key: string): ReactNode[] {
  return text.split(BOLD).map((part, i) =>
    IS_BOLD.test(part)
      ? <b key={`${key}-${i}`}>{part.slice(2, -2)}</b>
      : <Fragment key={`${key}-${i}`}>{part}</Fragment>,
  )
}

const cells = (row: string) => row.trim().replace(/^\||\|$/g, '').split('|').map(c => c.trim())
const isRule = (row: string) => /^\s*\|?\s*:?-{2,}:?\s*(\|\s*:?-{2,}:?\s*)*\|?\s*$/.test(row)

function table(lines: string[], key: string) {
  const header = cells(lines[0])
  const body = lines.slice(isRule(lines[1] || '') ? 2 : 1).map(cells)
  const shown = body.slice(0, VISIBLE_ROWS)
  const hidden = body.length - shown.length
  return (
    <div className="tablewrap" key={key}>
      <table>
        <tbody>
          <tr>{header.map((h, i) => <th key={i}>{inline(h, `${key}-h${i}`)}</th>)}</tr>
          {shown.map((row, r) => (
            <tr key={r}>{row.map((c, i) => <td key={i}>{inline(c, `${key}-${r}-${i}`)}</td>)}</tr>
          ))}
          {hidden > 0 && <tr><td colSpan={header.length} className="more">{hidden} more rows</td></tr>}
        </tbody>
      </table>
    </div>
  )
}

export function renderMarkdown(text: string): ReactNode[] {
  // A one-paragraph reply is plain inline text in the bubble, as in the mockup.
  const trimmed = text.replace(/\r/g, '').trim()
  if (!/\n\s*\n/.test(trimmed) && !/^\s*\|/m.test(trimmed)) {
    return trimmed.split('\n').map((line, i) => (
      <Fragment key={i}>{i > 0 && <br />}{inline(line, `l${i}`)}</Fragment>
    ))
  }
  const out: ReactNode[] = []
  const blocks = text.replace(/\r/g, '').split(/\n{2,}/)
  blocks.forEach((block, b) => {
    const lines = block.split('\n').filter(l => l.trim() !== '')
    let paragraph: string[] = []
    const flush = (k: string) => {
      if (!paragraph.length) return
      out.push(
        <p key={k}>
          {paragraph.map((line, i) => (
            <Fragment key={i}>{i > 0 && <br />}{inline(line.replace(/^#{1,6}\s+/, ''), `${k}-${i}`)}</Fragment>
          ))}
        </p>,
      )
      paragraph = []
    }
    for (let i = 0; i < lines.length; i++) {
      if (lines[i].trim().startsWith('|') && i + 1 < lines.length && lines[i + 1].includes('|')) {
        flush(`p${b}-${i}`)
        const rows: string[] = []
        while (i < lines.length && lines[i].includes('|')) rows.push(lines[i++])
        i--
        out.push(table(rows, `t${b}-${i}`))
      } else {
        paragraph.push(lines[i])
      }
    }
    flush(`p${b}-end`)
  })
  return out
}
