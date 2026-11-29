/**
 * NESHER — Blocklist matching
 *
 * HARDENING(R-FP4): entries used to be matched as substrings of the squashed
 * (separator-free) text, so 'rm' blocked "npm run format" (npmrunfo-rm-at),
 * 'del' blocked "deleted" / "model" and 'purge' blocked "purgecss". Entries now
 * match whole tokens: an entry's tokens must cover a run of whole tokens of the
 * text. Separator-insensitivity is kept ('drop_database' still blocks
 * dropDatabase, drop-database, "DROP  DATABASE" and the single token
 * "dropdatabase").
 *
 * In a payload, a single-word entry ('purge', 'rm', 'kill') only counts outside
 * quoted text or as the first word of a quoted string (`sh -c "rm -rf /"`), so
 * `echo "do not purge"` and `git commit -m "kill switch"` are not blocked.
 * Multi-word entries are specific enough to match anywhere.
 *
 * HARDENING(R-D1): every text is normalised and tokenised once per classify()
 * call, not once per entry (50 entries x 1 MB took seconds).
 */

import { normText, tokenize } from './patterns.js'

/** Tokens of a text joined without separators, plus the token boundaries. */
interface TokenIndex {
  z: string
  marks: Uint8Array
}

const indexTokens = (tokens: readonly string[]): TokenIndex => {
  const z = tokens.join('')
  const marks = new Uint8Array(z.length + 1)
  let at = 0
  marks[0] = 1
  for (const t of tokens) {
    at += t.length
    marks[at] = 1
  }
  return { z, marks }
}

/**
 * Whether `needle` (separator-free) equals a run of whole tokens.
 * HARDENING(R3-N13): or a token prefix of one, so plurals and compounds are
 * blocked too ('drop_database' blocks drop_databases, 'purge' blocks purgecache
 * and purgeall). The run must start on a token boundary. An entry shorter than 4
 * characters only extends by a plural s / es ('rm' blocks rms, not rmdir-like
 * words it was never meant for; 'del' does not block delivery or deleted).
 */
const hasRun = (ix: TokenIndex, needle: string): boolean => {
  if (needle === '') return false
  let from = 0
  for (;;) {
    const i = ix.z.indexOf(needle, from)
    if (i < 0) return false
    if (ix.marks[i] === 1) {
      const end = i + needle.length
      if (ix.marks[end] === 1) return true
      if (needle.length >= 4) return true
      if (ix.z.charAt(end) === 's' && ix.marks[end + 1] === 1) return true
      if (ix.z.startsWith('es', end) && ix.marks[end + 2] === 1) return true
    }
    from = i + 1
  }
}

/**
 * Replace each balanced '...' / "..." region with its first word. An
 * unterminated quote is left alone (scanning more, never less).
 */
export const quotesToFirstWord = (text: string): string => {
  let out = ''
  let i = 0
  for (;;) {
    let q = -1
    for (let j = i; j < text.length; j++) {
      const ch = text.charCodeAt(j)
      if (ch === 39 || ch === 34) {
        q = j
        break
      }
    }
    if (q < 0) return out + text.slice(i)
    const quote = text[q]!
    let close = -1
    for (let j = q + 1; j < text.length; j++) {
      const ch = text[j]!
      if (ch === '\\' && quote === '"') {
        j++
        continue
      }
      if (ch === quote) {
        close = j
        break
      }
    }
    if (close < 0) return out + text.slice(i)
    const inner = text.slice(q + 1, close).trim()
    const sp = inner.search(/\s/)
    out += `${text.slice(i, q)} ${sp < 0 ? inner : inner.slice(0, sp)} `
    i = close + 1
  }
}

export interface Blocklist {
  /** Entry matched by the action name, or null. */
  matchName(nameTokens: readonly string[]): string | null
  /** Entry matched by one of the payload texts, or null. */
  matchTexts(texts: readonly string[]): string | null
}

export const compileBlocklist = (entries: readonly string[]): Blocklist => {
  const compiled = entries
    .map((entry) => {
      const tokens = tokenize(normText(entry).text)
      return { entry, needle: tokens.join(''), single: tokens.length === 1 }
    })
    .filter((c) => c.needle !== '')
  return {
    matchName(nameTokens) {
      const ix = indexTokens(nameTokens)
      for (const c of compiled) if (hasRun(ix, c.needle)) return c.entry
      return null
    },
    matchTexts(texts) {
      const hasSingle = compiled.some((c) => c.single)
      const hasMulti = compiled.some((c) => !c.single)
      for (const t of texts) {
        // One normalisation and tokenisation per text, shared by every entry.
        const norm = normText(t).text
        const full = hasMulti ? indexTokens(tokenize(norm)) : null
        const outside = hasSingle ? indexTokens(tokenize(quotesToFirstWord(norm))) : null
        for (const c of compiled) {
          if (c.single ? hasRun(outside!, c.needle) : hasRun(full!, c.needle)) return c.entry
        }
      }
      return null
    },
  }
}
