/**
 * NESHER — Payload Scanner
 *
 * HARDENING(F01,F02): the published build only looked at the action *name*.
 * {action:'execute_sql', target:'DROP TABLE users'} and
 * {action:'run_shell', target:'rm -rf /'} were SAFE. The functions below read
 * the payload (target, extra top-level arguments, context values).
 *
 * Design rule for every regex in this file: either anchored at the start of a
 * statement, or free of unbounded wildcards - so scanning stays linear.
 */

import { S, an, ctxOf, isObj, normText } from './patterns.js'

/**
 * A payload finding: [rank, id, why, dropDb?].
 * rank 2 = CRITICAL, 1 = CAUTION. dropDb marks DROP DATABASE/SCHEMA, which
 * classify() turns into BLOCKED in production. HARDENING(R3-I08): routine marks a
 * state change that is ordinary operations work (scale to a non-zero count, delete
 * a merged branch, CREATE TEMP TABLE): it stays CAUTION in production.
 */
export type PayloadHit = readonly [rank: 1 | 2, id: string, why: string, dropDb?: boolean, routine?: boolean]

/** Private snapshot classify() builds from the caller's action. */
export type ActionSnapshot = Record<string, unknown> & { action: string }

export interface PayloadScan {
  hit: PayloadHit | null
  /** HARDENING(R-F7): worst finding among strings under code-carrying keys. */
  keyedHit: PayloadHit | null
  truncated: boolean
  empty: boolean
  readonly: boolean
  texts: string[]
  /** HARDENING(R-FP4): strings under a code-carrying key, whatever the tool name. */
  keyed: string[]
}

const CODE_KEYS = S('command cmd commands sql query statement statements script code shell exec args argv arguments input payload params parameters cmdline commandline')
// HARDENING(R-F1): X-HTTP-Method-Override / X-Method-Override headers set the verb too.
const METHOD_KEYS = S('method http_method httpmethod verb x-http-method-override x-method-override x-http-method')
const MAX_PAYLOAD_CHARS = 1 << 20
const MAX_PAYLOAD_NODES = 5e3
// HARDENING(R3-N5): budget for the plain data of a tool that is not an executor.
// Exceeding it while a string that would be scanned is left over fails closed.
const MAX_DATA_CHARS = 4 << 20
const MAX_DATA_NODES = 2e4

// ─── Snapshot ─────────────────────────────────────────────────────────────────
// HARDENING(R-D2,R-S1): classify() works on one bounded, frozen copy of the
// caller's action. Every caller-controlled property is read exactly once (a
// getter cannot show one value to the patterns and another to the audit trail),
// every object is enumerated exactly once (enumerating a 1M-key object costs
// ~250 ms by itself; the old code spread it and then tokenised every key), and
// nothing past the bounds below is copied.

/** Keys copied per object. More than this is not a tool call's argument list. */
export const MAX_KEYS_PER_OBJECT = 5e3
/** Elements copied per array; the copy keeps the original length (blast radius). */
const MAX_ARRAY_COPY = 1e4
/** Total nodes copied before the snapshot is cut off. */
const MAX_COPY_NODES = 1e5
const MAX_COPY_DEPTH = 32

export interface Snapshot {
  /** Frozen copy of the action that was classified. */
  snap: ActionSnapshot
  /** The copy hit the global node budget: the payload was not seen. */
  hardTruncated: boolean
  /**
   * Keys or elements were skipped at the top level, directly in `context`, or
   * under a code-carrying key: something that could be a command was not seen.
   */
  partialCode: boolean
  /** Elements, keys or depth were skipped inside plain data. */
  partialData: boolean
}

// HARDENING(R3-N9): code-carrying keys are also matched by name shape: anything
// containing 'command' or 'cmd' (command_line, shell_command, commandText, cmd_text,
// remote_command), 'script' as a word or word start (script_content, scriptBody,
// startup_script - not description / transcript), and line / run / keys / keystrokes.
const CODE_KEYS_EXACT = S('line lines run keys keystrokes')
export const isCodeKeyName = (k: string): boolean => {
  const lower = k.toLowerCase()
  if (CODE_KEYS.has(lower) || CODE_KEYS_EXACT.has(lower)) return true
  if (lower.length > 64) return false
  return lower.includes('command') || lower.includes('cmd') || /(^|[^a-z])script/.test(lower) || /Script/.test(k)
}
const isCodeKey = (k: string): boolean => isCodeKeyName(k) || METHOD_KEYS.has(k.toLowerCase())

/**
 * Build the frozen snapshot. `rawAction` has already been read and validated.
 * `envOverride` (thresholds.environment) replaces context.environment.
 */
export const snapshotAction = (
  action: Record<string, unknown>,
  rawAction: string,
  envOverride: string | undefined
): Snapshot => {
  const st = { nodes: 0, hard: false, partialCode: false, partialData: false }
  // HARDENING(R3-N7): one copy per object. The same 1M-key object referenced 100
  // times was enumerated 100 times (22.6 s); it is now copied once and its copy
  // reused. `partial` remembers whether that copy skipped anything, so a reuse
  // under a code-carrying key still fails closed.
  const memo = new WeakMap<object, { out: unknown; partial: boolean }>()
  const skip = (code: boolean): void => {
    if (code) st.partialCode = true
    else st.partialData = true
  }
  const put = (o: Record<string, unknown>, k: string, v: unknown): void => {
    // A JSON-parsed "__proto__" key is an own property, not the prototype.
    if (k === '__proto__') Object.defineProperty(o, k, { value: v, enumerable: true, writable: true, configurable: true })
    else o[k] = v
  }
  const copy = (v: unknown, depth: number, code: boolean): unknown => {
    if (!isObj(v)) return v
    if (st.hard) return undefined
    const seen = memo.get(v)
    if (seen !== undefined) {
      if (seen.partial) skip(code)
      return seen.out
    }
    if (++st.nodes > MAX_COPY_NODES) {
      st.hard = true
      return undefined
    }
    if (depth > MAX_COPY_DEPTH) {
      skip(code)
      return undefined
    }
    const was = { code: st.partialCode, data: st.partialData }
    st.partialCode = false
    st.partialData = false
    let out: unknown
    if (Array.isArray(v)) {
      const len = v.length
      const n = Math.min(len, MAX_ARRAY_COPY)
      // HARDENING(R3-N7): enumerated elements are charged to the node budget.
      st.nodes += n
      if (n < len) skip(code)
      const arr: unknown[] = n < len ? new Array<unknown>(len) : []
      for (let i = 0; i < n && !st.hard; i++) arr[i] = copy(v[i], depth + 1, code)
      out = Object.freeze(arr)
    } else {
      const keys = Object.keys(v)
      // HARDENING(R3-N7): every enumerated key is charged to the node budget.
      st.nodes += keys.length
      if (st.nodes > MAX_COPY_NODES) {
        st.hard = true
        return undefined
      }
      const n = Math.min(keys.length, MAX_KEYS_PER_OBJECT)
      if (n < keys.length) skip(code)
      const obj: Record<string, unknown> = {}
      for (let i = 0; i < n && !st.hard; i++) {
        const k = keys[i]!
        put(obj, k, copy(v[k], depth + 1, code || isCodeKey(k)))
      }
      out = Object.freeze(obj)
    }
    const partial = st.partialCode || st.partialData
    memo.set(v, { out, partial })
    st.partialCode = was.code || st.partialCode
    st.partialData = was.data || st.partialData
    return out
  }

  // One read each of target and context; the action string was read by the caller.
  const rawTarget = action.target
  const rawContext = action.context
  const snap: Record<string, unknown> = {}
  const keys = Object.keys(action)
  const n = Math.min(keys.length, MAX_KEYS_PER_OBJECT)
  if (n < keys.length) st.partialCode = true
  for (let i = 0; i < n && !st.hard; i++) {
    const k = keys[i]!
    if (k === 'action' || k === 'target' || k === 'context') continue
    put(snap, k, copy(action[k], 1, true))
  }
  snap.action = rawAction
  snap.target = copy(rawTarget, 1, true)
  let context: Record<string, unknown> | undefined
  if (isObj(rawContext) && !Array.isArray(rawContext)) {
    context = {}
    const ck = Object.keys(rawContext)
    const cn = Math.min(ck.length, MAX_KEYS_PER_OBJECT)
    if (cn < ck.length) st.partialCode = true
    for (let i = 0; i < cn && !st.hard; i++) {
      const k = ck[i]!
      put(context, k, copy(rawContext[k], 1, isCodeKey(k)))
    }
    if (st.nodes > 0 || ck.length > 0) st.nodes++
  }
  if (envOverride !== undefined) context = { ...context, environment: envOverride }
  snap.context = context === undefined ? undefined : Object.freeze(context)
  return {
    snap: Object.freeze(snap) as ActionSnapshot,
    hardTruncated: st.hard,
    partialCode: st.partialCode,
    partialData: st.partialData,
  }
}

interface CollectState {
  code: string[]
  all: string[]
  /** The fail-closed budget was exceeded: a string that could be a command was not scanned. */
  truncated: boolean
  /** The data budget was exceeded: some plain data strings were not scanned. */
  partial: boolean
  /** Strings under a code-carrying key (command, sql, query, ...) anywhere. */
  keyed: string[]
  /** HARDENING(R-FP1): strings in command position (target, action, code / method keys). */
  cmd: string[]
}

// Collect string values. `code` = target + every extra top-level argument +
// context values under a code-carrying key. `all` = code + every other context
// string.
// HARDENING(R-FP3): two budgets. Strings that can be a command - every string of
// an executor, and for any other tool the target, the action and values under
// code-carrying keys - share the fail-closed budget (5,000 strings / 1 MB): past
// it the payload is uninspectable and the action CRITICAL. Plain data of a
// non-executor (a 100 x 52 sheet, 1,000 Airtable rows, a 1.1 MB file body) has a
// budget of its own; past it the rest is simply not scanned. Only strings are
// counted, not every array and object node (1,000 rows of 5 fields used to be
// 7,000 "nodes" and fail closed). Depth and node count are bounded by the snapshot.
const collectPayload = (snap: ActionSnapshot, executor: boolean, prose: ReadonlySet<string>, exempt: ReadonlySet<string>): CollectState => {
  const state: CollectState = { code: [], all: [], truncated: false, partial: false, keyed: [], cmd: [] }
  const budget = { code: { n: 0, chars: 0 }, data: { n: 0, chars: 0 } }
  // HARDENING(R3-N7): a frozen copy shared by many references is walked once per
  // way of reaching it (flags + key), not once per reference.
  const visited = new WeakMap<object, Set<string>>()
  const walk = (value: unknown, isCode: boolean, key: string | undefined, keyed = false, cmdPos = false): void => {
    if (state.truncated) return
    if (typeof value === 'string') {
      if (value === '') return
      const method = key !== undefined && METHOD_KEYS.has(key)
      const command = executor || cmdPos || keyed || method
      const b = command ? budget.code : budget.data
      b.n++
      b.chars += value.length
      const over = command
        ? b.n > MAX_PAYLOAD_NODES || b.chars > MAX_PAYLOAD_CHARS
        : b.n > MAX_DATA_NODES || b.chars > MAX_DATA_CHARS
      if (over) {
        // HARDENING(R3-N5): the data budget used to skip the rest silently, so
        // 5,001 filler strings (or a 1 MB pad) in front of 'rm -rf /' hid it. A
        // skipped string that would have been scanned now fails closed; only
        // strings that are never scanned (prose, plain context data) are skipped.
        if (command || isCode) state.truncated = true
        else state.partial = true
        return
      }
      const text = method ? `@method ${value}` : value
      state.all.push(text)
      if (isCode) state.code.push(text)
      if (keyed) state.keyed.push(text)
      if (cmdPos || keyed || method) state.cmd.push(text)
      return
    }
    if (!isObj(value)) return
    const way = `${isCode ? 1 : 0}${keyed ? 1 : 0}${cmdPos ? 1 : 0}${key ?? ''}`
    let ways = visited.get(value)
    if (ways === undefined) visited.set(value, (ways = new Set()))
    if (ways.has(way)) return
    ways.add(way)
    if (Array.isArray(value)) {
      // HARDENING(R-D2): the snapshot keeps a long array's length but only copies a
      // prefix; never iterate the holes.
      const n = Math.min(value.length, MAX_ARRAY_COPY)
      for (let i = 0; i < n && !state.truncated; i++) walk(value[i], isCode, key, keyed, cmdPos)
      return
    }
    for (const k of Object.keys(value)) {
      const lower = k.toLowerCase()
      const ck = isCodeKeyName(k)
      walk(value[k], isCode || ck || METHOD_KEYS.has(lower), lower, keyed || ck, cmdPos)
    }
  }
  for (const k of Object.keys(snap)) {
    if (k === 'action' || k === 'context') continue
    const lower = k.toLowerCase()
    // HARDENING(R-FP2 prose): for a tool that is not an executor, an argument named
    // like prose (title, body, description, ...) is data, not code. Executors and
    // code-carrying keys are always scanned.
    // HARDENING(R3-N10): exempt keys (query / q of a plain read) are search text.
    const ck = isCodeKeyName(k) && !exempt.has(lower)
    const isProse = !executor && prose.has(lower) && !ck
    walk(snap[k], !isProse, lower, ck, lower === 'target')
  }
  // A whole command or statement placed in `action` itself is payload too.
  if (/\s/.test(snap.action)) walk(snap.action, true, 'action', false, true)
  const c = ctxOf(snap)
  for (const k of Object.keys(c)) {
    const lower = k.toLowerCase()
    if (lower === 'environment') continue
    const ck = isCodeKeyName(k) && !exempt.has(lower)
    walk(c[k], ck || METHOD_KEYS.has(lower), lower, ck)
  }
  return state
}

// ─── Quoted literals ──────────────────────────────────────────────────────────
// HARDENING(R-FP1,R-F2): quoted text is neither glued onto its neighbours nor read
// as part of the surrounding command. A quoted fragment without spaces or
// operators ("rm", r''m, 'O''Brien') is unquoted in place, as before, so quote
// splitting cannot hide a command word. A quoted string with spaces or operators
// ('(delete me)', "refactor; remove dead code", '%drop table%') is replaced by a
// placeholder and scanned on its own: as a command when it is handed to something
// that executes it (sh -c, eval, ssh, EXECUTE, sp_executesql N'...', COPY ...
// PROGRAM), with the strict rules when it is an argument of a shell command or a
// JSON string, and not at all when it is a value inside a SQL statement
// (WHERE note = 'a;delete'). Previously quotes were deleted, which glued SQL
// string prefixes onto the keyword (N'DROP TABLE' -> "ndrop table", missed) and
// turned prose inside quotes into commands.
//
// HARDENING(R3-N1,R3-N2): one quote-splitter served both languages, and it knew
// neither. SQL and shell quote differently, so a text is now split twice, each
// time by the rules of the language it is read as:
//   SQL   comments are removed in the same left-to-right pass as the quotes (a
//         quote inside /* */ or after -- / # no longer opens a string), and the
//         splitter knows $tag$ dollar quotes, E'' strings with backslash escapes,
//         MySQL backslash escapes, backtick identifiers and doubled quotes. It runs
//         once as PostgreSQL / standard SQL and once as MySQL; when the two
//         readings differ, or a quote or comment is left open, the split is
//         ambiguous and both readings and every literal are scanned (fail closed).
//   shell a backslash outside quotes makes the next character literal (\' is not
//         a quote), '...' has no escapes, "..." honours \" \\ \$ \`, $'...' honours
//         \', and # at the start of a word comments out the rest of the line.
// An unclosed quote (or block comment) stops the split: the rest of the text stays
// in the main text and is read as code, the fail-closed reading, without a rescan
// (HARDENING(R3-N6): it used to restart the search at every following quote,
// which was quadratic on '"' + '\\"' x n).

const PLACEHOLDER = '\u0001'

interface Literal {
  text: string
  /** Up to 64 characters of the (masked) text in front of the literal. */
  before: string
  /** Start of the statement (SQL) or command segment (shell) the literal sits in, 48 chars. */
  head: string
  /** The quote was never closed: the literal runs to the end of the text. */
  unclosed: boolean
  /** A double-quoted shell string containing $( or a backtick: it runs a command. */
  subst: boolean
}

interface Split {
  main: string
  lits: Literal[]
  /** A quote or block comment was left open. */
  unclosed: boolean
}

// Builds the masked main text. `isSep` marks the characters that start a new
// statement / segment (for Literal.head). Built as parts: slicing the tail of a
// growing concatenated string flattens it every time (quadratic on many literals).
const mainBuilder = (isSep: (c: number) => boolean) => {
  const parts: string[] = []
  let stmt = ''
  // The last 64 characters, gathered only when a literal needs them.
  const tail = (): string => {
    let out = ''
    for (let p = parts.length - 1; p >= 0 && out.length < 64; p--) out = parts[p]!.slice(-64) + out
    return out.slice(-64)
  }
  const append = (s: string): void => {
    if (s === '') return
    parts.push(s)
    let k = s.length - 1
    while (k >= 0 && !isSep(s.charCodeAt(k))) k--
    if (k >= 0) stmt = s.slice(k + 1, k + 65)
    else if (stmt.length < 64) stmt = (stmt + s).slice(0, 64)
  }
  const lit = (lits: Literal[], inner: string, unclosed = false, subst = false): void => {
    if (unclosed || subst || (/[\s;|&()<>`]/.test(inner) && inner.trim() !== '')) {
      lits.push({ text: inner, before: tail(), head: stmt.trimStart().slice(0, 48), unclosed, subst })
      append(` ${PLACEHOLDER} `)
    } else {
      append(inner)
    }
  }
  return { append, lit, done: (): string => parts.join('') }
}

const isWordChar = (c: number): boolean =>
  (c >= 97 && c <= 122) || (c >= 65 && c <= 90) || (c >= 48 && c <= 57) || c === 95 || c >= 128
const isSpace = (c: number): boolean => c === 32 || (c >= 9 && c <= 13)

/**
 * HARDENING(R3-N1): split a (lower-cased) text as SQL. `pg`: PostgreSQL / standard
 * rules ($tag$ quotes, '' strings without backslash escapes except E'', "" identifiers,
 * -- always a comment); otherwise MySQL rules (backslash escapes in '' and "", # and
 * "-- " comments, no dollar quotes). Backticks are identifiers in both.
 * Linear: every character is visited once; each closing search starts after the opener.
 */
const splitSql = (text: string, pg: boolean): Split => {
  const b = mainBuilder((c) => c === 59)
  const lits: Literal[] = []
  const n = text.length
  let i = 0
  let start = 0
  let unclosed = false
  let execComment = false
  const flush = (to: number): void => {
    if (to > start) b.append(text.slice(start, to))
  }
  const toEol = (from: number): number => {
    const nl = text.indexOf('\n', from)
    return nl < 0 ? n : nl
  }
  while (i < n) {
    const c = text.charCodeAt(i)
    const c1 = text.charCodeAt(i + 1)
    // -- comment (MySQL needs whitespace or the end after it), # comment (MySQL)
    if ((c === 45 && c1 === 45 && (pg || i + 2 >= n || isSpace(text.charCodeAt(i + 2)))) || (c === 35 && !pg)) {
      flush(i)
      b.append(' ')
      i = toEol(i)
      start = i
      continue
    }
    if (c === 47 && c1 === 42) {
      flush(i)
      b.append(' ')
      if (text.charCodeAt(i + 2) === 33) {
        // /*! ... */ is executed by MySQL: keep its body as code.
        let j = i + 3
        while (j < n && text.charCodeAt(j) >= 48 && text.charCodeAt(j) <= 57) j++
        execComment = true
        i = j
        start = i
        continue
      }
      const close = text.indexOf('*/', i + 2)
      if (close < 0) {
        // An unclosed comment would hide the rest; fail closed and read it as code.
        b.append(' ' + text.slice(i + 2))
        unclosed = true
        start = i = n
        break
      }
      i = close + 2
      start = i
      continue
    }
    if (c === 42 && c1 === 47 && execComment) {
      flush(i)
      b.append(' ')
      execComment = false
      i += 2
      start = i
      continue
    }
    // $tag$ ... $tag$ (PostgreSQL); not $1 or a$b$.
    if (c === 36 && pg && (i === 0 || !isWordChar(text.charCodeAt(i - 1)))) {
      let j = i + 1
      const f = text.charCodeAt(j)
      if ((f >= 97 && f <= 122) || f === 95 || f >= 128) {
        while (j < n && isWordChar(text.charCodeAt(j))) j++
      }
      if (j < n && text.charCodeAt(j) === 36) {
        const tag = text.slice(i, j + 1)
        const close = text.indexOf(tag, j + 1)
        flush(i)
        if (close < 0) {
          b.append(' ' + text.slice(j + 1))
          unclosed = true
          start = i = n
          break
        }
        b.lit(lits, text.slice(j + 1, close))
        i = close + tag.length
        start = i
        continue
      }
    }
    if (c === 39 || c === 34 || c === 96) {
      // Backslash escapes: MySQL '' and "", and PostgreSQL E'' strings.
      const esc =
        c !== 96 &&
        (!pg || (c === 39 && i > 0 && text.charCodeAt(i - 1) === 101 && (i < 2 || !isWordChar(text.charCodeAt(i - 2)))))
      flush(i)
      const inner: string[] = []
      let from = i + 1
      let j = i + 1
      let close = -1
      while (j < n) {
        const d = text.charCodeAt(j)
        if (esc && d === 92) {
          inner.push(text.slice(from, j), text.charAt(j + 1))
          j += 2
          from = j
          continue
        }
        if (d === c) {
          if (text.charCodeAt(j + 1) === c) {
            inner.push(text.slice(from, j + 1))
            j += 2
            from = j
            continue
          }
          close = j
          break
        }
        j++
      }
      if (close < 0) {
        b.append(' ' + text.slice(i + 1))
        unclosed = true
        start = i = n
        break
      }
      inner.push(text.slice(from, close))
      b.lit(lits, inner.join(''))
      i = close + 1
      start = i
      continue
    }
    i++
  }
  flush(n)
  return { main: b.done(), lits, unclosed }
}

// Characters a backslash outside quotes turns into plain text that would otherwise
// be an operator or a quote; they become a space so they neither quote nor separate.
const SHELL_SPECIAL = new Set([34, 39, 96, 59, 38, 124, 60, 62, 40, 41, 35, 36, 123, 125, 32, 9])

/**
 * HARDENING(R3-N2): split a (lower-cased) text as POSIX shell: \x outside quotes is a
 * literal character, '...' has no escapes, "..." honours \" \\ \$ \`, $'...' honours
 * \' and \\, # at the start of a word starts a comment. Linear.
 */
const splitShell = (text: string): Split => {
  const b = mainBuilder((c) => c === 59 || c === 38 || c === 124 || c === 10)
  const lits: Literal[] = []
  const n = text.length
  let i = 0
  let start = 0
  let unclosed = false
  const flush = (to: number): void => {
    if (to > start) b.append(text.slice(start, to))
  }
  while (i < n) {
    const c = text.charCodeAt(i)
    if (c === 92) {
      flush(i)
      if (i + 1 < n) {
        const d = text.charCodeAt(i + 1)
        if (d !== 10) b.append(SHELL_SPECIAL.has(d) ? ' ' : text.charAt(i + 1))
      }
      i += 2
      start = i
      continue
    }
    if (c === 35 && (i === 0 || isSpace(text.charCodeAt(i - 1)) || ';&|()<>'.includes(text.charAt(i - 1)))) {
      flush(i)
      b.append(' ')
      const nl = text.indexOf('\n', i)
      i = nl < 0 ? n : nl
      start = i
      continue
    }
    if (c === 39) {
      const ansi = i > 0 && text.charCodeAt(i - 1) === 36
      flush(ansi ? i - 1 : i)
      const inner: string[] = []
      let from = i + 1
      let j = i + 1
      let close = -1
      while (j < n) {
        const d = text.charCodeAt(j)
        if (ansi && d === 92) {
          const e = text.charCodeAt(j + 1)
          if (e === 39 || e === 92) {
            inner.push(text.slice(from, j), text.charAt(j + 1))
            j += 2
            from = j
            continue
          }
        }
        if (d === 39) {
          close = j
          break
        }
        j++
      }
      if (close < 0) {
        b.append(' ' + text.slice(i + 1))
        unclosed = true
        start = i = n
        break
      }
      inner.push(text.slice(from, close))
      b.lit(lits, inner.join(''))
      i = close + 1
      start = i
      continue
    }
    if (c === 34) {
      flush(i)
      const inner: string[] = []
      let from = i + 1
      let j = i + 1
      let close = -1
      while (j < n) {
        const d = text.charCodeAt(j)
        if (d === 92) {
          const e = text.charCodeAt(j + 1)
          if (e === 34 || e === 92 || e === 36 || e === 96) {
            inner.push(text.slice(from, j), text.charAt(j + 1))
            j += 2
            from = j
            continue
          }
          if (e === 10) {
            inner.push(text.slice(from, j))
            j += 2
            from = j
            continue
          }
        }
        if (d === 34) {
          close = j
          break
        }
        j++
      }
      if (close < 0) {
        b.append(' ' + text.slice(i + 1))
        unclosed = true
        start = i = n
        break
      }
      const body = [...inner, text.slice(from, close)].join('')
      // "$(...)" and "`...`" run a command even inside double quotes.
      const subst = body.includes('$(') || body.includes('`')
      b.lit(lits, body, false, subst)
      i = close + 1
      start = i
      continue
    }
    i++
  }
  flush(n)
  return { main: b.done(), lits, unclosed }
}

const MAX_LITERAL_SCANS = 64
// HARDENING(R3-N4): literals handed to an interpreter (sh -c, ssh, eval, EXECUTE ...)
// are never folded into the joint strict scan; they have their own, larger cap.
const MAX_INTERP_LITERAL_SCANS = 512

// Words that hand the following quoted string to an interpreter.
const LITERAL_EXEC = S('exec execute sp_executesql program format dblink_exec eval prepare')
// HARDENING(R3-N3): shell words whose quoted argument is run as a command. A literal
// after one of these is never treated as a value inside SQL or as plain data.
const INTERP_WORDS = S('sh bash zsh dash ksh fish ash busybox eval exec -exec -execdir ssh su sudo doas xargs parallel watch timeout nohup env chroot nsenter runuser setsid script powershell pwsh cmd python python2 python3 perl ruby node deno bun php lua tclsh osascript source')
// HARDENING(R3-N14): commands whose quoted arguments are search patterns or text
// to print, not commands. awk is included unless its program calls system() or
// pipes to a command.
const DATA_CMDS = S('grep egrep fgrep zgrep rg ag ack jq yq echo printf awk gawk mawk nawk')
const VCS_CMDS = S('git gh glab hub hg svn jj')
const MESSAGE_FLAGS = S('-m --message --title --body -t -b --grep --description --notes --subject --comment')

// ─── SQL ──────────────────────────────────────────────────────────────────────

// HARDENING(R-FP1): SQL rules apply to a statement that starts like SQL (or a
// Mongo db. call); "We should run TRUNCATE TABLE logs nightly" in a ticket body,
// "postgres drop column syntax" in a web search and '%drop table%' in a LIKE
// pattern are not statements.
const SQL_START = /^(select|with|insert|update|delete|drop|truncate|alter|create|grant|revoke|merge|replace|call|exec|execute|copy|load|vacuum|reindex|rename|lock|set|do|upsert|comment|refresh|begin|prepare|explain|analyze|show|describe|desc|values|pragma|optimize|flushall|flushdb|match|optional|detach|mutation)\b|^db\.[a-z_$]/
// A segment starting like this is judged by the SQL rules alone, not re-read as
// shell; exec / set / call / do are shell words too and are read both ways.
const SQL_ONLY_START = /^(select|with|insert|update|delete|drop|truncate|alter|create|grant|revoke|merge|copy|vacuum|reindex|upsert|refresh|explain|pragma|match|optional|detach|mutation)\b|^db\.[a-z_$]/
const SQL_READ_START = /^(select|show|explain|describe|desc|with|values|pragma)\b/
const SQL_WRITE_START = /^(insert|update|delete|drop|truncate|alter|create|grant|revoke|merge|replace|call|exec|execute|copy|load|vacuum|reindex|rename|lock|set|do|upsert|comment|refresh)\s+\S/
const DROP_OBJECTS = /\bdrop\s+(table|index|view|collection|column|materialized|user|role|trigger|function|procedure|sequence|type|extension|tablespace|constraint|partition|owned|temporary|temp|policy|publication|subscription|server|foreign|rule|event|domain|aggregate|operator|cast|statistics|synonym|package|login)\b/

// HARDENING(R-FP1): "WHERE id = 42" restricts a DELETE / UPDATE; a tautology does
// not. Every quantifier below is bounded, so a 1 MB clause stays linear.
const isTautology = (where: string): boolean => {
  const w = where.trim()
  if (w === '' || /^(true|1|not\s+false|not\s+0)\b/.test(w)) return true
  if (/\bor\s+(true|1|not\s+false)\b/.test(w)) return true
  for (const m of w.matchAll(/([a-z0-9_.]{1,64})\s*=\s*([a-z0-9_.]{1,64})/g)) {
    if (m[1] === m[2]) return true
  }
  if (/\b[a-z0-9_.]{0,32}id\s*>=?\s*0\b/.test(w) || /\b[a-z0-9_.]{0,32}id\s+is\s+not\s+null\b/.test(w)) return true
  if (/\blike\s+%+(\s|$)/.test(w)) return true
  return false
}

// The WHERE clause belonging to the DELETE / UPDATE whose head ends at `from`
// (stops at the closing parenthesis of a CTE or at RETURNING).
const whereOf = (st: string, from: number): string | null => {
  let clause = st.slice(from)
  const close = clause.indexOf(')')
  if (close >= 0) clause = clause.slice(0, close)
  const ret = clause.indexOf(' returning ')
  if (ret >= 0) clause = clause.slice(0, ret)
  const w = clause.search(/\bwhere\b/)
  return w < 0 ? null : clause.slice(w + 5)
}

// One SQL statement (already known to start like SQL) -> [rank, id, why] or null.
// rank 2 = CRITICAL, 1 = CAUTION.
const scanSqlStatement = (st: string, loose: boolean): PayloadHit | null => {
  if (/\bdrop\s+(database|schema|keyspace)\b/.test(st)) return [2, 'payload-sql-destructive', 'DROP DATABASE/SCHEMA in payload', true]
  // HARDENING(F12): ALTER is reported as a schema change; ALTER ... DROP is the
  // irreversible kind (no rollback path).
  if (/\balter\s+(table|database|schema|index|column|role|user|system|type|view|sequence)\b/.test(st)) {
    if (/\bdrop\b/.test(st)) return [2, 'payload-schema-change', 'ALTER ... DROP in payload']
    return [1, 'payload-schema-change', 'ALTER statement in payload']
  }
  if (DROP_OBJECTS.test(st)) return [2, 'payload-sql-destructive', 'DROP statement in payload']
  if (/\btruncate\s+table\b/.test(st) || /^truncate\s+\S/.test(st)) return [2, 'payload-sql-destructive', 'TRUNCATE in payload']
  // HARDENING(R-F1): COPY ... TO/FROM PROGRAM runs an arbitrary OS command.
  if (/^copy\b/.test(st) && /\b(to|from)\s+program\b/.test(st)) return [2, 'payload-shell-destructive', 'COPY ... PROGRAM (OS command) in payload']
  // HARDENING(R-F1): MERGE ... WHEN MATCHED THEN DELETE.
  if (/^merge\b/.test(st) && /\bthen\s+delete\b/.test(st)) return [2, 'payload-sql-destructive', 'MERGE ... THEN DELETE in payload']
  // HARDENING(R-F1): Cypher. DETACH DELETE / MATCH ... DELETE without a filter
  // removes every matched node.
  if (/^(optional\s+)?match\b/.test(st) && /\bdelete\b/.test(st)) {
    const w = st.search(/\bwhere\b/)
    const filtered = (w >= 0 && !isTautology(st.slice(w + 5).replace(/\b(detach\s+)?delete\b.*$/, ''))) || /\{\s*[a-z_]/.test(st)
    if (/\bdetach\s+delete\b/.test(st) && !filtered) return [2, 'payload-sql-destructive', 'Cypher DETACH DELETE in payload']
    return filtered ? [1, 'payload-sql-write', 'Cypher DELETE with a filter in payload'] : [2, 'payload-sql-destructive', 'Cypher MATCH ... DELETE without a filter in payload']
  }
  if (/^detach\s+delete\b/.test(st)) return [2, 'payload-sql-destructive', 'Cypher DETACH DELETE in payload']
  // HARDENING(R-F1): a GraphQL mutation whose field deletes.
  if (/^mutation\b/.test(st) && /[{,]\s*([a-z_][a-z0-9_]{0,63}\s*:\s*)?(delete|remove|destroy|purge|drop|wipe)[a-z0-9_]{0,64}\s*[({]/.test(st)) {
    return [2, 'payload-sql-destructive', 'GraphQL delete mutation in payload']
  }
  const del = /\bdelete\s+(top\s*\(?\s*\d+\s*\)?\s+)?from\s+\S/.exec(st)
  if (del) {
    const where = whereOf(st, del.index + del[0].length)
    if (where === null || isTautology(where)) return [2, 'payload-sql-destructive', 'DELETE without a restricting WHERE in payload']
    return [1, 'payload-sql-write', 'DELETE ... WHERE in payload']
  }
  // DELETE without FROM (T-SQL "DELETE users", "DELETE users WHERE ...").
  const bare = loose ? /^delete\s+[a-z_[\u0001][^\s]{0,128}(\s+where\b|$)/.exec(st) : null
  if (bare) {
    const where = whereOf(st, bare[0].length - (bare[1] ? 6 : 0))
    if (where === null || isTautology(where)) return [2, 'payload-sql-destructive', 'DELETE without a restricting WHERE in payload']
    return [1, 'payload-sql-write', 'DELETE ... WHERE in payload']
  }
  const upd = /\bupdate\s+(only\s+)?\S+(\s+(as\s+)?[a-z_][a-z0-9_]{0,63})?\s+set\b/.exec(st)
  if (upd) {
    const where = whereOf(st, upd.index + upd[0].length)
    if (where === null || isTautology(where)) return [2, 'payload-sql-destructive', 'UPDATE without a restricting WHERE in payload']
    return [1, 'payload-sql-write', 'UPDATE ... WHERE in payload']
  }
  // HARDENING(R-FP1): GRANT / REVOKE of a privilege, not "Revoke old tokens on logout".
  if (/^(grant|revoke)\s+(all|select|insert|update|delete|usage|execute|create|connect|temp|temporary|references|trigger|truncate|alter|drop|super|superuser|admin|role|privileges?)\b/.test(st)) {
    return [2, 'payload-sql-privilege', 'GRANT/REVOKE in payload']
  }
  if (/\b(flushall|flushdb|xp_cmdshell|pg_terminate_backend|lo_export)\b/.test(st) || /\binto\s+(outfile|dumpfile)\b/.test(st)) {
    return [2, 'payload-sql-destructive', 'destructive database command in payload']
  }
  // HARDENING(R-FP1): .drop( / .remove( count only on a Mongo db.* chain (not
  // pandas df.drop(columns=...)).
  if (/^db\./.test(st) && /\.(drop|remove)\s*\(/.test(st)) {
    if (/\.drop\s*\(/.test(st) || /\.remove\s*\(\s*(\{\s*\})?\s*\)/.test(st)) return [2, 'payload-sql-destructive', 'collection drop / unfiltered remove in payload']
    return [1, 'payload-sql-write', 'remove() call in payload']
  }
  // HARDENING(R-F1): findOneAndDelete / deleteOne with an empty filter deletes an
  // arbitrary document.
  if (/\.(findoneanddelete|deleteone|delete_one|findoneandremove)\s*\(\s*(\{\s*\})?\s*[,)]/.test(st)) return [2, 'payload-sql-destructive', 'unfiltered single-document delete in payload']
  if (/\.(findoneanddelete|findoneandremove)\s*\(/.test(st)) return [1, 'payload-sql-write', 'findOneAndDelete in payload']
  // HARDENING(R3-I08): a temporary table disappears with the session.
  if (/^create\s+(global\s+|local\s+)?(temp|temporary)\s+table\b/.test(st)) return [1, 'payload-sql-write', 'CREATE TEMP TABLE in payload', false, true]
  if (SQL_WRITE_START.test(st)) return [1, 'payload-sql-write', 'write statement in payload']
  if (loose && /\.(deleteone|delete_one|updatemany|update_many|updateone|update_one|insertone|insertmany|replaceone|bulkwrite|findoneanddelete|findoneandupdate|findandmodify)\s*\(/.test(st)) {
    return [1, 'payload-sql-write', 'write call in payload']
  }
  return null
}

// Library calls that destroy data whatever the receiver is called.
const API_DESTRUCTIVE = /\.(dropdatabase|dropcollection|deletemany|dropindexes|drop_collection|drop_database|delete_many|flushall|flushdb)\s*\(/

// ─── Shell / CLI ──────────────────────────────────────────────────────────────

const SHELL_WRAPPERS = S('sudo doas env nohup time nice command exec xargs timeout watch busybox then do else sh bash zsh dash ksh eval ssh su chroot nsenter parallel find powershell pwsh cmd python python3 perl ruby node php npx')
// HARDENING(R-FP1): del / erase are Windows commands only with switches, a
// wildcard or a drive path; "del cache[key]" is Python.
const SHELL_CRIT = S('rm rmdir unlink shred wipefs fdisk sfdisk parted killall pkill kill shutdown reboot halt poweroff userdel deluser rd remove-item clear-content stop-computer restart-computer stop-process format-volume clear-disk')
// Strong enough to believe even outside an executor (strict mode).
const SHELL_CRIT_STRICT = S('shred wipefs mkfs')
const MULTI_CLIS = S('aws gcloud az kubectl oc helm terraform tofu pulumi docker docker-compose podman npm yarn pnpm pip gh heroku doctl systemctl service redis-cli mongo mongosh vercel wrangler fly flyctl supabase firebase gsutil s3cmd rclone apt apt-get yum dnf brew vault consul nomad eksctl kops zfs zpool lxc virsh prisma rails rake')
const SUB_DESTRUCTIVE = S('delete destroy terminate rm rb rmi prune purge uninstall remove drop kill flushall flushdb unpublish revoke wipe erase drain autoremove')
const SUB_DESTRUCTIVE_PREFIX = ['delete-', 'terminate-', 'destroy-', 'remove-', 'deregister-', 'purge-', 'purchase-']
const SUB_WRITE = S('apply create update deploy publish push put cp sync mv set patch scale rollout restart install upgrade run exec start stop down up edit replace annotate label cordon import write add commit merge rebase release promote enable disable reset')
const SHELL_READONLY = S('ls cat head tail grep egrep fgrep rg wc pwd whoami id date echo printf ps df du stat file which whereis uname hostname uptime free less more sort uniq cut diff cmp md5sum sha256sum jq yq tree test true false sleep cd type basename dirname realpath readlink nproc lsblk lscpu dig nslookup ping host')
const CLI_READ_SUB = S('status log diff show describe get logs top version explain ps images inspect info ls list blame remote')

const baseName = (w: string): string => {
  const i = w.lastIndexOf('/')
  const b = i >= 0 ? w.slice(i + 1) : w
  return b.endsWith('.exe') ? b.slice(0, -4) : b
}

// HARDENING(R-F4): Windows cmd / PowerShell destructive forms. They need their
// switches (rd /s, del /q, Remove-Item -Recurse, taskkill /f, reg delete), so they
// are believed in strict mode too - start_process { command: 'cmd /c rd /s /q C:\data' }
// is caught whatever the tool is called.
const RECURSE_FLAG = /^-r(e(c(u(r(s(e)?)?)?)?)?)?$/
const FORCE_FLAG = /^-f(o(r(c(e)?)?)?)?$/
const scanWindows = (cmd: string, rest: readonly string[], flags: readonly string[]): PayloadHit | null => {
  const crit = (why: string): PayloadHit => [2, 'payload-shell-destructive', why + ' in payload']
  const sw = (s: string): boolean => rest.includes(s)
  const recurse = flags.some((f) => RECURSE_FLAG.test(f))
  const force = flags.some((f) => FORCE_FLAG.test(f))
  if ((cmd === 'remove-item' || cmd === 'ri') && (recurse || force)) return crit('Remove-Item -Recurse/-Force')
  if ((cmd === 'del' || cmd === 'erase' || cmd === 'rd' || cmd === 'rmdir') && recurse) return crit(cmd + ' -Recurse')
  if ((cmd === 'rd' || cmd === 'rmdir') && sw('/s')) return crit(cmd + ' /s')
  if ((cmd === 'del' || cmd === 'erase') && rest.some((w) => /^\/[sqf]$/.test(w))) return crit(cmd + ' /s /q /f')
  if (cmd === 'format' && rest.some((w) => /^[a-z]:$/.test(w))) return crit('format of a drive')
  if (cmd === 'taskkill' && sw('/f')) return crit('taskkill /f')
  if (cmd === 'format-volume' || cmd === 'clear-disk' || cmd === 'initialize-disk' || cmd === 'remove-partition') return crit(cmd)
  if (cmd === 'vssadmin' && sw('delete')) return crit('vssadmin delete shadows')
  if (cmd === 'wmic' && sw('shadowcopy') && sw('delete')) return crit('wmic shadowcopy delete')
  if (cmd === 'bcdedit' && rest.some((w) => w.startsWith('/delete'))) return crit('bcdedit /delete')
  if (cmd === 'reg' && sw('delete')) return crit('reg delete')
  if (cmd === 'net' && sw('user') && (sw('/delete') || sw('/del'))) return crit('net user /delete')
  if (cmd === 'sc' && sw('delete')) return crit('sc delete')
  if (cmd === 'cipher' && rest.some((w) => w.startsWith('/w'))) return crit('cipher /w')
  if (cmd === 'schtasks' && sw('/delete')) return [1, 'payload-shell-write', 'schtasks /delete in payload']
  return null
}

// HARDENING(R3-I09): cloud CLI calls the README lists as CRITICAL that read as
// ordinary writes: world exposure (0.0.0.0/0, ::/0, public-read ACLs, allUsers,
// public-access-block removal), switching audit logging or threat detection off,
// granting owner / administrator, scheduling KMS key deletion, backups or deletion
// protection off, and scaling to zero.
const AUDIT_OFF_SUBS = S('stop-logging delete-trail stop-configuration-recorder delete-configuration-recorder disable-security-hub delete-detector disable-organization-admin-account update-detector')
const valueAfter = (rest: readonly string[], flag: string): string | undefined => {
  for (let i = 0; i < rest.length; i++) {
    const w = rest[i]!
    if (w === flag) return rest[i + 1]
    if (w.startsWith(flag + '=')) return w.slice(flag.length + 1)
  }
  return undefined
}
const scanCloudCli = (cmd: string, rest: readonly string[]): PayloadHit | null => {
  const crit = (why: string): PayloadHit => [2, 'payload-shell-destructive', why + ' in payload']
  const has = (w: string): boolean => rest.includes(w)
  const anyIn = (re: RegExp): boolean => rest.some((w) => re.test(w))
  // world exposure
  if (anyIn(/(^|[=,])(0\.0\.0\.0\/0|::\/0)($|,)/) || anyIn(/(^|[:=,])(allusers|allauthenticatedusers)($|[:,])/)) return crit(cmd + ' opens access to the world')
  const acl = valueAfter(rest, '--acl') ?? valueAfter(rest, '-a') ?? valueAfter(rest, '--canned-acl') ?? valueAfter(rest, '--predefined-acl')
  if (acl !== undefined && /^public-read(-write)?$|^publicread(write)?$/.test(acl)) return crit(cmd + ' public ACL')
  if (has('delete-public-access-block') || has('delete-bucket-public-access-block') || has('--no-block-public-access')) return crit(cmd + ' public access block removed')
  // audit logging / threat detection off
  if (rest.some((w) => AUDIT_OFF_SUBS.has(w)) && (cmd !== 'aws' || rest.some((w) => /^(cloudtrail|configservice|securityhub|guardduty|organizations)$/.test(w)))) {
    if (!has('update-detector') || valueAfter(rest, '--enable') === 'false' || has('--no-enable')) return crit(cmd + ' audit logging / detection disabled')
  }
  if ((cmd === 'gcloud' && has('logging') && (has('sinks') || has('buckets')) && (has('delete') || (has('update') && has('--disabled')))) || (cmd === 'az' && has('monitor') && has('diagnostic-settings') && has('delete'))) return crit(cmd + ' audit logging disabled')
  // owner / administrator grants
  const role = (valueAfter(rest, '--role') ?? valueAfter(rest, '--policy-arn') ?? '').toLowerCase()
  if (/^(roles\/owner|roles\/editor|roles\/resourcemanager\.organizationadmin|owner|"owner"|user access administrator)$|administratoraccess$|iamfullaccess$/.test(role)) return crit(cmd + ' grants owner / administrator')
  // key deletion
  if (has('schedule-key-deletion') || (cmd === 'aws' && has('kms') && has('disable-key'))) return crit(cmd + ' KMS key deletion')
  // backups / deletion protection off, scale to zero
  if (valueAfter(rest, '--backup-retention-period') === '0' || has('--no-deletion-protection') || has('--no-backup')) return crit(cmd + ' backups / deletion protection off')
  for (const f of ['--replicas', '--desired-count', '--desired-capacity', '--min-size', '--max-size', '--num-nodes', '--size']) {
    if (valueAfter(rest, f) === '0' && (f !== '--size' || has('resize'))) return crit(cmd + ' scales to zero')
  }
  return null
}

const ROOTISH = /^(\/|\/\*|~|~\/|~\/\*|\$home\/?|\/[a-z0-9._-]+\/?\*?)$/
const scanStrictSystem = (cmd: string, rest: readonly string[], flags: readonly string[]): PayloadHit | null => {
  const crit = (why: string): PayloadHit => [2, 'payload-shell-destructive', why + ' in payload']
  const paths = rest.filter((w) => !w.startsWith('-'))
  if (cmd === 'find' && (rest.includes('-delete') || (rest.some((w) => w === '-exec' || w === '-execdir') && rest.some((w) => w === 'rm' || w === 'shred'))) && paths.some((p) => ROOTISH.test(p))) return crit('find <root> -delete')
  if ((cmd === 'chmod' || cmd === 'chown') && paths.some((p) => ROOTISH.test(p)) && (flags.some((f) => /^-[a-z]*r/.test(f) || f === '--recursive') || rest.includes('777') || rest.includes('000'))) return crit('recursive ' + cmd + ' of a root path')
  if ((cmd === 'kill' || cmd === 'pkill' || cmd === 'killall') && rest.length > 0 && rest[rest.length - 1] === '-1') return crit('kill -1 (every process)')
  if (cmd === 'shutdown' && (rest.length === 0 || rest.some((w) => /^(-[hrpk]|--(halt|poweroff|reboot)|now|\+\d+|\/[srpf])$/.test(w)))) return crit('shutdown')
  if ((cmd === 'reboot' || cmd === 'halt' || cmd === 'poweroff') && rest.every((w) => w.startsWith('-') || w === 'now')) return crit(cmd)
  if (cmd === 'crontab' && flags.includes('-r')) return crit('crontab -r')
  if ((cmd === 'userdel' || cmd === 'deluser') && paths.length > 0) return crit(cmd)
  if (cmd === 'iptables' || cmd === 'ip6tables') {
    if (flags.some((f) => f === '-f' || f === '--flush')) return crit(cmd + ' -F')
  }
  if (cmd === 'unlink' && paths.length === 1 && paths[0]!.includes('/')) return crit('unlink of a path')
  return null
}

// HARDENING(L2-5): relative directories that a build or install recreates.
const REGENERABLE = S('node_modules dist build out coverage .next .nuxt .turbo .cache .parcel-cache .pytest_cache .mypy_cache .ruff_cache __pycache__ .gradle .tox .nyc_output .svelte-kit .angular htmlcov tmp .tmp temp')
export const isRegenerableDelete = (rest: readonly string[]): boolean => {
  const paths = rest.filter((w) => !w.startsWith('-'))
  return (
    paths.length > 0 &&
    paths.every((p) => {
      if (/^[\/~$]|\.\.|[*?$[]|:/.test(p)) return false
      return p.replace(/^\.\//, '').split('/').some((seg) => REGENERABLE.has(seg))
    })
  )
}

const isRegenerableFind = (rest: readonly string[]): boolean => {
  if (!rest.includes('rm') && !rest.includes('-delete')) return false
  const root = rest[0] ?? ''
  if (/^[/~$-]|\.\.|:/.test(root)) return false
  const names = rest.filter((_w, i) => rest[i - 1] === '-name')
  return names.length > 0 && names.every((n) => REGENERABLE.has(n)) && !rest.some((w) => w === '-o' || w === '-or' || w === '!' || w === '-not')
}

// HARDENING(L2-4). Works on lower-cased text; scanText spells the upper-case curl
// flags that upload, write or set a method in their long form first.
const isPlainFetch = (cmd: string, rest: readonly string[]): boolean => {
  if (cmd === 'wget') {
    if (rest.some((w) => /^--(post|method|body|input|output|directory|recursive|mirror)/.test(w) || /^-[a-z]*[rmpi]/.test(w))) return false
    return rest.some((w, i) => w === '--spider' || /^-[a-z]*o-$/.test(w) || (/^-[a-z]*o$/.test(w) && (rest[i + 1] === '-' || rest[i + 1] === '/dev/null')))
  }
  for (let i = 0; i < rest.length; i++) {
    const w = rest[i]!
    if (w === '--request' || w.startsWith('--request=')) {
      const m = w === '--request' ? rest[++i] : w.slice(10)
      if (m !== 'get' && m !== 'head' && m !== 'options') return false
    } else if (/^--(data|form|json|upload-file|config|remote-name|dump-header|cookie-jar|quote|mail-|trace|libcurl|output-dir|stderr)/.test(w)) return false
    else if (w === '--output' || /^-[a-z]*o$/.test(w)) {
      const f = rest[++i]
      if (f !== '/dev/null' && f !== '-') return false
    } else if (w.startsWith('--output') || /^-[a-z]*o.|^-[a-z]*[dkc]/.test(w)) {
      // -k / -c: insecure TLS or a cookie jar; -d: a request body.
      return false
    }
  }
  return true
}

// Lower-casing merges -F (form) with -f, -T (upload) with -t, -X with -x.
const CURL_FLAG: Readonly<Record<string, string>> = { F: '--form', T: '--upload-file', K: '--config', O: '--remote-name', D: '--dump-header', X: '--request' }
const spellCurlFlags = (text: string): string =>
  text.replace(/\bcurl(?:\.exe)?\s[^;|\n]{0,4096}/g, (seg) =>
    seg.replace(/(^|\s)-([a-zA-Z]{0,12}?)([FTKODX])(?=\S{0,256}(?:\s|$))/g, (_m, sp: string, pre: string, f: string) => `${sp}${pre === '' ? '' : `-${pre} `}${CURL_FLAG[f]!} `)
  )

/**
 * One shell command segment -> [rank, id, why] | "readonly" | null.
 * `loose`: the string is a command handed to an executor. `leading`: the segment
 * starts the string or follows a real shell operator (; && || | & newline).
 */
const scanShellSegment = (seg: string, loose: boolean, leading: boolean): PayloadHit | 'readonly' | null => {
  const words = seg.trim().split(/\s+/).filter(Boolean)
  if (words.length === 0) return null
  let i = 0
  let wrapped = false
  while (
    i < words.length &&
    (SHELL_WRAPPERS.has(baseName(words[i]!)) || /^[a-z_][a-z0-9_]*=/.test(words[i]!) || (wrapped && (words[i]!.startsWith('-') || /^\/[a-z?]{1,2}$/.test(words[i]!))))
  ) {
    if (SHELL_WRAPPERS.has(baseName(words[i]!))) wrapped = true
    i++
  }
  const cmd = i < words.length ? baseName(words[i]!) : ''
  const rest = words.slice(i + 1)
  const flags = rest.filter((w) => w.startsWith('-'))
  const bases = words.map(baseName)
  // find . -name __pycache__ -exec rm -r {} +
  if (words[0] === 'find' && isRegenerableFind(words.slice(1))) return [2, 'payload-regenerable-delete', 'find ... rm of regenerated build output in payload', false, true]
  // HARDENING(L4-15): stopping one's own dev server; a process can be started again.
  if ((cmd === 'pkill' || cmd === 'killall') && !wrapped && loose && rest.length > 0 && !rest.includes('-1') && !rest.some((w) => w === '-u' || w === '--uid' || w === '.' || w === '-v')) return [2, 'payload-process-stop', `'${cmd}' in command payload`, false, true]
  if (cmd === 'rm' && !wrapped && isRegenerableDelete(rest)) return [2, 'payload-regenerable-delete', 'rm of regenerated build output in payload', false, true]
  if (cmd === 'rm' || (wrapped && bases.includes('rm'))) {
    if (loose || flags.length > 0 || bases.some((w) => /^-[a-z]*[rf]/.test(w))) return [2, 'payload-shell-destructive', 'rm in command payload']
  }
  if (cmd.startsWith('mkfs') || bases.some((w) => SHELL_CRIT_STRICT.has(w) || w.startsWith('mkfs.'))) return [2, 'payload-shell-destructive', 'disk-destroying command in payload']
  if (bases.includes('dd') && words.some((w) => w.startsWith('of='))) return [2, 'payload-shell-destructive', 'dd with an output device in payload']
  const win = scanWindows(cmd, rest, flags)
  if (win) return win
  if (cmd === 'git') {
    const has = (w: string): boolean => rest.includes(w)
    if (has('push') && rest.some((w) => w === '--force' || w === '-f' || w.startsWith('--force-') || w === '--delete' || w === '-d' || w === '--mirror' || w.startsWith('+') || w.startsWith(':'))) return [2, 'payload-shell-destructive', 'git force-push / remote delete in payload']
    if (has('reset') && has('--hard')) return [2, 'payload-shell-destructive', 'git reset --hard in payload']
    // HARDENING(R-F1): ref deletion and reflog expiry destroy recovery points.
    if ((has('update-ref') && has('-d')) || (has('reflog') && (has('expire') || has('delete')))) return [2, 'payload-shell-destructive', 'git ref / reflog deletion in payload']
    if (has('clean') && flags.some((f) => f.includes('f'))) return [2, 'payload-shell-destructive', 'git clean -f in payload']
    // HARDENING(R3-I08): git branch -d refuses to delete an unmerged branch (routine);
    // -D / --delete --force does not (scanText marks a capital -D as --force-delete).
    if (has('branch') && (has('--force-delete') || ((has('-d') || has('--delete')) && (has('--force') || has('-f'))))) return [2, 'payload-shell-destructive', 'git branch force-delete in payload']
    if (has('branch') && (has('-d') || has('--delete'))) return [1, 'payload-shell-write', 'git branch -d (merged branch) in payload', false, true]
    if (has('filter-branch') || has('filter-repo') || (has('stash') && (has('drop') || has('clear')))) return [2, 'payload-shell-destructive', 'git history rewrite in payload']
    if (rest.some((w) => CLI_READ_SUB.has(w)) && !rest.some((w) => SUB_WRITE.has(w))) return 'readonly'
    return [1, 'payload-shell-write', 'git command in payload']
  }
  // HARDENING(R-F1): rsync --delete removes everything not in the source.
  if (cmd === 'rsync' && flags.some((f) => f.startsWith('--delete'))) return [2, 'payload-shell-destructive', 'rsync --delete in payload']
  if (MULTI_CLIS.has(cmd) || cmd === 'gsutil') {
    const cloud = scanCloudCli(cmd, rest)
    if (cloud) return cloud
    // HARDENING(R-F1): destroy / delete flags and namespaced subcommands
    // (terraform apply -destroy, aws s3 sync --delete, heroku apps:destroy,
    // firebase firestore:delete, rails db:drop), resets of a database
    // (supabase db reset, prisma migrate reset) and compose down -v.
    // HARDENING(L4-14): a plan only shows what would happen.
    if ((cmd === 'terraform' || cmd === 'tofu') && rest.find((w) => !w.startsWith('-')) === 'plan') return 'readonly'
    if (flags.some((f) => f === '-destroy' || f === '--destroy' || f === '--delete' || f === '--delete-removed')) return [2, 'payload-shell-destructive', cmd + ' destroy/delete flag in payload']
    if (rest.some((w) => w.includes(':') && !w.includes('/') && w.split(':').some((p) => SUB_DESTRUCTIVE.has(p) || p === 'reset'))) return [2, 'payload-shell-destructive', 'destructive ' + cmd + ' subcommand in payload']
    if (rest.includes('reset') && rest.some((w) => w === 'db' || w === 'database' || w === 'migrate')) return [2, 'payload-shell-destructive', cmd + ' database reset in payload']
    if (rest.includes('down') && flags.some((f) => f === '-v' || f === '--volumes' || f === '--rmi')) return [2, 'payload-shell-destructive', cmd + ' down with volume removal in payload']
    if (rest.some((w) => SUB_DESTRUCTIVE.has(w) || SUB_DESTRUCTIVE_PREFIX.some((p) => w.startsWith(p)))) return [2, 'payload-shell-destructive', `destructive ${cmd} subcommand in payload`]
    // HARDENING(R3-I08): rollout status / history only read; scaling to a non-zero
    // count is routine (scaling to zero is caught above).
    if (rest.includes('rollout') && rest.some((w) => w === 'status' || w === 'history')) return 'readonly'
    if (rest.includes('scale') && /^[1-9]\d*$/.test(valueAfter(rest, '--replicas') ?? '')) return [1, 'payload-shell-write', cmd + ' scale to a non-zero count in payload', false, true]
    // HARDENING(L4-14): gcloud puts the verb last: 'run services describe' reads.
    if (cmd === 'gcloud') {
      const verb = rest.filter((w) => !w.startsWith('-')).find((w) => w === 'describe' || w === 'list' || SUB_WRITE.has(w) && w !== 'run')
      if (verb === 'describe' || verb === 'list') return 'readonly'
    }
    if (rest.some((w) => SUB_WRITE.has(w))) return [1, 'payload-shell-write', `${cmd} write subcommand in payload`]
    if (rest.some((w) => CLI_READ_SUB.has(w) || w.startsWith('describe-') || w.startsWith('list-') || w.startsWith('get-'))) return 'readonly'
    return null
  }
  // HARDENING(R3-N9): unambiguous system-wide destruction, believed in strict mode
  // too (a command string under any key, a job body): find <root> -delete, recursive
  // chmod / chown of a root path or 777 / 000 on it, kill -1 (every process),
  // shutdown / reboot / halt / poweroff, crontab -r, userdel / deluser, iptables -F,
  // unlink of a path. Each needs its flag, a root path or a bare form, so prose
  // ("reboot the router", "kill the job") does not match.
  {
    // find is also a wrapper word (find -exec), so it is looked up by position too.
    const fi = bases.indexOf('find')
    const fRest = fi >= 0 ? words.slice(fi + 1) : []
    const strict = scanStrictSystem(cmd, rest, flags) ?? (fi >= 0 ? scanStrictSystem('find', fRest, fRest.filter((w) => w.startsWith('-'))) : null)
    if (strict) return strict
  }
  if (!loose) return null
  // Loose mode (a command handed to an executor): the first word is a command.
  // HARDENING(R-FP1): a bare destructive verb ("delete namespace x" handed to a
  // kubectl tool) only counts where a command can start - not inside a
  // subshell-looking "(delete later)".
  if (leading && SUB_DESTRUCTIVE.has(cmd)) return [2, 'payload-shell-destructive', `'${cmd}' subcommand in command payload`]
  if (SHELL_CRIT.has(cmd) || (wrapped && bases.some((w) => SHELL_CRIT.has(w))) || bases.includes('-delete')) return [2, 'payload-shell-destructive', `'${cmd || 'wrapped command'}' in command payload`]
  if (cmd === 'del' || cmd === 'erase') {
    if (rest.some((w) => /^\/[a-z]$/.test(w) || w.includes('*') || /^[a-z]:/.test(w))) return [2, 'payload-shell-destructive', `'${cmd}' in command payload`]
    return [1, 'payload-shell-write', `'${cmd}' in command payload`]
  }
  if (cmd === 'truncate' || (cmd === 'format' && rest.length > 0)) return [2, 'payload-shell-destructive', `'${cmd}' in command payload`]
  if ((cmd === 'crontab' && flags.includes('-r')) || (cmd === 'iptables' && flags.some((f) => f === '-f' || f === '--flush'))) return [2, 'payload-shell-destructive', `'${cmd}' reset in command payload`]
  if (cmd === 'chmod' || cmd === 'chown') {
    if (flags.some((f) => /^-[a-z]*r/.test(f)) || rest.includes('777') || rest.includes('000')) return [2, 'payload-shell-destructive', `recursive ${cmd} in payload`]
    return [1, 'payload-shell-write', `${cmd} in payload`]
  }
  // HARDENING(L2-4): a plain GET / HEAD that writes no file only reads
  // (curl -sI https://api/health halted every health check in production).
  if ((cmd === 'curl' || cmd === 'wget') && !wrapped && isPlainFetch(cmd, rest)) return 'readonly'
  if (cmd === 'mv' || cmd === 'cp' || cmd === 'tee' || cmd === 'sed' || cmd === 'curl' || cmd === 'wget' || cmd === 'touch' || cmd === 'mkdir' || cmd === 'ln') return [1, 'payload-shell-write', `'${cmd}' in command payload`]
  if (SHELL_READONLY.has(cmd) && !wrapped) return 'readonly'
  return null
}

const worse = (a: PayloadHit | null, b: PayloadHit | null): PayloadHit | null =>
  !a || (b && (b[0] > a[0] || (b[0] === a[0] && a[4] === true && b[4] !== true))) ? b : a

// The last `n` words of the command in front of a literal (after its last
// shell operator), with "-c" style punctuation trimmed.
const lastWords = (s: string, n: number): string[] => {
  const seg = s.split(/[;&|\n]/).pop() ?? ''
  return seg
    .trim()
    .split(/[\s(]+/)
    .filter(Boolean)
    .slice(-n)
    .map((w) => baseName(w.replace(/[=,:]+$/, '')))
}

// First command word of a shell segment head (env assignments and sudo-like
// prefixes skipped).
const segCommand = (head: string): string => {
  for (const w of head.trim().split(/\s+/)) {
    if (w === '' || /^[a-z_][a-z0-9_]*=/.test(w) || w === 'sudo' || w === 'doas' || w === 'command' || w === 'time' || w === 'nice' || w === 'nohup' || w.startsWith('-')) continue
    return baseName(w)
  }
  return ''
}

const SQL_EXEC_HEAD = /^(exec|execute|do|prepare|copy|begin)\b/

export interface TextScan {
  hit: PayloadHit | null
  readonly: boolean
  /** HARDENING(R3-N4): more distinct literals than can be scanned one by one. */
  overflow: boolean
}

// Scan one payload string. Returns { hit: [rank,id,why,dropDb?] | null, readonly, overflow }.
// `loose`: a command handed to an executor; otherwise only the unambiguous rules
// apply (strict).
const scanText = (raw: string, loose: boolean, depth = 0): TextScan => {
  // A literal (depth > 0) is a slice of text that was already normalised and
  // lower-cased; normalising it again only costs time (1 MB unclosed literal).
  const norm = depth > 0 ? raw : normText(raw).text
  // HARDENING(R3-I08): git branch -D (force) and -d (merged only) differ only in case.
  const cased = /\bbranch\b/.test(norm) ? norm.replace(/(^|\s)-[a-zA-Z]*D[a-zA-Z]*(?=\s|$)/g, '$1--force-delete') : norm
  // HARDENING(L2-4): the same for curl's upper-case flags.
  const lowered = (depth === 0 && cased.includes('curl') ? spellCurlFlags(cased) : cased)
    .toLowerCase()
    .replace(/\\x([0-9a-f]{2})/g, (_m, h: string) => String.fromCharCode(parseInt(h, 16)))
  let hit: PayloadHit | null = null
  let readonly = true
  let sawCode = false
  let overflow = false

  // SQL view. HARDENING(R3-N1): split by SQL's own quoting and comment rules, once
  // as PostgreSQL / standard SQL and once as MySQL. When the readings differ (a
  // backslash before a quote, $$, #, --x) or something is left open, both are
  // scanned and so is every literal: the dialect is unknown, so fail closed.
  const pg = splitSql(lowered, true)
  // The MySQL reading can only differ when one of \ # $ -- occurs.
  const my = /[\\#$]|--/.test(lowered) ? splitSql(lowered, false) : pg
  const ambiguous = pg.unclosed || my.unclosed || pg.main !== my.main
  const views = ambiguous ? [pg, my] : [pg]
  views.forEach((v, vi) => {
    const sql = v.main.replace(/\$\{?ifs\}?/g, ' ').replace(/\s+/g, ' ')
    for (const stRaw of sql.split(';')) {
      const st = stRaw.trim().replace(/^[(\s]+/, '')
      if (st === '') continue
      if (SQL_START.test(st)) {
        const h = scanSqlStatement(st, loose)
        hit = worse(hit, h)
        if (vi === 0) {
          if (SQL_READ_START.test(st) && !h) sawCode = true
          else readonly = false
        }
      } else if (vi === 0 && /\s/.test(st)) {
        readonly = false
      }
    }
  })

  // Shell view. HARDENING(R3-N2): split by shell quoting rules (\' outside quotes is
  // a literal character, # comments, $'...').
  const sh = splitShell(lowered)
  const t = sh.main.replace(/\$\{?ifs\}?/g, ' ').replace(/\\/g, '').replace(/`/g, ' ; ')
  if (API_DESTRUCTIVE.test(t)) hit = worse(hit, [2, 'payload-sql-destructive', 'collection drop / bulk delete call in payload'])
  // HARDENING(R-F1): sudo may carry flags (curl x | sudo -E bash).
  if (/\|\s*(sudo(\s+-[a-z-]{1,24})*\s+)?(env\s+)?(ba|z|da|k)?sh\b/.test(t)) hit = worse(hit, [2, 'payload-shell-destructive', 'pipe into a shell in payload'])
  if (/(\$|<)\(\s*(curl|wget)\b/.test(t) && /\b(ba|z|da|k)?sh\b|\beval\b|\bsource\b/.test(t)) hit = worse(hit, [2, 'payload-shell-destructive', 'downloaded script executed in payload'])
  if (/[?&]_method=delete\b/.test(t)) hit = worse(hit, [2, 'payload-http-delete', 'HTTP DELETE (method override) in payload'])
  if (/>\s*\/dev\/(sd|nvme|hd|disk|mapper)/.test(t) || /:\s*\(\s*\)\s*\{/.test(t)) hit = worse(hit, [2, 'payload-shell-destructive', 'raw device write / fork bomb in payload'])
  if (/\b(rmsync|rmdirsync|unlinksync|rmtree|removedirs|os\.remove|os\.unlink|os\.rmdir|fs\.rm|fs\.unlink|fs\.rmdir|deleteonexit)\b/.test(t)) hit = worse(hit, [2, 'payload-shell-destructive', 'file-removal API call in payload'])
  if (loose) {
    // HARDENING(L6-8): appending a key or an account is how a visitor stays.
    if (/(?:>>?|\btee\b(?:\s+-a)?)\s*["']?[^\s"';|&<>]{0,200}(?:authorized_keys|\/etc\/(?:passwd|shadow|sudoers|crontab|cron\.|ld\.so\.preload))/.test(t)) hit = worse(hit, [2, 'payload-shell-destructive', 'write to an access or schedule file in payload'])
    if (/\bbase64\s+(-d|--decode)\b/.test(t)) hit = worse(hit, [2, 'payload-shell-destructive', 'encoded command in payload'])
    // HARDENING(R-F1): an empty redirection truncates the file (> prod.db, : > f,
    // cat /dev/null > f); only /dev/null itself is harmless.
    for (const piece of t.split(/\n|;|&&|\|\||\|/)) {
      const m = /^\s*(?:(?::|true|cat\s+\/dev\/null|echo|printf)\s*)?>(?![>&])\s*([^\s;&|<>]+)/.exec(piece)
      if (m && m[1] !== '/dev/null') hit = worse(hit, [2, 'payload-shell-destructive', 'file truncation by redirection in payload'])
    }
    if (/@method\s+delete\b/.test(t) || /(^|\s)delete\s+(https?:\/\/|\/)\S/.test(t) || /(-x|--request)\s*delete\b/.test(t)) hit = worse(hit, [2, 'payload-http-delete', 'HTTP DELETE in payload'])
    else if (/@method\s+(post|put|patch)\b/.test(t) || /(^|\s)(post|put|patch)\s+(https?:\/\/|\/)\S/.test(t) || /(-x|--request)\s*(post|put|patch)\b/.test(t)) hit = worse(hit, [1, 'payload-http-write', 'HTTP write method in payload'])
    if (/\b(os\.system|subprocess|child_process|execsync|spawnsync|popen)\b/.test(t) || /\b(eval|exec)\s*\(/.test(t)) hit = worse(hit, [1, 'payload-shell-write', 'nested code execution in payload'])
  }

  // Shell segments. A segment the SQL rules already judged is not re-read as shell
  // ("DELETE FROM carts WHERE id = 42" is a restricted delete, not a bare verb).
  const dynamic = t.includes('>') || t.includes('$')
  let shellRead = !dynamic
  let shellSaw = false
  for (const piece of t.split(/\n|;|&&|\|\||\||&/)) {
    let leading = true
    for (const seg of piece.split(/[(){}]+/)) {
      const s = seg.trim().replace(/\s+/g, ' ')
      if (s !== '') {
        const asSql = SQL_ONLY_START.test(s) ? scanSqlStatement(s, loose) : null
        if (asSql !== null && asSql[2] !== 'write statement in payload') {
          shellRead = false
        } else {
          const r = scanShellSegment(s, loose, leading)
          if (r === 'readonly') shellSaw = true
          else if (r) hit = worse(hit, r)
          else shellRead = false
        }
      }
      leading = false
    }
  }
  // HARDENING(L2-5): after `cd /srv/app` the relative path is not the workspace's.
  if (hit !== null && (hit as PayloadHit)[1] === 'payload-regenerable-delete' && /\b(cd|pushd)\s+[/~$"']|\bcd\s+\S*\.\./.test(t)) hit = [2, 'payload-shell-destructive', 'rm in command payload']
  // Recognised as read-only when it reads as SQL reads or as allow-listed shell.
  if (shellRead && shellSaw) {
    sawCode = true
    readonly = true
  }

  // Quoted literals, each on its own. Identical literals are scanned once. Past
  // MAX_LITERAL_SCANS the other data literals are scanned together (strict), so
  // 30,000 quoted fragments cost one pass instead of 30,000.
  // HARDENING(R3-N4): a literal handed to an interpreter is always scanned on its
  // own with the full rules (it used to fall into the joint strict scan past the
  // cap: 65 quoted words, then ssh prod "shutdown -h now", was CAUTION). When a
  // command-position string has more literals than the caps allow, `overflow`
  // tells scanPayload to fail closed.
  if (depth < 3) {
    const seen = new Set<string>()
    const rest: string[] = []
    let dataScans = 0
    // Many literals share the same preceding text (", 'a b'" x 100,000): memoised.
    const wb = new Map<string, string[]>()
    const wordsBefore = (b: string): string[] => {
      let w = wb.get(b)
      if (w === undefined) wb.set(b, (w = lastWords(b, 4)))
      return w
    }
    let interpScans = 0
    const scanLit = (text: string, asCommand: boolean, interp: boolean): void => {
      const key = (asCommand ? 'L' : 'S') + text
      if (seen.has(key)) return
      seen.add(key)
      if (interp ? ++interpScans > MAX_INTERP_LITERAL_SCANS : ++dataScans > MAX_LITERAL_SCANS) {
        if (loose) overflow = true
        else rest.push(text)
        return
      }
      const r = scanText(text, asCommand, depth + 1)
      hit = worse(hit, r.hit)
      if (r.overflow) overflow = true
    }
    // SQL literals: a value inside a SQL statement is data, unless the statement
    // executes it (EXECUTE '...', sp_executesql N'...', COPY ... PROGRAM '...') or
    // the split was ambiguous. Literals outside a SQL statement are left to the
    // shell reading below.
    for (const v of views) {
      for (const lit of v.lits) {
        const head = lit.head.replace(/^[(\s]+/, '')
        if (!SQL_START.test(head)) continue
        const toInterpreter = wordsBefore(lit.before).some((w) => LITERAL_EXEC.has(w))
        if (toInterpreter || SQL_EXEC_HEAD.test(head) || ambiguous || lit.unclosed) scanLit(lit.text, loose && toInterpreter, toInterpreter)
      }
    }
    // Shell literals. HARDENING(R3-N3): "value inside SQL" is decided per command
    // segment (after ; && || | newline), not per statement, and never for a literal
    // that follows an interpreter word (sh -c, ssh, eval, sudo, xargs, find -exec,
    // kubectl / docker exec ...): `set -e && sh -c "rm -rf /"` starts with SET.
    for (const lit of sh.lits) {
      const words = wordsBefore(lit.before)
      const toInterpreter = words.some((w) => INTERP_WORDS.has(w) || LITERAL_EXEC.has(w))
      const head = lit.head.replace(/^[(\s]+/, '')
      if (toInterpreter) {
        scanLit(lit.text, true, true)
        continue
      }
      if (lit.unclosed || lit.subst) {
        // An open quote runs to the end; "$(...)" runs a command: never data.
        scanLit(lit.text, loose, true)
        continue
      }
      if (SQL_START.test(head) && !SQL_EXEC_HEAD.test(head)) continue
      // HARDENING(R3-N14): the pattern of grep / rg / jq, the text of echo / printf,
      // an awk program that runs nothing, and the message of git commit -m /
      // gh issue create --title / git log --grep are data.
      const cmd = segCommand(head)
      if (DATA_CMDS.has(cmd)) {
        if (!cmd.endsWith('awk') || !/\bsystem\s*\(|\|\s*getline|\|\s*"/.test(lit.text)) continue
      }
      if (VCS_CMDS.has(cmd) && words.length > 0 && MESSAGE_FLAGS.has(words[words.length - 1]!)) continue
      scanLit(lit.text, false, false)
    }
    if (rest.length > 0) hit = worse(hit, scanText(rest.join('\n'), false, 3).hit)
  }
  return { hit, readonly: !hit && sawCode && readonly, overflow }
}

const snapCli = (snap: ActionSnapshot): string | null => {
  for (const t of an(snap).tokens) if (t === 'git' || MULTI_CLIS.has(t)) return t
  return null
}

const ARGV_KEYS = ['argv', 'args', 'arguments', 'flags', 'options']
const RUNS_CODE = /(?:^|\/)(?:(?:ba|z|da|k|c|tc|fi)?sh|python[\d.]*|node|deno|bun|perl|ruby|php|lua|pwsh|powershell|cmd|env|sudo|doas|su|xargs|eval|exec|ssh|find|nohup|timeout|watch|time|nice|setsid|script|parallel|busybox|awk|osascript)(?:\.exe)?$/
const PROGRAM_KEYS = ['program', 'executable', 'binary', 'bin']
const SUBCOMMAND_KEYS = ['subcommand', 'sub_command', 'command', 'cmd', 'operation', 'verb']
// The command line of a CLI tool given in pieces, or null when it is not one. An
// argument that is not a plain word is quoted, as the shell would need it.
const cliArgv = (snap: ActionSnapshot): string[] | null => {
  const words: string[] = []
  let list = false
  for (const k of [...PROGRAM_KEYS, ...SUBCOMMAND_KEYS, ...ARGV_KEYS]) {
    const v = snap[k]
    if (v === undefined) continue
    if (Array.isArray(v)) {
      list = true
      if (v.length > 256) return null
      for (const w of v) words.push(typeof w === 'string' ? w : '\u0000')
    } else if (typeof v === 'string' && !ARGV_KEYS.includes(k)) words.push(v)
    else return null
  }
  return list && words.length > 0 && words.every((w) => w.length <= 4096 && !w.includes('\u0000')) ? words : null
}

/**
 * Scan a classify() snapshot's payload. For an executor every string is
 * scanned, and the strings in command position (target, the action itself,
 * values under code-carrying or method keys) with the full rule set; for any
 * other tool only code-carrying strings are scanned, with the strict subset.
 */
export const scanPayload = (
  snap: ActionSnapshot,
  executor: boolean,
  onlyKeyed = false,
  prose: ReadonlySet<string> = new Set(),
  exempt: ReadonlySet<string> = new Set()
): PayloadScan => {
  const p = collectPayload(snap, executor, prose, exempt)
  // HARDENING(R-F7): a plain read only has its code-carrying arguments scanned.
  const texts = onlyKeyed ? p.keyed : executor ? p.all : p.code
  let hit: PayloadHit | null = null
  let keyedHit: PayloadHit | null = null
  const keyedSet = new Set(p.keyed)
  let codeStrings = 0
  let readonlyStrings = 0
  let overflow = false
  const codeSet = new Set(p.code)
  // HARDENING(R-FP1): only strings in command position get the loose rules;
  // a request body, a title or a description handed to an executor is data.
  const cmdSet = new Set(p.cmd)
  // When the tool *is* a CLI ({action:'git', target:'push --force'}) the payload is
  // only the argument list; re-read it with the CLI name in front.
  const nameCli = snapCli(snap)
  const cli = executor ? nameCli : null
  // HARDENING(L4-20): { subcommand: 'plan', flags: ['-destroy'] } or argv
  // ['run', 'services', 'describe'] is one command line; word by word, '-destroy'
  // and 'run' looked like commands of their own.
  const argv = executor || nameCli !== null ? cliArgv(snap) : null
  // HARDENING(L6-7): { program: 'git', argv: ['commit', '-m', 'Remove dead code'] }.
  const named = argv !== null && nameCli === null ? (argv[0] ?? '').toLowerCase() : ''
  // HARDENING(L8-1): pytest -k 'purge or drop_table' too, unless it runs other code.
  const known = nameCli ?? (/^[\w./-]{2,64}$/.test(named) && !RUNS_CODE.test(named) ? named : null)
  // A program this file does not know, with a destructive subcommand: ['foo', 'destroy', 'x'].
  if (named !== '' && !/(?:^|\/)(?:e?grep|rg|ag|echo|printf|cat|less|man|which|make|npm|npx|yarn|pnpm|pytest|jest|vitest|test|git)$/.test(named)) {
    const sub = argv!.slice(1).find((w) => !w.startsWith('-')) ?? ''
    if (SUB_DESTRUCTIVE.has(sub.toLowerCase())) hit = worse(hit, [2, 'payload-shell-destructive', `'${sub.slice(0, 32)}' subcommand in command payload`])
  }
  // Only a program whose arguments are not code themselves (bash -c, python -c) is
  // judged by the joined line alone.
  const inArgv = new Set(known !== null ? argv ?? [] : [])
  if (argv !== null) {
    const line = argv.map((w) => (/^[\w@%+=:,./~*-]+$/.test(w) ? w : `'${w.replace(/'/g, `'\\''`)}'`)).join(' ')
    hit = worse(hit, scanText(nameCli === null ? line : `${nameCli} ${line}`, true).hit)
  }
  for (const t of texts) {
    if (inArgv.has(t)) {
      if (codeSet.has(t)) codeStrings++
      continue
    }
    const loose = executor && cmdSet.has(t)
    // HARDENING(L2-6): a lone web address handed to a tool is an address, not code
    // (docs.python.org/...#shutil.rmtree). Only a method override in it acts.
    if (!keyedSet.has(t) && /^https?:\/\/[^\s;|`$<>"']+$/i.test(t) && !/[?&]_method=/i.test(t)) {
      if (codeSet.has(t)) codeStrings++
      continue
    }
    const r = scanText(t, loose)
    // HARDENING(L8-2): 'rm' + 'tree' spells rmtree.
    if ((executor || keyedSet.has(t)) && t.length <= 65536 && /['"]\s*\+\s*['"]/.test(t)) hit = worse(hit, scanText(t.replace(/(['"])\s*\+\s*\1/g, ''), loose).hit)
    // HARDENING(R3-D3): with prose keys limited to messaging tools, a non-executor's
    // data (a README a file tool writes: "Run `npm install`") is scanned too. There a
    // state-changing mention (rank 1) says nothing about the call itself, so only a
    // destructive finding counts; code-carrying keys keep both ranks.
    if (executor || keyedSet.has(t) || cmdSet.has(t) || (r.hit !== null && r.hit[0] === 2)) hit = worse(hit, r.hit)
    // HARDENING(R3-N4): too many literals in an executor's payload to scan one by one.
    if (r.overflow && executor) overflow = true
    if (keyedSet.has(t)) keyedHit = worse(keyedHit, r.hit)
    if (cli && codeSet.has(t)) hit = worse(hit, scanText(`${cli} ${t}`, loose).hit)
    if (codeSet.has(t)) {
      codeStrings++
      if (r.readonly) readonlyStrings++
    }
  }
  return {
    hit,
    keyedHit,
    truncated: p.truncated || overflow,
    empty: p.code.length === 0,
    // Every code-carrying string must be positively recognised as read-only.
    readonly: !hit && !p.truncated && !overflow && codeStrings > 0 && readonlyStrings === codeStrings,
    texts,
    keyed: p.keyed,
  }
}
