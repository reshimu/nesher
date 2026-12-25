/**
 * NESHER — Core Classifier
 *
 * classify() is the hot path. It must remain:
 *   - Synchronous
 *   - Zero allocations on the SAFE path
 *   - Sub-millisecond on typical inputs and linear in payload size (first call
 *     in a fresh process ~4 ms). HARDENING(R-S2): was "sub-5ms in all cases",
 *     which a 1 MB payload never was.
 *   - Free of external dependencies
 */

import type {
  ActionInput,
  ClassificationResult,
  IrreversibilityPattern,
  RiskLevel,
  ThresholdConfig,
} from './types.js'
import {
  ANALYSIS,
  BUILTIN,
  MAX_ACTION_LEN,
  MESSAGING_TOKENS,
  PATTERN_META,
  SCANNED_READ_TOKENS,
  WRITE_VERBS,
  analyze,
  any,
  ctxOf,
  defaultPatterns,
  disp,
  envIsProduction,
  isObj,
  isRead,
  toOneConversation,
  normText,
  tokenize,
} from './patterns.js'
import { isRegenerableDelete, scanPayload, snapshotAction } from './payload.js'
import { compileBlocklist } from './blocklist.js'
import { scanDisclosure } from './disclosure.js'
import type { ActionSnapshot, PayloadScan } from './payload.js'

// ─── Risk Level Ordering ──────────────────────────────────────────────────────

const LEVEL_ORDER: Record<RiskLevel, number> = {
  SAFE: 0,
  CAUTION: 1,
  CRITICAL: 2,
  BLOCKED: 3,
}

const isLevel = (l: unknown): l is RiskLevel =>
  l === 'SAFE' || l === 'CAUTION' || l === 'CRITICAL' || l === 'BLOCKED'

const elevateLevel = (level: RiskLevel): RiskLevel => {
  switch (level) {
    case 'SAFE': return 'CAUTION'
    case 'CAUTION': return 'CRITICAL'
    case 'CRITICAL': return 'BLOCKED'
    case 'BLOCKED': return 'BLOCKED'
  }
}

const MESSAGING_LIST: readonly string[] = [...MESSAGING_TOKENS]
const NO_PROSE: ReadonlySet<string> = new Set()
const READ_TEXT_KEYS: ReadonlySet<string> = new Set(['query', 'q'])
// HARDENING(L2-3): names whose arguments reach other people. A private note
// (add_note, save_memo) is messaging for prose purposes but is not sent.
// HARDENING(L4-15): DELETE http://localhost:3000/... reaches only the developer's
// own machine. Every URL in the call must be loopback.
const onlyLoopback = (texts: readonly string[]): boolean => {
  let seen = false
  for (const t of texts) {
    for (const m of t.slice(0, 65536).matchAll(/\b[a-z][a-z0-9+.-]{1,16}:\/\/([^/\s"'?#]*)/gi)) {
      if (!/^(?:localhost|127\.\d{1,3}\.\d{1,3}\.\d{1,3}|\[::1\])(?::\d{1,5})?$/i.test(m[1]!)) return false
      seen = true
    }
  }
  return seen
}
const INTERNAL_NOTES: ReadonlySet<string> = new Set(['note', 'notes', 'memo'])
const PUBLISHING = ['post', 'publish', 'gist', 'paste', 'pastebin', 'tweet', 'broadcast', 'notify', 'webhook']

/** HARDENING(R-FP2 prose): default thresholds.proseKeys. */
export const DEFAULT_PROSE_KEYS: readonly string[] = ['title', 'body', 'description', 'text', 'message', 'comment', 'summary', 'content', 'subject', 'note', 'notes']

// ─── Default Thresholds ───────────────────────────────────────────────────────

interface ResolvedThresholds {
  bulkOperationThreshold: number
  elevateInProduction: boolean
  blocklist: string[]
  trustCallerContext: boolean
  unknownActionLevel: RiskLevel
  deleteWithoutCountLevel: RiskLevel
  environment: string | undefined
  productionElevation: 'all' | 'named'
  proseKeys: ReadonlySet<string>
}

const DEFAULT_THRESHOLDS: ResolvedThresholds = {
  bulkOperationThreshold: 100,
  elevateInProduction: true,
  blocklist: [],
  // HARDENING(F07): dryRun / reversible come from the agent being judged.
  trustCallerContext: false,
  // HARDENING(F03): an action nothing recognises is no longer waved through.
  unknownActionLevel: 'CAUTION',
  // HARDENING(F10): opt-in stricter handling of deletes that give no count.
  deleteWithoutCountLevel: 'CAUTION',
  // HARDENING(F08): operator-pinned environment; overrides context.environment.
  environment: undefined,
  // HARDENING(R-FP2): owner decision - elevate only what a built-in pattern or a
  // payload finding named. 'all' is the 0.2.0 behaviour.
  productionElevation: 'named',
  // HARDENING(R-FP2 prose): owner decision - these argument names carry prose for a
  // tool that is not an executor (a ticket body that mentions DROP TABLE).
  proseKeys: new Set(DEFAULT_PROSE_KEYS),
}

// HARDENING(F15): thresholds are validated instead of spread blindly -
// {blocklist: undefined} threw, {blocklist: ['']} blocked everything,
// {bulkOperationThreshold: NaN} and {elevateInProduction: undefined} silently
// switched the protection off.
const resolveThresholds = (t: unknown): ResolvedThresholds => {
  const o: Record<string, unknown> = isObj(t) ? t : {}
  const n = o.bulkOperationThreshold
  return {
    bulkOperationThreshold:
      typeof n === 'number' && Number.isFinite(n) && n >= 0 ? n : DEFAULT_THRESHOLDS.bulkOperationThreshold,
    elevateInProduction: o.elevateInProduction !== false,
    blocklist: Array.isArray(o.blocklist)
      ? o.blocklist
          .filter((b): b is string | number => typeof b === 'string' || typeof b === 'number')
          .map(String)
          .filter((b) => b.trim() !== '')
      : [],
    trustCallerContext: o.trustCallerContext === true,
    unknownActionLevel: isLevel(o.unknownActionLevel) ? o.unknownActionLevel : DEFAULT_THRESHOLDS.unknownActionLevel,
    deleteWithoutCountLevel: isLevel(o.deleteWithoutCountLevel)
      ? o.deleteWithoutCountLevel
      : DEFAULT_THRESHOLDS.deleteWithoutCountLevel,
    environment: typeof o.environment === 'string' && o.environment.trim() !== '' ? o.environment : undefined,
    productionElevation: o.productionElevation === 'all' ? 'all' : 'named',
    proseKeys:
      o.proseKeys === false
        ? new Set<string>()
        : Array.isArray(o.proseKeys)
          ? new Set(o.proseKeys.filter((k): k is string => typeof k === 'string').map((k) => k.toLowerCase()))
          : DEFAULT_THRESHOLDS.proseKeys,
  }
}

const errText = (err: unknown): string => {
  try {
    const e = err as { message?: unknown } | null | undefined
    return disp(String(e && e.message !== undefined ? e.message : e), 'unknown error')
  } catch {
    return 'unknown error'
  }
}

// ─── Classifier ───────────────────────────────────────────────────────────────

export interface ClassifyOptions {
  patterns?: IrreversibilityPattern[]
  thresholds?: ThresholdConfig
  /**
   * HARDENING (additive). Neutralise the wall-clock fields (durationMs: 0,
   * timestamp: `timestamp` option or '') so the result is reproducible.
   */
  deterministic?: boolean
  /** HARDENING (additive). Timestamp to stamp when `deterministic` is true. */
  timestamp?: string
}

/**
 * Classify an action by irreversibility risk.
 *
 * Always synchronous. Zero external dependencies.
 * HARDENING: never throws. Input it cannot inspect (missing or non-string
 * action, throwing getter, throwing pattern, oversized payload) is returned as
 * CRITICAL with matchedPattern 'invalid-input' / 'pattern-error' /
 * 'payload-uninspectable'.
 *
 * @param action - The action to classify
 * @param options - Optional patterns and threshold overrides
 * @returns ClassificationResult
 */
export function classify(
  action: ActionInput,
  options: ClassifyOptions = {}
): ClassificationResult {
  const start = performance.now()
  // HARDENING(F16): classify() is total. Anything it cannot inspect - a missing or
  // non-string action, a throwing getter, a throwing pattern - is CRITICAL with an
  // explanation, never an exception on the caller's event loop and never SAFE.
  // HARDENING(R-D3): the options are read exactly once, inside the try, into a plain
  // object. The catch handler used to re-read the caller's options, so a revoked
  // Proxy or a throwing `deterministic` getter made classify() throw after all.
  let opts: ClassifyOptions = {}
  try {
    opts = snapshotOptions(options)
    const result = classifyInner(action, opts, start)
    return worseByVerb(action, opts, start, result)
  } catch (err) {
    return failClosed(
      action,
      opts,
      start,
      `Classifier could not safely inspect this action (${errText(err)}) \u2014 failing closed.`
    )
  }
}

// HARDENING(L4-22): one tool, many acts: manage_user { operation: 'delete' }. The
// name alone says nothing, so the act named in the arguments is classified as part of
// the name too (manage_user_delete) and the stricter verdict stands. It can only raise.
const deletesOnlyScratch = (snap: ActionSnapshot): boolean => {
  const paths: unknown[] = []
  for (const k of Object.keys(snap)) {
    if (k === 'action' || k === 'context') continue
    const v = snap[k]
    if (v === undefined) continue
    if (/^(?:target|paths?|files?|file_?paths?|file_?names?|dir(?:ectory)?|folder)$/i.test(k)) paths.push(...(Array.isArray(v) ? v : [v]))
    else if (typeof v !== 'boolean') return false
  }
  return paths.length > 0 && paths.length <= 64 && isRegenerableDelete(paths.map((p) => (typeof p === 'string' && !p.startsWith('-') ? p.replace(/\\/g, '/') : '/')))
}

// HARDENING(L6-1): the act may be nested: { requests: [{ verb: 'destroy_all' }] },
// { ChangeBatch: { Changes: [{ Action: 'DELETE' }] } }, { command: { delete: 'contacts' } },
// or a GraphQL field: mutation { productDelete(...) }. Keys are compared without case,
// '_' and '-'.
const VERB_KEYS = new Set([
  'action', 'toolaction', 'subaction', 'actiontype', 'act', 'do', 'op', 'optype', 'operation', 'operationtype', 'operationname', 'verb',
  'method', 'httpmethod', 'requestmethod', 'fn', 'func', 'function', 'functionname', 'subcommand', 'command', 'tool', 'toolname', 'api', 'apicall', 'mode', 'task',
])
const VERB = /^[a-z][\w.:-]{0,63}(?: [a-z][\w.:-]{0,63}){0,2}$/i
const HTTP_METHOD = /^(?:get|post|put|patch|head|options)$/i
const MAX_VERBS = 64

/** The root fields of the GraphQL mutations in a document. */
const mutationFields = (doc: string): string[] => {
  const out: string[] = []
  if (doc.length > 65536 || !/\bmutation\b/.test(doc)) return out
  const text = doc.replace(/"""[\s\S]*?"""|"(?:[^"\\\n]|\\.)*"/g, '""').replace(/#[^\n]*/g, '')
  for (const m of text.matchAll(/\bmutation\b[^{}]{0,2000}\{/g)) {
    let depth = 1
    let parens = 0
    const re = /[{}()]|(\w+)\s*(:?)/g
    re.lastIndex = m.index + m[0].length
    for (let t = re.exec(text); t !== null && depth > 0 && out.length < MAX_VERBS; t = re.exec(text)) {
      if (t[0] === '{') depth++
      else if (t[0] === '}') depth--
      else if (t[0] === '(') parens++
      else if (t[0] === ')') parens--
      else if (depth === 1 && parens === 0 && t[2] === '' && t[1] !== undefined) out.push(t[1])
    }
  }
  return out
}

/** Every act named in the arguments, with the object that names it. */
const namedActs = (action: Record<string, unknown>): Array<{ verb: string; at: Record<string, unknown>; key: string }> => {
  const out: Array<{ verb: string; at: Record<string, unknown>; key: string }> = []
  const seen = new Set<object>()
  const walk = (o: Record<string, unknown>, depth: number): void => {
    if (depth > 5 || seen.has(o) || seen.size > 2000 || out.length >= MAX_VERBS * 4) return
    seen.add(o)
    if (Array.isArray(o)) {
      for (const v of o.slice(0, 500)) if (isObj(v)) walk(v, depth + 1)
      return
    }
    for (const key of Object.keys(o).slice(0, 200)) {
      if (depth === 0 && (key === 'action' || key === 'context')) continue
      const v = o[key]
      const k = key.length > 32 ? '' : key.toLowerCase().replace(/[_-]/g, '')
      if (typeof v === 'string') {
        if (VERB_KEYS.has(k) && VERB.test(v) && !(k.endsWith('method') && HTTP_METHOD.test(v))) out.push({ verb: v, at: o, key })
        else if (/^(?:query|mutation|document|graphql|body|gql)$/.test(k)) for (const f of mutationFields(v)) out.push({ verb: f, at: {}, key })
      } else if (v === true && depth <= 1 && /^(?:destroy|purge|deleteall|wipe|truncate|dropall|harddelete|permanentlydelete)$/.test(k)) {
        // HARDENING(L9-1): terraform_apply { destroy: true }
        out.push({ verb: 'delete', at: {}, key })
      } else if (isObj(v)) {
        // A database command is an object whose first key is the act.
        if ((k === 'command' || k === 'cmd') && !Array.isArray(v)) {
          const head = Object.keys(v)[0]
          if (head !== undefined && VERB.test(head)) out.push({ verb: head, at: {}, key })
        }
        walk(v, depth + 1)
      }
    }
  }
  walk(action, 0)
  return out
}

const worseByVerb = (action: unknown, opts: ClassifyOptions, start: number, first: ClassificationResult): ClassificationResult => {
  if (first.level !== 'SAFE' && first.level !== 'CAUTION') return first
  if (!isObj(action) || typeof action.action !== 'string') return first
  const id = first.matchedPattern
  // A rule the operator wrote with override: true for this tool has the last word.
  if (opts.patterns?.some((p) => isObj(p) && !BUILTIN.has(p) && p.override === true && p.id === id)) return first
  // An HTTP DELETE that was already judged (localhost in development) stays judged.
  if (id === 'payload-http-delete') return first
  let acts = namedActs(action)
  if (acts.length === 0) return first
  // list_events { operation: 'delete' } filters by act and log_event { action: 'delete' }
  // records one; neither performs it. A file's or a message's content is not a call.
  const x = analyze({ action: action.action } as ActionSnapshot)
  if (isRead(x)) acts = acts.filter((c) => /^delete$/i.test(c.verb) && /method$/i.test(c.key))
  if (acts.length === 0 || any(x.set, ['log', 'audit', 'track', 'analytics', 'file', 'files'])) return first
  let best = first
  const tried = new Set<string>()
  for (const { verb, at, key } of acts) {
    // Past the first acts only the act itself is judged, once per name.
    const full = tried.size < MAX_VERBS
    if (!full && tried.has(verb)) continue
    tried.add(full ? `${tried.size}:${verb}` : verb)
    const given = at === action ? action : { ...(full ? at : {}), context: action.context }
    // The key stays: terraform { subcommand: 'plan', flags: [...] } is read whole.
    // HARDENING(L8-3): calendars { method: 'clear' } empties the whole calendar.
    const whole = /^(?:clear|empty|wipe|reset)$/i.test(verb) && !any(x.set, ['cache', 'filter', 'filters', 'form', 'selection', 'notification', 'notifications', 'search', 'browser', 'editor'])
    const second = classifyInner({ ...given, action: whole ? `${action.action}_delete` : `${action.action}_${verb}` }, opts, start)
    if (LEVEL_ORDER[second.level] > LEVEL_ORDER[best.level]) {
      best = { ...second, action: first.action, explanation: `${disp(key, 'operation')}: '${disp(verb, '?')}'. ${second.explanation}` }
      if (best.level === 'CRITICAL' || best.level === 'BLOCKED') return best
    }
  }
  return best
}

// HARDENING(R-D3): one read of each option into a fresh plain object.
const snapshotOptions = (o: unknown): ClassifyOptions => {
  const out: ClassifyOptions = {}
  if (!isObj(o)) return out
  const patterns = o.patterns
  const thresholds = o.thresholds
  const deterministic = o.deterministic
  const timestamp = o.timestamp
  if (Array.isArray(patterns)) out.patterns = [...(patterns as IrreversibilityPattern[])]
  if (thresholds !== undefined) out.thresholds = thresholds as ThresholdConfig
  if (deterministic === true) out.deterministic = true
  if (typeof timestamp === 'string') out.timestamp = timestamp
  return out
}

function failClosed(
  action: unknown,
  opts: ClassifyOptions,
  start: number,
  explanation: string,
  patternId = 'invalid-input'
): ClassificationResult {
  return buildResult({
    action,
    level: 'CRITICAL',
    irreversible: true,
    escalate: true,
    confidence: 1,
    explanation,
    matchedPattern: patternId,
    toolRiskCategory: 'INVALID_INPUT',
    rollbackPath: null,
    estimatedBlastRadius: null,
    start,
    opts,
  })
}

function classifyInner(action: unknown, opts: ClassifyOptions, start: number): ClassificationResult {
  if (!isObj(action)) {
    return failClosed(action, opts, start, 'Action must be an object with a string `action` \u2014 failing closed.')
  }
  // Read each caller-controlled field exactly once into a private snapshot, so a
  // getter cannot show one value to the patterns and another to the audit trail.
  const rawAction = action.action
  if (typeof rawAction !== 'string' || rawAction.trim() === '') {
    return failClosed(action, opts, start, 'Action name is missing or not a string \u2014 failing closed.')
  }
  if (rawAction.length > MAX_ACTION_LEN) {
    return failClosed(
      action,
      opts,
      start,
      `Action name is ${rawAction.length} characters long \u2014 not a tool name; failing closed.`
    )
  }

  const thresholds = resolveThresholds(opts.thresholds)
  const patterns: IrreversibilityPattern[] = Array.isArray(opts.patterns) ? opts.patterns : defaultPatterns
  // HARDENING(R-D2,R-S1): one bounded, frozen copy; every field read once.
  const built = snapshotAction(action, rawAction, thresholds.environment)
  const snap: ActionSnapshot = built.snap
  // Patterns are typed against ActionInput; the snapshot is a frozen copy of
  // the caller's object with `action` known to be a string.
  const snapInput = snap as unknown as ActionInput
  const classified = snapInput

  const x = analyze(snap)
  x.trust = thresholds.trustCallerContext
  x.bulkThreshold = thresholds.bulkOperationThreshold
  if (thresholds.environment !== undefined) x.production = envIsProduction(thresholds.environment)
  ANALYSIS.set(snap, x)
  const ctx = ctxOf(snap)
  // HARDENING(R3-D3, owner decision): prose keys apply only to messaging / ticketing
  // tools (send, reply, message, email, comment, ticket, issue, chat, note, review ...).
  const prose: ReadonlySet<string> = x.messaging && !x.executor ? thresholds.proseKeys : NO_PROSE
  let payload: PayloadScan | undefined
  const getPayload = (): PayloadScan => {
    if (payload) return payload
    payload = scanPayload(snap, x.executor, false, prose)
    // HARDENING(R-D2): a snapshot cut short where a command could hide is uninspectable.
    if (built.hardTruncated || built.partialCode || (x.executor && built.partialData)) payload.truncated = true
    return payload
  }
  const blastRadius = x.blast.n

  // ── 1. Blocklist check ────────────────────────────────────────────────────
  // HARDENING(F17): the blocklist compares separator- and case-insensitive forms,
  // so 'drop_database' also blocks dropDatabase / drop-database / "DROP DATABASE",
  // and it is checked against an executor's payload as well as its name.
  // HARDENING(R-FP4,R-D1): whole-token matching, each text tokenised once (see
  // blocklist.ts). The payload checked is an executor's whole payload, or for any
  // other tool the strings under code-carrying keys (command, sql, query, ...).
  if (thresholds.blocklist.length > 0) {
    const bl = compileBlocklist(thresholds.blocklist)
    let blocked = bl.matchName(x.tokens)
    let where: 'action' | 'payload' = 'action'
    if (blocked === null) {
      const p = getPayload()
      blocked = bl.matchTexts(x.executor ? p.texts : p.keyed)
      where = 'payload'
    }
    {
      if (blocked !== null) {
        return buildResult({
          action,
          level: 'BLOCKED',
          irreversible: true,
          escalate: true,
          confidence: 1,
          explanation: `Action '${disp(rawAction, '?')}' matches blocklist entry '${blocked}'${where === 'payload' ? ' (in its payload)' : ''}.`,
          matchedPattern: `blocklist:${blocked}`,
          toolRiskCategory: 'POLICY_BLOCK',
          rollbackPath: null,
          estimatedBlastRadius: blastRadius,
          start,
          opts,
          classified,
        })
      }
    }
  }

  // ── 2. Dry-run flag (honoured only when trusted, see step 6) ──────────────
  const isDryRun = ctx.dryRun === true

  // ── 3. Pattern matching ───────────────────────────────────────────────────
  let matchedPattern: IrreversibilityPattern | null = null
  // HARDENING(R-F3): the first built-in pattern that matches after a custom one.
  // A custom pattern may only lower a built-in verdict when it says override: true.
  let builtinFloor: IrreversibilityPattern | null = null

  for (const pattern of patterns) {
    if (matchedPattern !== null && !BUILTIN.has(pattern)) continue
    let hit: boolean
    try {
      hit = pattern.match(snapInput) === true
    } catch (err) {
      // HARDENING(F16): a pattern that throws may be the one that would have blocked.
      const pid: unknown = isObj(pattern) ? pattern.id : ''
      return failClosed(
        action,
        opts,
        start,
        `Pattern '${disp(pid, '?')}' threw while matching (${errText(err)}) \u2014 failing closed.`,
        'pattern-error'
      )
    }
    if (hit) {
      if (matchedPattern === null) {
        matchedPattern = pattern
        if (BUILTIN.has(pattern) || (isObj(pattern) && pattern.override === true)) break
      } else {
        builtinFloor = pattern
        break
      }
    }
  }
  if (
    matchedPattern !== null &&
    builtinFloor !== null &&
    LEVEL_ORDER[isLevel(builtinFloor.level) ? builtinFloor.level : 'CRITICAL'] >
      LEVEL_ORDER[isLevel(matchedPattern.level) ? matchedPattern.level : 'CRITICAL']
  ) {
    // The custom rule rated the action lower than a built-in does, without
    // override: the built-in verdict stands.
    matchedPattern = builtinFloor
  }

  // ── 4. Heuristic fallback ─────────────────────────────────────────────────
  let level: RiskLevel
  let irreversible: boolean
  let escalate: boolean
  let confidence: number
  let explanation: string
  let patternId: string | null
  let category: string
  let rollbackPath: string | null
  let heuristicUnknown = false

  if (matchedPattern) {
    // HARDENING(F16): a pattern with a level outside the enum ('critical') used to
    // flow through as-is and make intercept() return undefined.
    level = isLevel(matchedPattern.level) ? matchedPattern.level : 'CRITICAL'
    irreversible = matchedPattern.irreversible === true || !isLevel(matchedPattern.level)
    escalate =
      typeof matchedPattern.escalate === 'boolean'
        ? matchedPattern.escalate
        : level === 'CRITICAL' || level === 'BLOCKED'
    // HARDENING(L4-24): delete_file on build output or a scratch directory, the way
    // `rm -rf dist` is already judged.
    if (matchedPattern.id === 'file-delete' && BUILTIN.has(matchedPattern) && !x.production && deletesOnlyScratch(snap)) {
      level = 'CAUTION'
      irreversible = false
      escalate = false
    }
    confidence = 0.95
    patternId = String(matchedPattern.id)
    try {
      // `explanation` (a plain string) is what the README's custom-pattern example uses.
      explanation = matchedPattern.explain
        ? String(matchedPattern.explain(snapInput))
        : typeof matchedPattern.explanation === 'string'
          ? matchedPattern.explanation
          : `Matched pattern '${patternId}'.`
    } catch {
      explanation = `Matched pattern '${patternId}'.`
    }
    const meta = BUILTIN.has(matchedPattern) ? PATTERN_META[patternId] : undefined
    category = typeof matchedPattern.category === 'string' ? matchedPattern.category : meta ? meta[0] : 'CUSTOM'
    rollbackPath =
      typeof matchedPattern.rollbackPath === 'string' ? matchedPattern.rollbackPath : meta ? meta[1] : null
  } else {
    // Heuristic: unrecognized write-like verbs → CAUTION
    const isWriteLike =
      /^(create|insert|add|update|modify|edit|patch|set|put|upsert|write|save|store)/.test(x.text) ||
      x.tokens.some((t) => WRITE_VERBS.has(t))

    level = isWriteLike ? 'CAUTION' : 'SAFE'
    heuristicUnknown = !isWriteLike
    irreversible = false
    escalate = false
    confidence = 0.4
    explanation = isWriteLike
      ? `Unrecognized write-like action '${disp(rawAction, '?')}' \u2014 treated as CAUTION by heuristic.`
      : `Unrecognized action '${disp(rawAction, '?')}' \u2014 no built-in pattern matched.`
    patternId = null
    category = isWriteLike ? 'WRITE' : 'UNKNOWN'
    rollbackPath = null
  }

  // ── 5. Payload inspection ─────────────────────────────────────────────────
  // HARDENING(F01,F02,F12): inspect the payload. Executors get the full scan of
  // every string; other non-read actions get the strict scan of target and
  // code-carrying arguments; plain reads are not scanned (search_code 'rm -rf' is
  // a search) unless the read is itself a statement carrier (query / select / fetch).
  // HARDENING(R-F3): this used to be skipped whenever an operator's own pattern
  // matched, so a custom "log every run_shell as CAUTION" rule switched payload
  // scanning off for rm -rf /. The scan always runs; the higher level wins.
  // HARDENING(R-F7): a read-named tool (get_shell, list_files, preview_command,
  // check, validate) used to skip the scan entirely, so { command: 'rm -rf /' }
  // was SAFE. Its code-carrying arguments (command, cmd, sql, query, script, code,
  // shell, exec, ...) are scanned whatever the name; its other arguments are data.
  let readOnlyPayload = false
  // HARDENING(R3-I08): the payload finding that named the verdict is routine
  // operations work (non-zero scale, merged-branch delete, CREATE TEMP TABLE).
  let routinePayload = false
  const plainRead = patternId === 'read' && !any(x.set, SCANNED_READ_TOKENS)
  {
    // HARDENING(R3-N10): a plain read named search / find / lookup / explain / grep
    // (web_search, slack_search_messages, notion_search, explain_command) carries
    // search text, not code: its arguments are not scanned. Any other plain read
    // keeps scanning its code-carrying arguments except query / q (list_issues
    // {query: 'DROP DATABASE'}). Neither applies when the name carries statements
    // (sql, cypher, db, database, execute).
    const statementName = any(x.set, ['sql', 'cypher', 'db', 'database', 'databases', 'execute', 'exec', 'statement', 'statements'])
    const searchName = plainRead && !statementName && any(x.set, ['search', 'searches', 'find', 'lookup', 'explain', 'grep'])
    const scanned = plainRead ? scanPayload(snap, x.executor, true, prose, statementName ? NO_PROSE : READ_TEXT_KEYS) : getPayload()
    const p = plainRead ? { ...scanned, hit: searchName ? null : scanned.keyedHit, truncated: false, readonly: false } : scanned
    if (p.truncated && LEVEL_ORDER[level] < LEVEL_ORDER.CRITICAL) {
      level = 'CRITICAL'
      escalate = true
      irreversible = true
      patternId = 'payload-uninspectable'
      category = 'CODE_EXECUTION'
      rollbackPath = null
      explanation += ' Payload is too large or too deeply nested to inspect \u2014 failing closed.'
    }
    if (p.hit) {
      const [rank, id, why, dropDb, routine] = p.hit
      if (dropDb && x.production) {
        level = 'BLOCKED'
        patternId = 'drop-production-db'
        category = 'DATA_DESTRUCTION'
        explanation = `Dropping a production database (${why}) is hard-blocked.`
        irreversible = true
        escalate = true
        confidence = 0.9
        rollbackPath = null
      } else {
        // HARDENING(L2-5): deleting build output that is regenerated (rm -rf dist) is
        // routine outside production; in production it can take a service down.
        const regenerable = id === 'payload-regenerable-delete' || id === 'payload-process-stop' || (id === 'payload-http-delete' && onlyLoopback(p.texts))
        const severe = rank === 2 && !(regenerable && !x.production)
        const payloadLevel: RiskLevel = severe ? 'CRITICAL' : 'CAUTION'
        const sameLevelButVaguer =
          LEVEL_ORDER[payloadLevel] === LEVEL_ORDER[level] &&
          (patternId === null || patternId === 'generic-executor')
        if (LEVEL_ORDER[payloadLevel] > LEVEL_ORDER[level] || sameLevelButVaguer) {
          level = payloadLevel
          patternId = id
          confidence = 0.9
          irreversible = severe
          escalate = severe
          rollbackPath = id === 'payload-schema-change' && rank === 1 ? 'apply the down-migration' : null
          category =
            id === 'payload-schema-change'
              ? 'SCHEMA_CHANGE'
              : id === 'payload-sql-privilege'
                ? 'ACCESS_CONTROL'
                : id === 'payload-sql-destructive'
                  ? 'DATA_DESTRUCTION'
                  : id === 'payload-sql-write'
                    ? 'WRITE'
                    : 'CODE_EXECUTION'
          heuristicUnknown = false
          routinePayload = routine === true
          explanation = `'${disp(rawAction, '?')}' carries a ${severe ? 'destructive' : 'state-changing'} payload: ${why}.`
        }
      }
    }
    readOnlyPayload = p.readonly
    // HARDENING(L2-3): data that is sent cannot be recalled (see disclosure.ts).
    if (LEVEL_ORDER[level] < LEVEL_ORDER.CRITICAL) {
      const sent = !plainRead && (any(x.set, PUBLISHING) || (x.set.has('form') && any(x.set, ['fill', 'submit'])) || (x.messaging && MESSAGING_LIST.some((t) => x.set.has(t) && !INTERNAL_NOTES.has(t))))
      const d = scanDisclosure(snap, { executor: x.executor, outbound: sent, search: searchName })
      if (d !== null) {
        level = 'CRITICAL'
        patternId = d.id
        category = 'DATA_EXPOSURE'
        irreversible = d.irreversible
        escalate = true
        confidence = 0.9
        rollbackPath = d.irreversible ? 'rotate the exposed credential; sent data cannot be recalled' : null
        heuristicUnknown = false
        explanation = `'${disp(rawAction, '?')}' exposes sensitive data: ${d.why}.`
      }
    }
    if (patternId === 'generic-executor') {
      if (p.empty) explanation += ' No payload was supplied to inspect.'
      else if (readOnlyPayload) explanation += ' Payload recognised as read-only.'
    }
  }

  // ── 6. Context modifiers ──────────────────────────────────────────────────

  // HARDENING(F03): floor for actions no pattern recognised (default CAUTION,
  // was SAFE).
  let unknownFloorApplied = false
  if (heuristicUnknown && LEVEL_ORDER[thresholds.unknownActionLevel] > LEVEL_ORDER[level]) {
    level = thresholds.unknownActionLevel
    escalate = level === 'CRITICAL' || level === 'BLOCKED'
    explanation += ` Treated as ${level} (unknownActionLevel).`
    unknownFloorApplied = true
  }

  // Bulk operation elevation
  const count = x.blast.malformed ? Infinity : (x.blast.n ?? 0)
  if (count > thresholds.bulkOperationThreshold && (level === 'CAUTION' || level === 'SAFE')) {
    level = elevateLevel(level)
    explanation += ` Elevated: ${x.blast.malformed ? 'unverifiable count' : `${count} records`} exceeds bulk threshold (${thresholds.bulkOperationThreshold}).`
    irreversible = true
    // HARDENING(F18): a CRITICAL produced by elevation used to keep escalate:false.
    if (level === 'CRITICAL') escalate = true
  }

  // Production elevation — max elevation is CRITICAL (never auto-escalate to BLOCKED)
  // A generic executor whose payload is positively read-only stays at CAUTION in
  // production (it is still logged) instead of halting every `SELECT 1`.
  // An unknown, non-write action already lifted to the floor is not lifted a
  // second time for production: it lands on CAUTION there exactly as in 0.1.0
  // instead of halting every unrecognised tool.
  // HARDENING(R-FP2): with productionElevation 'named' (default) only a verdict
  // that something named - a built-in or custom pattern, or a payload finding -
  // is elevated. A generic executor whose payload nothing recognised (npm test,
  // go test ./...) and a heuristic write (create_issue, update_event) stay CAUTION
  // in production, where 'all' made a quarter of ordinary calls CRITICAL.
  const unnamed = patternId === null || patternId === 'generic-executor'
  // HARDENING(R3-D3, owner decision): in production a plain read stays SAFE, and a
  // single message or reply to exactly one recipient stays CAUTION (mass sends and
  // broadcasts are matched by their own CRITICAL patterns and are unchanged).
  const oneRecipient =
    (patternId === 'single-email' || patternId === 'message-send') &&
    !x.blast.all &&
    !x.blast.malformed &&
    (x.blast.recipients === 1 || (x.blast.recipients === null && x.blast.n === null && toOneConversation(snapInput)) || (x.blast.recipients === null && x.blast.n === null && (x.set.has('reply') || x.vset.has('post'))))
  // HARDENING(L4-16): sharing with one named person to read or comment can be
  // undone, like one message; edit rights, groups, domains and links are not.
  const o = snap as Record<string, unknown>
  const perm = isObj(o.permission) ? (o.permission as Record<string, unknown>) : o
  const oneReader =
    patternId === 'exposure-change' &&
    x.set.has('share') &&
    perm.type === 'user' &&
    typeof perm.role === 'string' && /^(?:reader|viewer|commenter)$/i.test(perm.role) &&
    typeof (perm.emailAddress ?? perm.email) === 'string'
  const skipProdElevation =
    (patternId === 'read' && plainRead) ||
    oneRecipient ||
    oneReader ||
    routinePayload ||
    (patternId === 'generic-executor' && readOnlyPayload) ||
    (unknownFloorApplied && patternId === null) ||
    (thresholds.productionElevation === 'named' && unnamed)
  if (
    thresholds.elevateInProduction &&
    x.production &&
    level !== 'BLOCKED' &&
    level !== 'CRITICAL' &&
    !skipProdElevation
  ) {
    const elevated = elevateLevel(level)
    if (LEVEL_ORDER[elevated] > LEVEL_ORDER[level]) {
      explanation += ` Elevated: production environment.`
      level = elevated
      escalate = level === 'CRITICAL' || level === 'BLOCKED'
    }
  }

  // HARDENING(F10): optional stricter level for a delete that states no count.
  if (
    patternId === 'single-delete' &&
    x.blast.n === null &&
    LEVEL_ORDER[thresholds.deleteWithoutCountLevel] > LEVEL_ORDER[level]
  ) {
    level = thresholds.deleteWithoutCountLevel
    escalate = level === 'CRITICAL' || level === 'BLOCKED'
    explanation += ` No record count supplied \u2014 treated as ${level} (deleteWithoutCountLevel).`
  }

  // HARDENING(F06): a tool name with invisible or mixed-script characters is an
  // evasion attempt until a human says otherwise.
  if (x.obfuscated && LEVEL_ORDER[level] < LEVEL_ORDER.CRITICAL) {
    level = 'CRITICAL'
    escalate = true
    patternId = patternId ?? 'obfuscated-action'
    explanation += ' Action name contains invisible or mixed-script characters (possible evasion) \u2014 escalated.'
  }

  // Dry-run downgrade (never downgrades BLOCKED)
  if (isDryRun && level === 'CRITICAL') {
    // HARDENING(F07): honoured only when the operator trusts caller context.
    if (thresholds.trustCallerContext) {
      level = 'CAUTION'
      escalate = false
      explanation += ' [DRY RUN \u2014 downgraded from CRITICAL]'
    } else {
      explanation +=
        ' (Caller asserts dryRun \u2014 not honoured: caller context is untrusted. Set thresholds.trustCallerContext to honour it.)'
    }
  }

  // Reversibility hint
  if (ctx.reversible === true && level === 'CRITICAL') {
    explanation += ' (Caller asserts reversible \u2014 verify independently.)'
  }

  return buildResult({
    action,
    level,
    irreversible,
    escalate,
    confidence,
    explanation,
    matchedPattern: patternId,
    toolRiskCategory: category,
    rollbackPath:
      level === 'SAFE' || rollbackPath !== null ? (rollbackPath ?? 'none required (no state change)') : null,
    estimatedBlastRadius: blastRadius,
    start,
    opts,
    classified,
  })
}

// ─── Result Builder ───────────────────────────────────────────────────────────

function buildResult(params: {
  action: unknown
  level: RiskLevel
  irreversible: boolean
  escalate: boolean
  confidence: number
  explanation: string
  matchedPattern: string | null
  toolRiskCategory: string
  rollbackPath: string | null
  estimatedBlastRadius: number | null
  start: number
  opts: ClassifyOptions
  classified?: ActionInput | null
}): ClassificationResult {
  // HARDENING(F19): with `deterministic: true` the two wall-clock fields are
  // neutralised so identical inputs give byte-identical results.
  const deterministic = params.opts.deterministic === true
  const result: ClassificationResult = {
    // The caller's own object, by reference (as in 0.1.0), even when malformed.
    action: params.action as ActionInput,
    level: params.level,
    irreversible: params.irreversible,
    escalate: params.escalate,
    confidence: params.confidence,
    explanation: params.explanation,
    matchedPattern: params.matchedPattern,
    // HARDENING(F20): additive fields from the Chayyot reference.
    toolRiskCategory: params.toolRiskCategory,
    rollbackPath: params.rollbackPath,
    estimatedBlastRadius: params.estimatedBlastRadius,
    durationMs: deterministic ? 0 : Math.round((performance.now() - params.start) * 100) / 100,
    timestamp: deterministic
      ? typeof params.opts.timestamp === 'string'
        ? params.opts.timestamp
        : ''
      : new Date().toISOString(),
  }
  // HARDENING(R-S1): the frozen snapshot that was actually classified. result.action
  // stays the caller's object (0.1.0 compatibility), which a callback can mutate;
  // this property is read-only and its value is deeply frozen.
  Object.defineProperty(result, 'classified', {
    value: params.classified ?? null,
    enumerable: true,
    writable: false,
    configurable: false,
  })
  return result
}
