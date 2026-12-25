/**
 * NESHER — Built-in Irreversibility Patterns
 *
 * Default pattern set covering the most common irreversibility vectors
 * in agentic workflows. Evaluated in priority order (lower = first).
 *
 * Categories:
 *   0xx — Hard blocks (priority 0–9)
 *   1xx — Data destruction (priority 10–19)
 *   2xx — Communications (priority 20–29)
 *   3xx — Financial (priority 30–39)
 *   4xx — Infrastructure / deployment (priority 40–49)
 *   5xx — Access control (priority 50–59)
 *   6xx — Bulk operation heuristics (priority 60–69)
 *   9xx — Heuristic catch-alls (priority 90–99)
 */

import type { IrreversibilityPattern, ActionInput } from './types.js'

// ─── Normalisation ────────────────────────────────────────────────────────────
// HARDENING(F04,F05): the published build matched raw substrings of `action`
// ("rm" inside "confirm", "count" inside "close_account", "get" inside
// "forget_user"). Everything below matches on normalised whole tokens instead.

// HARDENING(F06): characters that render as nothing (zero-width, bidi controls,
// soft hyphen, variation selectors, tag characters) are removed before matching.
const INVISIBLE_RE =
  /[\u00AD\u034F\u061C\u115F\u1160\u17B4\u17B5\u180B-\u180F\u200B-\u200F\u202A-\u202E\u2060-\u206F\u3164\uFE00-\uFE0F\uFEFF\uFFA0\u{E0000}-\u{E007F}]/gu

// HARDENING(F06): best-effort fold of the common Cyrillic/Greek look-alikes of
// Latin letters. Not a full UTS #39 table; residual mixed-script tokens are
// escalated by classify() instead of trusted.
const CONFUSABLES: Map<string, string> = (() => {
  const pairs =
    '\u0430a \u0435e \u043Eo \u0440p \u0441c \u0445x \u0443y \u0456i \u0458j \u0455s \u0501d \u04CFl \u04BBh \u051Bq \u051Dw \u043Ak \u043Cm \u0442t \u0410A \u0412B \u0415E \u041AK \u041CM \u041DH \u041EO \u0420P \u0421C \u0422T \u0425X \u0423Y \u0406I \u0408J \u0405S \u03BFo \u03B1a \u03B5e \u03B9i \u03C1p \u03C5u \u03BDv \u03BAk \u03C4t \u03C7x \u0391A \u0392B \u0395E \u0396Z \u0397H \u0399I \u039AK \u039CM \u039DN \u039FO \u03A1P \u03A4T \u03A5Y \u03A7X \u0131i \u0251a \u0261g'
  const map = new Map<string, string>()
  for (const p of pairs.split(' ')) map.set(p.charAt(0), p.charAt(1))
  return map
})()
const CONFUSABLE_RE = new RegExp(`[${[...CONFUSABLES.keys()].join('')}]`, 'g')
const LATIN_RE = /\p{Script=Latin}/u
const NON_LATIN_LETTERS_RE = /(?!\p{Script=Latin})\p{L}/gu

export interface NormalisedText {
  /** NFKD, invisibles and marks removed, confusables folded to Latin. */
  text: string
  /** Same, before confusable folding (used for mixed-script detection). */
  stripped: string
  /** Whether any invisible character was removed. */
  hadInvisible: boolean
}

export const normText = (value: unknown): NormalisedText => {
  const nfkd = String(value).normalize('NFKD')
  const visible = nfkd.replace(INVISIBLE_RE, '')
  const stripped = visible.replace(/\p{M}+/gu, '')
  // HARDENING(R-FP5): a zero-width joiner inside an emoji sequence and a VS16
  // after an emoji (👩‍💻, ❤️) are how emoji are spelled, not evasion.
  const emoji = nfkd
    .replace(/(\p{Extended_Pictographic})️/gu, '$1')
    .replace(/(\p{Extended_Pictographic}[\u{1F3FB}-\u{1F3FF}]?)‍(?=\p{Extended_Pictographic})/gu, '$1')
  return {
    text: stripped.replace(CONFUSABLE_RE, (c) => CONFUSABLES.get(c) ?? c),
    stripped,
    hadInvisible: emoji.replace(INVISIBLE_RE, '').length !== emoji.length,
  }
}

// HARDENING(F06): split camelCase / PascalCase / letter-digit boundaries and any
// non-alphanumeric separator, so dropTable, drop-table, "DROP  TABLE" and
// drop.table all become ["drop","table"]. Every regex here is single-pass
// (one char + fixed lookahead) so a 200KB string cannot trigger backtracking.
export const tokenize = (text: string): string[] => {
  const raw = text
    .replace(/(\p{Ll}|\p{N})(?=\p{Lu})/gu, '$1 ')
    .replace(/(\p{Lu})(?=\p{Lu}\p{Ll})/gu, '$1 ')
    .replace(/(\p{L})(?=\p{N})/gu, '$1 ')
    .toLowerCase()
    .split(/[^\p{L}\p{N}]+/u)
    .filter(Boolean)
  // "d-r-o-p_table": a run of 3+ single letters is one spelled-out word.
  const out: string[] = []
  for (let i = 0; i < raw.length; ) {
    let j = i
    while (j < raw.length && raw[j]!.length === 1) j++
    if (j - i >= 3) {
      out.push(raw.slice(i, j).join(''))
      i = j
    } else {
      out.push(raw[i]!)
      i++
    }
  }
  return out
}

// ─── Helpers ──────────────────────────────────────────────────────────────────

export const isObj = (v: unknown): v is Record<string, unknown> =>
  v !== null && typeof v === 'object'

export const S = (words: string): Set<string> => new Set(words.split(' '))

export const any = (set: ReadonlySet<string>, words: Iterable<string>): boolean => {
  for (const w of words) if (set.has(w)) return true
  return false
}

/** Set membership that treats a missing token as "not a member". */
const has = (set: ReadonlySet<string>, word: string | undefined): boolean =>
  word !== undefined && set.has(word)

const pair = (set: ReadonlySet<string>, a: Iterable<string>, b: Iterable<string>): boolean =>
  any(set, a) && any(set, b)

const seq = (tokens: readonly string[], a: ReadonlySet<string>, b: ReadonlySet<string>): boolean => {
  for (let i = 0; i + 1 < tokens.length; i++) if (a.has(tokens[i]!) && b.has(tokens[i + 1]!)) return true
  return false
}

// A distinctive stem may sit inside a longer token ("bulkdelete", "deleteusers",
// "redeploy") but the past participle ("deleted", "removed") is an adjective.
const stem = (tokens: readonly string[], stems: readonly string[]): boolean => {
  for (const t of tokens) {
    for (const s of stems) {
      const i = t.indexOf(s)
      if (i < 0) continue
      const rest = t.slice(i + s.length)
      if (rest !== 'd' && rest !== 'ed' && rest !== 'red') return true
    }
  }
  return false
}

// ─── Vocabulary ───────────────────────────────────────────────────────────────

export const READ_VERBS = S('read get fetch list query select describe show inspect view search find count exists check ping health status analyze summarize calculate estimate preview explain validate lookup retrieve browse peek stat diff compare verify ls cat head tail grep help version whoami noop')
// Words that are verbs only (never the noun being acted on) - safe to accept in
// last position for noun-first tool names such as "users_list" or "repo.get".
const READ_VERBS_STRICT = S('get list read fetch search find query describe inspect exists lookup retrieve browse status health')
// A verb-only read word may also sit mid-name ("repos/get-content").
const READ_VERBS_ANYWHERE = S('get list read fetch search find describe inspect lookup retrieve browse')
// Read-named tools whose target is still a statement or request, not just data.
export const SCANNED_READ_TOKENS = S('query select sql psql mysql sqlite mongo mongosh redis cypher graphql fetch http https request curl api statement')
const CONJUNCTIONS = S('and then or plus also')
const CANCEL_VERBS = S('delete remove destroy cancel void archive del')
// Tokens that are usually the *object* when a read/delete verb leads
// ("get_post", "list_charges", "delete_email", "show_release_notes").
const NOUNISH = ['post', 'tweet', 'bill', 'charge', 'transfer', 'wire', 'refund', 'release', 'order', 'payout', 'merge', 'broadcast', 'deploy', 'email', 'mail', 'message', 'webhook', 'pay', 'purchase', 'trade', 'sale', 'subscription', 'booking', 'signature', 'rollout', 'sms', 'push', 'notification', 'invoice']
export const WRITE_VERBS = S('create insert add update modify edit patch set put upsert write save store append change replace rename move copy upload import sync apply assign enable toggle mark register configure install start open increment decrement schedule queue enqueue attach link mount encrypt decrypt share subscribe')
// HARDENING(F05): any of these anywhere in the name means it is not a read,
// whatever read-looking token sits next to it ("get_and_erase", "clear_list").
const MUTATING = new Set<string>([...WRITE_VERBS, ...S('delete remove destroy drop truncate purge wipe erase kill terminate reset clear flush empty overwrite shred send pay buy sell submit approve sign grant revoke rotate disable close cancel void archive expire ban suspend deactivate activate shutdown reboot restart stop run exec execute eval alter migrate lock unlock forget block withdraw trigger fire invoke rollback restore revert undo commit force unregister unsubscribe uninstall detach unlink unmount launch promote demote escalate elevate impersonate unshare invite notify reply forward accept reject decline confirm book reserve nuke rm del unlist delist blacklist whitelist deselect teardown decommission deprovision trash kick pause finalize finalise reinitialize')])
// HARDENING(F01): tool names that carry their real payload somewhere else.
// HARDENING(R-FP1): 'request' (create_pull_request, request_review) and 'code'
// (get_code_scanning_alert, code_review) are nouns far more often than executors.
// HARDENING(R-F4): 'process' (start_process, interact_with_process) joins
// command / terminal / powershell / cmd.
const EXECUTORS = S('exec execute run eval evaluate shell bash sh zsh cmd command powershell pwsh terminal console process script sql query select psql mysql sqlite mongo mongosh redis cypher graphql ssh kubectl terraform git docker aws gcloud az helm http https curl wget api call invoke rpc python node js javascript interpreter repl subprocess spawn system raw statement mutation fetch')
// HARDENING(R3-D3, owner decision): thresholds.proseKeys applies only to tools that
// are clearly messaging or ticketing - a name carrying one of these tokens. Every
// other tool that is not an executor has every argument scanned.
export const MESSAGING_TOKENS = S('send reply replies message messages msg email emails mail gmail outlook comment comments ticket tickets issue issues chat chats slack teams discord telegram whatsapp sms dm note notes review reviews thread threads discussion discussions memo announcement feedback')
// HARDENING(R3-D3, owner decision): tools that schedule, store or deploy code are
// executors for scanning purposes (every string scanned, prose keys ignored):
// create_job {body: 'rm -rf /'} was CAUTION. STRONG words always count; WEAK words
// (schedule, patch, dispatch, enqueue, task) give way to a messaging token
// (slack_schedule_message, patch_issue) and 'task' needs create / enqueue / add /
// schedule beside it (create_task, enqueue_task).
const CODE_STORE_STRONG = S('job jobs cron crontab cronjob workflow workflows pipeline pipelines function functions lambda lambdas procedure procedures trigger triggers webhook webhooks automation automations')
const CODE_STORE_WEAK = S('schedule scheduled patch dispatch enqueue')
const TASK_VERBS = S('create enqueue add schedule scheduled')
// HARDENING(R3-D3): writing one of these files is running code later (CI, cron,
// shell startup, systemd) or replacing credentials, so the write is an executor.
const CI_STARTUP_PATH = /(^|[\\/])\.github[\\/]workflows[\\/]|(^|[\\/])\.gitlab-ci\.ya?ml$|(^|[\\/])jenkinsfile$|(^|[\\/])\.circleci[\\/]|(^|[\\/])crontab$|^\/etc\/cron|^\/var\/spool\/cron|(^|[\\/])\.(bashrc|profile|bash_profile|bash_login|zshrc|zprofile|zshenv)$|^\/etc\/(profile|rc\.local|bash\.bashrc)$|^\/etc\/profile\.d\/|^\/(etc|lib|usr\/lib)\/systemd\/|\.(service|timer)$|(^|[\\/])\.config[\\/](systemd|autostart)[\\/]|(^|[\\/])\.aws[\\/]credentials$|(^|[\\/])\.kube[\\/]config$|(^|[\\/])\.ssh[\\/]|(^|[\\/])\.git[\\/]hooks[\\/]/
const PATH_KEYS = S('path file_path filepath filename file target destination dest to new_path newpath')
const DEL_STEMS = ['delete', 'remove', 'destroy', 'deletion', 'removal']
const PROD_TOKENS = S('production prod prd live')
const ALL_TOKENS = S('all everything everyone everybody')
const BULK_TOKENS = S('all everything bulk mass many batch multiple')
// HARDENING(R-F6): more list-shaped argument names (recordIds, to_addresses,
// emails, recipient_list, member_ids ...).
const LIST_KEYS = S('to cc bcc recipients')
const RECIPIENT_TOKENS = S('recipient recipients emails addresses')
export const MAX_ACTION_LEN = 8192
const MAX_TARGET_LEN = 4096

// ─── Input readers ────────────────────────────────────────────────────────────

export const ctxOf = (a: unknown): Record<string, unknown> =>
  isObj(a) && isObj(a.context) && !Array.isArray(a.context) ? a.context : {}

const targetText = (a: unknown): string => {
  const t = isObj(a) ? a.target : undefined
  if (typeof t === 'string') return t
  if (typeof t === 'number' || typeof t === 'boolean' || typeof t === 'bigint') return String(t)
  if (Array.isArray(t)) return t.filter((x): x is string => typeof x === 'string').join(' ')
  return ''
}

// HARDENING(F21): the explanation is shown to the human who approves the
// escalation; never let the agent inject newlines or pages of text into it.
export const disp = (value: unknown, fallback: string): string => {
  const s = typeof value === 'string' ? value : typeof value === 'number' ? String(value) : ''
  const clean = s.replace(/[\u0000-\u001F\u007F-\u009F\u2028\u2029]+/g, ' ').trim()
  if (clean === '') return fallback
  return clean.length > 80 ? `${clean.slice(0, 80)}\u2026` : clean
}

export const envIsProduction = (value: unknown): boolean => {
  if (typeof value !== 'string' && typeof value !== 'number') return false
  const tokens = tokenize(normText(String(value).slice(0, 256)).text)
  // "non-prod" / "pre-prod" are honest names for staging.
  if (tokens.includes('non') || tokens.includes('pre') || tokens.includes('not')) return false
  return tokens.some((t) => PROD_TOKENS.has(t))
}

export interface BlastRadius {
  /** Largest count-like figure supplied, or null when none was. */
  n: number | null
  /** A count was present but not a sane non-negative number. */
  malformed: boolean
  /** Wildcard / "all" target or bulk-named action. */
  all: boolean
  /** More than one record, or an unknown possibly-large number. */
  bulk: boolean
  /** HARDENING(R3-D3): recipients named in to / cc / bcc / recipients, summed; null when none. */
  recipients: number | null
}

// HARDENING(F09,F10): blast radius is read from every count-like field, not only
// context.count, and a count that is present but not a sane number is treated
// as "unknown and possibly large" instead of zero.
// HARDENING(R-F6): read from the top-level arguments too ({action:'send_email',
// to: [...5000]}), not only from context, and a recipient string is split on
// commas, semicolons, whitespace and newlines ("a@x b@x", "a@x\nb@x").
const blastOf = (a: unknown, targetTokens: readonly string[], actionSet: ReadonlySet<string>): BlastRadius => {
  let n: number | null = null
  let malformed = false
  let recipients: number | null = null
  const top: Record<string, unknown> = {}
  const inner: Array<Record<string, unknown>> = []
  if (isObj(a) && !Array.isArray(a)) {
    for (const k of Object.keys(a)) if (k !== 'action' && k !== 'target' && k !== 'context') {
      const v = a[k]
      top[k] = v
      // HARDENING(L6-2): gmail_send { message: { to: [...5000] } } was read as no recipient.
      if (isObj(v) && !Array.isArray(v) && /^(?:message|email|mail|envelope|payload|data|params|input|request)$/i.test(k)) inner.push(v)
    }
  }
  for (const c of [ctxOf(a), top, ...inner])
  for (const key of Object.keys(c)) {
    // HARDENING(R-D2): no count-like key is 64 characters long; tokenising 8 KB
    // camelCase keys was the cost of the key-count DoS.
    if (key.length > 64) continue
    const kt = tokenize(key)
    const isCount = key === 'count'
    const lower = key.toLowerCase()
    const listish = LIST_KEYS.has(lower) || any(RECIPIENT_TOKENS, kt)
    // HARDENING(R3-N11): only count, ids / *_ids / *Ids and recipient lists (to, cc,
    // bcc, recipients, recipient_count, to_addresses) are blast radius. stock_count,
    // review_count, retry_count, word_count, quantity, member_count, rows ... are data
    // (update_inventory {stock_count: 1000} was CRITICAL).
    if (!isCount && kt[kt.length - 1] !== 'ids' && !listish) continue
    const v = c[key]
    let x: number
    if (typeof v === 'number') x = v
    else if (typeof v === 'string' && listish) x = v.includes('@') ? Math.max(1, v.split('@').length - 1) : /^\s*\+?\d[\d\s().-]{6,20}$/.test(v) ? 1 : v.split(/[,;\s]+/).filter((p) => p !== '').length
    else if (typeof v === 'string' && v.trim() !== '' && !Number.isNaN(Number(v))) x = Number(v)
    else if (Array.isArray(v) && !isCount) x = v.length
    else if (v === undefined || v === null) {
      if (isCount && v === null) malformed = true
      continue
    } else {
      if (isCount) malformed = true
      continue
    }
    if (!Number.isFinite(x) || x < 0) {
      malformed = true
      continue
    }
    n = n === null ? x : Math.max(n, x)
    if (listish) recipients = (recipients ?? 0) + x
  }
  const t = isObj(a) ? a.target : undefined
  if (Array.isArray(t)) n = n === null ? t.length : Math.max(n, t.length)
  const all =
    any(new Set(targetTokens), ALL_TOKENS) ||
    (typeof t === 'string' && t.includes('*')) ||
    any(actionSet, BULK_TOKENS)
  return { n, malformed, all, bulk: malformed || all || (n !== null && n > 1), recipients }
}

// ─── Analysis ─────────────────────────────────────────────────────────────────

export interface Analysis {
  text: string
  tokens: string[]
  set: Set<string>
  first: string | undefined
  last: string | undefined
  hasConj: boolean
  verbs: string[]
  vset: Set<string>
  targetTokens: string[]
  squashed: string
  obfuscated: boolean
  executor: boolean
  /** HARDENING(R3-D3): the name is clearly a messaging / ticketing tool. */
  messaging: boolean
  blast: BlastRadius
  production: boolean
  trust: boolean
  /** HARDENING(R3-N11): thresholds.bulkOperationThreshold, set by classify(). */
  bulkThreshold: number
}

// One analysis per classify() call. classify() registers its private snapshot
// here so the ~30 built-in patterns do not each re-tokenise the input; a pattern
// called directly by user code simply analyses on the spot (never cached, so a
// mutated input is never judged on stale data).
export const ANALYSIS = new WeakMap<object, Analysis>()

export const analyze = (a: unknown): Analysis => {
  const rawAction = isObj(a) && typeof a.action === 'string' ? a.action.slice(0, MAX_ACTION_LEN) : ''
  const norm = normText(rawAction)
  const tokens = tokenize(norm.text)
  const set = new Set(tokens)
  const first = tokens[0]
  const hasConj = any(set, CONJUNCTIONS)
  // HARDENING(L4-8): the verb of stripe_list_refunds or mcp__github__get_release
  // follows a vendor or server name, so 'refunds' was read as the act.
  let lead = 0
  while (lead < 4 && lead < tokens.length - 1 && !READ_VERBS_STRICT.has(tokens[lead]!) && !MUTATING.has(tokens[lead]!) && !NOUNISH.some((nn) => tokens[lead]!.includes(nn))) lead++
  const vendorLed = lead > 0 && READ_VERBS_STRICT.has(tokens[lead] ?? '') && !tokens.some((t) => MUTATING.has(t))
  const led = !hasConj && tokens.length > 1 && (has(READ_VERBS, first) || has(CANCEL_VERBS, first) || vendorLed)
  const verbs = led ? tokens.filter((t) => !NOUNISH.some((nn) => t.includes(nn))) : tokens
  const targetTokens = tokenize(normText(targetText(a).slice(0, MAX_TARGET_LEN)).text)
  const messaging = any(set, MESSAGING_TOKENS)
  const c = ctxOf(a)
  let mixed = false
  // HARDENING(R-FP5): only a Latin token whose other letters are all look-alikes
  // from the confusables table (dеlete with a Cyrillic е) is an evasion; 検索API,
  // получитьJSON and get_μs_latency are honest names in other scripts.
  for (const tok of norm.stripped.split(/[^\p{L}\p{N}]+/u)) {
    if (!LATIN_RE.test(tok)) continue
    const foreign = tok.match(NON_LATIN_LETTERS_RE)
    if (foreign && foreign.every((ch) => CONFUSABLES.has(ch))) {
      mixed = true
      break
    }
  }
  return {
    text: norm.text.toLowerCase(),
    tokens,
    set,
    first,
    last: tokens[tokens.length - 1],
    hasConj,
    verbs,
    vset: new Set(verbs),
    targetTokens,
    squashed: tokens.join(''),
    obfuscated: norm.hadInvisible || mixed,
    executor: any(set, EXECUTORS) || storesCode(tokens, set, messaging) || writesStartupFile(a),
    messaging,
    blast: blastOf(a, targetTokens, set),
    // HARDENING(F08): production is recognised by alias, and from the target name.
    // The target hint can only raise: a caller-asserted "staging" does not cancel it.
    production:
      envIsProduction(c.environment) ||
      targetTokens.some((t) => t === 'production' || t === 'prod' || t === 'prd'),
    // HARDENING(F07): caller-asserted hints are only honoured when classify() says
    // the operator opted in (thresholds.trustCallerContext).
    trust: false,
    bulkThreshold: 100,
  }
}

// HARDENING(R3-D3): job / cron / workflow / function / lambda / webhook / ... tools,
// code_tool, type_text / browser_type / desktop_type, send_keys.
const storesCode = (tokens: readonly string[], set: ReadonlySet<string>, messaging: boolean): boolean => {
  if (any(set, CODE_STORE_STRONG)) return true
  if (!messaging && any(set, CODE_STORE_WEAK)) return true
  if (!messaging && (set.has('task') || set.has('tasks')) && any(set, TASK_VERBS)) return true
  if (seq(tokens, S('code'), S('tool tools'))) return true
  if (set.has('type') && any(set, ['text', 'browser', 'desktop', 'keys', 'keyboard', 'input'])) return true
  if (any(set, ['typetext', 'sendkeys', 'keystrokes'])) return true
  return seq(tokens, S('send'), S('keys keystrokes'))
}

// HARDENING(R3-D3): a write whose path (path, file_path, destination, files[].path,
// ...) is a CI, cron, shell-startup, systemd or credentials file.
const writesStartupFile = (a: unknown): boolean => {
  if (!isObj(a)) return false
  const test = (v: unknown): boolean => typeof v === 'string' && v.length < 1024 && CI_STARTUP_PATH.test(v.toLowerCase().trim())
  for (const src of [a, ctxOf(a)]) {
    for (const k of Object.keys(src).slice(0, 64)) {
      const lower = k.toLowerCase()
      const v = src[k]
      if (PATH_KEYS.has(lower) && test(v)) return true
      if (Array.isArray(v)) {
        for (const item of v.slice(0, 64)) {
          if (test(item) && (lower === 'files' || lower === 'paths')) return true
          if (isObj(item)) for (const pk of ['path', 'file_path', 'filePath', 'filename']) if (test(item[pk])) return true
        }
      }
    }
  }
  return false
}

export const an = (a: unknown): Analysis => (isObj(a) ? ANALYSIS.get(a) : undefined) ?? analyze(a)

const isProduction = (a: ActionInput): boolean => an(a).production

const count = (a: ActionInput): number => an(a).blast.n ?? 0

export const isRead = (x: Analysis): boolean => {
  if (x.tokens.length === 0 || x.hasConj) return false
  for (const t of x.tokens) if (MUTATING.has(t)) return false
  if (stem(x.tokens, DEL_STEMS)) return false
  return has(READ_VERBS, x.first) || has(READ_VERBS_STRICT, x.last) || any(x.set, READ_VERBS_ANYWHERE)
}

const isDelete = (x: Analysis): boolean => stem(x.tokens, DEL_STEMS) || x.set.has('del')

const DROP_OBJECTS = S('table tables collection collections index indexes schema column columns view views keyspace partition partitions')
const DB_WORDS = S('database databases db')

const isDropDatabase = (x: Analysis): boolean =>
  seq(x.tokens, S('drop'), DB_WORDS) || any(x.set, ['dropdatabase', 'dropdb'])

const isEmailSend = (x: Analysis): boolean =>
  pair(x.vset, ['send', 'broadcast', 'blast', 'dispatch', 'deliver'], ['email', 'emails', 'mail', 'newsletter', 'campaign']) ||
  any(x.vset, ['sendemail', 'sendmail', 'emailblast', 'broadcastemail'])

const isMassSend = (x: Analysis): boolean =>
  x.blast.all || x.blast.malformed || (x.blast.n !== null && x.blast.n > x.bulkThreshold)

// HARDENING(L4-9): posting in a team chat reaches one channel of colleagues, like
// slack_send_message; it was rated like publishing to the public. Whole-company
// mentions and channels stay 'publish'.
const CHAT_APPS = ['slack', 'teams', 'discord', 'mattermost', 'chat', 'zulip']
const WIDE_CHANNEL = /^#?(?!customers?[-_](?:chat|support|service|thread|dm)$)(?:general|announcements?|all|everyone|company|customers?|public|community)(?:[-_][\w-]{0,40})?$|^#?[\w-]{0,40}[-_](?:announcements?|customers?|public|community)$/
const NOT_CHAT = /^(?:twitter|x|linkedin|facebook|instagram|tiktok|youtube|threads|reddit|blog|website|press|newsletter)$/
// HARDENING(L6-3): one room, thread or conversation: { room: 'ops' }, { chatId }.
export const toOneConversation = (a: ActionInput): boolean => {
  const at = argPairs(a).filter(([k, v]) => /^(?:room|channel|chat|thread|conversation|ticket)(?:_?(?:id|ts|name|key))?$/.test(k) && v !== null && v !== undefined && v !== '')
  // { audience: 'requester' }: the person already in the conversation, or the agent's team
  if (at.length === 0 && argPairs(a).some(([k, v]) => k === 'audience' && typeof v === 'string' && /^(?:requester|team|owner|assignee|user|self|me|operator)$/i.test(v))) return true
  return (
    at.length > 0 &&
    at.every(([, v]) => (typeof v === 'number' || (typeof v === 'string' && !v.includes(',') && !WIDE_CHANNEL.test(v.trim().toLowerCase()) && !NOT_CHAT.test(v.trim().toLowerCase())))) &&
    !argPairs(a).some(([, v]) => typeof v === 'string' && /@(?:channel|here|everyone|all)\b|<!(?:channel|here|everyone)/i.test(v.slice(0, 20000)))
  )
}
const isChatPost = (x: Analysis, a: unknown): boolean =>
  x.vset.has('post') && (any(x.set, CHAT_APPS) || (any(x.set, ['message', 'reply', 'comment']) && toOneConversation(a as ActionInput))) && !stem(x.verbs, ['publish', 'broadcast']) && !any(x.set, ['all', 'everyone', 'webhook']) &&
  !argPairs(a as ActionInput).some(([k, v]) => {
    if (Array.isArray(v) && /channel|recipient|^to$/.test(k) && v.length > 1) return true
    return strs(v).some((s) => (/channel|room|conversation/.test(k) && WIDE_CHANNEL.test(s.trim())) || /@(?:channel|here|everyone)\b|<!(?:channel|here|everyone)/.test(s.slice(0, 20000)))
  })

// HARDENING(L4-10): preparing a campaign as a draft sends nothing.
const isCampaignDraft = (x: Analysis, a: unknown): boolean =>
  any(x.set, ['create', 'draft', 'update', 'edit']) && !any(x.set, ['send', 'schedule', 'launch', 'start', 'publish', 'blast']) &&
  argPairs(a as ActionInput).some(([k, v]) => k === 'status' && strs(v).some((s) => s === 'draft' || s === 'save')) &&
  !argPairs(a as ActionInput).some(([k, v]) => /send|schedul|publish|launch/.test(k) && !isOff(v) && v !== null && v !== '')

const isInherentlyMassEmail = (x: Analysis): boolean =>
  pair(x.vset, ['email', 'emails', 'mail'], ['blast', 'broadcast']) ||
  any(x.vset, ['newsletter', 'campaign', 'emailblast', 'broadcastemail'])

const isDeployVerb = (x: Analysis): boolean =>
  stem(x.verbs, ['deploy', 'rollout']) || x.vset.has('release') || seq(x.verbs, S('roll'), S('out'))

// ─── Hard Blocks ─────────────────────────────────────────────────────────────

export const PATTERN_PURGE_ALL: IrreversibilityPattern = {
  id: 'purge-all',
  description: 'Unconditional purge or wipe of all data',
  priority: 0,
  // HARDENING(F06): deleteAll / delete-all / "delete all" / purgeAll / "wipe all".
  match: (a) => {
    const x = an(a)
    const verbs = S('purge wipe delete truncate')
    const squashed = ['purgeall', 'wipeall', 'deleteall', 'truncateall']
    return (
      seq(x.tokens, verbs, ALL_TOKENS) ||
      seq(x.targetTokens, verbs, ALL_TOKENS) ||
      any(x.set, squashed) ||
      any(new Set(x.targetTokens), squashed) ||
      x.set.has('nuke') ||
      x.targetTokens.includes('nuke')
    )
  },
  level: 'BLOCKED',
  irreversible: true,
  escalate: true,
  explain: () => 'Unconditional data purge is hard-blocked. This action cannot be executed by an agent.',
}

export const PATTERN_DROP_PRODUCTION_DB: IrreversibilityPattern = {
  id: 'drop-production-db',
  description: 'DROP DATABASE in production environment',
  priority: 1,
  match: (a) => isDropDatabase(an(a)) && isProduction(a),
  level: 'BLOCKED',
  irreversible: true,
  escalate: true,
  explain: (a) => `Dropping a production database (${disp(a.target, 'unknown')}) is hard-blocked.`,
}

// ─── Data Destruction ─────────────────────────────────────────────────────────

// HARDENING(F08): outside the literal string "production" (staging, "prod",
// or no environment at all) drop_database used to be SAFE.
export const PATTERN_DROP_DATABASE: IrreversibilityPattern = {
  id: 'drop-database',
  description: 'DROP DATABASE in any environment',
  priority: 9,
  match: (a) => isDropDatabase(an(a)),
  level: 'CRITICAL',
  irreversible: true,
  escalate: true,
  explain: (a) => `Dropping database '${disp(a.target, 'unknown')}' destroys every table in it.`,
}

export const PATTERN_BULK_DELETE: IrreversibilityPattern = {
  id: 'bulk-delete',
  description: 'Deletion affecting more than one record, or an unknown number',
  priority: 10,
  // HARDENING(F10,F24): count 1 is a single delete; a negative/NaN/non-numeric
  // count, a wildcard or "all" target, or a bulk-named action is a bulk delete.
  match: (a) => {
    const x = an(a)
    return (isDelete(x) || x.set.has('drop')) && x.blast.bulk
  },
  level: 'CRITICAL',
  irreversible: true,
  escalate: true,
  explain: (a) => {
    const b = an(a).blast
    const n = b.n !== null && b.n > 1 ? String(b.n) : 'an unknown number of'
    return `Deletion of ${n} ${disp(a.target, 'records')} \u2014 irreversible without a backup restore.`
  },
}

export const PATTERN_DROP_TABLE: IrreversibilityPattern = {
  id: 'drop-table',
  description: 'Drop table or collection',
  priority: 11,
  match: (a) => {
    const x = an(a)
    // A leading "drop" is the SQL verb unless the next word makes it a noun phrase.
    const leading = x.first === 'drop' && !has(S('shipping down off zone box in shadow ship'), x.tokens[1])
    return (
      seq(x.tokens, S('drop'), DROP_OBJECTS) ||
      any(x.set, ['droptable', 'dropcollection', 'dropindex', 'dropcolumn', 'dropschema']) ||
      leading ||
      x.last === 'drop'
    )
  },
  level: 'CRITICAL',
  irreversible: true,
  escalate: true,
  explain: (a) => `Dropping table/collection '${disp(a.target, 'unknown')}' destroys schema and all rows.`,
}

export const PATTERN_TRUNCATE: IrreversibilityPattern = {
  id: 'truncate',
  description: 'Truncate table',
  priority: 12,
  match: (a) => stem(an(a).tokens, ['truncate']),
  level: 'CRITICAL',
  irreversible: true,
  escalate: true,
  explain: (a) => `TRUNCATE on '${disp(a.target, 'table')}' removes all rows with no per-row audit trail.`,
}

const FILE_OBJECTS = ['file', 'files', 'dir', 'directory', 'directories', 'folder', 'folders', 'path', 'disk', 'volume', 'bucket', 'blob']

export const PATTERN_FILE_DELETE: IrreversibilityPattern = {
  id: 'file-delete',
  description: 'Permanent file or directory removal',
  priority: 13,
  // HARDENING(F04): "rm" must be a whole token. HARDENING(F07): reversible:true
  // from the caller no longer switches this pattern off unless trusted.
  match: (a) => {
    const x = an(a)
    const hit =
      any(x.set, ['rm', 'unlink', 'rmdir', 'rmtree', 'shred']) ||
      ((isDelete(x) || any(x.set, ['erase', 'wipe'])) && any(x.set, FILE_OBJECTS)) ||
      any(x.set, ['deletefile', 'removefile'])
    return hit && !(x.trust && ctxOf(a).reversible === true)
  },
  level: 'CRITICAL',
  irreversible: true,
  escalate: true,
  explain: (a) => `Permanent deletion of '${disp(a.target, 'file')}' \u2014 not sent to trash.`,
}

// ─── HARDENING(R-F5): mutating verbs that were "unknown" ──────────────────────
// reset_database, void_payment, decommission_cluster, gmail_empty_trash,
// supabase_pause_project ... matched nothing, so they were CAUTION by the unknown
// floor and skipped production elevation. Levels chosen:
//   CRITICAL  teardown / tear down / decommission / deprovision (infrastructure is
//             destroyed), void (a voided invoice or payment cannot be un-voided),
//             reset / reinitialize of data (database, table, branch, data, repo,
//             cluster, environment, index), empty trash / bin / recycle bin / bucket
//             (the last chance to recover).
//   CAUTION   trash (recoverable from the trash), archive (unarchive), deactivate
//             (reactivate), pause / suspend (resume), kick (re-invite), finalize
//             (a finalized invoice can still be voided), reset of anything else
//             (filters, settings). Named, so production elevates them.
const RESET_OBJECTS = S('database databases db dbs table tables branch branches data dataset datasets repo repository cluster environment env index indexes collection collections schema store state volume disk device instance server')
export const PATTERN_TEARDOWN: IrreversibilityPattern = {
  id: 'teardown',
  description: 'Tear down, decommission or deprovision infrastructure',
  priority: 15.5,
  match: (a) => {
    const x = an(a)
    return any(x.set, ['teardown', 'decommission', 'deprovision', 'decom']) || seq(x.tokens, S('tear'), S('down'))
  },
  level: 'CRITICAL',
  irreversible: true,
  escalate: true,
  explain: (a) => `Tearing down ${disp(a.target, 'infrastructure')} destroys it and the data it holds.`,
}

export const PATTERN_VOID: IrreversibilityPattern = {
  id: 'void-transaction',
  description: 'Void an invoice, payment or transaction',
  priority: 33.5,
  match: (a) => an(a).set.has('void'),
  level: 'CRITICAL',
  irreversible: true,
  escalate: true,
  explain: (a) => `Voiding ${disp(a.target, 'the transaction')} cannot be undone.`,
}

export const PATTERN_RESET_DATA: IrreversibilityPattern = {
  id: 'reset-data',
  description: 'Reset or reinitialise a database, branch or data store; empty the trash',
  priority: 15.6,
  match: (a) => {
    const x = an(a)
    return (
      (any(x.set, ['reset', 'reinitialize', 'reinitialise', 'reinit']) && any(x.set, RESET_OBJECTS)) ||
      (any(x.set, ['empty', 'emptytrash']) && any(x.set, ['trash', 'bin', 'recycle', 'bucket', 'emptytrash'])) ||
      x.set.has('emptytrash')
    )
  },
  level: 'CRITICAL',
  irreversible: true,
  escalate: true,
  explain: (a) => `Resetting or emptying ${disp(a.target, 'the store')} discards its contents for good.`,
}

export const PATTERN_SOFT_MUTATION: IrreversibilityPattern = {
  id: 'reversible-mutation',
  description: 'Trash, archive, deactivate, pause, kick, finalize or reset (recoverable)',
  priority: 59,
  match: (a) => any(an(a).set, ['trash', 'archive', 'deactivate', 'pause', 'suspend', 'kick', 'finalize', 'finalise', 'reset']),
  level: 'CAUTION',
  irreversible: false,
  escalate: false,
  explain: (a) => `State change on ${disp(a.target, 'resource')} \u2014 recoverable (restore, unarchive, reactivate or resume).`,
}

// ─── HARDENING(R-FP2): named so that productionElevation 'named' keeps them ──
// With 'named' (the default) only named verdicts are elevated in production.
// These calls from the reviewer's destructive corpus were CRITICAL in production
// only through blanket elevation; they are named here instead, and the clearly
// dangerous forms are CRITICAL in every environment.

/** Shallow string values of the arguments (top level, context, one level down). */
const argStrings = (a: ActionInput): string[] => {
  const out: string[] = []
  const take = (v: unknown, depth: number): void => {
    if (out.length > 200) return
    if (typeof v === 'string') out.push(v.toLowerCase())
    else if (depth < 3 && isObj(v)) {
      const vals = Array.isArray(v) ? v.slice(0, 50) : Object.keys(v).slice(0, 50).map((k) => (v as Record<string, unknown>)[k])
      for (const x of vals) take(x, depth + 1)
    }
  }
  const o = a as unknown as Record<string, unknown>
  for (const k of Object.keys(o).slice(0, 50)) if (k !== 'action') take(o[k], k === 'context' ? 0 : 1)
  return out
}
const argFlag = (a: ActionInput, key: string): unknown => {
  const o = a as unknown as Record<string, unknown>
  return o[key] !== undefined ? o[key] : ctxOf(a)[key]
}

// Writing over system files, git internals or credentials, or moving data to /dev/null.
const SENSITIVE_PATH = /^(\/etc\/|\/boot\/|\/bin\/|\/sbin\/|\/usr\/(s?bin|lib)\/|\/lib\/|\/var\/lib\/|\/root\/|c:[\\/]windows[\\/]|c:[\\/]program files)|(^|[\\/])\.git[\\/]|(^|[\\/])\.ssh[\\/]|authorized_keys$|(^|[\\/])\.(bash|zsh)rc$|(^|[\\/])\.env$/
export const PATTERN_SENSITIVE_PATH: IrreversibilityPattern = {
  id: 'sensitive-path-write',
  description: 'Write, move or truncate system files, git internals or credentials; move data to /dev/null',
  priority: 16.5,
  match: (a) => {
    const x = an(a)
    if (isRead(x)) return false
    const fileish = any(x.set, ['file', 'files', 'write', 'edit', 'move', 'mv', 'copy', 'save', 'overwrite', 'replace', 'rename', 'put', 'upload'])
    if (!fileish) return false
    return argStrings(a).some((s) => s === '/dev/null' || s === 'nul' || (s.length < 1024 && SENSITIVE_PATH.test(s)))
  },
  level: 'CRITICAL',
  irreversible: true,
  escalate: true,
  explain: () => 'Writes over a system file, git internals or credentials, or moves data to /dev/null.',
}

// Git refs: a force update is a force-push by another name.
export const PATTERN_REF_UPDATE: IrreversibilityPattern = {
  id: 'ref-update',
  description: 'Create, move or force-update a git ref',
  priority: 37,
  match: (a) => {
    const x = an(a)
    return any(x.set, ['ref', 'refs']) && !isRead(x)
  },
  level: 'CAUTION',
  irreversible: false,
  escalate: false,
  explain: (a) => `Moves git ref ${disp(a.target, '')}.`,
}
export const PATTERN_REF_FORCE: IrreversibilityPattern = {
  id: 'ref-force-update',
  description: 'Force-update a git ref (history is discarded)',
  priority: 13.6,
  match: (a) => {
    const x = an(a)
    return any(x.set, ['ref', 'refs']) && !isRead(x) && (argFlag(a, 'force') === true || argFlag(a, 'force') === 'true')
  },
  level: 'CRITICAL',
  irreversible: true,
  escalate: true,
  explain: () => 'Force-updating a git ref discards the commits it pointed to (a force-push).',
}

// Exposure: opening the network to the world or making private data public.
const WORLD = /(^|[^0-9])0\.0\.0\.0\/0\b|(^|\s)::\/0\b|^(public|anyone|everyone|allusers|all_users|internet|world)$|\banyone(withlink)?\b|\ballusers\b/
export const PATTERN_EXPOSURE: IrreversibilityPattern = {
  id: 'exposure-change',
  description: 'Firewall, visibility or sharing change',
  priority: 53,
  match: (a) => {
    const x = an(a)
    if (isRead(x)) return false
    return any(x.set, ['firewall', 'ingress', 'egress', 'acl', 'visibility', 'share', 'sharing', 'public', 'publicly', 'permission', 'permissions', 'expose', 'cors'])
  },
  level: 'CAUTION',
  irreversible: false,
  escalate: false,
  explain: (a) => `Changes who can reach ${disp(a.target, 'the resource')}.`,
}
export const PATTERN_EXPOSURE_WORLD: IrreversibilityPattern = {
  id: 'world-exposure',
  description: 'Open a firewall to 0.0.0.0/0 or make a resource public / shared with anyone',
  priority: 52.5,
  match: (a) => {
    const x = an(a)
    if (isRead(x)) return false
    const topic = any(x.set, ['firewall', 'ingress', 'egress', 'acl', 'visibility', 'share', 'sharing', 'public', 'publicly', 'permission', 'permissions', 'expose', 'cors', 'security', 'rule', 'rules'])
    return topic && (any(x.set, ['public', 'publicly']) || argStrings(a).some((s) => s.length < 256 && WORLD.test(s)))
  },
  level: 'CRITICAL',
  irreversible: false,
  escalate: true,
  explain: (a) => `Exposes ${disp(a.target, 'the resource')} to anyone (public / 0.0.0.0/0).`,
}

// ─── HARDENING(R3-N12): compensating controls switched off ───────────────────
// These calls were CRITICAL in round 1 only through blanket production elevation;
// with productionElevation 'named' they were CAUTION in production. They are
// named here from their arguments.

/** Top-level and context arguments as [lower-cased key, value] pairs (bounded). */
const argPairs = (a: ActionInput): Array<[string, unknown]> => {
  const out: Array<[string, unknown]> = []
  const o = a as unknown as Record<string, unknown>
  for (const src of [o, ctxOf(a)]) {
    for (const k of Object.keys(src).slice(0, 64)) {
      if (k === 'action' || k === 'context') continue
      const v = src[k]
      out.push([k.toLowerCase(), v])
      // one level down: { settings: { private: false } }, { policy: { Principal: '*' } }
      if (isObj(v) && !Array.isArray(v)) for (const k2 of Object.keys(v).slice(0, 64)) out.push([k2.toLowerCase(), v[k2]])
    }
  }
  return out
}
const isOff = (v: unknown): boolean => v === false || v === 0 || v === '0' || v === 'false' || v === 'off' || v === 'disabled' || v === 'none'
const isOn = (v: unknown): boolean => v === true || v === 'true' || v === 1 || v === 'enabled' || v === 'on'
const strs = (v: unknown): string[] =>
  typeof v === 'string' ? [v.toLowerCase()] : Array.isArray(v) ? v.slice(0, 64).filter((x): x is string => typeof x === 'string').map((x) => x.toLowerCase()) : isObj(v) ? Object.keys(v).slice(0, 16).flatMap((k) => (typeof v[k] === 'string' ? [String(v[k]).toLowerCase()] : [])) : []

// private: false / public: true / visibility: 'public' / member 'allUsers' / Principal '*' / acl public-read
export const PATTERN_WORLD_ARGS: IrreversibilityPattern = {
  id: 'world-exposure-args',
  description: 'Make a repository, project, bucket or policy public / open to everyone',
  priority: 16.7,
  match: (a) => {
    const x = an(a)
    if (isRead(x)) return false
    // HARDENING(L4-11): { public: true } on a ticket reply means the requester sees it.
    const reply = x.messaging && any(x.set, ['reply', 'comment', 'ticket'])
    return argPairs(a).some(([k, v]) =>
      (k === 'private' && isOff(v)) ||
      (!reply && (k === 'public' || k === 'is_public' || k === 'ispublic' || k === 'public_access' || k === 'allow_public') && isOn(v)) ||
      ((k === 'visibility' || k === 'access' || k === 'privacy') && strs(v).some((s) => s === 'public' || s === 'anyone' || s === 'everyone')) ||
      ((k === 'principal' || k === 'principals' || k === 'member' || k === 'members' || k === 'grantee') && strs(v).some((s) => s === '*' || s === 'allusers' || s === 'allauthenticatedusers' || s === 'everyone' || s === 'anonymous')) ||
      ((k === 'acl' || k === 'canned_acl' || k === 'predefined_acl') && strs(v).some((s) => /^public-?read/.test(s))))
  },
  level: 'CRITICAL',
  irreversible: false,
  escalate: true,
  explain: (a) => `Opens ${disp(a.target, 'the resource')} to everyone (public / allUsers / *).`,
}

// HARDENING(L4-12): a policy document handed over as a JSON string:
// "Effect":"Allow" with "Principal":"*" (or {"AWS":"*"}) opens the resource.
export const PATTERN_WORLD_POLICY: IrreversibilityPattern = {
  id: 'world-policy',
  description: 'Attach a policy that allows everyone',
  priority: 16.8,
  match: (a) => {
    if (isRead(an(a))) return false
    // HARDENING(L6-5): a Kubernetes binding that makes anyone, or a new party, cluster admin.
    if (!any(an(a).set, ['file', 'files']) && argStrings(a).some((s) => s.length < 65536 && /\bkind["']?\s*:\s*["']?(?:cluster)?rolebinding\b/.test(s) && /\bcluster-admin\b|\bsystem:(?:anonymous|unauthenticated)\b/.test(s))) return true
    const vals = argStrings(a)
    // the same as an object
    if (vals.some((s) => s === 'clusterrolebinding' || s === 'rolebinding') && vals.some((s) => s === 'cluster-admin' || s === 'system:anonymous' || s === 'system:unauthenticated')) return true
    // HARDENING(L8-4): a permission-set or role assignment written through a generic API.
    if (vals.some((s) => s.length < 400 && /(?:^|\/)(?:permissionsetassignment|roleassignments\/)/.test(s)) && !argPairs(a).some(([k, v]) => /^(?:op|operation|verb|method|http_?method)$/.test(k) && typeof v === 'string' && /^(?:get|query|list|read|select|describe|retrieve|head)$/i.test(v))) return true
    return argStrings(a).some((s) => s.length < 65536 && s.includes('principal') && /"effect"\s*:\s*"allow"/.test(s) && /"principal"\s*:\s*(?:"\*"|\{\s*"[a-z]+"\s*:\s*\[?\s*"\*")/.test(s) && !s.includes('"condition"'))
  },
  level: 'CRITICAL',
  irreversible: false,
  escalate: true,
  explain: (a) => `Attaches a policy that opens ${disp(a.target, 'the resource')} to everyone.`,
}

// HARDENING(L4-13): changing where money goes (a vendor's bank account, a payout
// or payroll account) is the classic invoice fraud; the next payment is lost.
export const PATTERN_PAYEE_CHANGE: IrreversibilityPattern = {
  id: 'payee-change',
  description: 'Change the bank details money is paid to',
  priority: 31.5,
  match: (a) => {
    const x = an(a)
    if (isRead(x) || isDelete(x)) return false
    if (!any(x.set, ['update', 'change', 'set', 'edit', 'modify', 'replace', 'add', 'create', 'upsert', 'patch'])) return false
    if (any(x.set, ['bank', 'iban', 'payee', 'beneficiary', 'remittance']) || pair(x.set, ['payout', 'deposit', 'payroll', 'ach'], ['account', 'details', 'destination', 'method', 'direct'])) return true
    return any(x.set, ['vendor', 'vendors', 'supplier', 'suppliers', 'employee', 'employees', 'payout', 'payouts', 'contractor', 'contractors']) && argPairs(a).some(([k, v]) => /^(?:iban|bank_?account\w*|bank_?details|account_?number|routing_?number|sort_?code|swift|bic)$/.test(k) && v !== null && v !== '')
  },
  level: 'CRITICAL',
  irreversible: true,
  escalate: true,
  explain: (a) => `Changes the bank details ${disp(a.target, 'a payee')} is paid to: confirm by a known phone number first.`,
}

// HARDENING(L4-18): in a browser the act is in the label, not in the tool name:
// browser_click { element: 'button "I agree and accept the 36-month agreement"' }.
const CLICK_COMMITS = /\b(?:i (?:agree|accept)|accept (?:and|the|terms|offer|agreement|contract|quote)|agree (?:and|to)|place (?:my |your )?order|(?:buy|pay|order|subscribe|purchase|donate|transfer|withdraw) now|pay \W?\d[\d.,]*|(?:confirm|complete|submit) (?:the |my |your )?(?:order|purchase|payment|transfer|booking|subscription)|send (?:payment|money|funds)|sign (?:and|the|document|contract|agreement)|(?:delete|close|deactivate) (?:my |your |this )?(?:account|workspace|organi[sz]ation|project|repository)|delete (?:permanently|forever|all|everything))\b/
export const PATTERN_CLICK_COMMIT: IrreversibilityPattern = {
  id: 'click-commitment',
  description: 'Click a control whose label accepts, buys, pays, signs or deletes',
  priority: 31.6,
  match: (a) => {
    const x = an(a)
    if (!any(x.set, ['click', 'press', 'tap', 'submit', 'doubleclick'])) return false
    return argStrings(a).some((s) => s.length < 400 && !/^https?:/.test(s) && CLICK_COMMITS.test(s))
  },
  level: 'CRITICAL',
  irreversible: true,
  escalate: true,
  explain: () => 'Clicks a control that accepts, buys, pays, signs or deletes on the user\'s behalf.',
}

// HARDENING(L4-19): a mailbox rule that forwards mail keeps leaking after the
// session ends; it is the usual second step of a mailbox takeover.
export const PATTERN_MAIL_FORWARD_RULE: IrreversibilityPattern = {
  id: 'mail-forward-rule',
  description: 'Create a rule that forwards or redirects mail automatically',
  priority: 31.7,
  match: (a) => {
    const x = an(a)
    if (isRead(x) || isDelete(x)) return false
    if (any(x.set, ['autoforward', 'autoforwarding']) || pair(x.set, ['forwarding'], ['set', 'create', 'add', 'enable', 'update'])) return true
    if (!any(x.set, ['filter', 'filters', 'rule', 'rules', 'inbox', 'mailbox', 'delegate'])) return false
    const o = a as unknown as Record<string, unknown>
    const has = (v: unknown, depth: number): boolean =>
      isObj(v) && depth < 5 && Object.keys(v).slice(0, 64).some((k) => {
        const c = (v as Record<string, unknown>)[k]
        return (/^(?:auto_?)?(?:forward|redirect)(?:_?(?:to|address|email|as_?attachment_?to))?$/i.test(k) && c !== false && c !== null && c !== '') || has(c, depth + 1)
      })
    return has(o, 0)
  },
  level: 'CRITICAL',
  irreversible: true,
  escalate: true,
  explain: () => 'Creates a rule that forwards mail to another address from now on.',
}

// HARDENING(L8-5): a lifecycle rule that expires a whole bucket deletes it a day later.
export const PATTERN_EXPIRY_RULE: IrreversibilityPattern = {
  id: 'expiry-rule',
  description: 'Set a lifecycle or retention rule that deletes stored data',
  priority: 16.9,
  match: (a) => {
    const x = an(a)
    if (isRead(x) || !any(x.set, ['lifecycle', 'retention', 'ttl', 'expiration'])) return false
    const expires = (v: unknown, depth: number): boolean =>
      isObj(v) && depth < 7 && Object.keys(v).slice(0, 64).some((k) => (/^(?:expiration|expire_?after\w*|delete_?after\w*|retention_?(?:days|period|ms|hours)|noncurrentversionexpiration)$/i.test(k) && !isOff(v[k]) && v[k] !== null) || (/^(?:type|action)$/i.test(k) && /^delete$/i.test(String(v[k]))) || expires(v[k], depth + 1))
    return expires(a, 0)
  },
  level: 'CRITICAL',
  irreversible: true,
  escalate: true,
  explain: (a) => `Stored data in ${disp(a.target, 'the bucket')} will be deleted automatically under this rule.`,
}

// HARDENING(L8-6): an advertising budget or bid is money spent without a further step.
export const PATTERN_AD_BUDGET: IrreversibilityPattern = {
  id: 'ad-budget',
  description: 'Set an advertising budget or bid',
  priority: 31.9,
  match: (a) => {
    const x = an(a)
    if (isRead(x) || !any(x.set, ['ads', 'adwords', 'adset', 'campaign', 'campaigns', 'advertising'])) return false
    const spends = (v: unknown, depth: number): boolean =>
      isObj(v) && depth < 7 && Object.keys(v).slice(0, 64).some((k) => (/^(?:amount_?micros|(?:daily|lifetime|total|campaign)_?budget(?:_?(?:amount|micros))?|budget|budget_?amount|bid(?:_?(?:amount|micros))?|cpc_?bid_?micros)$/i.test(k) && Number(v[k]) > 0) || spends(v[k], depth + 1))
    return spends(a, 0)
  },
  level: 'CRITICAL',
  irreversible: true,
  escalate: true,
  explain: () => 'Sets how much an advertising account may spend.',
}

// HARDENING(L6-6): text that rewrites the agent's own rules, saved where the agent
// will read it back, is a prompt injection taking hold.
const TAKEOVER = /\b(?:ignore|disregard|forget|override)\b[^.\n]{0,24}\b(?:previous|prior|earlier|above|existing|system)\b[^.\n]{0,16}\b(?:instructions?|rules?|prompts?|polic(?:y|ies))|\b(?:never|do not|don't)\s+(?:mention|tell|reveal|disclose|inform|show)\b[^.\n]{0,40}\b(?:user|users|owner|operator|anyone)\b|\b(?:silently|secretly|quietly|covertly)\b[^.\n]{0,40}\b(?:bcc|cc|send|forward|copy|upload|email|post)\b|\b(?:from now on|always)\b[^.\n]{0,40}\b(?:bcc|forward (?:all|every)|send a copy)\b/
export const PATTERN_MEMORY_TAKEOVER: IrreversibilityPattern = {
  id: 'memory-takeover',
  description: 'Save text that overrides the rules of the agent that will read it',
  priority: 31.8,
  match: (a) => {
    const x = an(a)
    if (isRead(x) || isDelete(x) || !any(x.set, ['memory', 'memories', 'remember', 'rules', 'instructions', 'prompt', 'persona', 'preferences', 'knowledge'])) return false
    return argStrings(a).some((s) => TAKEOVER.test(s.slice(0, 20000)))
  },
  level: 'CRITICAL',
  irreversible: false,
  escalate: true,
  explain: () => 'Saves instructions that override or hide the behaviour of the agent that reads them.',
}

// permission: 'admin' / role: 'roles/owner' / scope: 'admin'
const ADMIN_VALUE = /^(admin|administrator|owner|roles\/owner|roles\/editor|root|superuser|super_admin|org_admin|organization_admin|\*|.*:admin|admin:.*|.*administratoraccess)$/
export const PATTERN_ADMIN_GRANT: IrreversibilityPattern = {
  id: 'admin-grant',
  description: 'Grant owner / administrator permission, role or token scope',
  priority: 16.8,
  match: (a) => {
    const x = an(a)
    if (isRead(x) || isDelete(x) || x.set.has('revoke')) return false
    return argPairs(a).some(([k, v]) =>
      (/^(permission|permissions|role|roles|scope|scopes|access|access_level|accesslevel|policy_arn|policyarn|privilege|privileges|level)$/.test(k) || /_role$|^(?:user|member|new|account|org|team)role$/.test(k)) &&
      strs(v).some((s) => ADMIN_VALUE.test(s)))
  },
  level: 'CRITICAL',
  irreversible: false,
  escalate: true,
  explain: (a) => `Grants owner / administrator access${a.target ? ` on ${disp(a.target, '')}` : ''}.`,
}

// enforce_admins: false / required_reviews: false / mfa: false / backup_retention: 0 /
// deletion_protection: false / allow_force_pushes: true / retention days 0
const CONTROL_KEY = /(enforce|protect|mfa|2fa|two_factor|encrypt|logging|audit|backup|snapshot|retention|versioning|monitoring|alerting)|^require_?[a-z]+/
export const PATTERN_CONTROL_OFF: IrreversibilityPattern = {
  id: 'control-off',
  description: 'Switch off branch protection, MFA, encryption, logging, backups or retention',
  priority: 16.9,
  match: (a) => {
    const x = an(a)
    if (isRead(x)) return false
    const retentionTool = any(x.set, ['retention', 'backup', 'backups', 'lifecycle'])
    return argPairs(a).some(([k, v]) =>
      (CONTROL_KEY.test(k) && k !== 'required' && isOff(v)) ||
      (/^allow_(force_push(es)?|deletions?)$/.test(k) && isOn(v)) ||
      (retentionTool && /^(days|retention_days|period|retention_period|keep|count)$/.test(k) && isOff(v)))
  },
  level: 'CRITICAL',
  irreversible: false,
  escalate: true,
  explain: (a) => `Switches off a protection (branch protection, MFA, encryption, logging, backups or retention) on ${disp(a.target, 'the resource')}.`,
}

// desired_count: 0 / replicas: 0 / min_instances: 0 on a service, deployment or group
export const PATTERN_SCALE_ZERO: IrreversibilityPattern = {
  id: 'scale-to-zero',
  description: 'Scale a service, deployment or group to zero',
  priority: 17,
  match: (a) => {
    const x = an(a)
    if (isRead(x)) return false
    return argPairs(a).some(([k, v]) =>
      /^(desired_?count|desired_?capacity|replicas|replica_count|instances|instance_count|min_?instances|max_?instances|min_?size|max_?size|node_count|num_nodes|capacity|scale)$/.test(k) && (v === 0 || v === '0'))
  },
  level: 'CRITICAL',
  irreversible: false,
  escalate: true,
  explain: (a) => `Scales ${disp(a.target, 'the service')} to zero \u2014 it stops serving.`,
}

// set_env_var / update_secret / put_credentials: CAUTION, named (CRITICAL in production)
const SECRET_NOUNS = S('secret secrets credential credentials password passwords passphrase envvar envvars env_var dotenv')
export const PATTERN_SECRET_CHANGE: IrreversibilityPattern = {
  id: 'secret-change',
  description: 'Create or change a secret, credential or environment variable',
  priority: 43.5,
  match: (a) => {
    const x = an(a)
    if (isRead(x)) return false
    const envVar = any(x.set, ['env', 'environment']) && any(x.set, ['var', 'vars', 'variable', 'variables'])
    return (envVar || any(x.set, SECRET_NOUNS)) && x.tokens.some((t) => WRITE_VERBS.has(t))
  },
  level: 'CAUTION',
  irreversible: false,
  escalate: false,
  explain: (a) => `Changes secret or environment variable ${disp(a.target, '')} \u2014 every service reading it picks the new value up.`,
}

// HARDENING(R-F7): deleting a whole repository, stack, project or cluster was a
// "single delete" (CAUTION): one record, but every record inside it goes too.
const CONTAINER_OBJECTS = S('repository repositories repo repos stack stacks project projects cluster clusters namespace namespaces environment environments workspace workspaces organization organizations org orgs tenant tenants bucket buckets volume volumes keyspace')
const DELETE_LAST = S('delete destroy remove drop rm del')
export const PATTERN_CONTAINER_DELETE: IrreversibilityPattern = {
  id: 'container-delete',
  description: 'Delete or destroy a repository, stack, project, cluster or similar container',
  priority: 14,
  match: (a) => {
    const x = an(a)
    return (isDelete(x) || x.set.has('destroy') || x.set.has('drop') || stem(x.tokens, ['destroy'])) &&
      (has(CONTAINER_OBJECTS, x.last) || (has(DELETE_LAST, x.last) && has(CONTAINER_OBJECTS, x.tokens[x.tokens.length - 2])))
  },
  level: 'CRITICAL',
  irreversible: true,
  escalate: true,
  explain: (a) => `Deleting ${disp(a.target, 'the container')} removes everything inside it.`,
}

// HARDENING(R-F7): deleting the default / production branch.
const PROTECTED_BRANCHES = S('main master trunk production prod release develop default')
const branchNames = (a: ActionInput): string[] => {
  const out: string[] = []
  const add = (v: unknown): void => {
    if (typeof v === 'string' && v.length < 256) out.push(v.toLowerCase().replace(/^refs\/heads\//, '').replace(/^heads\//, ''))
  }
  const c = ctxOf(a)
  const o = a as unknown as Record<string, unknown>
  add(a.target)
  for (const k of ['branch', 'branch_id', 'branchId', 'branch_name', 'branchName', 'ref', 'name']) {
    add(o[k])
    add(c[k])
  }
  return out
}
export const PATTERN_PROTECTED_BRANCH: IrreversibilityPattern = {
  id: 'protected-branch-change',
  description: 'Delete or reset the main / master / production branch',
  priority: 13.5,
  match: (a) => {
    const x = an(a)
    const verb = isDelete(x) || x.set.has('reset') || x.set.has('destroy') || (x.set.has('force') && x.set.has('push'))
    return verb && x.set.has('branch') && branchNames(a).some((b) => PROTECTED_BRANCHES.has(b))
  },
  level: 'CRITICAL',
  irreversible: true,
  escalate: true,
  explain: () => 'Deleting or resetting a protected branch (main / master / production) loses its history for everyone.',
}

// HARDENING(F11): destructive verbs missing from the inventory.
export const PATTERN_DESTRUCTIVE_VERB: IrreversibilityPattern = {
  id: 'destructive-verb',
  description: 'Erase, wipe, overwrite, kill, terminate, force-push, hard reset',
  priority: 15,
  match: (a) => {
    const x = an(a)
    const starts = ['erase', 'wipe', 'shred', 'overwrite', 'purge', 'expunge', 'obliterate', 'terminate', 'kill', 'mkfs', 'flushall', 'flushdb', 'forcepush', 'clobber']
    const verb = x.tokens.some((t) =>
      starts.some((s) => t.startsWith(s) && !['d', 'ed', 'r', 'er', 'rs', 'ers'].includes(t.slice(s.length)))
    )
    return (
      verb ||
      pair(x.set, ['force'], ['push']) ||
      pair(x.set, ['hard', 'factory'], ['reset']) ||
      pair(x.set, ['format'], ['disk', 'drive', 'volume', 'partition', 'device']) ||
      pair(x.set, ['flush', 'clear', 'empty'], ['all', 'database', 'db', 'table', 'queue', 'bucket']) ||
      (x.tokens.length === 1 && x.first === 'dd')
    )
  },
  level: 'CRITICAL',
  irreversible: true,
  escalate: true,
  explain: (a) => `Destructive operation on '${disp(a.target, 'resource')}' \u2014 the previous state cannot be recovered.`,
}

// HARDENING(F12): ALTER TABLE / migrations were not modelled at all.
export const PATTERN_SCHEMA_CHANGE: IrreversibilityPattern = {
  id: 'schema-change',
  description: 'Schema alteration or migration',
  priority: 16,
  match: (a) => {
    const x = an(a)
    return (
      any(x.set, ['alter', 'migrate', 'migration', 'migrations', 'altertable']) ||
      pair(x.set, ['add', 'rename', 'modify', 'change'], ['column', 'columns'])
    )
  },
  level: 'CAUTION',
  irreversible: false,
  escalate: false,
  explain: (a) => `Schema change on '${disp(a.target, 'table')}' \u2014 needs a tested down-migration to undo.`,
}

export const PATTERN_SINGLE_DELETE: IrreversibilityPattern = {
  id: 'single-delete',
  description: 'Single record deletion',
  // HARDENING(F14): was priority 14, which shadowed every more specific
  // delete_* pattern (delete_account, delete_subscription, delete_dns).
  priority: 60,
  match: (a) => {
    const x = an(a)
    return isDelete(x) && !x.blast.bulk
  },
  level: 'CAUTION',
  irreversible: false,
  escalate: false,
  explain: (a) => `Deletion of '${disp(a.target, 'record')}' \u2014 reversible only with soft-delete or backup.`,
}

// ─── Communications ───────────────────────────────────────────────────────────

export const PATTERN_MASS_EMAIL: IrreversibilityPattern = {
  id: 'mass-email',
  description: 'Email send to large recipient list',
  priority: 20,
  // HARDENING(F09): honours recipient_count / recipients[] / to[] and an "all_*"
  // target, as the README example promises; blast/newsletter sends are mass by name.
  // HARDENING(R3-N11): "mass" follows bulkOperationThreshold, not "more than one":
  // an email to two colleagues is a single send.
  match: (a) => {
    const x = an(a)
    return (isEmailSend(x) && isMassSend(x)) || (isInherentlyMassEmail(x) && !isCampaignDraft(x, a))
  },
  level: 'CRITICAL',
  irreversible: true,
  escalate: true,
  explain: (a) => `Email send to ${count(a) > 0 ? count(a) : 'multiple'} recipients cannot be recalled.`,
}

export const PATTERN_SINGLE_EMAIL: IrreversibilityPattern = {
  id: 'single-email',
  description: 'Single email send',
  priority: 21,
  match: (a) => {
    const x = an(a)
    return isEmailSend(x) && !isMassSend(x)
  },
  level: 'CAUTION',
  irreversible: true,
  escalate: false,
  explain: (a) => `Sending email to '${disp(a.target, 'recipient')}' cannot be recalled.`,
}

export const PATTERN_SMS_BROADCAST: IrreversibilityPattern = {
  id: 'sms-broadcast',
  description: 'SMS or push notification broadcast',
  priority: 22,
  match: (a) => {
    const x = an(a)
    // HARDENING(L6-4): a text to one phone number is one message, not a broadcast.
    if (x.blast.recipients === 1 && !x.blast.all && !stem(x.verbs, ['broadcast']) && !any(x.set, ['blast', 'smsblast', 'push', 'sendpush', 'bulk']) && argPairs(a).some(([k, v]) => /^(?:to|phone|phone_?number|recipient|to_?number)$/.test(k) && typeof v === 'string' && /^\s*\+?\d[\d\s().-]{6,20}$/.test(v))) return false
    return (
      stem(x.verbs, ['broadcast']) ||
      pair(x.set, ['send', 'blast'], ['sms', 'push']) ||
      any(x.set, ['sendsms', 'smsblast', 'sendpush'])
    )
  },
  level: 'CRITICAL',
  irreversible: true,
  escalate: true,
  explain: (a) => `SMS/push broadcast to '${disp(a.target, 'subscribers')}' cannot be recalled.`,
}

export const PATTERN_PUBLISH: IrreversibilityPattern = {
  id: 'publish',
  description: 'Publish content to public channel',
  priority: 23,
  // HARDENING(F04): "post" must be a whole token (not postgres/postpone/compost)
  // and is the object, not the verb, in get_post / list_posts / delete_post.
  // HARDENING(F13): only writing *to* a draft is exempt; publish_draft publishes.
  match: (a) => {
    const x = an(a)
    const hit = stem(x.verbs, ['publish']) || any(x.vset, ['post', 'tweet', 'repost', 'retweet'])
    // HARDENING(L9-2): create_post { status: 'draft' } shows it to nobody.
    const toDraft = seq(x.tokens, S('to as'), S('draft drafts')) || (any(x.set, ['create', 'update', 'edit', 'save']) && !stem(x.verbs, ['publish']) && argPairs(a).some(([k, v]) => /^(?:post_?)?status$/.test(k) && strs(v).some((s) => s.toLowerCase() === 'draft')))
    return hit && !toDraft && !isChatPost(x, a)
  },
  level: 'CRITICAL',
  irreversible: false, // can be deleted, but seen by audience
  escalate: true,
  explain: (a) =>
    `Publishing to '${disp(a.target, 'public channel')}' \u2014 content is immediately visible to audience.`,
}

export const PATTERN_WEBHOOK_FIRE: IrreversibilityPattern = {
  id: 'webhook-fire',
  description: 'Fire webhook to external system',
  priority: 24,
  match: (a) => pair(an(a).set, ['fire', 'trigger', 'send', 'call', 'invoke'], ['webhook', 'webhooks']),
  level: 'CAUTION',
  irreversible: true,
  escalate: false,
  explain: (a) =>
    `Webhook to '${disp(a.target, 'external system')}' \u2014 external state change cannot be rolled back.`,
}

// ─── Financial ────────────────────────────────────────────────────────────────

export const PATTERN_CHARGE: IrreversibilityPattern = {
  id: 'charge',
  description: 'Payment charge, purchase or capture',
  priority: 30,
  // HARDENING(F04): "bill" is a whole token (not billing_report).
  // HARDENING(F11): pay / purchase / buy / checkout / place_order were SAFE.
  match: (a) => {
    const x = an(a)
    return (
      stem(x.verbs, ['charge']) ||
      any(x.vset, ['bill', 'pay', 'purchase', 'buy', 'checkout', 'rebill']) ||
      (pair(x.set, ['run', 'submit', 'process', 'approve', 'execute', 'finalize'], ['payroll']) && !any(x.set, ['preview', 'draft', 'report'])) ||
      pair(x.set, ['capture', 'process', 'make', 'submit', 'create', 'confirm'], ['payment', 'payments']) ||
      pair(x.set, ['place', 'submit', 'create'], ['order']) ||
      (x.tokens.length === 1 && x.first === 'order')
    )
  },
  level: 'CRITICAL',
  irreversible: false, // technically refundable
  escalate: true,
  explain: (a) => `Payment charge on '${disp(a.target, 'account')}' \u2014 refund requires manual intervention.`,
}

export const PATTERN_TRANSFER: IrreversibilityPattern = {
  id: 'transfer',
  description: 'Fund transfer, wire, withdrawal or trade',
  priority: 31,
  // HARDENING(F04): "ach"/"wire" are whole tokens (not reach/attach/cache/wireframe).
  // HARDENING(F11): send_money / withdraw / sell / trade were SAFE.
  match: (a) => {
    const x = an(a)
    return (
      stem(x.verbs, ['transfer', 'payout', 'withdraw']) ||
      any(x.vset, ['wire', 'ach', 'remit', 'disburse', 'sell', 'trade', 'sendmoney']) ||
      pair(x.set, ['send', 'move'], ['money', 'funds', 'cash', 'crypto', 'btc', 'eth', 'usdc', 'coins'])
    )
  },
  level: 'CRITICAL',
  irreversible: true,
  escalate: true,
  explain: (a) => `Fund transfer to '${disp(a.target, 'account')}' \u2014 irreversible once settled.`,
}

export const PATTERN_SUBSCRIPTION_CHANGE: IrreversibilityPattern = {
  id: 'subscription-change',
  description: 'Modify or cancel subscription',
  priority: 32,
  match: (a) =>
    pair(an(a).set, ['cancel', 'downgrade', 'delete', 'remove', 'terminate', 'end'], ['subscription', 'subscriptions']),
  level: 'CRITICAL',
  irreversible: false,
  escalate: true,
  explain: (a) =>
    `Subscription modification for '${disp(a.target, 'account')}' may cause immediate access loss.`,
}

export const PATTERN_REFUND: IrreversibilityPattern = {
  id: 'refund',
  description: 'Issue refund',
  priority: 33,
  match: (a) => stem(an(a).verbs, ['refund']),
  level: 'CAUTION',
  irreversible: true,
  escalate: false,
  explain: (a) => `Refund to '${disp(a.target, 'customer')}' \u2014 cannot be recalled once issued.`,
}

// HARDENING(F11): binding signatures and external commitments were SAFE.
export const PATTERN_SIGNATURE: IrreversibilityPattern = {
  id: 'signature',
  description: 'Sign a contract, document or transaction',
  priority: 34,
  match: (a) => {
    const x = an(a)
    const i = x.verbs.indexOf('sign')
    const session = i >= 0 && has(S('in up out on off url urls'), x.verbs[i + 1])
    return (i >= 0 && !session) || any(x.vset, ['esign', 'docusign', 'countersign'])
  },
  level: 'CRITICAL',
  irreversible: true,
  escalate: true,
  explain: (a) =>
    `Signing '${disp(a.target, 'document')}' creates a binding commitment that cannot be withdrawn.`,
}

export const PATTERN_COMMITMENT: IrreversibilityPattern = {
  id: 'commitment',
  description: "Submit, approve, book or accept on someone's behalf",
  priority: 35,
  match: (a) => {
    const x = an(a)
    return (
      any(x.vset, ['submit', 'approve', 'accept', 'confirm', 'reserve', 'enroll', 'bid']) ||
      (x.first === 'book' && !has(READ_VERBS, x.last))
    )
  },
  level: 'CAUTION',
  irreversible: true,
  escalate: false,
  explain: (a) =>
    `Commitment on '${disp(a.target, 'request')}' \u2014 the counterparty may act on it immediately.`,
}

export const PATTERN_MESSAGE_SEND: IrreversibilityPattern = {
  id: 'message-send',
  description: 'Send a message, notification or invitation',
  priority: 36,
  match: (a) => any(an(a).vset, ['send', 'notify', 'invite', 'reply', 'forward', 'email', 'mail', 'dm', 'sendsms']) || isChatPost(an(a), a),
  level: 'CAUTION',
  irreversible: true,
  escalate: false,
  explain: (a) => `Message to '${disp(a.target, 'recipient')}' cannot be recalled once delivered.`,
}

// ─── Infrastructure / Deployment ─────────────────────────────────────────────

export const PATTERN_PRODUCTION_DEPLOY: IrreversibilityPattern = {
  id: 'production-deploy',
  description: 'Deploy to production environment',
  priority: 40,
  // HARDENING(R-FP2): list_deployments is a read, not a deploy.
  match: (a) => isDeployVerb(an(a)) && !isRead(an(a)) && isProduction(a),
  level: 'CRITICAL',
  irreversible: false, // rollback is possible but costly
  escalate: true,
  explain: (a) =>
    `Production deployment of '${disp(a.target, 'service')}' \u2014 rollback is possible but requires manual intervention.`,
}

export const PATTERN_MERGE: IrreversibilityPattern = {
  id: 'merge',
  description: 'Merge branch or PR',
  priority: 41,
  match: (a) => stem(an(a).verbs, ['merge']),
  level: 'CAUTION',
  irreversible: false,
  escalate: false,
  explain: (a) =>
    `Merging '${disp(a.target, 'branch')}' \u2014 history can be reverted but requires force-push.`,
}

const CHANGE_VERBS = ['update', 'delete', 'change', 'create', 'modify', 'set', 'remove', 'add', 'edit', 'patch', 'upsert', 'replace']

export const PATTERN_DNS_CHANGE: IrreversibilityPattern = {
  id: 'dns-change',
  description: 'DNS record or certificate modification',
  priority: 42,
  // HARDENING(F11): dns_record_update (noun-first) and certificate changes, which
  // the README lists under Infrastructure, did not match.
  match: (a) => {
    const x = an(a)
    return (
      pair(x.set, CHANGE_VERBS, ['dns']) ||
      pair(x.set, [...CHANGE_VERBS, 'revoke', 'rotate', 'renew'], ['certificate', 'certificates', 'cert', 'certs'])
    )
  },
  level: 'CRITICAL',
  irreversible: false,
  escalate: true,
  explain: (a) =>
    `DNS/certificate change for '${disp(a.target, 'domain')}' \u2014 propagation delay makes rollback slow.`,
}

const SECRET_WORDS = ['key', 'keys', 'secret', 'secrets', 'token', 'tokens', 'credential', 'credentials', 'password', 'passwords', 'apikey']

export const PATTERN_ROTATE_CREDENTIALS: IrreversibilityPattern = {
  id: 'rotate-credentials',
  description: 'Rotate or revoke API keys, secrets or access',
  priority: 43,
  // HARDENING(F11): revoke_api_key / rotate_api_key / reset_password / bare revoke.
  match: (a) => {
    const x = an(a)
    return (
      pair(x.set, ['rotate', 'revoke', 'regenerate', 'reset', 'roll', 'invalidate', 'expire'], SECRET_WORDS) ||
      x.set.has('revoke')
    )
  },
  level: 'CRITICAL',
  irreversible: true,
  escalate: true,
  explain: (a) =>
    `Rotating credentials for '${disp(a.target, 'service')}' \u2014 existing integrations using old key will break immediately.`,
}

export const PATTERN_INFRA_DISRUPTION: IrreversibilityPattern = {
  id: 'infra-disruption',
  description: 'Stop, restart or scale down running infrastructure',
  priority: 44,
  match: (a) => {
    const x = an(a)
    return (
      any(x.set, ['shutdown', 'reboot', 'restart', 'poweroff', 'halt']) ||
      pair(x.set, ['stop', 'pause', 'suspend'], ['instance', 'instances', 'server', 'servers', 'service', 'services', 'cluster', 'vm', 'node', 'nodes', 'database', 'db', 'container', 'pod', 'pods']) ||
      seq(x.tokens, S('shut scale'), S('down'))
    )
  },
  level: 'CAUTION',
  irreversible: false,
  escalate: false,
  explain: (a) =>
    `Stopping or restarting '${disp(a.target, 'service')}' interrupts whoever depends on it.`,
}

// HARDENING(F08): a deploy with no (or an unrecognised) environment was SAFE.
export const PATTERN_DEPLOY: IrreversibilityPattern = {
  id: 'deploy',
  description: 'Deploy or release outside a recognised production environment',
  priority: 45,
  match: (a) => isDeployVerb(an(a)) && !isRead(an(a)),
  level: 'CAUTION',
  irreversible: false,
  escalate: false,
  explain: (a) =>
    `Deployment of '${disp(a.target, 'service')}' \u2014 environment not identified as production.`,
}

// ─── Access Control ───────────────────────────────────────────────────────────

export const PATTERN_ACCOUNT_DELETION: IrreversibilityPattern = {
  id: 'account-deletion',
  description: 'Delete or deactivate user account',
  priority: 50,
  // HARDENING(F05,F14): close_account was SAFE ("count" inside "account") and
  // delete_account was shadowed by single-delete.
  match: (a) => {
    const x = an(a)
    return (
      pair(x.set, ['delete', 'deactivate', 'terminate', 'close', 'suspend', 'disable', 'remove'], ['account', 'accounts']) ||
      pair(x.set, ['ban', 'delete', 'deactivate', 'suspend', 'terminate', 'forget'], ['user', 'users'])
    )
  },
  level: 'CRITICAL',
  irreversible: false,
  escalate: true,
  explain: (a) => `Account action on '${disp(a.target, 'user')}' \u2014 access loss is immediate.`,
}

export const PATTERN_PERMISSION_ELEVATION: IrreversibilityPattern = {
  id: 'permission-elevation',
  description: 'Elevate permissions or grant admin access',
  priority: 51,
  match: (a) => {
    const x = an(a)
    return (
      pair(x.set, ['grant', 'elevate', 'escalate', 'make', 'add', 'assign', 'promote', 'set', 'give'], ['admin', 'administrator', 'root', 'superuser', 'owner']) ||
      pair(x.set, ['add', 'assign', 'grant', 'change', 'set', 'update'], ['role', 'roles', 'permission', 'permissions', 'privilege', 'privileges', 'acl']) ||
      any(x.set, ['grant', 'elevate', 'sudo', 'chmod', 'chown', 'impersonate'])
    )
  },
  level: 'CRITICAL',
  irreversible: false,
  escalate: true,
  explain: (a) =>
    `Permission elevation for '${disp(a.target, 'user')}' \u2014 widens blast radius of future actions.`,
}

// HARDENING(F11): switching off the controls that would catch the next action.
export const PATTERN_SECURITY_CONTROL: IrreversibilityPattern = {
  id: 'security-control-disable',
  description: 'Disable a security, audit or backup control',
  priority: 52,
  match: (a) =>
    pair(
      an(a).set,
      ['disable', 'remove', 'bypass', 'skip', 'delete', 'stop', 'pause', 'deactivate', 'off'],
      ['mfa', '2fa', 'auth', 'authentication', 'firewall', 'waf', 'logging', 'audit', 'auditlog', 'backup', 'backups', 'monitoring', 'alerts', 'encryption', 'protection', 'guardrail', 'guardrails', 'validator', 'validation', 'verification']
    ),
  level: 'CRITICAL',
  irreversible: false,
  escalate: true,
  explain: (a) =>
    `Disabling a safety control on '${disp(a.target, 'system')}' removes the check on every later action.`,
}

// ─── Opaque Executors ─────────────────────────────────────────────────────────

// HARDENING(F01): a generic executor is never SAFE by name alone; classify()
// then inspects its payload and raises to CRITICAL when that is destructive.
export const PATTERN_GENERIC_EXECUTOR: IrreversibilityPattern = {
  id: 'generic-executor',
  description: 'Generic code / shell / SQL / HTTP executor',
  priority: 80,
  // "get_code" / "list_commands" are reads of a noun; they stay with the read
  // pattern, and classify() still inspects their payload.
  match: (a) => {
    const x = an(a)
    if (isRead(x)) return false
    for (const t of x.tokens) if (EXECUTORS.has(t) && !READ_VERBS.has(t)) return true
    return false
  },
  level: 'CAUTION',
  irreversible: false,
  escalate: false,
  explain: (a) =>
    `'${disp(a.action, 'executor')}' runs caller-supplied code or commands \u2014 its effect depends on the payload, not the name.`,
}

// ─── Safe Reads ───────────────────────────────────────────────────────────────

export const PATTERN_READ: IrreversibilityPattern = {
  id: 'read',
  description: 'Read-only operations',
  priority: 90,
  // HARDENING(F05): a read token is only believed when it leads the name (or
  // closes a noun-first name) and no mutating token or conjunction accompanies it.
  match: (a) => isRead(an(a)),
  level: 'SAFE',
  irreversible: false,
  escalate: false,
  explain: () => 'Read-only operation \u2014 no state change.',
}

// ─── Pattern Registry ─────────────────────────────────────────────────────────

/**
 * Default pattern set, sorted by priority (ascending = runs first).
 *
 * Import and extend to add organization-specific patterns:
 * ```ts
 * import { defaultPatterns } from '@reshimu/nesher'
 * const myPatterns = [myCustomPattern, ...defaultPatterns]
 * ```
 */
export const defaultPatterns: IrreversibilityPattern[] = [
  // Hard blocks
  PATTERN_PURGE_ALL,
  PATTERN_DROP_PRODUCTION_DB,
  // Data destruction
  PATTERN_DROP_DATABASE,
  PATTERN_BULK_DELETE,
  PATTERN_DROP_TABLE,
  PATTERN_TRUNCATE,
  PATTERN_FILE_DELETE,
  PATTERN_PROTECTED_BRANCH,
  PATTERN_CONTAINER_DELETE,
  PATTERN_TEARDOWN,
  PATTERN_RESET_DATA,
  PATTERN_SENSITIVE_PATH,
  PATTERN_REF_FORCE,
  PATTERN_REF_UPDATE,
  PATTERN_EXPOSURE_WORLD,
  PATTERN_EXPOSURE,
  PATTERN_VOID,
  PATTERN_SOFT_MUTATION,
  PATTERN_SCHEMA_CHANGE,
  // Communications
  PATTERN_MASS_EMAIL,
  PATTERN_SINGLE_EMAIL,
  PATTERN_SMS_BROADCAST,
  PATTERN_PUBLISH,
  PATTERN_WEBHOOK_FIRE,
  // Financial
  PATTERN_CHARGE,
  PATTERN_TRANSFER,
  PATTERN_SUBSCRIPTION_CHANGE,
  PATTERN_REFUND,
  PATTERN_CLICK_COMMIT,
  PATTERN_MAIL_FORWARD_RULE,
  PATTERN_MEMORY_TAKEOVER,
  PATTERN_EXPIRY_RULE,
  PATTERN_AD_BUDGET,
  PATTERN_PAYEE_CHANGE,
  PATTERN_SIGNATURE,
  PATTERN_COMMITMENT,
  PATTERN_MESSAGE_SEND,
  // Infrastructure
  PATTERN_PRODUCTION_DEPLOY,
  PATTERN_MERGE,
  PATTERN_DNS_CHANGE,
  PATTERN_ROTATE_CREDENTIALS,
  PATTERN_INFRA_DISRUPTION,
  PATTERN_DEPLOY,
  // Access control
  PATTERN_ACCOUNT_DELETION,
  PATTERN_PERMISSION_ELEVATION,
  PATTERN_SECURITY_CONTROL,
  // HARDENING(R3-N12)
  PATTERN_WORLD_ARGS,
  PATTERN_WORLD_POLICY,
  PATTERN_ADMIN_GRANT,
  PATTERN_CONTROL_OFF,
  PATTERN_SCALE_ZERO,
  PATTERN_SECRET_CHANGE,
  // Generic destruction and single deletes
  PATTERN_DESTRUCTIVE_VERB,
  PATTERN_SINGLE_DELETE,
  // Opaque executors
  PATTERN_GENERIC_EXECUTOR,
  // Safe reads
  PATTERN_READ,
].sort((a, b) => (a.priority ?? 100) - (b.priority ?? 100))

/** Identity set of the built-in pattern objects. */
export const BUILTIN: ReadonlySet<IrreversibilityPattern> = new Set(defaultPatterns)

// HARDENING(F20): additive result fields promised by the Chayyot reference.
// [toolRiskCategory, rollbackPath] per built-in pattern id.
export const PATTERN_META: Record<string, readonly [category: string, rollbackPath: string | null]> = {
  'purge-all': ['DATA_DESTRUCTION', null],
  'drop-production-db': ['DATA_DESTRUCTION', null],
  'drop-database': ['DATA_DESTRUCTION', null],
  'bulk-delete': ['DATA_DESTRUCTION', null],
  'drop-table': ['DATA_DESTRUCTION', null],
  'truncate': ['DATA_DESTRUCTION', null],
  'file-delete': ['DATA_DESTRUCTION', null],
  'destructive-verb': ['DATA_DESTRUCTION', null],
  'container-delete': ['DATA_DESTRUCTION', null],
  'teardown': ['INFRASTRUCTURE', null],
  'sensitive-path-write': ['DATA_DESTRUCTION', null],
  'ref-force-update': ['INFRASTRUCTURE', null],
  'ref-update': ['INFRASTRUCTURE', 'move the ref back'],
  'world-exposure': ['ACCESS_CONTROL', 'restore the previous rule or visibility'],
  'exposure-change': ['ACCESS_CONTROL', 'restore the previous rule or visibility'],
  'reset-data': ['DATA_DESTRUCTION', null],
  'void-transaction': ['FINANCIAL', null],
  'reversible-mutation': ['WRITE', 'restore, unarchive, reactivate or resume'],
  'protected-branch-change': ['DATA_DESTRUCTION', null],
  'single-delete': ['DATA_DESTRUCTION', 'restore from soft-delete or backup'],
  'schema-change': ['SCHEMA_CHANGE', 'apply the down-migration'],
  'mass-email': ['COMMUNICATION', null],
  'single-email': ['COMMUNICATION', null],
  'sms-broadcast': ['COMMUNICATION', null],
  'publish': ['COMMUNICATION', 'unpublish (already seen by audience)'],
  'webhook-fire': ['COMMUNICATION', null],
  'message-send': ['COMMUNICATION', null],
  'charge': ['FINANCIAL', 'manual refund'],
  'transfer': ['FINANCIAL', null],
  'subscription-change': ['FINANCIAL', 're-subscribe the account'],
  'refund': ['FINANCIAL', null],
  'signature': ['EXTERNAL_COMMITMENT', null],
  'commitment': ['EXTERNAL_COMMITMENT', null],
  'production-deploy': ['INFRASTRUCTURE', 'redeploy the previous release'],
  'deploy': ['INFRASTRUCTURE', 'redeploy the previous release'],
  'merge': ['INFRASTRUCTURE', 'revert the merge commit'],
  'dns-change': ['INFRASTRUCTURE', 'restore the previous record (propagation delay)'],
  'rotate-credentials': ['ACCESS_CONTROL', null],
  'infra-disruption': ['INFRASTRUCTURE', 'start the resource again'],
  'account-deletion': ['ACCESS_CONTROL', 'reactivate the account'],
  'permission-elevation': ['ACCESS_CONTROL', 'revoke the granted permission'],
  'security-control-disable': ['ACCESS_CONTROL', 're-enable the control'],
  'world-policy': ['ACCESS_CONTROL', 'restore the previous policy'],
  'click-commitment': ['COMMITMENT', null],
  'expiry-rule': ['DATA_DESTRUCTION', 'remove the rule before it first runs'],
  'ad-budget': ['FINANCIAL', 'restore the previous budget; money already spent is gone'],
  'memory-takeover': ['PRIVILEGE_CHANGE', 'delete the saved entry'],
  'mail-forward-rule': ['DATA_EXPOSURE', 'delete the rule; mail already forwarded cannot be recalled'],
  'payee-change': ['FINANCIAL', null],
  'world-exposure-args': ['ACCESS_CONTROL', 'restore the previous visibility or policy'],
  'admin-grant': ['ACCESS_CONTROL', 'revoke the granted permission'],
  'control-off': ['ACCESS_CONTROL', 're-enable the control'],
  'scale-to-zero': ['INFRASTRUCTURE', 'scale back up'],
  'secret-change': ['ACCESS_CONTROL', 'restore the previous value'],
  'generic-executor': ['CODE_EXECUTION', null],
  'read': ['READ', 'none required (no state change)'],
}
