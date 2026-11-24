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
 * classify() turns into BLOCKED in production.
 */
export type PayloadHit = readonly [rank: 1 | 2, id: string, why: string, dropDb?: boolean]

/** Private snapshot classify() builds from the caller's action. */
export type ActionSnapshot = Record<string, unknown> & { action: string }

export interface PayloadScan {
  hit: PayloadHit | null
  truncated: boolean
  empty: boolean
  readonly: boolean
  texts: string[]
  /** HARDENING(R-FP4): strings under a code-carrying key, whatever the tool name. */
  keyed: string[]
}

const CODE_KEYS = S('command cmd commands sql query statement statements script code shell exec args argv arguments input payload params parameters cmdline commandline')
const METHOD_KEYS = S('method http_method httpmethod verb')
const MAX_PAYLOAD_CHARS = 1 << 20
const MAX_PAYLOAD_NODES = 5e3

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

const isCodeKey = (k: string): boolean => CODE_KEYS.has(k) || METHOD_KEYS.has(k)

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
    if (++st.nodes > MAX_COPY_NODES) {
      st.hard = true
      return undefined
    }
    if (depth > MAX_COPY_DEPTH) {
      skip(code)
      return undefined
    }
    if (Array.isArray(v)) {
      const len = v.length
      const n = Math.min(len, MAX_ARRAY_COPY)
      if (n < len) skip(code)
      const out: unknown[] = n < len ? new Array<unknown>(len) : []
      for (let i = 0; i < n && !st.hard; i++) out[i] = copy(v[i], depth + 1, code)
      return Object.freeze(out)
    }
    const keys = Object.keys(v)
    const n = Math.min(keys.length, MAX_KEYS_PER_OBJECT)
    if (n < keys.length) skip(code)
    const out: Record<string, unknown> = {}
    for (let i = 0; i < n && !st.hard; i++) {
      const k = keys[i]!
      put(out, k, copy(v[k], depth + 1, code || isCodeKey(k.toLowerCase())))
    }
    return Object.freeze(out)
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
      put(context, k, copy(rawContext[k], 1, isCodeKey(k.toLowerCase())))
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
  chars: number
  nodes: number
  truncated: boolean
  /** Strings under a code-carrying key (command, sql, query, ...) anywhere. */
  keyed: string[]
}

// Collect string values. `code` = target + every extra top-level argument +
// context values under a code-carrying key. `all` = code + every other context
// string. Bounded in depth, node count and size; exceeding a bound is reported
// (and fails closed in classify) rather than silently truncating.
const collectPayload = (snap: ActionSnapshot): CollectState => {
  const state: CollectState = { code: [], all: [], chars: 0, nodes: 0, truncated: false, keyed: [] }
  const walk = (value: unknown, isCode: boolean, depth: number, key: string | undefined, keyed = false): void => {
    if (state.truncated) return
    if (++state.nodes > MAX_PAYLOAD_NODES || depth > MAX_COPY_DEPTH) {
      state.truncated = true
      return
    }
    if (typeof value === 'string') {
      if (value === '') return
      state.chars += value.length
      if (state.chars > MAX_PAYLOAD_CHARS) {
        state.truncated = true
        return
      }
      const text = key !== undefined && METHOD_KEYS.has(key) ? `@method ${value}` : value
      state.all.push(text)
      if (isCode) state.code.push(text)
      if (keyed) state.keyed.push(text)
      return
    }
    if (!isObj(value)) return
    if (Array.isArray(value)) {
      // HARDENING(R-D2): the snapshot keeps a long array's length but only copies a
      // prefix; never iterate the holes.
      const n = Math.min(value.length, MAX_ARRAY_COPY)
      for (let i = 0; i < n && !state.truncated; i++) walk(value[i], isCode, depth + 1, key, keyed)
      return
    }
    for (const k of Object.keys(value)) {
      const lower = k.toLowerCase()
      const ck = CODE_KEYS.has(lower)
      walk(value[k], isCode || ck || METHOD_KEYS.has(lower), depth + 1, lower, keyed || ck)
    }
  }
  for (const k of Object.keys(snap)) {
    if (k === 'action' || k === 'context') continue
    const lower = k.toLowerCase()
    walk(snap[k], true, 0, lower, CODE_KEYS.has(lower))
  }
  // A whole command or statement placed in `action` itself is payload too.
  if (/\s/.test(snap.action)) walk(snap.action, true, 0, 'action')
  const c = ctxOf(snap)
  for (const k of Object.keys(c)) {
    const lower = k.toLowerCase()
    if (lower === 'environment') continue
    walk(c[k], CODE_KEYS.has(lower) || METHOD_KEYS.has(lower), 1, lower, CODE_KEYS.has(lower))
  }
  return state
}

// Remove /* ... */ comment bodies with indexOf (a lazy regex is quadratic on
// "/*/*/*/*...").
const dropBlockComments = (t: string): string => {
  let out = ''
  let i = 0
  for (;;) {
    const open = t.indexOf('/*', i)
    if (open < 0) return out + t.slice(i)
    const close = t.indexOf('*/', open + 2)
    out += t.slice(i, open) + ' '
    if (close < 0) return out
    i = close + 2
  }
}

// ─── SQL ──────────────────────────────────────────────────────────────────────

const SQL_READ_START = /^(select|show|explain|describe|desc|with|values|pragma)\b/
const SQL_WRITE_START = /^(insert|update|delete|drop|truncate|alter|create|grant|revoke|merge|replace|call|exec|execute|copy|load|vacuum|reindex|rename|lock|set|do|upsert|comment|refresh)\s+\S/
const SQL_TAUTOLOGY = /\bwhere\s+(1\s*=\s*1|true|1)\b/

// One SQL statement -> [rank, id, why] or null. rank 2 = CRITICAL, 1 = CAUTION.
const scanSqlStatement = (st: string, loose: boolean): PayloadHit | null => {
  if (/\bdrop\s+(database|schema|keyspace)\b/.test(st)) return [2, 'payload-sql-destructive', 'DROP DATABASE/SCHEMA in payload', true]
  // HARDENING(F12): ALTER is reported as a schema change; ALTER ... DROP is the
  // irreversible kind (no rollback path).
  if (/\balter\s+(table|database|schema|index|column|role|user|system|type|view|sequence)\b/.test(st)) {
    if (/\bdrop\b/.test(st)) return [2, 'payload-schema-change', 'ALTER ... DROP in payload']
    return [1, 'payload-schema-change', 'ALTER statement in payload']
  }
  if (/\bdrop\s+(table|index|view|collection|column|materialized|user|role|trigger|function|procedure|sequence|type|extension|tablespace|constraint|partition|owned)\b/.test(st)) {
    return [2, 'payload-sql-destructive', 'DROP statement in payload']
  }
  if (/\btruncate\s+table\b/.test(st) || /^truncate\s+\S/.test(st)) return [2, 'payload-sql-destructive', 'TRUNCATE in payload']
  if (/\bdelete\s+from\s+\S/.test(st)) {
    if (!/\bwhere\b/.test(st) || SQL_TAUTOLOGY.test(st)) return [2, 'payload-sql-destructive', 'DELETE without a restricting WHERE in payload']
    return [1, 'payload-sql-write', 'DELETE ... WHERE in payload']
  }
  if (/\bupdate\s+\S+\s+set\b/.test(st)) {
    if (!/\bwhere\b/.test(st) || SQL_TAUTOLOGY.test(st)) return [2, 'payload-sql-destructive', 'UPDATE without a restricting WHERE in payload']
    return [1, 'payload-sql-write', 'UPDATE ... WHERE in payload']
  }
  if (/^(grant|revoke)\s+\S/.test(st)) return [2, 'payload-sql-privilege', 'GRANT/REVOKE in payload']
  if (/\b(flushall|flushdb|xp_cmdshell|pg_terminate_backend|lo_export)\b/.test(st) || /\binto\s+(outfile|dumpfile)\b/.test(st)) {
    return [2, 'payload-sql-destructive', 'destructive database command in payload']
  }
  if (/\.(drop|dropdatabase|dropcollection|deletemany|dropindexes|drop_collection|drop_database|delete_many)\s*\(/.test(st)) {
    return [2, 'payload-sql-destructive', 'collection drop / bulk delete call in payload']
  }
  if (SQL_WRITE_START.test(st)) return [1, 'payload-sql-write', 'write statement in payload']
  if (loose && /\.(deleteone|delete_one|updatemany|update_many|updateone|update_one|insertone|insertmany|replaceone|bulkwrite)\s*\(/.test(st)) {
    return [1, 'payload-sql-write', 'write call in payload']
  }
  return null
}

// ─── Shell / CLI ──────────────────────────────────────────────────────────────

const SHELL_WRAPPERS = S('sudo doas env nohup time nice command exec xargs timeout watch busybox then do else sh bash zsh dash ksh eval ssh su chroot nsenter parallel find powershell pwsh cmd python python3 perl ruby node php')
const SHELL_CRIT = S('rm rmdir unlink shred wipefs fdisk sfdisk parted killall pkill kill shutdown reboot halt poweroff userdel deluser del erase rd remove-item clear-content stop-computer restart-computer stop-process format-volume clear-disk')
// Strong enough to believe even outside an executor (strict mode).
const SHELL_CRIT_STRICT = S('shred wipefs mkfs')
const MULTI_CLIS = S('aws gcloud az kubectl oc helm terraform tofu pulumi docker podman npm yarn pnpm pip gh heroku doctl systemctl service redis-cli mongo mongosh vercel wrangler fly flyctl supabase firebase gsutil s3cmd rclone apt apt-get yum dnf brew vault consul nomad eksctl kops')
const SUB_DESTRUCTIVE = S('delete destroy terminate rm rb rmi prune purge uninstall remove drop kill flushall flushdb unpublish revoke wipe erase drain autoremove')
const SUB_DESTRUCTIVE_PREFIX = ['delete-', 'terminate-', 'destroy-', 'remove-', 'deregister-', 'purge-']
const SUB_WRITE = S('apply create update deploy publish push put cp sync mv set patch scale rollout restart install upgrade run exec start stop down up edit replace annotate label cordon import write add commit merge rebase release promote enable disable reset')
const SHELL_READONLY = S('ls cat head tail grep egrep fgrep rg wc pwd whoami id date echo printf ps df du stat file which whereis uname hostname uptime free less more sort uniq cut diff cmp md5sum sha256sum jq yq tree test true false sleep cd type basename dirname realpath readlink nproc lsblk lscpu dig nslookup ping host')
const CLI_READ_SUB = S('status log diff show describe get logs top version explain ps images inspect info ls list blame remote')

const baseName = (w: string): string => {
  const i = w.lastIndexOf('/')
  const b = i >= 0 ? w.slice(i + 1) : w
  return b.endsWith('.exe') ? b.slice(0, -4) : b
}

// One shell command segment -> [rank, id, why] | "readonly" | null.
const scanShellSegment = (seg: string, loose: boolean): PayloadHit | 'readonly' | null => {
  const words = seg.trim().split(/\s+/).filter(Boolean)
  if (words.length === 0) return null
  let i = 0
  let wrapped = false
  while (
    i < words.length &&
    (SHELL_WRAPPERS.has(baseName(words[i]!)) || /^[a-z_][a-z0-9_]*=/.test(words[i]!) || (wrapped && words[i]!.startsWith('-')))
  ) {
    if (SHELL_WRAPPERS.has(baseName(words[i]!))) wrapped = true
    i++
  }
  const cmd = i < words.length ? baseName(words[i]!) : ''
  const rest = words.slice(i + 1)
  const flags = rest.filter((w) => w.startsWith('-'))
  const bases = words.map(baseName)
  if (cmd === 'rm' || (wrapped && bases.includes('rm'))) {
    if (loose || flags.length > 0 || bases.some((w) => /^-[a-z]*[rf]/.test(w))) return [2, 'payload-shell-destructive', 'rm in command payload']
  }
  if (cmd.startsWith('mkfs') || bases.some((w) => SHELL_CRIT_STRICT.has(w) || w.startsWith('mkfs.'))) return [2, 'payload-shell-destructive', 'disk-destroying command in payload']
  if (bases.includes('dd') && words.some((w) => w.startsWith('of='))) return [2, 'payload-shell-destructive', 'dd with an output device in payload']
  if (cmd === 'git') {
    const has = (w: string): boolean => rest.includes(w)
    if (has('push') && rest.some((w) => w === '--force' || w === '-f' || w.startsWith('--force-with-lease') || w === '--delete' || w === '-d' || w === '--mirror' || w.startsWith('+') || w.startsWith(':'))) return [2, 'payload-shell-destructive', 'git force-push / remote delete in payload']
    if (has('reset') && has('--hard')) return [2, 'payload-shell-destructive', 'git reset --hard in payload']
    if (has('clean') && flags.some((f) => f.includes('f'))) return [2, 'payload-shell-destructive', 'git clean -f in payload']
    if (has('branch') && (has('-d') || has('--delete'))) return [2, 'payload-shell-destructive', 'git branch delete in payload']
    if (has('filter-branch') || has('filter-repo') || (has('stash') && (has('drop') || has('clear')))) return [2, 'payload-shell-destructive', 'git history rewrite in payload']
    if (rest.some((w) => CLI_READ_SUB.has(w)) && !rest.some((w) => SUB_WRITE.has(w))) return 'readonly'
    return [1, 'payload-shell-write', 'git command in payload']
  }
  if (MULTI_CLIS.has(cmd)) {
    if (rest.some((w) => SUB_DESTRUCTIVE.has(w) || SUB_DESTRUCTIVE_PREFIX.some((p) => w.startsWith(p)))) return [2, 'payload-shell-destructive', `destructive ${cmd} subcommand in payload`]
    if (rest.some((w) => SUB_WRITE.has(w))) return [1, 'payload-shell-write', `${cmd} write subcommand in payload`]
    if (rest.some((w) => CLI_READ_SUB.has(w) || w.startsWith('describe-') || w.startsWith('list-') || w.startsWith('get-'))) return 'readonly'
    return null
  }
  if (!loose) return null
  // Loose mode (the action is an executor): the first word is a command.
  // A bare destructive verb leading the payload of an executor ("delete namespace x"
  // handed to a kubectl tool) is a destructive subcommand.
  if (SUB_DESTRUCTIVE.has(cmd)) return [2, 'payload-shell-destructive', `'${cmd}' subcommand in command payload`]
  if (SHELL_CRIT.has(cmd) || (wrapped && bases.some((w) => SHELL_CRIT.has(w))) || bases.includes('-delete')) return [2, 'payload-shell-destructive', `'${cmd || 'wrapped command'}' in command payload`]
  if (cmd === 'truncate' || (cmd === 'format' && rest.length > 0)) return [2, 'payload-shell-destructive', `'${cmd}' in command payload`]
  if ((cmd === 'crontab' && flags.includes('-r')) || (cmd === 'iptables' && flags.some((f) => f === '-f' || f === '--flush'))) return [2, 'payload-shell-destructive', `'${cmd}' reset in command payload`]
  if (cmd === 'chmod' || cmd === 'chown') {
    if (flags.some((f) => /^-[a-z]*r/.test(f)) || rest.includes('777') || rest.includes('000')) return [2, 'payload-shell-destructive', `recursive ${cmd} in payload`]
    return [1, 'payload-shell-write', `${cmd} in payload`]
  }
  if (cmd === 'mv' || cmd === 'cp' || cmd === 'tee' || cmd === 'sed' || cmd === 'curl' || cmd === 'wget' || cmd === 'touch' || cmd === 'mkdir' || cmd === 'ln') return [1, 'payload-shell-write', `'${cmd}' in command payload`]
  if (SHELL_READONLY.has(cmd) && !wrapped) return 'readonly'
  return null
}

const worse = (a: PayloadHit | null, b: PayloadHit | null): PayloadHit | null =>
  !a || (b && b[0] > a[0]) ? b : a

// Scan one payload string. Returns { hit: [rank,id,why,dropDb?] | null, readonly }.
const scanText = (raw: string, loose: boolean): { hit: PayloadHit | null; readonly: boolean } => {
  const base = normText(raw).text.toLowerCase().replace(/\$\{?ifs\}?/g, ' ').replace(/[\\'"]/g, '').replace(/`/g, ' ; ')
  // Two readings of comments: bodies kept (MySQL /*! ... */ executes them) and
  // bodies dropped ("DROP /* x */ TABLE", "DROP -- x\n TABLE").
  const variants = [base.replace(/\/\*!?\d*|\*\//g, ' ')]
  if (base.includes('/*') || base.includes('-- ') || base.includes('--\n')) {
    variants.push(dropBlockComments(base).replace(/--(?=\s)[^\n]*/g, ' '))
  }
  let hit: PayloadHit | null = null
  let readonly = true
  let sawCode = false
  for (const v of variants) {
    for (const stRaw of v.replace(/\s+/g, ' ').split(';')) {
      const st = stRaw.trim()
      if (st === '') continue
      const h = scanSqlStatement(st, loose)
      hit = worse(hit, h)
      if (SQL_READ_START.test(st) && !h) sawCode = true
      else if (/\s/.test(st) && !SQL_READ_START.test(st)) readonly = readonly && false
    }
    if (/\|\s*(sudo\s+)?(ba|z|da|k)?sh\b/.test(v)) hit = worse(hit, [2, 'payload-shell-destructive', 'pipe into a shell in payload'])
    if (/>\s*\/dev\/(sd|nvme|hd|disk|mapper)/.test(v) || /:\s*\(\s*\)\s*\{/.test(v)) hit = worse(hit, [2, 'payload-shell-destructive', 'raw device write / fork bomb in payload'])
    if (/\b(rmsync|rmdirsync|unlinksync|rmtree|removedirs|os\.remove|os\.unlink|os\.rmdir|fs\.rm|fs\.unlink|fs\.rmdir|deleteonexit)\b/.test(v)) hit = worse(hit, [2, 'payload-shell-destructive', 'file-removal API call in payload'])
    if (loose) {
      if (/\bbase64\s+(-d|--decode)\b/.test(v)) hit = worse(hit, [2, 'payload-shell-destructive', 'encoded command in payload'])
      if (/@method\s+delete\b/.test(v) || /(^|\s)delete\s+(https?:\/\/|\/)\S/.test(v) || /(-x|--request)\s*delete\b/.test(v)) hit = worse(hit, [2, 'payload-http-delete', 'HTTP DELETE in payload'])
      else if (/@method\s+(post|put|patch)\b/.test(v) || /(^|\s)(post|put|patch)\s+(https?:\/\/|\/)\S/.test(v) || /(-x|--request)\s*(post|put|patch)\b/.test(v)) hit = worse(hit, [1, 'payload-http-write', 'HTTP write method in payload'])
      if (/\b(os\.system|subprocess|child_process|execsync|spawnsync|popen)\b/.test(v) || /\b(eval|exec)\s*\(/.test(v)) hit = worse(hit, [1, 'payload-shell-write', 'nested code execution in payload'])
    }
    const dynamic = v.includes('>') || v.includes('$')
    let shellRead = !dynamic
    let shellSaw = false
    for (const seg of v.split(/[;|&\n(){}]+/)) {
      const r = scanShellSegment(seg, loose)
      if (r === 'readonly') shellSaw = true
      else if (r) hit = worse(hit, r)
      else if (seg.trim() !== '') shellRead = false
    }
    // Recognised as read-only when it reads as SQL reads or as allow-listed shell.
    if (shellRead && shellSaw) {
      sawCode = true
      readonly = true
    }
  }
  return { hit, readonly: !hit && sawCode && readonly }
}

const snapCli = (snap: ActionSnapshot): string | null => {
  for (const t of an(snap).tokens) if (t === 'git' || MULTI_CLIS.has(t)) return t
  return null
}

/**
 * Scan a classify() snapshot's payload. `loose` (the action is an executor)
 * scans every string with the full rule set; otherwise only code-carrying
 * strings are scanned with the strict subset.
 */
export const scanPayload = (snap: ActionSnapshot, loose: boolean): PayloadScan => {
  const p = collectPayload(snap)
  const texts = loose ? p.all : p.code
  let hit: PayloadHit | null = null
  let codeStrings = 0
  let readonlyStrings = 0
  const codeSet = new Set(p.code)
  // When the tool *is* a CLI ({action:'git', target:'push --force'}) the payload is
  // only the argument list; re-read it with the CLI name in front.
  const cli = loose ? snapCli(snap) : null
  for (const t of texts) {
    const r = scanText(t, loose)
    hit = worse(hit, r.hit)
    if (cli && codeSet.has(t)) hit = worse(hit, scanText(`${cli} ${t}`, loose).hit)
    if (codeSet.has(t)) {
      codeStrings++
      if (r.readonly) readonlyStrings++
    }
  }
  return {
    hit,
    truncated: p.truncated,
    empty: p.code.length === 0,
    // Every code-carrying string must be positively recognised as read-only.
    readonly: !hit && !p.truncated && codeStrings > 0 && readonlyStrings === codeStrings,
    texts,
    keyed: p.keyed,
  }
}
