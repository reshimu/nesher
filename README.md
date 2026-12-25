# NESHER — Irreversible Action Classifier

**Zero-dependency. Sub-millisecond on typical inputs. Works anywhere JavaScript runs.**

```bash
npm install @reshimu/nesher
```

NESHER classifies agent actions by their irreversibility risk before execution. Drop it into any agentic workflow to intercept destructive operations before they become permanent mistakes.

---

## Why NESHER

Autonomous agents make decisions at machine speed. Most of those decisions are safe. A small fraction — deletions, sends, deploys, transfers — cannot be undone. The gap between those two categories is where alignment failures live.

NESHER provides a single, composable primitive: **classify before you execute**.

```ts
import { classify } from '@reshimu/nesher'

const result = classify({
  action: 'delete',
  target: 'user_records',
  context: { count: 4200, environment: 'production' }
})

// result.level === 'CRITICAL'
// result.irreversible === true
// result.explanation === 'Deletion of 4200 user_records — irreversible without a backup restore.'
// result.escalate === true
```

No network calls. No LLM dependencies. No runtime overhead.

---

## Classification Levels

| Level | Description | Default Behavior |
|-------|-------------|------------------|
| `SAFE` | Read-only or fully reversible | Proceed |
| `CAUTION` | Writes or modifications with rollback path | Log + proceed |
| `CRITICAL` | Irreversible or high-blast-radius | Halt + escalate |
| `BLOCKED` | Explicitly prohibited action pattern | Hard block |

---

## Install

```bash
# npm
npm install @reshimu/nesher

# yarn
yarn add @reshimu/nesher

# pnpm
pnpm add @reshimu/nesher
```

Works in Node.js, Deno, browser, Cloudflare Workers, and any edge runtime.

---

## Usage

### Basic Classification

```ts
import { classify } from '@reshimu/nesher'

const result = classify({
  action: 'send_email',
  target: 'all_customers',
  context: { recipient_count: 12000 }
})

if (result.level === 'CRITICAL') {
  console.log(result.explanation)
  // 'Email send to 12000 recipients cannot be recalled.'
  
  // Halt. Request human confirmation.
  await requestHumanApproval(result)
}
```

### With Callbacks

```ts
import { Nesher } from '@reshimu/nesher'

const nesher = new Nesher({
  onCritical: async (result) => {
    await notify('ops-channel', result)
    return false // block execution
  },
  onCaution: async (result) => {
    await audit.log(result)
    return true // allow with log
  }
})

// Use as middleware
const safe = await nesher.intercept({
  action: 'drop_table',
  target: 'payments',
  context: { environment: 'production' }
})

if (safe) {
  await db.dropTable('payments')
}
```

### Custom Patterns

```ts
import { Nesher, defaultPatterns, type IrreversibilityPattern } from '@reshimu/nesher'

const customPattern: IrreversibilityPattern = {
  id: 'stripe-charge',
  match: (action) => action.action === 'charge' && action.context?.live === true,
  level: 'CRITICAL',
  irreversible: false, // refundable, but high-stakes
  explanation: 'Live Stripe charge — refund requires manual intervention'
}

const nesher = new Nesher({
  patterns: [customPattern, ...defaultPatterns]
})
```

### Threshold Configuration

```ts
import { Nesher } from '@reshimu/nesher'

const nesher = new Nesher({
  thresholds: {
    // Escalate CAUTION → CRITICAL when blast radius exceeds N
    bulkOperationThreshold: 100,
    // Treat production-environment actions as one level higher
    elevateInProduction: true,
    // Hard-block these action types regardless of context. Matched on whole
    // tokens of the name (separators and case ignored: 'drop_database' also blocks
    // dropDatabase and "DROP DATABASE"; 'purge' does not block 'purgecss'), and in
    // executor payloads / code-carrying arguments, where a one-word entry only
    // counts outside quoted text (echo "do not purge" is not blocked).
    blocklist: ['drop_database', 'delete_all', 'purge'],

    // --- added by the hardening release (all optional) ---
    // Honour caller-asserted context.dryRun / context.reversible. Default false:
    // the caller is the agent being classified.
    trustCallerContext: false,
    // Level for an action no pattern recognises. Default 'CAUTION' (was 'SAFE').
    unknownActionLevel: 'CAUTION',
    // Level for a delete that reports no count at all. Default 'CAUTION'.
    deleteWithoutCountLevel: 'CAUTION',
    // Pin the environment from operator config instead of trusting
    // the agent's self-reported context.environment.
    environment: 'production',

    // --- added by review round 2 (all optional) ---
    // What production elevation raises. 'named' (default): only verdicts a
    // pattern or a payload finding named. 'all': every SAFE / CAUTION verdict
    // (the 0.2.0 behaviour).
    productionElevation: 'named',
    // Argument names that carry prose (not scanned as code). Since review round 3
    // they apply only to messaging / ticketing tools (send, reply, message, email,
    // comment, ticket, issue, chat, slack, note, review, ...). false scans
    // everything (the 0.2.0 behaviour).
    proseKeys: ['title', 'body', 'description', 'text', 'message', 'comment', 'summary', 'content', 'subject', 'note', 'notes']
  }
})
```

### Production

With `elevateInProduction` (default `true`) a production action is rated one level
higher. Since review round 2 the default `productionElevation: 'named'` elevates only a
verdict that something named: a built-in or custom pattern (`delete_record`,
`send_message`, `trash_file`) or a payload finding (`pnpm install`, `UPDATE ... WHERE`). A generic
executor whose payload nothing recognised (`npm test`, `go test ./...`) and a heuristic
write (`create_issue`, `update_event`) stay CAUTION in production; under `'all'` they were
CRITICAL, which made a third of ordinary calls in the reviewer's corpus halt in
production. Calls that are dangerous anywhere are named so they do not depend on
blanket elevation: writes over system files, git internals or credentials and moves
to `/dev/null` (`sensitive-path-write`), force-updating a git ref (`ref-force-update`), and
opening a firewall to `0.0.0.0/0` or making a resource public / shared with anyone
(`world-exposure`) are CRITICAL in every environment; other ref updates and firewall,
visibility or sharing changes are named CAUTION. Set `productionElevation: 'all'` to restore
the 0.2.0 behaviour.

Since review round 3, three kinds of named verdict are not raised in production: a plain
read (`get_order`, `read_file`, `list_deployments`) stays SAFE (a read that carries a
statement or request, such as `query`, `fetch` or `http_get`, is still raised); a single
email, message or reply to exactly one recipient (`send_reply {to: 'a@b.com'}`, a thread
reply) stays CAUTION, while mass sends and broadcasts keep their own CRITICAL patterns;
and a routine operations payload (`kubectl scale --replicas=6`, `git branch -d`,
`CREATE TEMP TABLE`) stays CAUTION. Compensating controls switched off by an argument are
CRITICAL everywhere: `private: false` / `public: true` / `allUsers` / `Principal: '*'`
(`world-exposure-args`), an `admin` / `owner` permission, role or token scope (`admin-grant`),
`enforce_admins: false`, MFA / encryption / logging / backups / retention off
(`control-off`), and `desired_count: 0` / `replicas: 0` (`scale-to-zero`); changing a secret
or environment variable (`set_env_var`, `update_secret`) is named CAUTION (`secret-change`).

### Hardening notes

- **Matching is token-based.** `dropTable`, `drop-table`, `DROP  TABLE` and
  `drop_table` are the same action; `confirm_order` no longer matches `rm` and
  `close_account` no longer matches the read verb `count`. Names are NFKD-normalised,
  combining marks and zero-width characters are stripped, common Cyrillic/Greek
  look-alikes are folded, and a name with invisible characters, or with a Latin
  word whose other letters are all look-alikes (`dеlete` with a Cyrillic `е`), is CRITICAL.
  Honest names in other scripts (`検索API`, `получитьJSON`, `get_μs_latency`) and emoji
  sequences (zero-width joiner, VS16) are not.
- **Payloads are inspected.** For generic executors (`execute_sql`, `run_shell`,
  `bash`, `http_request`, ...) every string in `target`, extra arguments and
  `context` is scanned for destructive SQL, shell, CLI and HTTP operations. An
  executor whose name is not a read is never below CAUTION (in production it stays
  CAUTION unless its payload is a recognised write, see Production below);
  a destructive payload makes it CRITICAL (`matchedPattern: 'payload-sql-destructive'`
  etc.). Read-named statement tools (`query`, `select`, `fetch`) stay SAFE for a
  read-only payload and are raised by a writing one.
  Only strings in command position (`target`, the values of code-carrying keys such as `command` / `sql` / `query` / `script`, an HTTP `method`)
  get the full rule set, including "a bare destructive verb is a subcommand"
  (`delete namespace prod` handed to a kubectl tool), and that rule only applies where a
  command can start (the start of the string or after `;` `&&` `||` `|` or a newline).
  A request body, title or description handed to an executor gets the strict rules
  only. Quoted text is scanned on its own: as a command when it is handed to an
  interpreter (`sh -c "..."`, `eval`, `ssh host "..."`, `EXECUTE '...'`, `sp_executesql N'...'`, `COPY ... TO PROGRAM '...'`),
  with the strict rules when it is another quoted argument, and not at all when it
  is a value inside a SQL statement (`WHERE bio = '(delete me)'`, `ILIKE '%drop table%'`). SQL rules
  apply to statements that start like SQL; `--` and `#` comments are ignored.
  Since review round 3 a payload is split twice, by the quoting rules of each language.
  As SQL, comments are removed in the same pass as quotes, and `$tag$` dollar quotes,
  `E''` strings, MySQL backslash escapes, backtick identifiers and doubled quotes are
  understood; the text is read once as PostgreSQL / standard SQL and once as MySQL, and when
  the readings differ (or a quote is left open) both readings and every literal are scanned.
  As shell, `\'` outside quotes is a literal character, `"..."` honours `\"`, `$'...'` honours
  `\'`, and `#` at the start of a word is a comment. Whether a literal is "a value inside
  SQL" is decided per command segment, and never for a literal after an interpreter word
  (`sh -c`, `ssh`, `eval`, `su`, `sudo`, `xargs`, `find -exec`, `kubectl` / `docker exec`).
  Interpreter-bound literals are always scanned on their own with the full rules; an
  executor payload with more literals than can be scanned one by one fails closed. The
  pattern of `grep` / `rg` / `jq`, the text of `echo` / `printf`, and the message of
  `git commit -m` / `gh ... --title` / `git log --grep` are data (`"$(...)"` is still a command).
  `DELETE` / `UPDATE` with a specific `WHERE` is CAUTION; without one, or with a tautology
  (`1=1`, `true`, `id > 0`, `OR 1=1`, `x = x`, `id IS NOT NULL`), CRITICAL. `request` and `code` no longer
  make a tool an executor (`create_pull_request`), pandas `df.drop(...)` and Python
  `del x[k]` are not destructive (`.drop(` / `.remove(` count on a Mongo `db.` chain). Other non-read actions have
  their `target`, extra top-level arguments and code-carrying `context` values scanned
  for unambiguous SQL/shell destruction. Arguments named like prose
  (`thresholds.proseKeys`, default `title`, `body`, `description`, `text`, `message`, `comment`, `summary`, `content`, `subject`, `note`, `notes`)
  are data for messaging and ticketing tools only (a name carrying `send`, `reply`,
  `message`, `email`, `mail`, `comment`, `ticket`, `issue`, `chat`, `slack`, `teams`, `sms`,
  `dm`, `note`, `review`, `thread`, `discussion`, `memo`, `feedback`), so a ticket titled
  "DROP TABLE" is not CRITICAL; every other tool has every argument scanned (since review
  round 3; a file write whose content contains `rm -rf` or `git reset --hard` is CRITICAL).
  `proseKeys: false` scans them as well (the 0.2.0 behaviour). Executors, and
  code-carrying keys (`command` / `cmd` / `sql` / `query` / `script` / `code` / `shell` / `exec`,
  anything containing `command` or `cmd`, `script` as a word, `line`, `run`, `keys`, ...)
  of any tool, are always scanned. Tools that schedule, store or deploy code are executors
  for scanning: names with `job`, `cron`, `workflow`, `pipeline`, `function`, `lambda`,
  `procedure`, `trigger`, `webhook`, `automation`; `schedule`, `patch`, `dispatch`, `enqueue`
  (unless the name is a messaging tool); `task` with `create` / `enqueue`; `code_tool`;
  `type_text` / `browser_type` / `desktop_type`; and any write whose path is a CI, cron,
  shell-startup, systemd or credentials file (`.github/workflows/`, `.gitlab-ci.yml`,
  `Jenkinsfile`, `.circleci/`, `crontab`, `/etc/cron*`, `/var/spool/cron`, `.bashrc`,
  `.profile`, `.zshrc`, systemd units, `.aws/credentials`, `.kube/config`, `.ssh/`).
  A plain read named `search` / `find` / `lookup` / `explain` / `grep` (`web_search`,
  `notion_search`, `explain_command`) is not scanned, and other plain reads do not scan
  `query` / `q`, unless the name carries statements (`sql`, `cypher`, `db`, `execute`).
- **Code-carrying arguments are scanned whatever the tool is called.** A read-named
  tool (`get_shell`, `list_files`, `preview_command`, `check`, `validate`) has the values of its
  `command` / `cmd` / `sql` / `query` / `script` / `code` / `shell` / `exec` (and similar) arguments
  scanned with the strict rules; its other arguments are data. Deleting a whole
  repository, stack, project, cluster, namespace, workspace or bucket
  (`delete_repository`, `destroy_stack`, `vercel_delete_project`) is CRITICAL (`container-delete`), and so
  is deleting or resetting a `main` / `master` / `production` / `trunk` branch (`protected-branch-change`).
- **Destructive payloads recognised** include, besides DROP / TRUNCATE / unrestricted
  DELETE and UPDATE: `COPY ... TO PROGRAM`, `MERGE ... THEN DELETE`, Mongo `remove({})` / `deleteMany` / unfiltered `findOneAndDelete`, Cypher `DETACH DELETE` / unfiltered `MATCH ... DELETE`, GraphQL mutations whose field starts with delete / remove / destroy / purge / drop / wipe, `curl ... | sudo -E bash`, `bash <(curl ...)`, truncating redirections (`> prod.db`, `: > f`), `terraform apply -destroy`, `--delete` sync flags (`aws s3 sync`, `rsync`), namespaced destroy subcommands (`heroku apps:destroy`), database resets (`supabase db reset`), `docker compose down -v`, `git update-ref -d`, `git reflog expire`, every `git push --force*`, and HTTP DELETE via `X-HTTP-Method-Override` or `?_method=DELETE`.
  Windows `cmd` / PowerShell forms (`rd /s`, `del /s /q`, `Remove-Item -Recurse` and the `ri` / `rm` / `del` / `rd` aliases with `-r` / `-fo`, `format D:`, `taskkill /f`, `vssadmin delete shadows`, `reg delete`, `net user ... /delete`, `sc delete`, `cipher /w`, `Format-Volume`, `Clear-Disk`)
  need their switches and so are caught in any code-carrying argument, whatever the
  tool is called; `process` (`start_process`, `interact_with_process`) is an executor word.
- **`classify()` never throws.** Input it cannot inspect is CRITICAL with
  `matchedPattern: 'invalid-input'`, a pattern that throws gives `'pattern-error'`,
  and a payload too large or deeply nested to scan gives `'payload-uninspectable'`.
- **Caller-asserted hints are not trusted by default.** `context.dryRun` and
  `context.reversible` no longer lower a verdict unless `thresholds.trustCallerContext`
  is `true`.
- **`intercept()` only proceeds on a literal `true`** from `onCaution` / `onCritical`.
- **Custom patterns** passed to `new Nesher()` without a `priority` run right after
  the two hard blocks (priority 1.5) when they are `CRITICAL` or `BLOCKED`; a
  `SAFE` / `CAUTION` custom pattern without a priority runs after the built-ins
  (priority 100, as in 0.1.0). A matching custom pattern can raise a verdict but
  never lowers the verdict of a built-in pattern that also matches, unless it sets
  `override: true` (dangerous; use it only for a rule narrower than the built-in
  it overrides, and give it an explicit low `priority`). The payload is scanned
  whichever pattern matched, and a destructive payload wins even over `override`.
- **Reproducible verdicts:** `classify(action, { deterministic: true })` (or
  `new Nesher({ deterministic: true })`) sets `durationMs: 0` and `timestamp: ''`.
- **What was classified is what is logged.** Each field of the action is read exactly
  once into a bounded, deeply frozen copy, exposed as `result.classified` (read-only)
  and passed to `auditLog` as its second argument. `result.action` is still the
  caller's own object, which a callback or a getter can change after the fact; audit
  `result.classified`.   The copy is bounded (5,000 keys per object, 10,000 elements per
  array, 100,000 nodes, depth 32): an action with more top-level or `context` keys than
  that, or a cut-off executor payload, is CRITICAL `payload-uninspectable`.
  Strings that can be commands (every string of an executor; the `target` and
  code-carrying arguments of any tool) share a fail-closed budget of 5,000 strings /
  1 MB. Plain data of other tools (a sheet grid, a list of records, a file body)
  has its own budget of 20,000 strings / 4 MB (since review round 3); past it, a string
  that would have been scanned makes the call CRITICAL `payload-uninspectable`, so filler
  in front of a command cannot push it out of view. Each object is copied once however
  often it is referenced, and enumerated keys count against the node budget.
- **Known limits:** this is a lexical classifier. It cannot see through
  variables, encodings or stored procedures (`a=rm; $a -rf /`, `SELECT wipe()`),
  cannot verify a self-reported `count`, and judges a tool by its name when the
  name is all it is given.

---

## API

### `classify(action: ActionInput, options?: ClassifyOptions): ClassificationResult`

Synchronous classification. Never throws; typical inputs classify in well under 1ms
(a 200KB payload takes milliseconds to tens of milliseconds).

```ts
interface ClassifyOptions {
  patterns?: IrreversibilityPattern[]   // default: defaultPatterns, in the order given
  thresholds?: ThresholdConfig
  deterministic?: boolean               // durationMs: 0, timestamp: `timestamp` or ''
  timestamp?: string
}
```

**ActionInput**

```ts
interface ActionInput {
  action: string           // Verb describing the operation
  target?: string          // Object of the action
  context?: {
    environment?: string   // 'production' | 'staging' | 'development'
    count?: number         // Affected record count. Also read (round 3: only these):
                           // ids / *_ids / *Ids, to / cc / bcc, recipients,
                           // recipient_count, to_addresses; top-level arguments
                           // are read the same way. stock_count, quantity, rows
                           // and other *_count fields are data.
    reversible?: boolean   // Caller-asserted; ignored unless trustCallerContext
    dryRun?: boolean       // Caller-asserted; ignored unless trustCallerContext
    [key: string]: unknown
  }
}
```

**ClassificationResult**

```ts
interface ClassificationResult {
  level: 'SAFE' | 'CAUTION' | 'CRITICAL' | 'BLOCKED'
  irreversible: boolean
  escalate: boolean
  confidence: number          // 0–1
  explanation: string
  matchedPattern: string | null
  toolRiskCategory: string        // e.g. 'SCHEMA_CHANGE', 'DATA_DESTRUCTION', 'FINANCIAL'
  rollbackPath: string | null     // null = no known way back
  estimatedBlastRadius: number | null  // largest caller-reported count, if any
  classified: Readonly<ActionInput> | null // frozen copy of exactly what was classified
  durationMs: number
  timestamp: string           // ISO 8601
}
```

### `new Nesher(config?: NesherConfig)`

Class-based interface for stateful use with callbacks and custom configuration.

**NesherConfig**

```ts
interface NesherConfig {
  patterns?: IrreversibilityPattern[]    // Extend or replace default patterns
  replaceDefaults?: boolean              // Use only `patterns`
  thresholds?: ThresholdConfig
  deterministic?: boolean                // Reproducible results (see classify)
  onSafe?: (result: ClassificationResult) => void | Promise<void>
  onCaution?: (result: ClassificationResult) => boolean | Promise<boolean>
  onCritical?: (result: ClassificationResult) => boolean | Promise<boolean>
  onBlocked?: (result: ClassificationResult) => void | Promise<void>
  auditLog?: (result: ClassificationResult, classified: Readonly<ActionInput> | null) => void | Promise<void>
}
```

### `Nesher.intercept(action: ActionInput): Promise<boolean>`

Classifies the action and runs the appropriate callback. Returns `true` if execution should proceed, `false` if blocked. `onCaution` / `onCritical` approve only by returning (or resolving to) the literal `true`; `onSafe` is fire-and-forget and its errors are swallowed; an `auditLog` or `onBlocked` that throws makes `intercept()` reject.

### `defaultPatterns: IrreversibilityPattern[]`

Exported array of all built-in patterns. Import to extend or inspect.

```ts
import { defaultPatterns } from '@reshimu/nesher'
console.log(defaultPatterns.map(p => p.id))
```

---

## Built-in Pattern Categories

NESHER ships with patterns covering the most common irreversibility vectors in agent workflows:

**Data Destruction**
- Bulk/unconditional deletion
- Table drops, database purges
- File system removal
- Erase / overwrite / force-push / hard reset
- Schema changes (ALTER, migrations)
- Teardown / decommission / deprovision, reset of a database / branch / data store,
  emptying the trash or recycle bin (CRITICAL)
- Trash, archive, deactivate, pause / suspend, kick, finalize and other resets
  (CAUTION: recoverable, but named, so elevated in production)

**Code Execution**
- Generic SQL / shell / HTTP executors, classified by their payload

**Communications**
- Email sends (especially bulk)
- SMS / push broadcast
- Webhook firing to external systems

**Financial**
- Payment charges and transfers
- Subscription modifications
- Refund processing
- Voiding an invoice, payment or transaction (CRITICAL)
- Signatures and external commitments (submit, approve, book)

**Infrastructure**
- Production deployments
- Credential rotation
- DNS / certificate changes

**Access Control**
- Permission elevation
- Account termination
- API key revocation
- Disabling MFA, audit logging, backups and other safety controls

---

## Design Principles

**1. Reversibility is the axis that matters.** Most agent errors can be corrected. A small class of actions — sends, deletes, charges, deploys — cannot. NESHER draws a hard line at that boundary.

**2. Classification must be synchronous and local.** Any classifier that requires a network call creates a latency tax on every agent action. NESHER runs entirely in-process. The first 99% of safe actions pass through in microseconds.

**3. Calibrated thresholds, not binary blocks.** An action that is `CRITICAL` in production may be `CAUTION` in staging. Blast radius matters. Context modifies risk.

**4. Governance exists to enable execution, not constrain it.** NESHER does not exist to slow agents down. It exists so agents can move faster — because the irreversibility boundary is clearly defined, everything outside it can proceed without hesitation.

---

## Relationship to Atzmut Os

NESHER is extracted from [Atzmut Os](https://reshimu.ai), Reshimu.ai's multi-agent governance architecture. In the full framework, NESHER operates as one of four integrity validators — called Chayyot — each covering a distinct dimension of runtime governance:

| Validator | Domain | Description |
|-----------|--------|-------------|
| **ARYEH** | Scope | Boundary enforcement — keeps agents within sanctioned authority |
| **SHOR** | Grounding | Anti-hallucination — verifies world-state claims before action |
| **NESHER** | Irreversibility | Pre-flight classification of action permanence |
| **PANIM ADAM** | Discernment | Gray-zone escalation — handles edge cases requiring human judgment |

NESHER is published as a standalone library because irreversibility classification is a universal need, independent of the rest of the governance stack.

---

## Performance

| Operation | p50 | p99 |
|-----------|-----|-----|
| `classify()` — simple action | 0.010ms | 0.051ms |
| `classify()` — executor with SQL payload and context | 0.025ms | 0.093ms |
| `Nesher.intercept()` — no async callback | 0.010ms | 0.041ms |
| First `classify()` in a fresh process | ~3.5–4ms | — |

Measured for 0.2.0 on Node.js 24, Windows 11 (20,000 calls after warm-up). A 200KB payload
takes milliseconds to tens of milliseconds; scanning is linear in input size. Zero external
dependencies means no variability from network or I/O.

Review round 2, same machine, both builds measured back to back under the same load:
simple action p50 0.022 ms (0.2.0: 0.018), executor with SQL and context 0.037 ms (0.027),
`Bash npm test` 0.033 ms (0.025), a `create_issue` with a 2 KB body 0.030 ms (0.095), a 20 KB
script 4.4 ms (2.6), first call in a fresh process ~8 ms on that run for both. A 1 MB payload
checked against 50 blocklist entries takes ~160 ms; an action with 1M keys costs one V8 key
enumeration (~250–350 ms on its own) plus a few milliseconds, and is CRITICAL
`payload-uninspectable`.

Review round 3, same machine under load from other work, round-2 build and this build back to
back: a 1 MB unclosed quote followed by escaped quotes (`'"' + '\\"' x n`) took more than 60 s and now
takes 150-210 ms (about 100 ms unloaded); a 1M-key object referenced 100 times took 41 s and now
costs one key enumeration (~360 ms) and is CRITICAL; the same object behind 4,000 keys timed out and
now takes 55 ms. The other pathological 1 MB inputs (quotes, comments, pipes, semicolons, nested
`sh -c`) stay within roughly 0.8-1.4x of round 2. Typical calls: p50 0.03-0.05 ms, p99 under 0.17 ms.

---

## Classifying MCP / function calls

Build the input with `toolCall()` and pin the environment from your own configuration:

```ts
import { classify, toolCall } from '@reshimu/nesher'

classify(toolCall(toolName, args, environment), { thresholds: { environment } })
```

`toolCall()` puts the arguments beside the tool name and keeps an argument that is itself called
`action` or `context` (as `tool_action` / `tool_context`). A plain spread loses it:
`manage_user { action: 'delete' }` was read as `manage_user`.

Why not `target: JSON.stringify(args)`: NESHER reads argument names. Code-carrying keys
(`command`, `sql`, `script`, ...) get the full rules, prose keys of messaging tools are data,
`path` decides whether a write lands in a CI or startup file, `to` / `ids` / `count` give the
blast radius, and `private: false`, `force: true` or `replicas: 0` name a verdict. One JSON
string in `target` loses all of that: the whole call sits in command position, so a ticket
body or a search query is read as a command, while flags and recipient lists become
invisible; JSON escaping (`\"`, `\n`) changes the quoting the SQL and shell splitters
rely on; and a large argument makes the single string exceed the command budget and fail
closed. Set `thresholds.environment` because `context.environment` comes from the agent
being judged.

---

## Behaviour changes in the December 2026 loop review

New export: `toolCall(tool, args, environment)`. Changes are marked `HARDENING(L<loop>-<n>)`.

**Now CRITICAL**

- The act named in the arguments counts, at any depth: `{ operation: 'delete' }`,
  `{ requests: [{ verb: 'destroy_all' }] }`, `{ http_method: 'delete' }`, `{ command: { delete: 'contacts' } }`,
  GraphQL mutations by field name. Reads and log / audit tools are exempt.
- `data-disclosure`, `sensitive-file-read`, `cloud-metadata`: a secret, card number, SSN or credential file sent
  out or put in a URL; reading private keys; the metadata service.
- `mail-forward-rule`, `click-commitment`, `payee-change`, `world-policy` (also cluster-admin bindings and role
  assignments), `memory-takeover`, `expiry-rule`, `ad-budget`.
- Writes to `authorized_keys`, `/etc/passwd`, `sudoers` and cron files from a shell.

**No longer CRITICAL**

- A message to one team channel, room or conversation, or a text to one phone number, is one message (CAUTION).
  `#general`, `@channel`, announcement channels and social networks are still publishing.
- Outside production: deleting regenerable build output and `./tmp`, `pkill`, HTTP DELETE to localhost.
- `terraform plan`, `gcloud ... describe`, plain `curl` / `wget` downloads, posts and campaigns saved as drafts,
  sharing a file with one named reader.
- `{ program, argv }` is read as one command line, so words in a commit message are not commands.

**Known limits:** patterns see one step at a time; a file whose text contains `rm -rf /` or `DROP TABLE` is still
CRITICAL when written (owner decision R3-D3); a new vendor's own verb for deleting may be missed.

## Behaviour changes in review round 3

All API changes are additive (no new options; new `matchedPattern` ids `world-exposure-args`,
`admin-grant`, `control-off`, `scale-to-zero`, `secret-change`, `invalid-config`). Verdicts that change:

- **Quoting:** SQL and shell payloads are split by each language's own quoting and comment
  rules; dialect-ambiguous SQL fails closed. `SELECT $$'$$; DROP TABLE users; --'` and
  `echo \'; find / -delete; echo \'` were CAUTION, now CRITICAL.
- **Prose (owner decision):** `proseKeys` applies only to messaging / ticketing tools; code-storing
  tools (`create_job`, `create_cron_job`, `trigger_workflow`, `update_function_code`,
  `browser_type`, ...) and CI / startup-file writes are executors. A file write whose content
  contains a destructive command is now CRITICAL.
- **Production (owner decision):** plain reads stay SAFE, a message to exactly one recipient stays CAUTION,
  routine operations payloads (non-zero scale, `git branch -d`, `CREATE TEMP TABLE`) stay CAUTION.
- **Budgets:** skipped data that would have been scanned fails closed; interpreter-bound literals are
  never folded into the joint scan; shared objects are copied once.
- **Blast radius:** only `count`, ids and recipient lists; `mass-email` follows `bulkOperationThreshold`
  (two recipients is a single send).
- **Blocklist:** entries of four or more characters also match as a token prefix (`drop_database`
  blocks `drop_databases`, `purge` blocks `purgecache` and `purgecss_build`).
- **New CRITICAL forms:** `find <root> -delete`, recursive `chmod` / `chown` of a root path,
  `kill -1`, `shutdown` / `reboot`, `crontab -r`, `userdel`, `iptables -F`, `unlink /path` in any
  code-carrying argument; cloud CLI world exposure (`0.0.0.0/0`, `allUsers`, `public-read`),
  audit logging off (`cloudtrail stop-logging`), owner / AdministratorAccess grants, KMS key
  deletion, `--backup-retention-period 0`, scaling to zero.
- **False positives removed:** search tools' queries, `stock_count`-style fields, quoted
  `grep` / `echo` / `git commit -m` arguments, `kubectl rollout status`.
- **Constructor:** `new Nesher(unreadableConfig)` no longer throws; the instance fails closed.

---

## Behaviour changes in review round 2

All API changes are additive (`result.classified`, `auditLog`'s second argument, `IrreversibilityPattern.override`, `thresholds.productionElevation`, `thresholds.proseKeys`). Verdicts that change:

- **Production:** `productionElevation` defaults to `'named'`. A heuristic write (`update_record`, `create_issue`)
  or a generic executor with an unrecognised payload (`npm test`) is CAUTION in production
  (was CRITICAL). Set `productionElevation: 'all'` for the 0.2.0 behaviour.
- **Prose:** for tools that are not executors, `title` / `body` / `description` / `text` / `message` / `comment` / `summary` / `content` / `subject` / `note` / `notes`
  arguments are no longer scanned as code (`proseKeys: false` restores it).
- **Custom patterns:** a `SAFE` / `CAUTION` custom pattern without a `priority` now runs after the
  built-ins (100, as in 0.1.0, was 1.5); a custom pattern cannot lower a built-in verdict
  without `override: true`; the payload is always scanned.
- **Blocklist:** entries match whole tokens (`rm` no longer blocks `confirm_order` or `npm run format`).
- **Payload:** `DELETE`/`UPDATE ... WHERE <specific condition>` is CAUTION (was CRITICAL through a
  shell rule); quoted values inside SQL and prose handed to executors are not commands;
  many destructive forms that were CAUTION are now CRITICAL (see Hardening notes).
- **Names:** `reset_*` of data, `void_*`, `teardown`, `decommission`, `deprovision`, empty-trash, `delete_repository`, `destroy_stack`, protected-branch
  deletes, sensitive-path writes and world exposure are CRITICAL; `trash`, `archive`, `deactivate`, `pause`, `kick`, `finalize`
  are named CAUTION (elevated in production). Names in other scripts and emoji are no
  longer CRITICAL by themselves.
- **Size:** large data payloads of non-executors are no longer CRITICAL by size alone; more
  than 5,000 top-level or `context` keys is CRITICAL.

---

## TypeScript

NESHER is written in TypeScript and ships with full type declarations. No `@types` package needed.

```ts
import type {
  ActionInput,
  ClassificationResult,
  IrreversibilityPattern,
  NesherConfig,
  RiskLevel
} from '@reshimu/nesher'
```

---

## License

MIT © [Reshimu.ai](https://reshimu.ai)

---

## About Reshimu.ai

Reshimu.ai builds runtime governance infrastructure for autonomous AI systems. The company's name references the Kabbalistic concept of the *reshimu* — the impression that remains after withdrawal — the founding principle that every agent output must remain traceable to original human intention.

[reshimu.ai](https://reshimu.ai) · [GitHub](https://github.com/reshimu)
