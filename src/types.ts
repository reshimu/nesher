/**
 * NESHER — Irreversible Action Classifier
 * @reshimu/nesher
 *
 * Core type definitions.
 */

// ─── Risk Level ───────────────────────────────────────────────────────────────

/**
 * Classification levels in ascending order of risk.
 *
 * SAFE     — Read-only or fully reversible. Proceed without interruption.
 * CAUTION  — Writes or modifications with a rollback path. Log and proceed.
 * CRITICAL — Irreversible or high blast-radius. Halt and escalate.
 * BLOCKED  — Explicitly prohibited. Hard block regardless of context.
 */
export type RiskLevel = 'SAFE' | 'CAUTION' | 'CRITICAL' | 'BLOCKED'

// ─── Action Input ─────────────────────────────────────────────────────────────

/**
 * Describes an agent action to be classified before execution.
 */
export interface ActionInput {
  /**
   * Verb describing the operation. Examples: 'delete', 'send_email',
   * 'deploy', 'charge', 'drop_table', 'read', 'query'.
   */
  action: string

  /**
   * Object of the action. Examples: 'user_records', 'all_customers',
   * 'payments_db', 'production_cluster'.
   */
  target?: string

  /**
   * Additional context that modifies risk assessment.
   */
  context?: ActionContext
}

export interface ActionContext {
  /**
   * Execution environment. 'production' elevates risk level.
   */
  environment?: 'production' | 'staging' | 'development' | 'test' | string

  /**
   * Number of records, recipients, or items affected.
   * High counts elevate bulk operations to CRITICAL.
   */
  count?: number

  /**
   * Caller-asserted reversibility hint. When true, may lower risk level
   * for ambiguous actions. Does not override BLOCKED patterns.
   */
  reversible?: boolean

  /**
   * Whether a dry-run / preview mode is active.
   * When true, CRITICAL actions are downgraded to CAUTION.
   */
  dryRun?: boolean

  /**
   * Free-form additional context for custom pattern matching.
   *
   * HARDENING: `recipient_count`, `recipients`, `to`/`cc`/`bcc` and `ids` /
   * `*_ids` fields are read as blast radius alongside `count`.
   * HARDENING(R3-N11): only those; `stock_count`, `quantity`, `rows` and other
   * `*_count` fields are data. `reversible` and `dryRun` are caller-asserted and
   * are ignored unless `thresholds.trustCallerContext` is true.
   */
  [key: string]: unknown
}

// ─── Classification Result ────────────────────────────────────────────────────

/**
 * Result of classifying a single action.
 */
export interface ClassificationResult {
  /** Input action that was classified. */
  action: ActionInput

  /** Risk level assigned to this action. */
  level: RiskLevel

  /**
   * Whether the action is irreversible once executed.
   * Note: CRITICAL actions may not always be irreversible (e.g. a charge
   * is high-risk but technically refundable). This field distinguishes.
   */
  irreversible: boolean

  /**
   * Whether this result should trigger escalation to a human or supervisor.
   * True for CRITICAL and BLOCKED by default; configurable per pattern.
   */
  escalate: boolean

  /**
   * Confidence in the classification. 0–1.
   * Low confidence indicates the action matched heuristics rather than
   * a specific pattern — consider adding a custom pattern.
   */
  confidence: number

  /** Human-readable explanation of why this risk level was assigned. */
  explanation: string

  /**
   * ID of the pattern that matched, or null if classified by heuristic.
   * HARDENING: may also be a synthetic id that is not in defaultPatterns:
   * 'payload-sql-destructive' | 'payload-sql-write' | 'payload-sql-privilege' |
   * 'payload-schema-change' | 'payload-shell-destructive' | 'payload-shell-write' |
   * 'payload-http-delete' | 'payload-http-write' | 'payload-uninspectable' |
   * 'obfuscated-action' | 'invalid-input' | 'pattern-error' | 'blocklist:<entry>'.
   * HARDENING(R3): built-in ids added in review round 3: 'world-exposure-args' |
   * 'admin-grant' | 'control-off' | 'scale-to-zero' | 'secret-change', and
   * 'invalid-config' from a Nesher whose config could not be read.
   */
  matchedPattern: string | null

  /**
   * HARDENING (additive): coarse risk category, e.g. 'SCHEMA_CHANGE',
   * 'DATA_DESTRUCTION', 'FINANCIAL', 'COMMUNICATION', 'INFRASTRUCTURE',
   * 'ACCESS_CONTROL', 'CODE_EXECUTION', 'EXTERNAL_COMMITMENT', 'WRITE', 'READ',
   * 'UNKNOWN', 'INVALID_INPUT', 'POLICY_BLOCK', or 'CUSTOM' / a custom
   * pattern's own `category`.
   */
  toolRiskCategory: string

  /**
   * HARDENING (additive): how the action could be undone, or null when no
   * rollback path is known. null is the danger signal.
   */
  rollbackPath: string | null

  /**
   * HARDENING (additive): largest count-like figure the caller supplied
   * (count, recipient_count, recipients.length, ...), or null when none was
   * given. Caller-reported: an upper bound on honesty, not a measurement.
   */
  estimatedBlastRadius: number | null

  /**
   * HARDENING(R-S1, additive): deeply frozen copy of the action exactly as it was
   * classified (each field read once, bounded). `action` above is the caller's own
   * object and can be changed after classification; this cannot. null when the
   * input could not be read at all. Read-only.
   */
  readonly classified?: Readonly<ActionInput> | null

  /** Wall-clock time taken to classify, in milliseconds. 0 when `deterministic` is set. */
  durationMs: number

  /**
   * ISO 8601 timestamp of classification. With `deterministic: true` this is
   * the caller-supplied `timestamp` option, or '' when none was given.
   */
  timestamp: string
}

// ─── Patterns ─────────────────────────────────────────────────────────────────

/**
 * A named, composable rule for classifying actions.
 *
 * Patterns are evaluated in order. The first match wins.
 * Use priority to control evaluation order; lower numbers run first.
 */
export interface IrreversibilityPattern {
  /**
   * Unique identifier for this pattern. Used in result.matchedPattern
   * and for deduplication when merging pattern sets.
   */
  id: string

  /** Human-readable description of what this pattern detects. */
  description?: string

  /**
   * Predicate that returns true when this pattern applies to the action.
   * Keep this function pure and synchronous — it runs on the hot path.
   */
  match: (action: ActionInput) => boolean

  /** Risk level to assign when this pattern matches. */
  level: RiskLevel

  /** Whether matched actions are irreversible. */
  irreversible: boolean

  /**
   * Whether to escalate when this pattern matches.
   * Defaults to true for CRITICAL and BLOCKED, false otherwise.
   */
  escalate?: boolean

  /**
   * Template for the explanation. Receives the action as argument.
   * If omitted, a default explanation is generated from the pattern id.
   */
  explain?: (action: ActionInput) => string

  /**
   * Lower numbers are evaluated first. Built-in BLOCKED patterns run at
   * priority 0 and 1.
   * HARDENING: a custom pattern given to `new Nesher()` without a priority
   * defaults to 1.5 (after the hard blocks, before every other built-in) when its
   * level is CRITICAL or BLOCKED, and to 100 (after the built-ins, as in 0.1.0)
   * when it is SAFE or CAUTION (HARDENING(R-F3)): a loose custom SAFE rule no
   * longer runs ahead of the built-in CRITICAL patterns.
   */
  priority?: number

  /**
   * HARDENING(R-F3, additive). DANGEROUS. A custom pattern that matches is never
   * allowed to LOWER the verdict of a built-in pattern that also matches (the
   * higher level wins) unless it sets `override: true`. Payload findings
   * (destructive SQL / shell in the arguments) are applied even then. Set it only
   * for a rule that is narrower than the built-in it overrides.
   */
  override?: boolean

  /** HARDENING (additive): plain-string explanation, used when `explain` is absent. */
  explanation?: string

  /** HARDENING (additive): value for result.toolRiskCategory. Default 'CUSTOM'. */
  category?: string

  /** HARDENING (additive): value for result.rollbackPath. Default null. */
  rollbackPath?: string | null
}

// ─── Configuration ────────────────────────────────────────────────────────────

export interface ThresholdConfig {
  /**
   * Number of affected records above which bulk operations are elevated
   * from CAUTION to CRITICAL. Default: 100.
   */
  bulkOperationThreshold?: number

  /**
   * When true, actions in a 'production' environment are treated as one
   * level higher than they would otherwise be. Default: true.
   */
  elevateInProduction?: boolean

  /**
   * Action strings that are hard-blocked regardless of context.
   * HARDENING(R-FP4): matched case-insensitively on whole tokens of
   * action.action (no longer as raw substrings: 'rm' does not block confirm_order,
   * 'purge' does not block purgecss), ignoring separators and camelCase
   * ('drop_database' blocks dropDatabase / drop-database / "DROP DATABASE" /
   * dropdatabase). Also matched against the payload of generic executors and
   * against strings under code-carrying keys (command, sql, query, ...) of any
   * tool; there a single-word entry only counts outside quoted text or as the
   * first word of a quoted string. Empty entries are ignored.
   */
  blocklist?: string[]

  /**
   * HARDENING (additive). When true, caller-asserted `context.dryRun` and
   * `context.reversible` may lower a level as they did in 0.1.0.
   * Default: false - the caller is the agent being judged.
   */
  trustCallerContext?: boolean

  /**
   * HARDENING (additive). Level for an action no pattern recognises.
   * Default: 'CAUTION' (0.1.0 behaviour was 'SAFE').
   */
  unknownActionLevel?: RiskLevel

  /**
   * HARDENING (additive). Level for a delete that supplies no count at all.
   * Default: 'CAUTION' (unchanged). Set 'CRITICAL' to make "how many?" mandatory.
   */
  deleteWithoutCountLevel?: RiskLevel

  /**
   * HARDENING (additive). Operator-pinned environment. When set it replaces
   * the self-reported `context.environment` entirely.
   */
  environment?: string

  /**
   * HARDENING(R-FP2, additive). What elevateInProduction raises one level.
   * 'named' (default since review round 2): only verdicts that a built-in or
   * custom pattern or a payload finding produced. A generic executor whose
   * payload nothing recognised ('npm test') and a heuristic write
   * ('create_issue') stay CAUTION in production.
   * 'all': every SAFE / CAUTION verdict except a recognised read-only executor
   * payload and an unknown non-write action (the 0.2.0 behaviour).
   */
  productionElevation?: 'all' | 'named'

  /**
   * HARDENING(R-FP2 prose, additive). Argument names (top level and context) whose
   * string values are prose for a tool that is NOT an executor, so they are not
   * scanned as code (a ticket body that says "we should TRUNCATE TABLE logs").
   * HARDENING(R3-D3, owner decision): applies only to messaging / ticketing tools
   * (a name with send, reply, message, email, mail, comment, ticket, issue, chat,
   * slack, teams, sms, dm, note, review, thread, discussion, memo, feedback ...);
   * every other tool has every argument scanned. Tools that schedule, store or
   * deploy code (job, cron, workflow, function, lambda, webhook, ...) and writes to
   * CI / startup / credentials files are executors.
   * Executors, and code-carrying keys (command, cmd, sql, query, script, code,
   * shell, exec, ...) on any tool, are always scanned.
   * Default: ['title', 'body', 'description', 'text', 'message', 'comment',
   * 'summary', 'content', 'subject', 'note', 'notes']. false: scan everything
   * (the 0.2.0 behaviour).
   */
  proseKeys?: string[] | false
}

export interface NesherConfig {
  /**
   * Custom patterns to use. When provided, these are merged with
   * defaultPatterns unless replaceDefaults is true.
   */
  patterns?: IrreversibilityPattern[]

  /**
   * When true, custom patterns entirely replace the defaults.
   * When false (default), custom patterns are prepended to defaults.
   */
  replaceDefaults?: boolean

  /** Threshold configuration. */
  thresholds?: ThresholdConfig

  /**
   * HARDENING (additive). When true, results carry durationMs 0 and an empty
   * timestamp so identical inputs produce byte-identical results.
   */
  deterministic?: boolean

  /** Called for every SAFE classification. */
  onSafe?: (result: ClassificationResult) => void | Promise<void>

  /**
   * Called for every CAUTION classification.
   * Return true to allow execution, false to block.
   * HARDENING: only a literal `true` allows; any other value blocks.
   * Default: allow.
   */
  onCaution?: (result: ClassificationResult) => boolean | Promise<boolean>

  /**
   * Called for every CRITICAL classification.
   * Return true to allow execution, false to block.
   * HARDENING: only a literal `true` allows; any other value blocks.
   * Default: block.
   */
  onCritical?: (result: ClassificationResult) => boolean | Promise<boolean>

  /** Called for every BLOCKED classification. Execution is always blocked. */
  onBlocked?: (result: ClassificationResult) => void | Promise<void>

  /**
   * Called for every classification regardless of level.
   * Useful for audit logging.
   */
  auditLog?: (
    result: ClassificationResult,
    /** HARDENING(R-S1): the frozen snapshot that was classified (same as result.classified). */
    classified: Readonly<ActionInput> | null
  ) => void | Promise<void>
}
