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

  /** ID of the pattern that matched, or null if classified by heuristic. */
  matchedPattern: string | null

  /** Wall-clock time taken to classify, in milliseconds. */
  durationMs: number

  /** ISO 8601 timestamp of classification. */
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
   * Lower numbers are evaluated first. Defaults to 100.
   * Built-in BLOCKED patterns run at priority 0.
   */
  priority?: number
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
   * These are matched case-insensitively as substrings of action.action.
   */
  blocklist?: string[]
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

  /** Called for every SAFE classification. */
  onSafe?: (result: ClassificationResult) => void | Promise<void>

  /**
   * Called for every CAUTION classification.
   * Return true to allow execution, false to block.
   * Default: allow.
   */
  onCaution?: (result: ClassificationResult) => boolean | Promise<boolean>

  /**
   * Called for every CRITICAL classification.
   * Return true to allow execution, false to block.
   * Default: block.
   */
  onCritical?: (result: ClassificationResult) => boolean | Promise<boolean>

  /** Called for every BLOCKED classification. Execution is always blocked. */
  onBlocked?: (result: ClassificationResult) => void | Promise<void>

  /**
   * Called for every classification regardless of level.
   * Useful for audit logging.
   */
  auditLog?: (result: ClassificationResult) => void | Promise<void>
}
