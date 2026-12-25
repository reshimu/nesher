/**
 * NESHER — Irreversible Action Classifier
 * @reshimu/nesher
 *
 * Public API.
 */

export { classify } from './classifier.js'
export { defaultPatterns } from './patterns.js'
export type {
  ActionInput,
  ActionContext,
  ClassificationResult,
  IrreversibilityPattern,
  NesherConfig,
  RiskLevel,
  ThresholdConfig,
} from './types.js'

import { classify } from './classifier.js'
import { BUILTIN, defaultPatterns, isObj } from './patterns.js'
import type {
  ActionInput,
  ClassificationResult,
  IrreversibilityPattern,
  NesherConfig,
} from './types.js'

/**
 * HARDENING(L4-22): build classify()'s input from an agent's tool call.
 *
 * NESHER reads arguments beside the tool name, so an argument that is itself called
 * `action` or `context` used to be overwritten and never seen: a mail filter's
 * `action: { forward: ... }`, or `manage_user { action: 'delete' }`. They are kept as
 * `tool_action` and `tool_context`.
 *
 * @example classify(toolCall('manage_user', { action: 'delete', id: 7 }, 'production'),
 *   { thresholds: { environment: 'production' } })
 */
export const toolCall = (tool: string, args?: object | null, environment?: string): ActionInput => {
  const given = isObj(args) && !Array.isArray(args) ? (args as Record<string, unknown>) : { args }
  const out: Record<string, unknown> = { ...given }
  if (given.action !== undefined) out.tool_action = given.action
  if (given.context !== undefined) out.tool_context = given.context
  out.action = tool
  out.context = environment === undefined ? {} : { environment }
  return out as unknown as ActionInput
}

const errMessage = (err: unknown): string => {
  try {
    const m = (err as { message?: unknown } | null)?.message
    return typeof m === 'string' ? m.slice(0, 80) : 'unreadable config'
  } catch {
    return 'unreadable config'
  }
}

// HARDENING(R3-I13): one read of each config field into a plain object.
const readConfig = (config: unknown): NesherConfig => {
  if (!isObj(config)) return {}
  const out: NesherConfig = {}
  const patterns = config.patterns
  const replaceDefaults = config.replaceDefaults
  const thresholds = config.thresholds
  const deterministic = config.deterministic
  const onSafe = config.onSafe
  const onCaution = config.onCaution
  const onCritical = config.onCritical
  const onBlocked = config.onBlocked
  const auditLog = config.auditLog
  if (Array.isArray(patterns)) out.patterns = [...(patterns as IrreversibilityPattern[])]
  if (replaceDefaults === true) out.replaceDefaults = true
  if (thresholds !== undefined) out.thresholds = thresholds as NonNullable<NesherConfig['thresholds']>
  if (deterministic === true) out.deterministic = true
  if (typeof onSafe === 'function') out.onSafe = onSafe as NonNullable<NesherConfig['onSafe']>
  if (typeof onCaution === 'function') out.onCaution = onCaution as NonNullable<NesherConfig['onCaution']>
  if (typeof onCritical === 'function') out.onCritical = onCritical as NonNullable<NesherConfig['onCritical']>
  if (typeof onBlocked === 'function') out.onBlocked = onBlocked as NonNullable<NesherConfig['onBlocked']>
  if (typeof auditLog === 'function') out.auditLog = auditLog as NonNullable<NesherConfig['auditLog']>
  return out
}

const isThenable = (v: unknown): v is PromiseLike<unknown> =>
  !!v && typeof (v as { then?: unknown }).then === 'function'

// ─── Nesher Class ─────────────────────────────────────────────────────────────

/**
 * Stateful NESHER instance with callbacks, custom patterns, and audit logging.
 *
 * Use the class interface when you need:
 * - Callbacks on specific risk levels
 * - Persistent custom patterns across multiple classifications
 * - Centralized audit logging
 *
 * For one-off classification, use the `classify()` function directly.
 *
 * @example
 * ```ts
 * const nesher = new Nesher({
 *   onCritical: async (result) => {
 *     await pagerDuty.trigger(result)
 *     return false // block execution
 *   }
 * })
 *
 * const safe = await nesher.intercept({ action: 'delete', target: 'users', context: { count: 500 } })
 * if (safe) await db.deleteUsers()
 * ```
 */
export class Nesher {
  private readonly patterns: IrreversibilityPattern[]
  private readonly config: NesherConfig
  /** HARDENING(R3-I13): why the config could not be read, or null. */
  private readonly broken: string | null = null

  constructor(config: NesherConfig = {}) {
    // HARDENING(R3-I13): new Nesher(throwingProxy) threw out of the constructor. The
    // config is now read once, field by field, inside a try; a config that cannot be
    // read leaves an instance that fails closed: classify() returns CRITICAL
    // 'invalid-input' and intercept() returns false without calling any callback.
    let snap: NesherConfig = {}
    let broken: string | null = null
    try {
      snap = readConfig(config)
    } catch (err) {
      broken = errMessage(err)
    }
    this.config = snap
    this.broken = broken
    if (broken !== null) {
      this.patterns = [...defaultPatterns]
      return
    }

    // HARDENING(F14): the docs say custom patterns are "prepended to defaults",
    // but one without an explicit priority got 100 and sorted behind every
    // built-in, including the catch-all read pattern at 90. Custom patterns now
    // default to 1.5: after the two hard blocks (0, 1), ahead of everything else.
    // Built-ins passed back in (the README's `[custom, ...defaultPatterns]`) are
    // recognised and not duplicated.
    const given = Array.isArray(this.config.patterns) ? this.config.patterns : []
    const custom = given.filter((p) => !BUILTIN.has(p))
    // HARDENING(R-F3): only a custom CRITICAL / BLOCKED rule defaults to 1.5. A
    // SAFE / CAUTION rule at 1.5 ran ahead of every built-in CRITICAL pattern
    // (match: a => a.context?.approved === true made drop_table SAFE); it goes
    // back to 100, behind the built-ins, as in 0.1.0.
    const prio = (p: IrreversibilityPattern): number =>
      isObj(p) && typeof p.priority === 'number' && !Number.isNaN(p.priority)
        ? p.priority
        : BUILTIN.has(p)
          ? 100
          : isObj(p) && (p.level === 'SAFE' || p.level === 'CAUTION')
            ? 100
            : 1.5
    const base =
      this.config.replaceDefaults && Array.isArray(this.config.patterns)
        ? [...given]
        : [...custom, ...defaultPatterns]
    this.patterns = base.sort((a, b) => prio(a) - prio(b))
  }

  /**
   * Classify an action and run the appropriate callback.
   *
   * @returns true if execution should proceed, false if blocked.
   */
  async intercept(action: ActionInput): Promise<boolean> {
    if (this.broken !== null) return false
    const result = this.classify(action)

    // Always run audit log first
    // HARDENING(R-S1): the audit log also receives the frozen snapshot that was
    // classified, as its own argument, so a later callback that mutates
    // result.action (the caller's object) cannot rewrite what was logged.
    if (this.config.auditLog) {
      await this.config.auditLog(result, result.classified ?? null)
    }

    switch (result.level) {
      case 'SAFE': {
        // HARDENING(F22): onSafe is fire-and-forget; a rejected promise from it
        // was an unhandled rejection, which terminates a default Node process.
        try {
          const pending: unknown = this.config.onSafe?.(result)
          if (isThenable(pending)) pending.then(undefined, () => {})
        } catch {
          // fire-and-forget: a throwing onSafe does not change the verdict
        }
        return true
      }

      case 'CAUTION': {
        if (this.config.onCaution) {
          // HARDENING(F23): only a literal `true` approves. 'no', {approved:false}
          // and other truthy values used to be returned as-is and read as "proceed".
          return (await this.config.onCaution(result)) === true
        }
        return true // default: allow CAUTION
      }

      case 'CRITICAL': {
        if (this.config.onCritical) {
          return (await this.config.onCritical(result)) === true
        }
        return false // default: block CRITICAL
      }

      case 'BLOCKED': {
        if (this.config.onBlocked) {
          await this.config.onBlocked(result)
        }
        return false // always block BLOCKED
      }

      default:
        return false
    }
  }

  /**
   * Classify without running callbacks.
   * Useful for inspection or custom routing logic.
   */
  classify(action: ActionInput): ClassificationResult {
    if (this.broken !== null) {
      return classify(action, {
        patterns: [{ id: 'invalid-config', match: () => true, level: 'CRITICAL', irreversible: true, escalate: true, category: 'INVALID_INPUT', explanation: 'Nesher config could not be read (' + this.broken + '); failing closed.' }],
      })
    }
    return classify(action, {
      patterns: this.patterns,
      ...(this.config.thresholds && { thresholds: this.config.thresholds }),
      ...(this.config.deterministic === true && { deterministic: true }),
    })
  }

  /**
   * Return the active pattern set (sorted by priority).
   */
  getPatterns(): IrreversibilityPattern[] {
    return [...this.patterns]
  }
}
