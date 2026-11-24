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

  constructor(config: NesherConfig = {}) {
    this.config = isObj(config) ? config : {}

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
