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
import { defaultPatterns } from './patterns.js'
import type {
  ActionInput,
  ClassificationResult,
  IrreversibilityPattern,
  NesherConfig,
} from './types.js'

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
    this.config = config

    if (config.replaceDefaults && config.patterns) {
      this.patterns = [...config.patterns].sort(
        (a, b) => (a.priority ?? 100) - (b.priority ?? 100)
      )
    } else {
      const custom = config.patterns ?? []
      this.patterns = [...custom, ...defaultPatterns].sort(
        (a, b) => (a.priority ?? 100) - (b.priority ?? 100)
      )
    }
  }

  /**
   * Classify an action and run the appropriate callback.
   *
   * @returns true if execution should proceed, false if blocked.
   */
  async intercept(action: ActionInput): Promise<boolean> {
    const result = classify(action, {
      patterns: this.patterns,
      ...(this.config.thresholds && { thresholds: this.config.thresholds }),
    })

    // Always run audit log first
    if (this.config.auditLog) {
      await this.config.auditLog(result)
    }

    switch (result.level) {
      case 'SAFE': {
        this.config.onSafe?.(result)
        return true
      }

      case 'CAUTION': {
        if (this.config.onCaution) {
          return await this.config.onCaution(result)
        }
        return true // default: allow CAUTION
      }

      case 'CRITICAL': {
        if (this.config.onCritical) {
          return await this.config.onCritical(result)
        }
        return false // default: block CRITICAL
      }

      case 'BLOCKED': {
        if (this.config.onBlocked) {
          await this.config.onBlocked(result)
        }
        return false // always block BLOCKED
      }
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
    })
  }

  /**
   * Return the active pattern set (sorted by priority).
   */
  getPatterns(): IrreversibilityPattern[] {
    return [...this.patterns]
  }
}
