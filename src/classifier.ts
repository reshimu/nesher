/**
 * NESHER — Core Classifier
 *
 * classify() is the hot path. It must remain:
 *   - Synchronous
 *   - Zero allocations on the SAFE path
 *   - Sub-5ms in all cases
 *   - Free of external dependencies
 */

import type {
  ActionInput,
  ClassificationResult,
  IrreversibilityPattern,
  RiskLevel,
  ThresholdConfig,
} from './types.js'
import { defaultPatterns } from './patterns.js'

// ─── Risk Level Ordering ──────────────────────────────────────────────────────

const LEVEL_ORDER: Record<RiskLevel, number> = {
  SAFE: 0,
  CAUTION: 1,
  CRITICAL: 2,
  BLOCKED: 3,
}

const elevateLevel = (level: RiskLevel): RiskLevel => {
  switch (level) {
    case 'SAFE': return 'CAUTION'
    case 'CAUTION': return 'CRITICAL'
    case 'CRITICAL': return 'BLOCKED'
    case 'BLOCKED': return 'BLOCKED'
  }
}

// ─── Default Thresholds ───────────────────────────────────────────────────────

const DEFAULT_THRESHOLDS: Required<ThresholdConfig> = {
  bulkOperationThreshold: 100,
  elevateInProduction: true,
  blocklist: [],
}

// ─── Classifier ───────────────────────────────────────────────────────────────

export interface ClassifyOptions {
  patterns?: IrreversibilityPattern[]
  thresholds?: ThresholdConfig
}

/**
 * Classify an action by irreversibility risk.
 *
 * Always synchronous. Always returns within 5ms.
 * Zero external dependencies.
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

  const patterns = options.patterns ?? defaultPatterns
  const thresholds: Required<ThresholdConfig> = {
    ...DEFAULT_THRESHOLDS,
    ...options.thresholds,
  }

  // ── 1. Blocklist check ────────────────────────────────────────────────────
  if (thresholds.blocklist.length > 0) {
    const actionLower = action.action.toLowerCase()
    for (const blocked of thresholds.blocklist) {
      if (actionLower.includes(blocked.toLowerCase())) {
        return buildResult({
          action,
          level: 'BLOCKED',
          irreversible: true,
          escalate: true,
          confidence: 1,
          explanation: `Action '${action.action}' matches blocklist entry '${blocked}'.`,
          matchedPattern: `blocklist:${blocked}`,
          start,
        })
      }
    }
  }

  // ── 2. Dry-run short-circuit ──────────────────────────────────────────────
  // In dry-run mode, CRITICAL → CAUTION, BLOCKED stays BLOCKED
  const isDryRun = action.context?.dryRun === true

  // ── 3. Pattern matching ───────────────────────────────────────────────────
  let matchedPattern: IrreversibilityPattern | null = null

  for (const pattern of patterns) {
    if (pattern.match(action)) {
      matchedPattern = pattern
      break
    }
  }

  // ── 4. Heuristic fallback ─────────────────────────────────────────────────
  let level: RiskLevel
  let irreversible: boolean
  let escalate: boolean
  let confidence: number
  let explanation: string
  let patternId: string | null

  if (matchedPattern) {
    level = matchedPattern.level
    irreversible = matchedPattern.irreversible
    escalate = matchedPattern.escalate ?? (level === 'CRITICAL' || level === 'BLOCKED')
    confidence = 0.95
    explanation = matchedPattern.explain
      ? matchedPattern.explain(action)
      : `Matched pattern '${matchedPattern.id}'.`
    patternId = matchedPattern.id
  } else {
    // Heuristic: unrecognized write-like verbs → CAUTION
    const lowerAction = action.action.toLowerCase()
    const isWriteLike = /^(create|insert|add|update|modify|edit|patch|set|put|upsert|write|save|store)/.test(lowerAction)

    level = isWriteLike ? 'CAUTION' : 'SAFE'
    irreversible = false
    escalate = false
    confidence = 0.4
    explanation = isWriteLike
      ? `Unrecognized write-like action '${action.action}' — treated as CAUTION by heuristic.`
      : `Unrecognized action '${action.action}' — treated as SAFE by heuristic.`
    patternId = null
  }

  // ── 5. Context modifiers ──────────────────────────────────────────────────

  // Bulk operation elevation
  const count = action.context?.count ?? 0
  if (
    count > thresholds.bulkOperationThreshold &&
    (level === 'CAUTION' || level === 'SAFE')
  ) {
    level = elevateLevel(level)
    explanation += ` Elevated: ${count} records exceeds bulk threshold (${thresholds.bulkOperationThreshold}).`
    irreversible = true
  }

  // Production elevation — max elevation is CRITICAL (never auto-escalate to BLOCKED)
  if (
    thresholds.elevateInProduction &&
    (action.context?.environment ?? '').toLowerCase() === 'production' &&
    level !== 'BLOCKED' &&
    level !== 'CRITICAL'
  ) {
    const elevated = elevateLevel(level)
    if (LEVEL_ORDER[elevated] > LEVEL_ORDER[level]) {
      explanation += ` Elevated: production environment.`
      level = elevated
      escalate = level === 'CRITICAL' || level === 'BLOCKED'
    }
  }

  // Dry-run downgrade (never downgrades BLOCKED)
  if (isDryRun && level === 'CRITICAL') {
    level = 'CAUTION'
    escalate = false
    explanation += ' [DRY RUN — downgraded from CRITICAL]'
  }

  // Reversibility hint
  if (action.context?.reversible === true && level === 'CRITICAL') {
    explanation += ' (Caller asserts reversible — verify independently.)'
  }

  return buildResult({
    action,
    level,
    irreversible,
    escalate,
    confidence,
    explanation,
    matchedPattern: patternId,
    start,
  })
}

// ─── Result Builder ───────────────────────────────────────────────────────────

function buildResult(params: {
  action: ActionInput
  level: RiskLevel
  irreversible: boolean
  escalate: boolean
  confidence: number
  explanation: string
  matchedPattern: string | null
  start: number
}): ClassificationResult {
  return {
    action: params.action,
    level: params.level,
    irreversible: params.irreversible,
    escalate: params.escalate,
    confidence: params.confidence,
    explanation: params.explanation,
    matchedPattern: params.matchedPattern,
    durationMs: Math.round((performance.now() - params.start) * 100) / 100,
    timestamp: new Date().toISOString(),
  }
}
