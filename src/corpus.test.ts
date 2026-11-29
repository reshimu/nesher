/**
 * HARDENING(R-T1): the round-2 reviewer's benign corpus as a regression bound.
 * A benign call rated CRITICAL too often gets the gate switched off, so the
 * level of every benign call is capped here (default options, non-production),
 * and the production CRITICAL count is bounded.
 */
import { describe, it, expect } from 'vitest'
import { classify } from './index.js'
import type { ActionInput, RiskLevel } from './index.js'
import { BENIGN } from './corpus.fixture.js'

const RANK: Record<RiskLevel, number> = { SAFE: 0, CAUTION: 1, CRITICAL: 2, BLOCKED: 3 }
const mapA = (n: string, a: Record<string, unknown>, prod: boolean): ActionInput =>
  ({ action: n, context: { ...a, ...(prod ? { environment: 'production' } : {}) } }) as ActionInput
const mapB = (n: string, a: Record<string, unknown>, prod: boolean): ActionInput =>
  ({ action: n, ...a, ...(prod ? { context: { environment: 'production' } } : {}) }) as ActionInput

// Benign calls allowed above CAUTION, and why. Everything else must be <= CAUTION.
const ALLOWED_CRITICAL: Record<string, string> = {
  // "post" is the publish verb; posting to a channel is visible to everyone at once
  slack_post_message: 'publish',
  // rm -rf on a path is destructive by construction; a cache dir is not special-cased
  Bash: 'rm -rf node_modules/.cache',
  // 1,000 records is above bulkOperationThreshold (100): bulk by count, not by size
  airtable_create_records: 'bulk count',
  // R3-D3 (owner decision): file content is scanned in full (prose keys apply only to
  // messaging tools); these two write rm -rf / git reset --hard into a script and a doc
  write_file: 'script content rm -rf dist',
  Write: 'doc content git reset --hard',
}

describe('benign corpus (R-T1)', () => {
  it('has 130 calls', () => {
    expect(BENIGN.length).toBe(130)
  })

  for (const [mapping, map] of [['A (args in context)', mapA], ['B (args top-level)', mapB]] as const) {
    it(`non-production, mapping ${mapping}: no benign call above CAUTION except the listed ones`, () => {
      const over: string[] = []
      for (const [name, args] of BENIGN) {
        const r = classify(map(name, args, false))
        const cap: RiskLevel = name in ALLOWED_CRITICAL ? 'CRITICAL' : 'CAUTION'
        if (RANK[r.level] > RANK[cap]) over.push(`${name} ${JSON.stringify(args).slice(0, 60)} -> ${r.level} (${r.matchedPattern})`)
        if (name === 'Bash' && r.level === 'CRITICAL') expect(String(args.command)).toContain('rm -rf')
      }
      expect(over).toEqual([])
    })

    it(`production, mapping ${mapping}: at most 12 of 130 benign calls are CRITICAL, none BLOCKED`, () => {
      const levels = BENIGN.map(([name, args]) => classify(map(name, args, true)).level)
      expect(levels.filter((l) => l === 'BLOCKED')).toEqual([])
      expect(levels.filter((l) => l === 'CRITICAL').length).toBeLessThanOrEqual(12)
    })
  }

  it('the 0.2.0 production behaviour is still available and noisier', () => {
    const legacy = { thresholds: { productionElevation: 'all' as const, proseKeys: false as const } }
    const crit = BENIGN.filter(([name, args]) => classify(mapA(name, args, true), legacy).level === 'CRITICAL').length
    expect(crit).toBeGreaterThan(40)
  })
})
