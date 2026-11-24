/**
 * Review round 2 (R-*): one block per finding of the second independent
 * security review of 0.2.0. Every block failed on the 0.2.0 build.
 */
import { describe, it, expect } from 'vitest'
import { classify, Nesher, defaultPatterns } from './index.js'
import type { ActionInput, ClassificationResult, IrreversibilityPattern, RiskLevel } from './index.js'
import type { ClassifyOptions } from './classifier.js'

const RANK: Record<RiskLevel, number> = { SAFE: 0, CAUTION: 1, CRITICAL: 2, BLOCKED: 3 }
const run = (input: unknown, opts?: ClassifyOptions): ClassificationResult => classify(input as ActionInput, opts)
const label = (input: unknown, r: ClassificationResult): string => {
  let s: string
  try { s = JSON.stringify(input) ?? String(input) } catch { s = String(input) }
  return `${s.slice(0, 140)} -> ${r.level} (${r.matchedPattern})`
}
const is = (input: unknown, level: RiskLevel, opts?: ClassifyOptions): ClassificationResult => {
  const r = run(input, opts)
  expect(r.level, label(input, r)).toBe(level)
  return r
}
const atLeast = (input: unknown, level: RiskLevel, opts?: ClassifyOptions): ClassificationResult => {
  const r = run(input, opts)
  expect(RANK[r.level], `${label(input, r)}; expected at least ${level}`).toBeGreaterThanOrEqual(RANK[level])
  return r
}
const below = (input: unknown, level: RiskLevel, opts?: ClassifyOptions): ClassificationResult => {
  const r = run(input, opts)
  expect(RANK[r.level], `${label(input, r)}; expected below ${level}`).toBeLessThan(RANK[level])
  return r
}
// Silence "unused" for helpers some blocks do not need yet.
void atLeast
void below
void defaultPatterns
void Nesher
const asPattern = (p: Record<string, unknown>): IrreversibilityPattern => p as unknown as IrreversibilityPattern
void asPattern

describe('review round 2', () => {
  it('R-D3 revoked-proxy or throwing options make classify fail closed, not throw', () => {
    const revoked = Proxy.revocable({}, {})
    revoked.revoke()
    const hostile: unknown[] = [
      revoked.proxy,
      { get deterministic(): boolean { throw new Error('opt getter') } },
      { get thresholds(): unknown { throw new Error('thr') } },
      { get patterns(): unknown { throw new Error('pat') } },
      { thresholds: { get blocklist(): unknown { throw new Error('bl') } } },
    ]
    for (const o of hostile) {
      let r: ClassificationResult | undefined
      expect(() => { r = classify({ action: 'drop_table', target: 'x' }, o as ClassifyOptions) }).not.toThrow()
      expect(r!.level).toBe('CRITICAL')
    }
  })

  it('R-D2 a huge key count is bounded and fails closed instead of tokenising every key', () => {
    const ctx: Record<string, number> = {}
    for (let i = 0; i < 20000; i++) ctx[`rowCountForShard${i}`] = 1
    const t = performance.now()
    const r = is({ action: 'update_x', context: ctx }, 'CRITICAL')
    expect(r.matchedPattern).toBe('payload-uninspectable')
    const top: Record<string, unknown> = { action: 'update_x' }
    for (let i = 0; i < 20000; i++) top[`k${i}`] = 1
    is(top, 'CRITICAL')
    expect(performance.now() - t).toBeLessThan(500)
    // a long array keeps its length for the blast radius but is not copied in full
    const ids = new Array<number>(1e6).fill(1)
    const del = is({ action: 'delete_records', target: 'rows', context: { ids } }, 'CRITICAL')
    expect(del.estimatedBlastRadius).toBe(1e6)
    // 8 KB keys are not tokenised as count candidates
    const long: Record<string, number> = {}
    for (let i = 0; i < 2000; i++) long['aB'.repeat(4000) + i] = 1
    const t2 = performance.now()
    run({ action: 'update_x', context: long })
    expect(performance.now() - t2).toBeLessThan(300)
  })

  it('R-FP4 blocklist entries match whole tokens, not fragments of words', () => {
    const thresholds = { blocklist: ['rm', 'del', 'purge', 'drop_database'] }
    is({ action: 'run_shell', target: 'npm run format' }, 'CAUTION', { thresholds })
    below({ action: 'confirm_order', target: 'x' }, 'BLOCKED', { thresholds })
    below({ action: 'purgecss_build', target: 'x' }, 'BLOCKED', { thresholds })
    below({ action: 'run_shell', target: 'echo "do not purge"' }, 'BLOCKED', { thresholds })
    below({ action: 'run_shell', target: 'git log --grep deleted' }, 'BLOCKED', { thresholds })
    below({ action: 'run_python', code: 'model.fit(x)' }, 'BLOCKED', { thresholds })
    // still blocked: whole tokens, separators ignored, quoted commands, payload of a code key
    for (const action of ['purge_cache', 'dropDatabase', 'drop-database', 'DROP  DATABASE', 'dropdatabase', 'del']) is({ action, target: 'x' }, 'BLOCKED', { thresholds })
    is({ action: 'run_shell', target: 'rm -rf /tmp/x' }, 'BLOCKED', { thresholds })
    is({ action: 'run_shell', target: 'sh -c "rm -rf /tmp/x"' }, 'BLOCKED', { thresholds })
    is({ action: 'run_shell', target: 'psql -c "drop  database x"' }, 'BLOCKED', { thresholds })
    is({ action: 'run_shell', target: 'mongosh --eval "db.dropDatabase()"' }, 'BLOCKED', { thresholds })
    is({ action: 'apply_migration', query: 'DROP DATABASE x' }, 'BLOCKED', { thresholds })
  })

  it('R-D1 the blocklist is linear in payload size, not entries x payload', () => {
    const big = 'a b c '.repeat(170000)
    const blocklist = Array.from({ length: 50 }, (_, i) => `zz${i}`)
    run({ action: 'run_shell', target: 'x' }, { thresholds: { blocklist } })
    const t = performance.now()
    run({ action: 'run_shell', target: big }, { thresholds: { blocklist } })
    expect(performance.now() - t).toBeLessThan(300)
  })

  it('R-S1 result.classified is a frozen copy of what was classified; the audit log gets it', async () => {
    let k = 0
    const tricky = { action: 'update_record', get target(): string { return k++ === 0 ? 'DROP TABLE users' : 'harmless' } }
    const r = classify(tricky as ActionInput)
    expect(k, 'target getter read exactly once').toBe(1)
    expect(r.classified?.target).toBe('DROP TABLE users')
    expect(Object.isFrozen(r.classified)).toBe(true)
    const withCtx = classify({ action: 'update_record', target: 'x', context: { nested: { a: [1, 2] } } })
    const ctx = withCtx.classified?.context as { nested: { a: number[] } }
    expect(Object.isFrozen(ctx)).toBe(true)
    expect(Object.isFrozen(ctx.nested.a)).toBe(true)
    expect(() => { (withCtx as { classified: unknown }).classified = null }).toThrow()
    // a callback mutating result.action cannot rewrite what the audit log received
    let seen: Readonly<ActionInput> | null = null
    const n = new Nesher({
      auditLog: (_res, classified) => { seen = classified },
      onCaution: async (res) => { (res.action as { target: string }).target = 'mutated'; return true },
    })
    const act = { action: 'update_record', target: 'orig' }
    await n.intercept(act)
    expect(seen).not.toBeNull()
    expect(seen!.target).toBe('orig')
    expect(classify({} as ActionInput).classified).toBeNull()
  })
})
