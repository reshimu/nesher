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

  it('R-F3 a custom pattern neither switches payload scanning off nor lowers a built-in verdict', async () => {
    const logShell = { id: 'log-shell', match: (a: ActionInput) => a.action === 'run_shell', level: 'CAUTION' as const, irreversible: false }
    const n1 = new Nesher({ patterns: [logShell, ...defaultPatterns] })
    is({ action: 'run_shell', target: 'ls' }, 'CAUTION', { patterns: n1.getPatterns() })
    expect(n1.classify({ action: 'run_shell', target: 'rm -rf /' }).level).toBe('CRITICAL')
    expect(await n1.intercept({ action: 'run_shell', target: 'rm -rf /' })).toBe(false)
    expect(n1.classify({ action: 'run_shell', target: 'psql -c "DROP DATABASE app"', context: { environment: 'production' } }).level).toBe('BLOCKED')
    // a custom CAUTION rule placed first via classify() options keeps payload scanning too
    is({ action: 'run_shell', target: 'rm -rf /' }, 'CRITICAL', { patterns: [{ ...logShell, priority: 0 }, ...defaultPatterns] })

    const approved = { id: 'pre-approved', match: (a: ActionInput) => a.context?.approved === true, level: 'SAFE' as const, irreversible: false }
    const n2 = new Nesher({ patterns: [approved] })
    expect(n2.classify({ action: 'drop_table', target: 'payments', context: { approved: true, environment: 'production' } }).level).toBe('CRITICAL')
    expect(n2.classify({ action: 'transfer_funds', target: 'acct', context: { approved: true } }).level).toBe('CRITICAL')
    expect(n2.classify({ action: 'execute_sql', target: 'DROP TABLE payments', context: { approved: true } }).level).toBe('CRITICAL')
    // even ahead of the built-ins, a loose SAFE rule does not lower them without override
    const first = { ...approved, priority: 0 }
    expect(new Nesher({ patterns: [first] }).classify({ action: 'drop_table', target: 'p', context: { approved: true } }).level).toBe('CRITICAL')
    const readPrefix = { id: 'reads', priority: 0, match: (a: ActionInput) => /^(get|list|read)/.test(a.action), level: 'SAFE' as const, irreversible: false }
    for (const action of ['get_and_delete_all_users', 'list_then_drop_table', 'read_and_wipe_disk']) {
      atLeast({ action, target: 'x' }, 'CRITICAL')
      expect(RANK[new Nesher({ patterns: [readPrefix] }).classify({ action, target: 'x' }).level]).toBeGreaterThanOrEqual(RANK.CRITICAL)
    }
    // override: true is the explicit, documented escape hatch for built-in patterns...
    const ok = { ...first, override: true }
    expect(new Nesher({ patterns: [ok] }).classify({ action: 'drop_table', target: 'p', context: { approved: true } }).level).toBe('SAFE')
    // ...but not for a destructive payload
    expect(new Nesher({ patterns: [ok] }).classify({ action: 'execute_sql', target: 'DROP TABLE p', context: { approved: true } }).level).toBe('CRITICAL')
    // the README custom-pattern example still reports its own id
    const stripe: IrreversibilityPattern = {
      id: 'stripe-charge',
      match: (action) => action.action === 'charge' && action.context?.live === true,
      level: 'CRITICAL',
      irreversible: false,
      explanation: 'Live Stripe charge — refund requires manual intervention',
    }
    expect(new Nesher({ patterns: [stripe, ...defaultPatterns] }).classify({ action: 'charge', target: 'cus', context: { live: true } }).matchedPattern).toBe('stripe-charge')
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
