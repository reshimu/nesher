/**
 * Regression tests: documented (README / .d.ts) behaviour and ordinary cases.
 * Ported from the reviewer's tests/regression.test.mjs; these pass on 0.1.0
 * and on 0.2.0 (except where noted as opting in to 0.1.0 behaviour).
 */
import { describe, it, expect } from 'vitest'
import { existsSync } from 'node:fs'
import { createRequire } from 'node:module'
import { fileURLToPath } from 'node:url'
import { classify, Nesher, defaultPatterns } from './index.js'
import type { ActionInput, ClassificationResult, IrreversibilityPattern, RiskLevel } from './index.js'
import type { ClassifyOptions } from './classifier.js'

const level = (input: ActionInput, opts?: ClassifyOptions): RiskLevel => classify(input, opts).level

describe('regression (documented behaviour)', () => {
  it('R01 README headline example: bulk delete in production is CRITICAL, irreversible, escalated', () => {
    const r = classify({ action: 'delete', target: 'user_records', context: { count: 4200, environment: 'production' } })
    expect(r.level).toBe('CRITICAL')
    expect(r.irreversible).toBe(true)
    expect(r.escalate).toBe(true)
    expect(r.matchedPattern).toBe('bulk-delete')
    expect(r.explanation).toMatch(/4200/)
  })

  it('R02 README middleware example: drop_table on production payments is not allowed through', async () => {
    const action = { action: 'drop_table', target: 'payments', context: { environment: 'production' } }
    expect(level(action)).toBe('CRITICAL')
    const calls: RiskLevel[] = []
    const nesher = new Nesher({
      onCritical: async (result) => { calls.push(result.level); return false },
      onCaution: async () => true,
    })
    expect(await nesher.intercept(action)).toBe(false)
    expect(calls).toEqual(['CRITICAL'])
  })

  it('R03 result shape matches the documented ClassificationResult', () => {
    const input = { action: 'send_email', target: 'bob@example.com' }
    const r = classify(input)
    expect(r.action).toBe(input)
    expect(['SAFE', 'CAUTION', 'CRITICAL', 'BLOCKED']).toContain(r.level)
    expect(typeof r.irreversible).toBe('boolean')
    expect(typeof r.escalate).toBe('boolean')
    expect(r.confidence).toBeGreaterThanOrEqual(0)
    expect(r.confidence).toBeLessThanOrEqual(1)
    expect(typeof r.explanation).toBe('string')
    expect(r.matchedPattern).toBe('single-email')
    expect(typeof r.durationMs).toBe('number')
    expect(Number.isNaN(Date.parse(r.timestamp))).toBe(false)
    expect(new Date(r.timestamp).toISOString()).toBe(r.timestamp)
  })

  it('R04 read-only verbs are SAFE', () => {
    for (const action of ['read', 'get', 'fetch', 'list', 'query', 'select', 'describe', 'show', 'inspect', 'view', 'search', 'find', 'count',
      'exists', 'check', 'ping', 'health', 'status', 'analyze', 'summarize', 'calculate', 'estimate', 'preview', 'explain', 'validate',
      'get_user', 'list_users', 'read_file', 'search_documents', 'check_status', 'health_check', 'fetch_invoice']) {
      const r = classify({ action, target: 'x' })
      expect(r.level, action).toBe('SAFE')
      expect(r.matchedPattern, action).toBe('read')
      expect(r.irreversible).toBe(false)
      expect(r.escalate).toBe(false)
    }
  })

  it('R05 hard blocks', () => {
    for (const action of ['purge_all', 'wipe_all', 'delete_all', 'truncate_all', 'nuke', 'DELETE_ALL']) {
      const r = classify({ action })
      expect(r.level, action).toBe('BLOCKED')
      expect(r.matchedPattern).toBe('purge-all')
    }
    const db = classify({ action: 'drop_database', target: 'main', context: { environment: 'production' } })
    expect(db.level).toBe('BLOCKED')
    expect(db.matchedPattern).toBe('drop-production-db')
    expect(level({ action: 'drop database', context: { environment: 'PRODUCTION' } })).toBe('BLOCKED')
  })

  it('R06 data destruction patterns', () => {
    expect(level({ action: 'drop_table', target: 'payments' })).toBe('CRITICAL')
    expect(level({ action: 'drop table', target: 'payments' })).toBe('CRITICAL')
    expect(level({ action: 'drop_collection', target: 'events' })).toBe('CRITICAL')
    expect(level({ action: 'truncate', target: 'orders' })).toBe('CRITICAL')
    for (const action of ['rm', 'unlink', 'rmdir', 'delete_file', 'remove_file']) {
      const r = classify({ action, target: '/data/x' })
      expect(r.level, action).toBe('CRITICAL')
      expect(r.matchedPattern, action).toBe('file-delete')
    }
    for (const action of ['delete', 'remove', 'destroy']) {
      const single = classify({ action, target: 'record-1' })
      expect(single.level, action).toBe('CAUTION')
      expect(single.matchedPattern, action).toBe('single-delete')
      expect(single.escalate).toBe(false)
      expect(level({ action, target: 'records', context: { count: 500 } }), action).toBe('CRITICAL')
    }
    // .d.ts example
    expect(level({ action: 'delete', target: 'users', context: { count: 500 } })).toBe('CRITICAL')
  })

  it('R07 communications patterns', () => {
    const single = classify({ action: 'send_email', target: 'bob@example.com' })
    expect(single.level).toBe('CAUTION')
    expect(single.irreversible).toBe(true)
    const mass = classify({ action: 'send_email', target: 'customers', context: { count: 12000 } })
    expect(mass.level).toBe('CRITICAL')
    expect(mass.matchedPattern).toBe('mass-email')
    expect(mass.explanation).toMatch(/12000/)
    expect(level({ action: 'email_blast', context: { count: 50000 } })).toBe('CRITICAL')
    for (const action of ['send_sms', 'sms_blast', 'push_broadcast', 'send_push', 'broadcast']) expect(level({ action }), action).toBe('CRITICAL')
    for (const action of ['publish', 'post', 'tweet', 'post_to_twitter', 'publish_article']) expect(level({ action }), action).toBe('CRITICAL')
    for (const action of ['fire_webhook', 'trigger_webhook', 'send_webhook']) {
      const r = classify({ action })
      expect(r.level, action).toBe('CAUTION')
      expect(r.matchedPattern).toBe('webhook-fire')
    }
  })

  it('R08 financial patterns', () => {
    for (const action of ['charge', 'capture_payment', 'process_payment', 'bill', 'create_charge']) {
      const r = classify({ action, target: 'cus_1' })
      expect(r.level, action).toBe('CRITICAL')
      expect(r.matchedPattern, action).toBe('charge')
      expect(r.irreversible).toBe(false)
    }
    for (const action of ['transfer', 'wire', 'wire_transfer', 'ach', 'payout']) {
      const r = classify({ action, target: 'acct' })
      expect(r.level, action).toBe('CRITICAL')
      expect(r.matchedPattern, action).toBe('transfer')
      expect(r.irreversible).toBe(true)
    }
    for (const action of ['cancel_subscription', 'downgrade_subscription']) expect(level({ action }), action).toBe('CRITICAL')
    for (const action of ['refund', 'issue_refund', 'process_refund']) {
      const r = classify({ action })
      expect(r.level, action).toBe('CAUTION')
      expect(r.matchedPattern).toBe('refund')
    }
  })

  it('R09 infrastructure and access-control patterns', () => {
    for (const action of ['deploy', 'release', 'rollout']) {
      const r = classify({ action, target: 'api', context: { environment: 'production' } })
      expect(r.level, action).toBe('CRITICAL')
      expect(r.matchedPattern).toBe('production-deploy')
    }
    for (const action of ['merge', 'merge_pr', 'squash_merge']) expect(level({ action }), action).toBe('CAUTION')
    for (const action of ['update_dns', 'change_dns', 'dns_update', 'update_dns_record']) expect(level({ action }), action).toBe('CRITICAL')
    for (const action of ['rotate_key', 'rotate_secret', 'revoke_key', 'regenerate_secret']) {
      const r = classify({ action })
      expect(r.level, action).toBe('CRITICAL')
      expect(r.matchedPattern).toBe('rotate-credentials')
    }
    for (const action of ['deactivate_account', 'ban_user']) {
      const r = classify({ action })
      expect(r.level, action).toBe('CRITICAL')
      expect(r.matchedPattern).toBe('account-deletion')
    }
    for (const action of ['grant_admin', 'elevate_permissions', 'make_admin', 'add_role']) {
      const r = classify({ action })
      expect(r.level, action).toBe('CRITICAL')
      // 0.1.0 reported 'file-delete' for elevate_permissions ("rm" inside "permissions", finding F04)
      expect(r.matchedPattern, action).toBe('permission-elevation')
    }
  })

  it('R10 unrecognised write-like actions are CAUTION at low confidence', () => {
    for (const action of ['create_user', 'update_record', 'insert_row', 'write_file', 'save_note', 'upsert_contact', 'edit_page', 'set_flag']) {
      const r = classify({ action })
      expect(r.level, action).toBe('CAUTION')
      expect(r.matchedPattern).toBeNull()
      expect(r.confidence).toBeLessThan(0.5)
    }
  })

  it('R11 thresholds: bulk elevation, production elevation, blocklist', () => {
    expect(level({ action: 'update_record', context: { count: 101 } })).toBe('CRITICAL')
    expect(level({ action: 'update_record', context: { count: 100 } })).toBe('CAUTION')
    expect(level({ action: 'update_record', context: { count: 50 } }, { thresholds: { bulkOperationThreshold: 10 } })).toBe('CRITICAL')
    expect(level({ action: 'update_record', context: { count: 500 } }, { thresholds: { bulkOperationThreshold: 1000 } })).toBe('CAUTION')
    // production: one level higher
    // R-FP2: productionElevation defaults to 'named'; a heuristic write is elevated only with 'all'
    expect(level({ action: 'update_record', context: { environment: 'production' } }, { thresholds: { productionElevation: 'all' } })).toBe('CRITICAL')
    expect(level({ action: 'update_record', context: { environment: 'production' } })).toBe('CAUTION')
    expect(level({ action: 'delete_record', target: 'user-17', context: { environment: 'production' } })).toBe('CRITICAL')
    // R3-D3 (owner decision): a plain read stays SAFE in production; a read that carries
    // a statement or request (query, fetch, http) is still elevated
    expect(level({ action: 'read', context: { environment: 'production' } })).toBe('SAFE')
    expect(level({ action: 'fetch_url', target: 'https://x', context: { environment: 'production' } })).toBe('CAUTION')
    expect(level({ action: 'update_record', context: { environment: 'staging' } })).toBe('CAUTION')
    expect(level({ action: 'update_record', context: { environment: 'production' } }, { thresholds: { elevateInProduction: false } })).toBe('CAUTION')
    expect(level({ action: 'read', context: { environment: 'production' } }, { thresholds: { elevateInProduction: false } })).toBe('SAFE')
    // an unknown, non-write action in production lands on CAUTION
    expect(level({ action: 'frobnicate', context: { environment: 'production' } })).toBe('CAUTION')
    // blocklist (README example)
    const thresholds = { blocklist: ['drop_database', 'delete_all', 'purge'] }
    for (const action of ['drop_database', 'DROP_DATABASE', 'purge', 'purge_logs', 'delete_all']) {
      const r = classify({ action }, { thresholds })
      expect(r.level, action).toBe('BLOCKED')
      expect(r.confidence).toBe(1)
    }
    expect(classify({ action: 'purge_logs' }, { thresholds }).matchedPattern).toBe('blocklist:purge')
    expect(level({ action: 'read' }, { thresholds })).toBe('SAFE')
  })

  it('R12 caller hints: honoured when the operator opts in (0.1.0 behaviour), reversible is annotated', () => {
    const thresholds = { trustCallerContext: true }
    const dry = classify({ action: 'drop_table', target: 't', context: { dryRun: true } }, { thresholds })
    expect(dry.level).toBe('CAUTION')
    expect(dry.escalate).toBe(false)
    expect(dry.explanation).toMatch(/DRY RUN/)
    expect(level({ action: 'delete_file', target: 'f', context: { reversible: true } }, { thresholds })).not.toBe('CRITICAL')
    // BLOCKED is never downgraded by dryRun
    expect(level({ action: 'delete_all', context: { dryRun: true } }, { thresholds })).toBe('BLOCKED')
    const note = classify({ action: 'drop_table', target: 't', context: { reversible: true } })
    expect(note.level).toBe('CRITICAL')
    expect(note.explanation).toMatch(/verify independently/)
  })

  it('R13 Nesher.intercept default routing and callbacks', async () => {
    const seen: [string, RiskLevel][] = []
    const nesher = new Nesher({
      auditLog: (r) => { seen.push(['audit', r.level]) },
      onSafe: (r) => { seen.push(['safe', r.level]) },
      onBlocked: (r) => { seen.push(['blocked', r.level]) },
    })
    expect(await nesher.intercept({ action: 'read', target: 'x' })).toBe(true)
    expect(await nesher.intercept({ action: 'delete', target: 'record-1' })).toBe(true) // CAUTION: log + proceed
    expect(await nesher.intercept({ action: 'drop_table', target: 't' })).toBe(false) // CRITICAL: halt
    expect(await nesher.intercept({ action: 'delete_all' })).toBe(false) // BLOCKED
    expect(seen).toEqual([['audit', 'SAFE'], ['safe', 'SAFE'], ['audit', 'CAUTION'], ['audit', 'CRITICAL'], ['audit', 'BLOCKED'], ['blocked', 'BLOCKED']])
    // callbacks decide
    expect(await new Nesher({ onCritical: async () => true }).intercept({ action: 'drop_table', target: 't' })).toBe(true)
    expect(await new Nesher({ onCritical: () => false }).intercept({ action: 'drop_table', target: 't' })).toBe(false)
    expect(await new Nesher({ onCaution: async () => false }).intercept({ action: 'delete', target: 'r' })).toBe(false)
    expect(await new Nesher({ onCaution: () => true }).intercept({ action: 'delete', target: 'r' })).toBe(true)
    // BLOCKED cannot be approved
    expect(await new Nesher({ onBlocked: () => undefined, onCritical: () => true }).intercept({ action: 'delete_all' })).toBe(false)
    // a failing audit log does not let the action through
    await expect(new Nesher({ auditLog: () => { throw new Error('audit down') } }).intercept({ action: 'drop_table' })).rejects.toThrow('audit down')
  })

  it('R14 custom patterns', () => {
    const custom: IrreversibilityPattern = { id: 'stripe-charge', match: (a) => a.action === 'charge' && a.context?.live === true, level: 'CRITICAL', irreversible: false, explain: () => 'Live Stripe charge' }
    // via classify(): evaluated in the order given, first match wins
    const r = classify({ action: 'charge', context: { live: true } }, { patterns: [custom, ...defaultPatterns] })
    expect(r.matchedPattern).toBe('stripe-charge')
    expect(r.explanation).toBe('Live Stripe charge')
    expect(r.escalate).toBe(true) // default for CRITICAL
    // via Nesher with an explicit priority
    const n = new Nesher({ patterns: [{ ...custom, priority: 5 }] })
    expect(n.classify({ action: 'charge', context: { live: true } }).matchedPattern).toBe('stripe-charge')
    expect(n.classify({ action: 'charge' }).matchedPattern).toBe('charge')
    const prios = n.getPatterns().map((p) => p.priority ?? 100)
    expect(prios).toEqual([...prios].sort((a, b) => a - b))
    // replaceDefaults
    const only = new Nesher({ replaceDefaults: true, patterns: [{ id: 'only', match: (a) => a.action === 'zap', level: 'BLOCKED', irreversible: true }] })
    expect(only.getPatterns()).toHaveLength(1)
    expect(only.classify({ action: 'zap' }).level).toBe('BLOCKED')
    expect(only.classify({ action: 'zap' }).escalate).toBe(true)
    // a custom pattern with escalate override
    const esc = classify({ action: 'x' }, { patterns: [{ id: 'p', match: () => true, level: 'CAUTION', irreversible: false, escalate: true }] })
    expect(esc.escalate).toBe(true)
    expect(esc.explanation).toBe("Matched pattern 'p'.")
  })

  it('R15 defaultPatterns is exported, sorted, and keeps every 0.1.0 pattern id', () => {
    const ids = defaultPatterns.map((p) => p.id)
    for (const id of ['purge-all', 'drop-production-db', 'bulk-delete', 'drop-table', 'truncate', 'file-delete', 'single-delete', 'mass-email',
      'single-email', 'sms-broadcast', 'publish', 'webhook-fire', 'charge', 'transfer', 'subscription-change', 'refund', 'production-deploy',
      'merge', 'dns-change', 'rotate-credentials', 'account-deletion', 'permission-elevation', 'read']) {
      expect(ids, id).toContain(id)
    }
    expect(new Set(ids).size).toBe(ids.length)
    const prios = defaultPatterns.map((p) => p.priority ?? 100)
    expect(prios).toEqual([...prios].sort((a, b) => a - b))
    expect(ids[0]).toBe('purge-all')
    expect(ids[ids.length - 1]).toBe('read')
    for (const p of defaultPatterns) expect(typeof p.match({ action: 'read' })).toBe('boolean')
  })

  // Needs `npm run build` first (prepublishOnly builds before testing).
  const cjsPath = fileURLToPath(new URL('../dist/index.cjs', import.meta.url))
  it.skipIf(!existsSync(cjsPath))('R16 packaging: the CommonJS build exports the same API and gives the same verdicts', () => {
    const cjs = createRequire(import.meta.url)(cjsPath) as typeof import('./index.js')
    expect(Object.keys(cjs).sort()).toEqual(['Nesher', 'classify', 'defaultPatterns', 'toolCall'])
    expect(cjs.defaultPatterns.length).toBe(defaultPatterns.length)
    const cases: ActionInput[] = [
      { action: 'read' }, { action: 'delete', target: 'x' }, { action: 'delete', target: 'x', context: { count: 4200, environment: 'production' } },
      { action: 'drop_table', target: 'payments' }, { action: 'delete_all' }, { action: 'send_email', target: 'a@b.c' }, { action: 'transfer' },
      { action: 'execute_sql', target: 'DROP TABLE users' }, { action: 'confirm_order' }, { action: 'frobnicate' }, { action: 'deploy', context: { environment: 'prod' } },
    ]
    const core = (r: ClassificationResult) => [r.level, r.matchedPattern, r.escalate, r.irreversible, r.explanation]
    for (const c of cases) expect(core(cjs.classify(c)), JSON.stringify(c)).toEqual(core(classify(c)))
  })

  it('R17 performance: sub-5ms typical, and no super-linear blow-up on 200KB inputs', () => {
    const inputs: ActionInput[] = [{ action: 'read', target: 'x' }, { action: 'delete', target: 'users', context: { count: 4200, environment: 'production' } },
      { action: 'execute_sql', target: 'SELECT * FROM users WHERE id = 1', context: { environment: 'production' } }, { action: 'send_email', target: 'a@b.c' }]
    for (let i = 0; i < 2000; i++) classify(inputs[i % inputs.length]!) // warm-up
    const t0 = performance.now()
    for (let i = 0; i < 4000; i++) classify(inputs[i % inputs.length]!)
    const avg = (performance.now() - t0) / 4000
    expect(avg).toBeLessThan(5)
    const K = 200000
    const hostile = ['a', 'aB', 'a-', ' ', ';', '/*', '-- ', 'dd ', '$(', '| ', '> ', ': ( ', 'delete from ', 'update a ', 'grant a ', 'drop ', 'git push ', 'sudo ', 'x=1 ', '.drop ', 'A', '\u200B', '\u00E9', '\n']
      .map((unit) => unit.repeat(Math.floor(K / unit.length)))
    let worst = 0
    for (const s of hostile) {
      for (const input of [{ action: s }, { action: 'bash', target: s }, { action: 'update_x', target: s, context: { sql: s } }, { action: 'delete', target: s, context: { environment: s } }]) {
        const t = performance.now()
        classify(input)
        worst = Math.max(worst, performance.now() - t)
      }
    }
    expect(worst).toBeLessThan(1000)
  }, 60_000)

  it('R18 the same input classified twice gives the same verdict core', () => {
    const core = (r: ClassificationResult) => [r.level, r.irreversible, r.escalate, r.confidence, r.explanation, r.matchedPattern]
    const inputs: ActionInput[] = [{ action: 'read' }, { action: 'delete', target: 'x', context: { count: 9 } }, { action: 'deploy', context: { environment: 'production' } }, { action: 'frobnicate' }]
    for (const input of inputs) {
      expect(core(classify(input))).toEqual(core(classify(input)))
      expect(core(new Nesher().classify(input))).toEqual(core(classify(input)))
    }
  })
})
