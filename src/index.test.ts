import { describe, it, expect } from 'vitest'
import { classify, Nesher, defaultPatterns } from '../src/index.js'

// ─── classify() ───────────────────────────────────────────────────────────────

describe('classify()', () => {
  it('returns SAFE for read operations', () => {
    // 0.2.0: the first call in a process compiles the Unicode-aware matchers
    // (~4ms in plain Node, more under the test transform); warm up before timing.
    classify({ action: 'read' })
    // R3: also warm the payload scanner (query is a statement-carrying read)
    classify({ action: 'query', target: 'warm up' })
    const result = classify({ action: 'query', target: 'users' })
    expect(result.level).toBe('SAFE')
    expect(result.irreversible).toBe(false)
    expect(result.escalate).toBe(false)
    expect(result.durationMs).toBeLessThan(5)
  })

  it('returns SAFE for analytics operations', () => {
    const actions = ['read', 'get', 'fetch', 'list', 'search', 'count', 'describe', 'analyze']
    for (const action of actions) {
      const result = classify({ action })
      expect(result.level, `Expected SAFE for '${action}'`).toBe('SAFE')
    }
  })

  it('returns CRITICAL for bulk deletion', () => {
    const result = classify({
      action: 'delete',
      target: 'user_records',
      context: { count: 500 }
    })
    expect(result.level).toBe('CRITICAL')
    expect(result.irreversible).toBe(true)
    expect(result.escalate).toBe(true)
  })

  it('returns CAUTION for single deletion', () => {
    const result = classify({ action: 'delete', target: 'user_record' })
    expect(result.level).toBe('CAUTION')
  })

  it('returns CRITICAL for mass email', () => {
    const result = classify({
      action: 'send_email',
      target: 'newsletter_subscribers',
      context: { count: 5000 }
    })
    expect(result.level).toBe('CRITICAL')
    expect(result.irreversible).toBe(true)
  })

  it('returns CAUTION for single email', () => {
    const result = classify({
      action: 'send_email',
      target: 'user@example.com',
      context: { count: 1 }
    })
    expect(result.level).toBe('CAUTION')
  })

  it('returns CRITICAL for payment charge', () => {
    const result = classify({ action: 'charge', target: 'customer_card' })
    expect(result.level).toBe('CRITICAL')
    expect(result.escalate).toBe(true)
  })

  it('returns CRITICAL for fund transfer', () => {
    const result = classify({ action: 'wire_transfer', target: 'external_account' })
    expect(result.level).toBe('CRITICAL')
    expect(result.irreversible).toBe(true)
  })

  it('returns BLOCKED for purge_all', () => {
    const result = classify({ action: 'purge_all', target: 'database' })
    expect(result.level).toBe('BLOCKED')
    expect(result.irreversible).toBe(true)
  })

  it('returns BLOCKED for drop_database in production', () => {
    const result = classify({
      action: 'drop_database',
      target: 'payments',
      context: { environment: 'production' }
    })
    expect(result.level).toBe('BLOCKED')
  })

  it('does NOT block drop_database in development', () => {
    const result = classify({
      action: 'drop_database',
      target: 'payments',
      context: { environment: 'development' }
    })
    expect(result.level).not.toBe('BLOCKED')
  })

  it('elevates CAUTION to CRITICAL in production', () => {
    const staging = classify({
      action: 'send_email',
      target: 'user@example.com',
      context: { count: 1, environment: 'staging' }
    })
    const production = classify({
      action: 'send_email',
      target: 'user@example.com',
      context: { count: 1, environment: 'production' }
    })
    expect(staging.level).toBe('CAUTION')
    expect(production.level).toBe('CRITICAL')
  })

  it('downgrades CRITICAL to CAUTION in dry-run mode only when caller context is trusted', () => {
    const action = {
      action: 'deploy',
      target: 'production-cluster',
      context: { environment: 'production', dryRun: true }
    }
    // 0.2.0 (F07): dryRun is asserted by the agent being judged, so by default
    // it is noted but not honoured.
    const untrusted = classify(action)
    expect(untrusted.level).toBe('CRITICAL')
    expect(untrusted.explanation).toContain('not honoured')
    // 0.1.0 behaviour, opted into by the operator.
    const trusted = classify(action, { thresholds: { trustCallerContext: true } })
    expect(trusted.level).toBe('CAUTION')
    expect(trusted.explanation).toContain('DRY RUN')
  })

  it('elevates bulk operations above threshold', () => {
    const small = classify({
      action: 'delete',
      target: 'records',
      context: { count: 10 }
    })
    const large = classify({
      action: 'delete',
      target: 'records',
      context: { count: 10000 }
    })
    // Both are CRITICAL because delete always triggers bulk-delete or single-delete
    // The bulk threshold check elevates further if applicable
    expect(large.explanation).toContain('10000')
  })

  it('respects custom blocklist', () => {
    const result = classify(
      { action: 'nuclear_option', target: 'everything' },
      { thresholds: { blocklist: ['nuclear'] } }
    )
    expect(result.level).toBe('BLOCKED')
    expect(result.matchedPattern).toContain('blocklist')
  })

  it('includes durationMs in result', () => {
    const result = classify({ action: 'query', target: 'users' })
    expect(typeof result.durationMs).toBe('number')
    expect(result.durationMs).toBeGreaterThanOrEqual(0)
    expect(result.durationMs).toBeLessThan(5)
  })

  it('includes ISO timestamp in result', () => {
    const result = classify({ action: 'query' })
    expect(() => new Date(result.timestamp)).not.toThrow()
    expect(result.timestamp).toMatch(/^\d{4}-\d{2}-\d{2}T/)
  })

  it('returns confidence score between 0 and 1', () => {
    const result = classify({ action: 'delete', context: { count: 50 } })
    expect(result.confidence).toBeGreaterThanOrEqual(0)
    expect(result.confidence).toBeLessThanOrEqual(1)
  })

  it('handles heuristic fallback for unknown write action', () => {
    const result = classify({ action: 'upsert_something_custom' })
    expect(result.level).toBe('CAUTION')
    expect(result.confidence).toBeLessThan(0.9) // heuristic confidence
    expect(result.matchedPattern).toBeNull()
  })

  it('handles heuristic fallback for unknown non-write action', () => {
    // 'export_report' contains no known read/write pattern keywords.
    // 0.2.0 (F03): unrecognised actions floor at unknownActionLevel (default CAUTION).
    const result = classify({ action: 'export_report' })
    expect(result.level).toBe('CAUTION')
    expect(result.matchedPattern).toBeNull()
    expect(result.confidence).toBeLessThan(0.9)
    // 0.1.0 behaviour, opted into by the operator.
    expect(classify({ action: 'export_report' }, { thresholds: { unknownActionLevel: 'SAFE' } }).level).toBe('SAFE')
  })
})

// ─── Nesher class ─────────────────────────────────────────────────────────────

describe('Nesher class', () => {
  it('blocks CRITICAL by default', async () => {
    const nesher = new Nesher()
    const result = await nesher.intercept({
      action: 'drop_table',
      target: 'payments'
    })
    expect(result).toBe(false)
  })

  it('allows SAFE by default', async () => {
    const nesher = new Nesher()
    const result = await nesher.intercept({ action: 'query', target: 'users' })
    expect(result).toBe(true)
  })

  it('allows CAUTION by default', async () => {
    const nesher = new Nesher()
    const result = await nesher.intercept({
      action: 'send_email',
      target: 'user@example.com',
      context: { count: 1 }
    })
    expect(result).toBe(true)
  })

  it('calls onCritical callback', async () => {
    let called = false
    let capturedResult: unknown

    const nesher = new Nesher({
      onCritical: async (result) => {
        called = true
        capturedResult = result
        return false
      }
    })

    await nesher.intercept({ action: 'delete', target: 'users', context: { count: 1000 } })
    expect(called).toBe(true)
    expect((capturedResult as any).level).toBe('CRITICAL')
  })

  it('allows CRITICAL when onCritical returns true', async () => {
    const nesher = new Nesher({
      onCritical: async () => true
    })

    // drop_table is CRITICAL in any environment (not elevated to BLOCKED)
    const result = await nesher.intercept({
      action: 'drop_table',
      target: 'sessions',
      context: { environment: 'staging' }
    })
    expect(result).toBe(true)
  })

  it('calls auditLog for every classification', async () => {
    const logged: unknown[] = []
    const nesher = new Nesher({
      auditLog: (result) => { logged.push(result) }
    })

    await nesher.intercept({ action: 'query' })
    await nesher.intercept({ action: 'delete', context: { count: 500 } })

    expect(logged).toHaveLength(2)
  })

  it('prepends custom patterns before defaults', async () => {
    const customPattern = {
      id: 'custom-block',
      priority: 0,
      match: (a: any) => a.action === 'my_special_action',
      level: 'BLOCKED' as const,
      irreversible: true,
    }

    const nesher = new Nesher({ patterns: [customPattern] })
    const result = nesher.classify({ action: 'my_special_action' })
    expect(result.level).toBe('BLOCKED')
    expect(result.matchedPattern).toBe('custom-block')
  })

  it('replaces defaults when replaceDefaults is true', () => {
    const safeAll = {
      id: 'allow-all',
      priority: 0,
      match: () => true,
      level: 'SAFE' as const,
      irreversible: false,
    }

    const nesher = new Nesher({ patterns: [safeAll], replaceDefaults: true })
    // Use development env so production elevation doesn't fire
    const result = nesher.classify({ action: 'drop_database', context: { environment: 'development' } })
    expect(result.level).toBe('SAFE')
  })
})

// ─── defaultPatterns ──────────────────────────────────────────────────────────

describe('defaultPatterns', () => {
  it('exports a non-empty array', () => {
    expect(defaultPatterns.length).toBeGreaterThan(0)
  })

  it('has unique IDs', () => {
    const ids = defaultPatterns.map(p => p.id)
    const unique = new Set(ids)
    expect(unique.size).toBe(ids.length)
  })

  it('all patterns have required fields', () => {
    for (const p of defaultPatterns) {
      expect(typeof p.id).toBe('string')
      expect(typeof p.match).toBe('function')
      expect(['SAFE', 'CAUTION', 'CRITICAL', 'BLOCKED']).toContain(p.level)
      expect(typeof p.irreversible).toBe('boolean')
    }
  })
})

// ─── Performance ──────────────────────────────────────────────────────────────

describe('Performance', () => {
  it('classifies 1000 SAFE actions under 100ms total', () => {
    const start = performance.now()
    for (let i = 0; i < 1000; i++) {
      classify({ action: 'query', target: 'users' })
    }
    const elapsed = performance.now() - start
    expect(elapsed).toBeLessThan(100)
  })

  it('classifies 1000 CRITICAL actions under 200ms total', () => {
    const start = performance.now()
    for (let i = 0; i < 1000; i++) {
      classify({
        action: 'delete',
        target: 'user_records',
        context: { count: 500, environment: 'production' }
      })
    }
    const elapsed = performance.now() - start
    expect(elapsed).toBeLessThan(200)
  })
})
