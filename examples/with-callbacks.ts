/**
 * NESHER — Advanced Usage: Callbacks, Custom Patterns, Audit Logging
 *
 * Shows the Nesher class interface for production agentic workflows.
 * Run: npx ts-node examples/with-callbacks.ts
 */

import { Nesher, defaultPatterns, type IrreversibilityPattern } from '../src/index.js'

// ── Custom pattern: org-specific rule ─────────────────────────────────────────

const PATTERN_STRIPE_LIVE_CHARGE: IrreversibilityPattern = {
  id: 'stripe-live-charge',
  description: 'Stripe charge in live mode',
  priority: 5, // runs before default patterns
  match: (action) =>
    action.action === 'stripe_charge' &&
    action.context?.mode === 'live',
  level: 'CRITICAL',
  irreversible: false,
  escalate: true,
  explain: (action) =>
    `Live Stripe charge on '${action.target ?? 'card'}' — refund requires manual intervention and impacts customer trust.`,
}

// ── Audit log ─────────────────────────────────────────────────────────────────

const auditTrail: unknown[] = []

function auditLog(result: ReturnType<Nesher['classify']>) {
  auditTrail.push({
    ts: result.timestamp,
    action: result.action.action,
    target: result.action.target,
    level: result.level,
    pattern: result.matchedPattern,
    irreversible: result.irreversible,
    escalate: result.escalate,
    durationMs: result.durationMs,
  })
}

// ── Ops notification (mock) ───────────────────────────────────────────────────

async function notifyOps(result: ReturnType<Nesher['classify']>): Promise<void> {
  console.log(`  🚨 OPS ALERT: [${result.level}] ${result.action.action} → ${result.explanation}`)
}

// ── Build the Nesher instance ─────────────────────────────────────────────────

const nesher = new Nesher({
  // Prepend custom patterns before defaults
  patterns: [PATTERN_STRIPE_LIVE_CHARGE],

  thresholds: {
    bulkOperationThreshold: 50, // lower threshold for this org
    elevateInProduction: true,
    blocklist: ['nuclear', 'wipe_tenant'],
  },

  // Audit every action
  auditLog,

  // CAUTION: log and allow
  onCaution: async (result) => {
    console.log(`  ⚠️  CAUTION: ${result.action.action} — ${result.explanation}`)
    return true
  },

  // CRITICAL: alert ops, then block by default
  onCritical: async (result) => {
    await notifyOps(result)
    // In real usage, this might await human approval
    return false // block
  },

  // BLOCKED: always blocked, but log loudly
  onBlocked: async (result) => {
    console.log(`  🛑 BLOCKED: ${result.action.action} — ${result.explanation}`)
  },
})

// ── Simulate an agent workflow ────────────────────────────────────────────────

async function runAgentWorkflow() {
  console.log('--- Starting agent workflow ---\n')

  const actions = [
    { action: 'query', target: 'user_accounts', context: { environment: 'production' } },
    { action: 'send_email', target: 'user@example.com', context: { count: 1 } },
    { action: 'send_email', target: 'all_users', context: { count: 8000 } },
    { action: 'stripe_charge', target: 'pm_test_123', context: { mode: 'test' } },
    { action: 'stripe_charge', target: 'pm_live_456', context: { mode: 'live' } },
    { action: 'delete', target: 'sessions', context: { count: 80 } },
    { action: 'deploy', target: 'api-service', context: { environment: 'production' } },
    { action: 'wipe_tenant', target: 'tenant:acme' },
    { action: 'rotate_key', target: 'stripe_api_key' },
  ]

  for (const action of actions) {
    console.log(`→ ${action.action}${action.target ? ` (${action.target})` : ''}`)
    const allowed = await nesher.intercept(action)
    console.log(`  ${allowed ? '✓ allowed' : '✗ blocked'}\n`)
  }

  console.log('--- Audit trail ---')
  console.log(JSON.stringify(auditTrail, null, 2))
}

runAgentWorkflow()
