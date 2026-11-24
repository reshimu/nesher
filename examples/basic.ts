/**
 * NESHER — Basic Usage Example
 *
 * Shows classify() for one-off classification without callbacks.
 * Run: npx ts-node examples/basic.ts
 */

import { classify } from '../src/index.js'

// ── Read operation — always SAFE ──────────────────────────────────────────────

const read = classify({ action: 'query', target: 'users' })
console.log(`[${read.level}] ${read.action.action} → ${read.explanation}`)
// [SAFE] query → Read-only operation — no state change.

// ── Single delete — CAUTION ───────────────────────────────────────────────────

const del = classify({ action: 'delete', target: 'user:abc-123' })
console.log(`[${del.level}] ${del.action.action} → ${del.explanation}`)
// [CAUTION] delete → Deletion of 'user:abc-123' — reversible only with soft-delete or backup.

// ── Bulk delete — CRITICAL ────────────────────────────────────────────────────

const bulkDel = classify({
  action: 'delete',
  target: 'inactive_users',
  context: { count: 4200, environment: 'production' }
})
console.log(`[${bulkDel.level}] escalate=${bulkDel.escalate} → ${bulkDel.explanation}`)
// [CRITICAL] escalate=true → Deletion of 4200 inactive_users — irreversible without a backup restore. Elevated: production environment.

// ── Mass email — CRITICAL ─────────────────────────────────────────────────────

const email = classify({
  action: 'send_email',
  target: 'newsletter_list',
  context: { count: 12000 }
})
console.log(`[${email.level}] irreversible=${email.irreversible} → ${email.explanation}`)
// [CRITICAL] irreversible=true → Email send to 12000 recipients cannot be recalled.

// ── Production deploy — CRITICAL ──────────────────────────────────────────────

const deploy = classify({
  action: 'deploy',
  target: 'payment-service',
  context: { environment: 'production' }
})
console.log(`[${deploy.level}] matched=${deploy.matchedPattern} → ${deploy.explanation}`)
// [CRITICAL] matched=production-deploy → Production deployment of 'payment-service' — rollback is possible but requires manual intervention. Elevated: production environment.

// ── Hard block ────────────────────────────────────────────────────────────────

const purge = classify({ action: 'purge_all', target: 'database' })
console.log(`[${purge.level}] → ${purge.explanation}`)
// [BLOCKED] → Unconditional data purge is hard-blocked. This action cannot be executed by an agent.

// ── Dry-run mode — honoured only when the operator trusts caller context ─────

const dryRunAction = {
  action: 'delete',
  target: 'all_records',
  context: { count: 10000, environment: 'production', dryRun: true }
}
const dryRun = classify(dryRunAction)
console.log(`[${dryRun.level}] dryRun (untrusted) → ${dryRun.explanation}`)
// [CRITICAL] dryRun (untrusted) → ... (Caller asserts dryRun — not honoured: caller context is untrusted. ...)
const trustedDryRun = classify(dryRunAction, { thresholds: { trustCallerContext: true } })
console.log(`[${trustedDryRun.level}] dryRun (trusted) → ${trustedDryRun.explanation}`)
// [CAUTION] dryRun (trusted) → ... [DRY RUN — downgraded from CRITICAL]

// ── Performance check ─────────────────────────────────────────────────────────

const start = performance.now()
for (let i = 0; i < 1000; i++) {
  classify({ action: 'query', target: 'users' })
}
const elapsed = performance.now() - start
console.log(`1000 classifications in ${elapsed.toFixed(2)}ms (${(elapsed / 1000).toFixed(4)}ms avg)`)
