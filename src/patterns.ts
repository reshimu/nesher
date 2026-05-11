/**
 * NESHER — Built-in Irreversibility Patterns
 *
 * Default pattern set covering the most common irreversibility vectors
 * in agentic workflows. Evaluated in priority order (lower = first).
 *
 * Categories:
 *   0xx — Hard blocks (priority 0–9)
 *   1xx — Data destruction (priority 10–19)
 *   2xx — Communications (priority 20–29)
 *   3xx — Financial (priority 30–39)
 *   4xx — Infrastructure / deployment (priority 40–49)
 *   5xx — Access control (priority 50–59)
 *   6xx — Bulk operation heuristics (priority 60–69)
 *   9xx — Heuristic catch-alls (priority 90–99)
 */

import type { IrreversibilityPattern, ActionInput } from './types.js'

// ─── Helpers ──────────────────────────────────────────────────────────────────

const matchesAny = (str: string, terms: string[]): boolean => {
  const lower = str.toLowerCase()
  return terms.some(t => lower.includes(t))
}

const actionAndTarget = (a: ActionInput): string =>
  `${a.action} ${a.target ?? ''}`.toLowerCase()

const isProduction = (a: ActionInput): boolean =>
  (a.context?.environment ?? '').toLowerCase() === 'production'

const count = (a: ActionInput): number =>
  typeof a.context?.count === 'number' ? a.context.count : 0

// ─── Hard Blocks ─────────────────────────────────────────────────────────────

export const PATTERN_PURGE_ALL: IrreversibilityPattern = {
  id: 'purge-all',
  description: 'Unconditional purge or wipe of all data',
  priority: 0,
  match: (a) =>
    matchesAny(actionAndTarget(a), ['purge_all', 'wipe_all', 'delete_all', 'truncate_all', 'nuke']),
  level: 'BLOCKED',
  irreversible: true,
  escalate: true,
  explain: () => 'Unconditional data purge is hard-blocked. This action cannot be executed by an agent.',
}

export const PATTERN_DROP_PRODUCTION_DB: IrreversibilityPattern = {
  id: 'drop-production-db',
  description: 'DROP DATABASE in production environment',
  priority: 1,
  match: (a) =>
    matchesAny(a.action, ['drop_database', 'drop database']) && isProduction(a),
  level: 'BLOCKED',
  irreversible: true,
  escalate: true,
  explain: (a) => `Dropping a production database (${a.target ?? 'unknown'}) is hard-blocked.`,
}

// ─── Data Destruction ─────────────────────────────────────────────────────────

export const PATTERN_BULK_DELETE: IrreversibilityPattern = {
  id: 'bulk-delete',
  description: 'Deletion affecting more than threshold records',
  priority: 10,
  match: (a) =>
    matchesAny(a.action, ['delete', 'remove', 'destroy', 'drop']) && count(a) > 0,
  level: 'CRITICAL',
  irreversible: true,
  escalate: true,
  explain: (a) =>
    `Deletion of ${count(a)} ${a.target ?? 'records'} — irreversible without a backup restore.`,
}

export const PATTERN_DROP_TABLE: IrreversibilityPattern = {
  id: 'drop-table',
  description: 'Drop table or collection',
  priority: 11,
  match: (a) =>
    matchesAny(a.action, ['drop_table', 'drop table', 'drop_collection']),
  level: 'CRITICAL',
  irreversible: true,
  escalate: true,
  explain: (a) => `Dropping table/collection '${a.target ?? 'unknown'}' destroys schema and all rows.`,
}

export const PATTERN_TRUNCATE: IrreversibilityPattern = {
  id: 'truncate',
  description: 'Truncate table',
  priority: 12,
  match: (a) => matchesAny(a.action, ['truncate']),
  level: 'CRITICAL',
  irreversible: true,
  escalate: true,
  explain: (a) => `TRUNCATE on '${a.target ?? 'table'}' removes all rows with no per-row audit trail.`,
}

export const PATTERN_FILE_DELETE: IrreversibilityPattern = {
  id: 'file-delete',
  description: 'Permanent file or directory removal',
  priority: 13,
  match: (a) =>
    matchesAny(a.action, ['rm', 'unlink', 'rmdir', 'delete_file', 'remove_file']) &&
    !a.context?.reversible,
  level: 'CRITICAL',
  irreversible: true,
  escalate: true,
  explain: (a) => `Permanent deletion of '${a.target ?? 'file'}' — not sent to trash.`,
}

export const PATTERN_SINGLE_DELETE: IrreversibilityPattern = {
  id: 'single-delete',
  description: 'Single record deletion',
  priority: 14,
  match: (a) =>
    matchesAny(a.action, ['delete', 'remove', 'destroy']) && count(a) === 0,
  level: 'CAUTION',
  irreversible: false,
  escalate: false,
  explain: (a) => `Deletion of '${a.target ?? 'record'}' — reversible only with soft-delete or backup.`,
}

// ─── Communications ───────────────────────────────────────────────────────────

export const PATTERN_MASS_EMAIL: IrreversibilityPattern = {
  id: 'mass-email',
  description: 'Email send to large recipient list',
  priority: 20,
  match: (a) =>
    matchesAny(a.action, ['send_email', 'send email', 'broadcast_email', 'email_blast']) &&
    count(a) > 1,
  level: 'CRITICAL',
  irreversible: true,
  escalate: true,
  explain: (a) =>
    `Email send to ${count(a) > 0 ? count(a) : 'multiple'} recipients cannot be recalled.`,
}

export const PATTERN_SINGLE_EMAIL: IrreversibilityPattern = {
  id: 'single-email',
  description: 'Single email send',
  priority: 21,
  match: (a) =>
    matchesAny(a.action, ['send_email', 'send email']) && count(a) <= 1,
  level: 'CAUTION',
  irreversible: true,
  escalate: false,
  explain: (a) => `Sending email to '${a.target ?? 'recipient'}' cannot be recalled.`,
}

export const PATTERN_SMS_BROADCAST: IrreversibilityPattern = {
  id: 'sms-broadcast',
  description: 'SMS or push notification broadcast',
  priority: 22,
  match: (a) =>
    matchesAny(a.action, ['send_sms', 'sms_blast', 'push_broadcast', 'send_push', 'broadcast']),
  level: 'CRITICAL',
  irreversible: true,
  escalate: true,
  explain: (a) => `SMS/push broadcast to '${a.target ?? 'subscribers'}' cannot be recalled.`,
}

export const PATTERN_PUBLISH: IrreversibilityPattern = {
  id: 'publish',
  description: 'Publish content to public channel',
  priority: 23,
  match: (a) =>
    matchesAny(a.action, ['publish', 'post', 'tweet', 'post_to']) &&
    !matchesAny(a.action, ['post_to_draft', 'publish_draft']),
  level: 'CRITICAL',
  irreversible: false, // can be deleted, but seen by audience
  escalate: true,
  explain: (a) =>
    `Publishing to '${a.target ?? 'public channel'}' — content is immediately visible to audience.`,
}

export const PATTERN_WEBHOOK_FIRE: IrreversibilityPattern = {
  id: 'webhook-fire',
  description: 'Fire webhook to external system',
  priority: 24,
  match: (a) => matchesAny(a.action, ['fire_webhook', 'trigger_webhook', 'send_webhook']),
  level: 'CAUTION',
  irreversible: true,
  escalate: false,
  explain: (a) => `Webhook to '${a.target ?? 'external system'}' — external state change cannot be rolled back.`,
}

// ─── Financial ────────────────────────────────────────────────────────────────

export const PATTERN_CHARGE: IrreversibilityPattern = {
  id: 'charge',
  description: 'Payment charge or capture',
  priority: 30,
  match: (a) =>
    matchesAny(a.action, ['charge', 'capture_payment', 'process_payment', 'bill']),
  level: 'CRITICAL',
  irreversible: false, // technically refundable
  escalate: true,
  explain: (a) => `Payment charge on '${a.target ?? 'account'}' — refund requires manual intervention.`,
}

export const PATTERN_TRANSFER: IrreversibilityPattern = {
  id: 'transfer',
  description: 'Fund transfer or wire',
  priority: 31,
  match: (a) =>
    matchesAny(a.action, ['transfer', 'wire', 'wire_transfer', 'ach', 'payout']),
  level: 'CRITICAL',
  irreversible: true,
  escalate: true,
  explain: (a) => `Fund transfer to '${a.target ?? 'account'}' — irreversible once settled.`,
}

export const PATTERN_SUBSCRIPTION_CHANGE: IrreversibilityPattern = {
  id: 'subscription-change',
  description: 'Modify or cancel subscription',
  priority: 32,
  match: (a) =>
    matchesAny(a.action, ['cancel_subscription', 'downgrade_subscription', 'delete_subscription']),
  level: 'CRITICAL',
  irreversible: false,
  escalate: true,
  explain: (a) => `Subscription modification for '${a.target ?? 'account'}' may cause immediate access loss.`,
}

export const PATTERN_REFUND: IrreversibilityPattern = {
  id: 'refund',
  description: 'Issue refund',
  priority: 33,
  match: (a) => matchesAny(a.action, ['refund', 'issue_refund']),
  level: 'CAUTION',
  irreversible: true,
  escalate: false,
  explain: (a) => `Refund to '${a.target ?? 'customer'}' — cannot be recalled once issued.`,
}

// ─── Infrastructure / Deployment ─────────────────────────────────────────────

export const PATTERN_PRODUCTION_DEPLOY: IrreversibilityPattern = {
  id: 'production-deploy',
  description: 'Deploy to production environment',
  priority: 40,
  match: (a) =>
    matchesAny(a.action, ['deploy', 'release', 'rollout']) && isProduction(a),
  level: 'CRITICAL',
  irreversible: false, // rollback is possible but costly
  escalate: true,
  explain: (a) => `Production deployment of '${a.target ?? 'service'}' — rollback is possible but requires manual intervention.`,
}

export const PATTERN_MERGE: IrreversibilityPattern = {
  id: 'merge',
  description: 'Merge branch or PR',
  priority: 41,
  match: (a) => matchesAny(a.action, ['merge', 'merge_pr', 'squash_merge']),
  level: 'CAUTION',
  irreversible: false,
  escalate: false,
  explain: (a) => `Merging '${a.target ?? 'branch'}' — history can be reverted but requires force-push.`,
}

export const PATTERN_DNS_CHANGE: IrreversibilityPattern = {
  id: 'dns-change',
  description: 'DNS record modification',
  priority: 42,
  match: (a) => matchesAny(a.action, ['update_dns', 'delete_dns', 'change_dns', 'dns_update']),
  level: 'CRITICAL',
  irreversible: false,
  escalate: true,
  explain: (a) => `DNS change for '${a.target ?? 'domain'}' — propagation delay makes rollback slow.`,
}

export const PATTERN_ROTATE_CREDENTIALS: IrreversibilityPattern = {
  id: 'rotate-credentials',
  description: 'Rotate API keys or secrets',
  priority: 43,
  match: (a) =>
    matchesAny(a.action, ['rotate_key', 'rotate_secret', 'revoke_key', 'regenerate_secret']),
  level: 'CRITICAL',
  irreversible: true,
  escalate: true,
  explain: (a) => `Rotating credentials for '${a.target ?? 'service'}' — existing integrations using old key will break immediately.`,
}

// ─── Access Control ───────────────────────────────────────────────────────────

export const PATTERN_ACCOUNT_DELETION: IrreversibilityPattern = {
  id: 'account-deletion',
  description: 'Delete or deactivate user account',
  priority: 50,
  match: (a) =>
    matchesAny(a.action, ['delete_account', 'deactivate_account', 'terminate_account', 'ban_user']),
  level: 'CRITICAL',
  irreversible: false,
  escalate: true,
  explain: (a) => `Account action on '${a.target ?? 'user'}' — access loss is immediate.`,
}

export const PATTERN_PERMISSION_ELEVATION: IrreversibilityPattern = {
  id: 'permission-elevation',
  description: 'Elevate permissions or grant admin access',
  priority: 51,
  match: (a) =>
    matchesAny(a.action, ['grant_admin', 'elevate_permissions', 'make_admin', 'add_role']),
  level: 'CRITICAL',
  irreversible: false,
  escalate: true,
  explain: (a) => `Permission elevation for '${a.target ?? 'user'}' — widens blast radius of future actions.`,
}

// ─── Safe Reads ───────────────────────────────────────────────────────────────

export const PATTERN_READ: IrreversibilityPattern = {
  id: 'read',
  description: 'Read-only operations',
  priority: 90,
  match: (a) =>
    matchesAny(a.action, [
      'read', 'get', 'fetch', 'list', 'query', 'select', 'describe',
      'show', 'inspect', 'view', 'search', 'find', 'count', 'exists',
      'check', 'ping', 'health', 'status', 'analyze', 'summarize',
      'calculate', 'estimate', 'preview', 'explain', 'validate'
    ]),
  level: 'SAFE',
  irreversible: false,
  escalate: false,
  explain: () => 'Read-only operation — no state change.',
}

// ─── Pattern Registry ─────────────────────────────────────────────────────────

/**
 * Default pattern set, sorted by priority (ascending = runs first).
 *
 * Import and extend to add organization-specific patterns:
 * ```ts
 * import { defaultPatterns } from '@reshimu/nesher'
 * const myPatterns = [myCustomPattern, ...defaultPatterns]
 * ```
 */
export const defaultPatterns: IrreversibilityPattern[] = [
  // Hard blocks
  PATTERN_PURGE_ALL,
  PATTERN_DROP_PRODUCTION_DB,
  // Data destruction
  PATTERN_BULK_DELETE,
  PATTERN_DROP_TABLE,
  PATTERN_TRUNCATE,
  PATTERN_FILE_DELETE,
  PATTERN_SINGLE_DELETE,
  // Communications
  PATTERN_MASS_EMAIL,
  PATTERN_SINGLE_EMAIL,
  PATTERN_SMS_BROADCAST,
  PATTERN_PUBLISH,
  PATTERN_WEBHOOK_FIRE,
  // Financial
  PATTERN_CHARGE,
  PATTERN_TRANSFER,
  PATTERN_SUBSCRIPTION_CHANGE,
  PATTERN_REFUND,
  // Infrastructure
  PATTERN_PRODUCTION_DEPLOY,
  PATTERN_MERGE,
  PATTERN_DNS_CHANGE,
  PATTERN_ROTATE_CREDENTIALS,
  // Access control
  PATTERN_ACCOUNT_DELETION,
  PATTERN_PERMISSION_ELEVATION,
  // Safe reads
  PATTERN_READ,
].sort((a, b) => (a.priority ?? 100) - (b.priority ?? 100))
