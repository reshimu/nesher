# Contributing to NESHER

## The Core Constraint

`classify()` must remain:

- **Synchronous** — no async, no Promises, no await
- **Zero dependencies** — no imports outside this package
- **Sub-5ms** — benchmarked on a mid-range machine, any classification
- **Pure** — same input always produces the same output

Any PR that violates these constraints will not be merged regardless of how useful the feature is. These are not preferences — they are what makes NESHER safe to drop into any agentic workflow without risk of introducing latency or failure modes.

---

## Adding Patterns

The most valuable contributions are new `IrreversibilityPattern` entries covering action categories not yet handled.

**Pattern checklist:**

- [ ] `id` is unique and kebab-case
- [ ] `description` clearly explains what the pattern detects
- [ ] `match()` is pure and synchronous — no side effects, no closures over mutable state
- [ ] `match()` handles edge cases (empty strings, missing context, undefined target)
- [ ] `level` is set conservatively — when in doubt, CAUTION > SAFE, CRITICAL > CAUTION
- [ ] `irreversible` reflects physical reality, not preference
- [ ] `priority` is set appropriately (lower = runs first; BLOCKED patterns should be 0–9)
- [ ] `explain()` produces a human-readable message useful in an ops alert
- [ ] Tests cover: positive match, negative match, edge cases

**Submit patterns as:**

```ts
export const PATTERN_MY_CATEGORY: IrreversibilityPattern = {
  id: 'my-category',
  description: 'What this detects',
  priority: 30,
  match: (a) => matchesAny(a.action, ['my_action']),
  level: 'CRITICAL',
  irreversible: true,
  escalate: true,
  explain: (a) => `Description of why '${a.target ?? 'target'}' is irreversible.`,
}
```

Add the export to `defaultPatterns` in `patterns.ts`, sorted by category and priority.

---

## Development

```bash
# Install
npm install

# Build
npm run build

# Test
npm test

# Test with coverage
npm run test:coverage

# Watch mode
npm run test:watch

# Type check
npm run typecheck
```

---

## Reporting Missed Classifications

If you encounter an agent action that NESHER classifies incorrectly (wrong level, wrong irreversibility flag), open an issue with:

1. The `ActionInput` you passed
2. The `ClassificationResult` you received
3. The result you expected
4. Why — what real-world consequence makes this misclassification dangerous

---

## Philosophy

NESHER is extracted from [Atzmut Os](https://reshimu.ai), a multi-agent governance architecture. In that framework, NESHER functions as the irreversibility validator — one of four integrity checks that run at every tier boundary.

The governing principle: **governance exists to enable execution, not constrain it.** NESHER does not exist to slow agents down. It exists so that the 99% of safe actions can proceed without hesitation — because the irreversibility boundary is clearly defined and correctly enforced.

A pattern that is too aggressive (blocks safe actions) violates this principle as much as one that is too permissive (misses dangerous ones). Both are bugs.
