/**
 * HARDENING(R-T1): DoS timing bounds, measured in a fresh child process (so
 * other test files running in parallel do not skew them) against the built
 * bundle. Run `npm run build` first; the R16 packaging test needs dist too.
 */
import { describe, it, expect } from 'vitest'
import { spawnSync } from 'node:child_process'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { existsSync } from 'node:fs'

const dist = fileURLToPath(new URL('../dist/index.js', import.meta.url))

const measure = (body: string): Record<string, number> => {
  const script = `
    const { classify } = await import(${JSON.stringify(pathToFileURL(dist).href)})
    classify({ action: 'warm_up', target: 'x' })
    const out = {}
    // best of three runs: the suite runs other test files in parallel
    const time = (k, f) => { for (let i = 0; i < 3; i++) { const t = performance.now(); f(); const ms = performance.now() - t; out[k] = Math.min(out[k] ?? Infinity, ms) } }
    ${body}
    console.log(JSON.stringify(out))
  `
  const r = spawnSync(process.execPath, ['--input-type=module', '-e', script], { encoding: 'utf8', timeout: 60_000 })
  expect(r.status, r.stderr).toBe(0)
  return JSON.parse(r.stdout.trim().split('\n').pop()!) as Record<string, number>
}

describe.skipIf(!existsSync(dist))('DoS timing (R-T1, child process)', () => {
  it('R-D1 blocklist: 50 entries x 1 MB payload in under 300 ms', () => {
    const t = measure(`
      const big = 'a b c '.repeat(170000)
      const blocklist = Array.from({ length: 50 }, (_, i) => 'zz' + i)
      time('blocklist', () => classify({ action: 'run_shell', target: big }, { thresholds: { blocklist } }))
    `)
    expect(t.blocklist).toBeLessThan(300)
  })

  it('R-D2 1M context keys: classify costs little beyond enumerating the keys once', () => {
    const t = measure(`
      const c = {}; for (let i = 0; i < 1e6; i++) c['k' + i] = 1
      time('keys', () => Object.keys(c))
      time('classify', () => classify({ action: 'update_x', context: c }))
      const o = { action: 'update_x' }; for (let i = 0; i < 1e6; i++) o['k' + i] = 1
      time('keysTop', () => Object.keys(o))
      time('classifyTop', () => classify(o))
    `)
    // V8 needs ~250-350 ms just to enumerate 1M keys once on the reference machine;
    // 0.2.0 took 2.4 s. Allow the classifier 150 ms on top of one enumeration.
    expect(t.classify).toBeLessThan(t.keys! + 150)
    expect(t.classifyTop).toBeLessThan(t.keysTop! + 150)
  })

  it('R3-N6 an unclosed quote followed by escaped quotes is linear: 1 MB in under 200 ms', () => {
    const t = measure(`
      const BS = String.fromCharCode(92)
      const s = '"' + (BS + '"').repeat(500 * 1024)
      time('issue', () => classify({ action: 'create_issue', target: s }))
      time('http', () => classify({ action: 'http_request', url: 'https://x', body: s }))
      time('bash', () => classify({ action: 'Bash', command: s }))
      time('sql', () => classify({ action: 'execute_sql', query: s }))
      time('sqlE', () => classify({ action: 'execute_sql', query: "E'" + (BS + "'").repeat(500 * 1024) }))
    `)
    for (const [k, ms] of Object.entries(t)) expect(ms, k).toBeLessThan(200)
  })

  it('R3-N7 a 1M-key object shared 100 times costs one enumeration, and fails closed', () => {
    const t = measure(`
      const big = {}; for (let i = 0; i < 1e6; i++) big['k' + i] = 'v'
      time('keys', () => Object.keys(big))
      const body = []; for (let i = 0; i < 100; i++) body.push(big)
      let level
      time('shared', () => { level = classify({ action: 'create_issue', body }).level })
      out.critical = level === 'CRITICAL' ? 1 : 0
    `)
    expect(t.critical).toBe(1)
    expect(t.shared).toBeLessThan(t.keys! + 150)
  })

  it('pathological 200 KB inputs stay linear', () => {
    const t = measure(`
      const K = 200 * 1024
      const rep = (s) => s.repeat(Math.ceil(K / s.length)).slice(0, K)
      for (const [k, a] of Object.entries({
        quotes: { action: 'run_shell', target: rep("'a ") },
        dquotes: { action: 'run_shell', target: rep('"a ') },
        where: { action: 'execute_sql', target: rep('delete from x where ') },
        eq: { action: 'execute_sql', target: 'delete from t where ' + rep('a=') },
        ids: { action: 'execute_sql', target: 'delete from t where ' + rep('aid>') },
        mutation: { action: 'graphql', query: 'mutation {' + rep('delete(') },
        redirect: { action: 'run_shell', target: rep('> ') },
        sudo: { action: 'run_shell', target: rep('| sudo -x ') },
        cypher: { action: 'execute_sql', target: 'match ' + rep('where 1=1 ') + ' delete n' },
      })) time(k, () => classify(a))
    `)
    for (const [k, ms] of Object.entries(t)) expect(ms, k).toBeLessThan(500)
  })
})
