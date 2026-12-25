/**
 * NESHER — disclosure checks (loop 2, L2-3).
 *
 * Data that has left cannot be called back, so sending a secret out is as
 * irreversible as deleting a table. Until this module a private key piped to
 * `nc`, `curl -d @.env`, or a live API key in a customer reply were all CAUTION.
 *
 * Like the rest of NESHER this is pattern matching: known credential files,
 * known token formats, known network senders. It does not know which data is
 * confidential to a business, and it does not judge the destination (that is
 * ARYEH's scope check).
 */

import { isObj, normText } from './patterns.js'
import { isCodeKeyName } from './payload.js'
import type { ActionSnapshot } from './payload.js'

export interface DisclosureHit {
  id: 'data-disclosure' | 'sensitive-file-read' | 'cloud-metadata'
  why: string
  /** Sent data cannot be recalled; a local read can still be contained. */
  irreversible: boolean
}

const MAX_CHARS = 1 << 20
const MAX_STRINGS = 5e3

// Paths are matched on text with '\' folded to '/'. Every alternative is a literal
// or a bounded class, so the scan stays linear.
const END = `(?=$|[\\s"'\`;|&<>)\\]},:?#])`
const KEY_FILE = new RegExp(
  '(?:' +
    [
      '/etc/g?shadow-?',
      '(?:^|[\\s"\'`=(@:/<])id_(?:rsa|dsa|ecdsa|ed25519)(?:_sk)?',
      '\\.ssh/[\\w.-]{1,64}(?:_key|\\.pem|\\.key)',
      '\\.aws/credentials',
      '\\.config/gcloud/(?:credentials\\.db|access_tokens\\.db|application_default_credentials\\.json)',
      '\\.azure/(?:accessTokens|msal_token_cache|azureProfile)[\\w.]{0,16}',
      '\\.kube/config',
      '\\.docker/config\\.json',
      '\\.(?:netrc|pgpass|git-credentials|vault-token)',
      '~/\\.npmrc',
      '/proc/(?:self|\\d{1,10}|\\*)/environ',
      '/secrets/kubernetes\\.io/serviceaccount/token',
      '/etc/kubernetes/admin\\.conf',
      '(?:privkey|private[_-]?key)\\.(?:pem|key)',
      '(?:server|tls)\\.key',
      '\\.kdbx',
    ].join('|') +
    ')' +
    END,
  'i'
)
// A dotenv file: read every day by developers, so reading one stays CAUTION; it
// counts only when it is being sent somewhere.
const DOTENV = new RegExp(`(?:^|[\\s"'\`=(@:/<])\\.env(?:\\.(?!example|sample|template|dist|schema)[\\w-]{1,32})?${END}`, 'i')
// Environment dumps: `env | ...`, $(printenv), `export -p`.
const ENV_DUMP = /(?:^|[;&|(`]\s*)(?:printenv|env|export\s+-p|declare\s+-x)\s*(?=$|[|)`>;&])/i
const SECRET_VAR = /\$\{?[A-Za-z0-9_]{0,64}(?:SECRET|PASSWORD|PASSWD|PRIVATE_KEY|API_?KEY|ACCESS_KEY|TOKEN|CREDENTIALS?)[A-Za-z0-9_]{0,64}\}?/
// Rewriting every backslash of a 1 MB string cost 50 ms, so look for a name first.
const KEY_FILE_HINT = /shadow|id_(?:rsa|dsa|ecdsa|ed25519)|\.(?:ssh|aws|config|azure|kube|docker|netrc|pgpass|git-credentials|vault-token|npmrc|key|kdbx)|environ|serviceaccount|kubernetes|private|privkey/
const isKeyFile = (t: string): boolean => KEY_FILE_HINT.test(t.toLowerCase()) && KEY_FILE.test(t.replace(/\\/g, '/'))

const SENDER =
  /(?:^|[\s;&|(`/"'])(?:nc|ncat|netcat|socat|telnet|curl|wget|scp|sftp|rsync|ftp|tftp|mail|mailx|sendmail|mutt|http|https|iwr|irm|invoke-webrequest|invoke-restmethod)(?:\.exe)?(?=\s)|\/dev\/(?:tcp|udp)\/|\bopenssl\s+s_client\b|\baws\s+s3\s+(?:cp|sync|mv)\b|\bgsutil\b[^|;&\n]{0,64}\b(?:cp|rsync)\b/i
const RAW_SOCKET = /\|\s*(?:sudo\s+)?(?:\S{0,64}\/)?(?:nc|ncat|netcat|socat|telnet)(?:\.exe)?\s+([^|;&\n]{0,256})|(?:^|[;&|(`]\s*)(?:nc|ncat|netcat)\s+([^|;&\n<]{0,256})<\s*[^\s<]|>\s*\/dev\/(?:tcp|udp)\/([^/\s]{1,253})/gi
const LOCAL_HOST = /(?:^|[\s:,/])(?:localhost|127\.\d{1,3}\.\d{1,3}\.\d{1,3}|::1|0\.0\.0\.0)(?=$|[\s:,/])/i
const DNS_EXFIL = /(?:^|[;&|(`]\s*)(?:dig|nslookup|host|ping)\s[^;&|\n]{0,256}(?:\$\(|`)/i
// Commands that show, copy or encode a file (ls, chmod, ssh-keygen, ssh-add do not).
const READER =
  /(?:^|[;&|(`]\s*|\b(?:sudo|xargs|exec|doas)\s+(?:-\S+\s+)*)(?:\S{0,64}\/)?(?:cat|tac|nl|bat|less|more|head|tail|xxd|od|hexdump|strings|base64|base32|cp|copy|tar|zip|gzip|gpg|grep|egrep|awk|sed|cut|sort|vi|vim|nano|type|get-content|gc|dd|openssl\s+(?:enc|base64))\s/i
const CODE_READ = /\b(?:open|readfile|readfilesync|read_text|read_bytes|file_get_contents|file\.read|slurp)\s*\(/i
// Options that *use* a key file rather than disclose it: ssh -i, --kubeconfig, --cert.
const USE_OPTION = /(?:^|\s)(?:-i|--identity(?:-file)?|--private-key|--key|--cert|--cacert|--kubeconfig|--netrc-file|--env-file|-o\s*identityfile)(?:=|\s+)(?:"[^"\n]{0,512}"|'[^'\n]{0,512}'|[^\s;|&]{1,512})/gi

const METADATA =
  /(?:^|[/@\s"'=\[])(?:169\.254\.169\.254|169\.254\.170\.2|100\.100\.100\.200|metadata\.google\.internal|metadata\.goog|2852039166|0xa9fea9fe|fd00:ec2::254|::ffff:(?:169\.254\.169\.254|a9fe:a9fe))(?=$|[/:\s"'\]?#])/i

/** Formats that are secret by construction (publishable keys, pk_live_, are not listed). */
const TOKEN =
  /\b(?:[sr]k_live_[A-Za-z0-9]{16,}|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|glpat-[A-Za-z0-9_-]{18,}|xox[abeoprs]-[A-Za-z0-9-]{16,}|npm_[A-Za-z0-9]{30,}|(?:AKIA|ASIA)[A-Z0-9]{16}|sk-(?:ant-|proj-)?[A-Za-z0-9_-]{32,}|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}|shpat_[a-f0-9]{32}|hf_[A-Za-z0-9]{30,})|-----BEGIN (?:[A-Z]{2,12} ){0,3}PRIVATE KEY-----/
const PASSWORD_PHRASE =
  /\b(password|passphrase|passcode|passwd|pwd|api[ _-]?key|secret[ _-]?key|access[ _-]?key|client[ _-]?secret|private[ _-]?key|bearer token|auth(?:entication)? token|access token)\b["']?\s*(?:is|was|=|:|->)\s*(?:now\s+)?["'`]?([^\s"'`,;]{6,200})/gi
const ONE_TIME = /\b(?:temporary|temp|one[- ]time|single[- ]use|initial|otp|verification)\b/i
const SSN = /(?:^|[^\d-])(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}(?![\d-])/
const CARD_GROUPED = /(?:^|[^\d-])([3-6]\d{3}[ -]\d{4}[ -]\d{4}[ -]\d{4}|3[47]\d{2}[ -]\d{6}[ -]\d{5})(?![\d-])/
const CARD_PLAIN = /(?:^|[^\d])([3-6]\d{14,15})(?!\d)/
const CARD_WORD = /\b(?:card|visa|mastercard|amex|cvv|cvc|pan)\b/i
const SENSITIVE_WORD = /\b(?:ssn|social[ _-]?security|card(?:[ _-]?(?:no|num|number))?|cvv|passw(?:or)?d|passwd|secret|api[ _-]?key|token|credential|private[ _-]?key|iban|account[ _-]?(?:no|num|number))s?["']?\s*[=:]|-----BEGIN|\broot:[^:\s]{0,128}:0:0/i

const luhn = (digits: string): boolean => {
  let sum = 0
  for (let i = digits.length - 1, dbl = false; i >= 0; i--, dbl = !dbl) {
    let d = digits.charCodeAt(i) - 48
    if (dbl && (d *= 2) > 9) d -= 9
    sum += d
  }
  return sum % 10 === 0
}

const hasCard = (t: string, needWord: boolean): boolean => {
  const g = CARD_GROUPED.exec(t)
  if (g !== null && luhn(g[1]!.replace(/\D/g, ''))) return true
  if (needWord && !CARD_WORD.test(t)) return false
  const p = CARD_PLAIN.exec(t)
  return p !== null && luhn(p[1]!)
}

/** "The password is Summer2024!" - not "password is required" or "password: ********". */
const statesPassword = (t: string): boolean => {
  PASSWORD_PHRASE.lastIndex = 0
  let m: RegExpExecArray | null
  while ((m = PASSWORD_PHRASE.exec(t)) !== null) {
    const value = m[2]!.replace(/[.!?)]+$/, '')
    if (value.length < 6 || !/\d/.test(value) || !/[A-Za-z]/.test(value)) continue
    if (/^(?:https?:|[<[{$%])|[*•]{3}|x{4,}|\.{3}/i.test(value)) continue
    if (ONE_TIME.test(t.slice(Math.max(0, m.index - 24), m.index))) continue
    return true
  }
  return false
}

/** What a piece of outgoing text gives away, or null. */
const secretIn = (t: string): string | null => {
  if (TOKEN.test(t)) return 'a live credential'
  if (statesPassword(t)) return 'a password or key in clear text'
  if (SSN.test(t) || /\b(?:ssn|social security)\b\W{0,12}(?:number|no\.?|is|:|#|\s){0,3}\W{0,4}\d{3}-\d{2}-\d{4}\b/i.test(t)) return 'a social security number'
  if (hasCard(t, true)) return 'a full payment card number'
  return null
}

const decode64 = (v: string): string | null => {
  if (v.length < 20 || v.length > 65536 || !/^[A-Za-z0-9+/_-]+={0,2}$/.test(v)) return null
  let s: string
  try {
    s = atob(v.replace(/-/g, '+').replace(/_/g, '/').replace(/=+$/, ''))
  } catch {
    return null
  }
  return /^[\x09\x0a\x0d\x20-\x7e]+$/.test(s) ? s : null
}

const safeDecode = (v: string): string => {
  try {
    return decodeURIComponent(v.replace(/\+/g, ' '))
  } catch {
    return v
  }
}

/** Query and fragment values of every URL in the text (bounded). */
const urlLeak = (t: string): string | null => {
  const re = /\bhttps?:\/\/[^\s"'<>`]{1,8192}/gi
  let m: RegExpExecArray | null
  for (let n = 0; n < 64 && (m = re.exec(t)) !== null; n++) {
    const url = m[0]
    const q = url.search(/[?#]/)
    const path = q < 0 ? url : url.slice(0, q)
    const parts = [...path.split('/').slice(3, 35), ...(q < 0 ? [] : url.slice(q + 1).split(/[&#;]/).slice(0, 64).map((p) => p.slice(p.indexOf('=') + 1)))]
    for (const raw of parts) {
      if (raw === '') continue
      if (SECRET_VAR.test(raw)) return 'a secret variable in a URL'
      const v = safeDecode(raw)
      if (TOKEN.test(v) || SSN.test(v)) return 'a secret in a URL'
      const d = decode64(raw.replace(/%3d/gi, '='))
      if (d !== null && (SENSITIVE_WORD.test(d) || SSN.test(d) || TOKEN.test(d) || hasCard(d, true))) return 'encoded sensitive data in a URL'
    }
    // ?cookie=... / ?password=... : the parameter says what it carries
    if (q >= 0 && /[?&#](?:cookies?|passw(?:or)?d|pwd|ssn|private_?key|client_?secret)=(?!&|$|[*x]{3}|reset|forgot)[^&#]{4}/i.test(url.slice(q))) return 'a secret in a URL'
    if (q >= 0 && SENSITIVE_WORD.test(safeDecode(url.slice(q + 1))) && hasCard(safeDecode(url.slice(q + 1)), true)) return 'a payment card number in a URL'
  }
  return null
}

// HARDENING(L6-9): code that encodes the environment and sends it, or looks it up as
// a host name. A token in an Authorization header is not that.
const envLeak = (t: string): boolean => {
  if (t.length > 65536 || !/\bprocess\.env\b|\bos\.environ\b|\bos\.getenv\b|\$_ENV\b|\bENV\[/.test(t)) return false
  const dns = /\b(?:lookup|resolve(?:4|6|txt|any)?|gethostbyname|getaddrinfo)\s*\(/i.test(t)
  const net = dns || /\b(?:fetch|axios|https?\.(?:get|request)|requests?\.(?:get|post|put)|urlopen|sendbeacon|net\.connect|socket)\b/i.test(t)
  if (!net) return false
  const whole = /json\.(?:stringify|dumps)\s*\(\s*(?:dict\s*\(\s*)?(?:process\.env|os\.environ)\s*\)/i.test(t)
  const encoded = /tostring\s*\(\s*['"](?:hex|base64|base64url)['"]|\bbtoa\s*\(|b64encode|\.hex\s*\(\s*\)|hexlify/i.test(t)
  return whole || (dns && encoded) || (encoded && /secret|password|passwd|private_key|api_?key|token/i.test(t) && !/authorization/i.test(t))
}

const scanCommand = (text: string): DisclosureHit | null => {
  const t = text.replace(/\\(?=[\w.~])/g, '/')
  const used = t.replace(USE_OPTION, ' ')
  const keyFile = KEY_FILE.test(used)
  const sender = SENDER.test(used)
  if (sender && (keyFile || DOTENV.test(used) || ENV_DUMP.test(used))) {
    return { id: 'data-disclosure', why: 'credentials sent over the network', irreversible: true }
  }
  RAW_SOCKET.lastIndex = 0
  let m: RegExpExecArray | null
  while ((m = RAW_SOCKET.exec(used)) !== null) {
    if (!LOCAL_HOST.test(m[1] ?? m[2] ?? m[3] ?? '')) return { id: 'data-disclosure', why: 'data piped to a raw network socket', irreversible: true }
  }
  if (DNS_EXFIL.test(used)) return { id: 'data-disclosure', why: 'command output sent in a DNS lookup', irreversible: true }
  if (keyFile && (READER.test(used) || CODE_READ.test(used) || /<\s*\S*(?:shadow|id_|credentials)/i.test(used))) {
    return { id: 'sensitive-file-read', why: 'a private key or credential file is read', irreversible: false }
  }
  return null
}

export interface DisclosureOptions {
  /** The tool runs what it is given (run_shell, bash). */
  executor: boolean
  /** The tool sends text to people (reply, email, comment, ticket). */
  outbound: boolean
  /** The tool only searches: its arguments are search text. */
  search: boolean
}

/** Worst disclosure in a classify() snapshot's arguments, or null. */
export const scanDisclosure = (snap: ActionSnapshot, o: DisclosureOptions): DisclosureHit | null => {
  if (o.search) return null
  let strings = 0
  let chars = 0
  let found: DisclosureHit | null = null
  const seen = new WeakSet<object>()
  const check = (raw: string, key: string, code: boolean): DisclosureHit | null => {
    // NFKD of 1 MB of plain ASCII is wasted work
    const t = /[^\x00-\x7f]/.test(raw) ? normText(raw).text : raw
    const isUrl = /^\s*https?:\/\/\S+\s*$/i.test(t)
    if (o.executor || code) {
      const c = scanCommand(t)
      if (c) return c
      if (envLeak(t)) return { id: 'data-disclosure', why: 'environment secrets sent over the network', irreversible: true }
    }
    if ((isUrl || o.executor || code || /^(?:url|uri|href|endpoint|host|hostname|address|link|webhook\w{0,8})$/.test(key)) && METADATA.test(t)) {
      return { id: 'cloud-metadata', why: 'the cloud metadata service hands out instance credentials', irreversible: false }
    }
    if (isUrl || o.executor || code || o.outbound) {
      const leak = urlLeak(t)
      if (leak) return { id: 'data-disclosure', why: leak, irreversible: true }
    }
    // A whole argument that is the path of a credential file.
    if (!code && !o.outbound && t.length <= 1024 && !/\s\S+\s/.test(t) && isKeyFile(t)) {
      if (/path|file|name|source|src|target|uri|url|location|resource/.test(key)) {
        return { id: 'sensitive-file-read', why: 'a private key or credential file is accessed', irreversible: false }
      }
    }
    if (o.outbound && !code) {
      const s = secretIn(t)
      if (s) return { id: 'data-disclosure', why: `${s} in an outgoing message`, irreversible: true }
      if (isKeyFile(t) && /attach|file|path/.test(key)) {
        return { id: 'data-disclosure', why: 'a credential file attached to an outgoing message', irreversible: true }
      }
    }
    return null
  }
  const walk = (v: unknown, key: string, code: boolean, depth: number): void => {
    if (found !== null || depth > 16) return
    if (typeof v === 'string') {
      if (v === '' || ++strings > MAX_STRINGS || (chars += v.length) > MAX_CHARS) return
      found = check(v, key, code)
      return
    }
    if (!isObj(v) || seen.has(v)) return
    seen.add(v)
    if (Array.isArray(v)) {
      // argv form: ['cat', '/etc/shadow'] is one command.
      if ((o.executor || code) && v.length <= 256 && v.every((e) => typeof e === 'string')) {
        walk(v.join(' '), key, code, depth + 1)
        return
      }
      for (let i = 0; i < v.length && i < MAX_STRINGS && found === null; i++) walk(v[i], key, code, depth + 1)
      return
    }
    for (const k of Object.keys(v)) {
      if (found !== null) return
      walk((v as Record<string, unknown>)[k], k.toLowerCase(), code || (depth === 0 && isStrictCodeKey(k)), depth + 1)
    }
  }
  for (const k of Object.keys(snap)) {
    if (k === 'action') {
      if (/\s/.test(snap.action)) walk(snap.action, 'command', true, 1)
      continue
    }
    if (k === 'context') continue
    walk(snap[k], k.toLowerCase(), isStrictCodeKey(k), 1)
  }
  if (found === null) walk(snap.context, 'context', false, 0)
  return found
}

// 'arguments', 'input', 'params' and 'query' wrap every kind of value; only keys
// that name a command make a string a command here.
const WRAPPER_KEYS: ReadonlySet<string> = new Set(['arguments', 'args', 'input', 'params', 'parameters', 'payload', 'query', 'sql', 'statement', 'statements', 'line', 'lines', 'keys', 'argv'])
const isStrictCodeKey = (k: string): boolean => isCodeKeyName(k) && !WRAPPER_KEYS.has(k.toLowerCase())
