import http from 'node:http'
import { spawn, spawnSync } from 'node:child_process'
import { randomBytes, randomInt } from 'node:crypto'
import { closeSync, createWriteStream, existsSync, mkdirSync, openSync, readFileSync, readdirSync, renameSync, statSync, unlinkSync, writeFileSync } from 'node:fs'
import { createConnection } from 'node:net'
import { arch, homedir, platform } from 'node:os'
import { dirname, join } from 'node:path'
import { Readable } from 'node:stream'
import { pipeline } from 'node:stream/promises'
import { fileURLToPath } from 'node:url'

const SCOPE = 'tunnel-console'
const WEB_INFO_PATH = join(homedir(), '.dsh', 'dsh-web-info.json')
const SHORT_TOKEN_PATH = join(homedir(), '.dsh', 'dsh-web-short-tokens.json')
const RUN_DIR = join(homedir(), '.dsh', 'cloudflare-run')
const PROXY_PORT = 63600
const STARTUP_VBS = join(
  process.env.APPDATA ?? join(homedir(), 'AppData', 'Roaming'),
  'Microsoft', 'Windows', 'Start Menu', 'Programs', 'Startup', 'dsh-tunnel.vbs',
)

export const inject = ['commands', 'credentials', 'configEditor', 'webServer']

const commonPaths = {
  cloudflared: [
    'C:\\Program Files\\cloudflared\\cloudflared.exe',
    'C:\\Program Files (x86)\\cloudflared\\cloudflared.exe',
    join(homedir(), '.cloudflared', 'cloudflared.exe'),
    join(homedir(), '.local', 'bin', 'cloudflared'),
    '/usr/local/bin/cloudflared',
    '/usr/bin/cloudflared',
  ],
  zeronews: [
    'C:\\Program Files\\ZeroNews\\zeronews.exe',
    'C:\\Program Files (x86)\\ZeroNews\\zeronews.exe',
    join(homedir(), '.dsh', 'zeronews-run', 'zeronews.exe'),
    join(homedir(), '.zeronews', 'zeronews.exe'),
    join(process.env.LOCALAPPDATA ?? join(homedir(), 'AppData', 'Local'), 'ZeroNews', 'zeronews.exe'),
    join(homedir(), '.local', 'bin', 'zeronews'),
    '/usr/local/bin/zeronews',
    '/usr/bin/zeronews',
  ],
}

const installTargets = {
  cloudflared: join(homedir(), '.cloudflared', 'cloudflared.exe'),
  zeronews: join(homedir(), '.dsh', 'zeronews-run', 'zeronews.exe'),
}

const cloudflaredAsset = `cloudflared-windows-${arch() === 'ia32' ? '386' : 'amd64'}.exe`
const cloudflaredRelease = `https://github.com/cloudflare/cloudflared/releases/latest/download/${cloudflaredAsset}`

const downloadUrls = {
  cloudflared: [
    `https://gh-proxy.com/${cloudflaredRelease}`,
    cloudflaredRelease,
  ],
  zeronews: [
    'https://download.zeronews.cc/windows/x64/zeronews.exe',
    'https://download.v2.zeronews.cc/windows/x64/zeronews.exe',
  ],
}

function sanitize(value) {
  return String(value ?? '')
    .toLowerCase()
    .replace(/[^a-z0-9-]/g, '-')
    .replace(/^-+|-+$/g, '') || 'default'
}

function tokenKey(provider, name) {
  return `${SCOPE}/${sanitize(provider)}-${sanitize(name)}`
}

function isTokenKey(key) {
  return typeof key === 'string' && key.startsWith(`${SCOPE}/`)
}

function findExecutable(command) {
  const managed = installTargets[command]
  if (managed && existsSync(managed)) return managed
  for (const candidate of commonPaths[command] ?? []) {
    if (existsSync(candidate)) return candidate
  }
  // Resolve PATH directly: spawning `where`/`which` on every status poll blocks
  // the Host event loop for seconds when the lookup is slow.
  const envPath = process.env.PATH ?? process.env.Path ?? ''
  const separator = platform() === 'win32' ? ';' : ':'
  const extensions = platform() === 'win32'
    ? String(process.env.PATHEXT ?? '.COM;.EXE;.BAT;.CMD').split(';').map(value => value.toLowerCase())
    : ['']
  for (const directory of envPath.split(separator)) {
    if (!directory) continue
    for (const extension of extensions) {
      const candidate = join(directory, `${command}${extension}`)
      if (existsSync(candidate)) return candidate
    }
  }
  return null
}

function mask(value) {
  if (typeof value !== 'string' || value.length === 0) return ''
  if (value.length <= 8) return '*'.repeat(value.length)
  return `${value.slice(0, 4)}…${value.slice(-4)}`
}

function scrubDiagnosticText(text) {
  return String(text ?? '')
    .replace(/([?&](?:token|key|secret|password)=)[^&\s"'\\]+/gi, '$1[REDACTED]')
    .replace(/cookies=[^\r\n]*/gi, 'cookies=[REDACTED]')
    .replace(/("(?:token|TunnelSecret|secret|password|value)"\s*:\s*")[^"]+(")/gi, '$1[REDACTED]$2')
    .replace(/\b[A-Za-z0-9+/]{52,}={0,2}\b/g, '[REDACTED-ENCODED]')
}

function readJson(text) {
  try {
    return JSON.parse(text)
  } catch {
    return null
  }
}

function readYamlScalars(file) {
  try {
    const text = readFileSync(file, 'utf8')
    const result = {}
    for (const line of text.split(/\r?\n/)) {
      const match = /^([a-zA-Z_][\w.-]*):\s*(.*?)\s*$/.exec(line)
      if (match && match[2]) result[match[1]] = match[2].replace(/^['"]|['"]$/g, '')
    }
    return result
  } catch {
    return {}
  }
}

const CF_DIR = join(homedir(), '.cloudflared')
const CF_CONFIG_PATH = join(CF_DIR, 'config.yml')
const CF_API_BASE = 'https://api.cloudflare.com/client/v4'
const TUNNEL_PROTOCOLS = ['http2', 'quic', 'auto']
const DEFAULT_TUNNEL_PROTOCOL = 'http2'
function normalizeTunnelProtocol(value) {
  const protocol = String(value ?? '').trim().toLowerCase()
  return TUNNEL_PROTOCOLS.includes(protocol) ? protocol : DEFAULT_TUNNEL_PROTOCOL
}

function readCloudflareConfig() {
  const file = CF_CONFIG_PATH
  const scalars = readYamlScalars(file)
  const domains = []
  try {
    const text = readFileSync(file, 'utf8')
    const ingress = text.split(/^ingress:\s*$/m)[1] ?? ''
    for (const line of ingress.split(/\r?\n/)) {
      const host = /^\s*-\s*hostname:\s*(\S+)/.exec(line)
      if (host) domains.push(host[1])
    }
  } catch {}
  const credentialsFile = scalars['credentials-file'] ?? (scalars.tunnel ? join(CF_DIR, `${scalars.tunnel}.json`) : '')
  return {
    file,
    tunnel: scalars.tunnel ?? '',
    domains,
    protocol: (scalars.protocol ?? '').replace(/^['"]|['"]$/g, ''),
    logfile: scalars.logfile ?? '',
    hasToken: Boolean(String(scalars.token ?? '').trim()),
    credentialsFile,
    configExists: existsSync(file),
    credentialsExists: Boolean(credentialsFile) && existsSync(credentialsFile),
  }
}

// Raw token line from config.yml — internal use only, never placed into status JSON.
function readConfigFileToken() {
  try {
    const scalars = readYamlScalars(CF_CONFIG_PATH)
    return String(scalars.token ?? '').trim()
  } catch {
    return ''
  }
}

// cloudflared tunnel login writes cert.pem; its ARGO TUNNEL TOKEN block carries
// a short-lived scoped API token and the chosen zone. Used only locally, never returned.
function readCertAuthorization() {
  try {
    const raw = readFileSync(join(CF_DIR, 'cert.pem'), 'utf8')
    const match = /-----BEGIN ARGO TUNNEL TOKEN-----\s*([\s\S]*?)\s*-----END ARGO TUNNEL TOKEN-----/.exec(raw)
    if (!match) return null
    const parsed = JSON.parse(Buffer.from(match[1].replace(/\s+/g, ''), 'base64').toString('utf8'))
    return parsed?.apiToken && parsed?.zoneID ? { apiToken: String(parsed.apiToken), zoneID: String(parsed.zoneID) } : null
  } catch {
    return null
  }
}

function listLocalCfCredentials() {
  const found = []
  try {
    for (const name of readdirSync(CF_DIR)) {
      if (!name.toLowerCase().endsWith('.json')) continue
      const file = join(CF_DIR, name)
      try {
        if (statSync(file).size > 100000) continue
        const parsed = JSON.parse(readFileSync(file, 'utf8'))
        if (typeof parsed?.TunnelID === 'string' && parsed.TunnelID && typeof parsed?.TunnelSecret === 'string' && parsed.TunnelSecret) {
          found.push({ file, TunnelID: parsed.TunnelID, AccountTag: parsed.AccountTag ?? '' })
        }
      } catch {}
    }
  } catch {}
  return found
}

async function cfApi(token, method, path, body) {
  let response
  try {
    response = await fetch(`${CF_API_BASE}${path}`, {
      method,
      headers: {
        Authorization: `Bearer ${token}`,
        ...(body === undefined ? {} : { 'Content-Type': 'application/json' }),
      },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
      signal: AbortSignal.timeout(12000),
    })
  } catch (error) {
    throw new Error(`Cloudflare API 请求失败：${error?.message ?? String(error)}`)
  }
  const payload = await response.json().catch(() => null)
  if (!response.ok || payload?.success === false) {
    const detail = Array.isArray(payload?.errors)
      ? payload.errors.map(item => item?.message ?? JSON.stringify(item)).join('；')
      : `HTTP ${response.status}`
    throw new Error(`Cloudflare API 失败（${method} ${path.split('?')[0]}）：${detail}`)
  }
  return payload
}

function decodeTunnelToken(input) {
  const text = String(input ?? '').trim().replace(/^['"]|['"]$/g, '')
  if (!text) throw new Error('隧道 token 为空')
  let parsed
  try {
    parsed = JSON.parse(Buffer.from(text, 'base64').toString('utf8'))
  } catch {
    throw new Error('无效的 Cloudflare 隧道 token（不是 base64 JSON）')
  }
  const accountId = String(parsed?.a ?? parsed?.accountTag ?? parsed?.AccountTag ?? '')
  const tunnelId = String(parsed?.t ?? parsed?.tunnelId ?? parsed?.TunnelID ?? '')
  const secret = String(parsed?.s ?? parsed?.tunnelSecret ?? parsed?.TunnelSecret ?? '')
  if (!accountId || !tunnelId || !secret) throw new Error('无效的 Cloudflare 隧道 token（缺少 account/tunnel/secret）')
  return { accountId, tunnelId, secret, token: text }
}

function normalizeSetupDomain(input) {
  let value = String(input ?? '').trim().toLowerCase()
  value = value.replace(/^[a-z][a-z0-9+.-]*:\/\//, '')
  value = value.split(/[/?#]/, 1)[0]
  value = value.replace(/:\d+$/, '').replace(/\.$/, '')
  return value
}

function bareAuthority(input) {
  let value = String(input ?? '').trim().toLowerCase()
  value = value.replace(/^[a-z][a-z0-9+.-]*:\/\//, '').split(/[/?#]/, 1)[0]
  return value
}

function schemaShapeFields(schema, depth = 0, seen = new Set()) {
  const out = new Set()
  if (!schema || depth > 4 || typeof schema !== 'object' || seen.has(schema)) return out
  seen.add(schema)
  try {
    const def = schema._zod?.def ?? schema._def ?? schema.def ?? null
    let shape = schema.shape ?? (def && typeof def.shape === 'function' ? def.shape() : def?.shape) ?? null
    if (typeof shape === 'function') shape = shape()
    if (shape && typeof shape === 'object' && !Array.isArray(shape)) {
      for (const key of Object.keys(shape)) out.add(key)
    }
    for (const key of ['innerType', 'out', 'in', 'schema', 'type']) {
      const inner = def?.[key] ?? schema[key]
      if (inner && typeof inner === 'object') for (const f of schemaShapeFields(inner, depth + 1, seen)) out.add(f)
    }
    if (Array.isArray(schema.options)) {
      for (const opt of schema.options) for (const f of schemaShapeFields(opt, depth + 1, seen)) out.add(f)
    }
  } catch {}
  return out
}

function isValidSetupDomain(value) {
  return /^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(value)
}

// Find an existing Dashboard-managed (remote-config) tunnel whose ingress already
// serves this hostname, so a fresh machine can adopt it instead of creating a new one.
async function findManagedTunnelForHostname(apiToken, accountId, hostname) {
  let listed
  try {
    listed = await cfApi(apiToken, 'GET', `/accounts/${encodeURIComponent(accountId)}/cfd_tunnel?is_deleted=false`)
  } catch {
    return null
  }
  const tunnels = Array.isArray(listed.result) ? listed.result : []
  let checked = 0
  for (const tunnel of tunnels) {
    if (!tunnel?.id || tunnel.deleted_at) continue
    if (tunnel.config_src && tunnel.config_src === 'local' && tunnel.remote_config !== true) continue
    if (checked >= 30) break
    checked++
    try {
      const payload = await cfApi(apiToken, 'GET', `/accounts/${encodeURIComponent(accountId)}/cfd_tunnel/${encodeURIComponent(tunnel.id)}/configurations`)
      const result = payload.result ?? {}
      const config = result.config && typeof result.config === 'object' && !Array.isArray(result.config) ? result.config : result
      const ingress = Array.isArray(config.ingress) ? config.ingress : []
      if (ingress.some(rule => rule && rule.hostname === hostname)) return tunnel
    } catch {}
  }
  return null
}

// Align the remote ingress rule for hostname to the fixed local proxy port.
// Other hostnames/rules and origin settings are preserved; nothing is changed when already correct.
async function alignManagedIngress(managed, hostnameInput) {
  const auth = readCertAuthorization()
  if (!auth) return { changed: false, warning: '缺少 Cloudflare API 授权（cert.pem），无法自动对齐远端 ingress；请先点击「CF 授权」' }
  const path = `/accounts/${encodeURIComponent(managed.accountId)}/cfd_tunnel/${encodeURIComponent(managed.tunnelId)}/configurations`
  const wantedService = `http://127.0.0.1:${PROXY_PORT}`
  const targetHosts = [...new Set((Array.isArray(hostnameInput) ? hostnameInput : [hostnameInput]).map(bareAuthority).filter(Boolean))]
  if (!targetHosts.length) return { changed: false, service: wantedService, hostnames: [] }
  let payload
  try {
    payload = await cfApi(auth.apiToken, 'GET', path)
  } catch (error) {
    return { changed: false, warning: `无法读取托管隧道远端 ingress：${error?.message ?? String(error)}` }
  }
  const result = payload.result ?? {}
  const config = result.config && typeof result.config === 'object' && !Array.isArray(result.config) ? result.config : result
  const ingress = Array.isArray(config.ingress) ? structuredClone(config.ingress) : []
  const priorServices = []
  let found = false
  const updated = ingress.map(rule => {
    if (!rule || typeof rule !== 'object' || !targetHosts.includes(rule.hostname)) return rule
    found = true
    if (typeof rule.service === 'string') priorServices.push(rule.service)
    return { ...rule, service: wantedService }
  })
  const missing = targetHosts.filter(h => !updated.some(rule => rule && rule.hostname === h))
  if (missing.length) {
    let catchAllIndex = updated.findIndex(rule => rule && typeof rule === 'object' && !rule.hostname)
    if (catchAllIndex < 0) catchAllIndex = updated.length
    updated.splice(catchAllIndex, 0, ...missing.map(h => ({ hostname: h, service: wantedService })))
  }
  const hasCatchAll = updated.some(rule => rule && typeof rule === 'object' && !rule.hostname)
  if (!hasCatchAll) updated.push({ service: 'http_status:404' })
  const hostnames = updated.filter(rule => rule && typeof rule === 'object' && typeof rule.hostname === 'string' && rule.hostname).map(rule => rule.hostname)
  const same = JSON.stringify(updated) === JSON.stringify(ingress)
  if (same) return { changed: false, service: wantedService, note: `远端 ingress 已指向 ${wantedService}`, hostnames }
  try {
    await cfApi(auth.apiToken, 'PUT', path, { config: { ...config, ingress: updated } })
  } catch (error) {
    return { changed: false, warning: `自动对齐远端 ingress 失败：${error?.message ?? String(error)}` }
  }
  return { changed: true, service: wantedService, previous: priorServices, hostnames }
}

function renderCloudflareConfig(tunnelId, credentialsFile, hostname, protocol = DEFAULT_TUNNEL_PROTOCOL, extraHostnames = []) {
  const hostnames = [...new Set([hostname, ...extraHostnames].map(bareAuthority).filter(Boolean))]
  const rules = hostnames.flatMap(h => [`  - hostname: ${h}`, '    service: http://127.0.0.1:63600'])
  return [
    `tunnel: ${tunnelId}`,
    `credentials-file: ${credentialsFile}`,
    `protocol: ${normalizeTunnelProtocol(protocol)}`,
    'ingress:',
    ...rules,
    '  - service: http_status:404',
    '',
  ].join('\n')
}

// Merge missing hostnames into local config.yml ingress WITHOUT touching token,
// protocol or other lines. Backs up before writing; returns whether changed.
function ensureLocalIngressHostnames(hostnames) {
  const wanted = [...new Set(hostnames.map(bareAuthority).filter(Boolean))]
  if (!wanted.length) return false
  let text
  try { text = readFileSync(CF_CONFIG_PATH, 'utf8') } catch { return false }
  const lines = text.split(/\r?\n/)
  const existing = new Set()
  for (const line of lines) {
    const m = /^\s*-\s*hostname:\s*(.+?)\s*$/.exec(line)
    if (m) existing.add(m[1].replace(/^['"]|['"]$/g, ''))
  }
  const missing = wanted.filter(h => !existing.has(h))
  if (!missing.length) return false
  const blocks = missing.flatMap(h => [`  - hostname: ${h}`, '    service: http://127.0.0.1:63600'])
  const catchAllIdx = lines.findIndex(l => /^\s*-\s*service:\s*http_status:404/.test(l))
  let nextLines
  if (catchAllIdx >= 0) {
    nextLines = [...lines.slice(0, catchAllIdx), ...blocks, ...lines.slice(catchAllIdx)]
  } else if (/^ingress:\s*$/m.test(text)) {
    const ingressIdx = lines.findIndex(l => /^ingress:\s*$/.test(l))
    nextLines = [...lines.slice(0, ingressIdx + 1), ...blocks, ...lines.slice(ingressIdx + 1)]
  } else {
    nextLines = [...text.replace(/\s*$/, '').split(/\r?\n/), 'ingress:', ...blocks, '  - service: http_status:404', '']
  }
  const next = nextLines.join('\n')
  if (next === text) return false
  try { writeFileSync(`${CF_CONFIG_PATH}.bak-${Date.now()}`, text, 'utf8') } catch {}
  const temp = `${CF_CONFIG_PATH}.${process.pid}.tmp`
  writeFileSync(temp, next, 'utf8')
  renameSync(temp, CF_CONFIG_PATH)
  return true
}

// Update only the protocol line of the existing config.yml (preserving custom
// keys such as logfile / originRequest). Returns whether the file changed.
function updateConfigFileProtocol(protocol) {
  const selected = normalizeTunnelProtocol(protocol)
  let text
  try { text = readFileSync(CF_CONFIG_PATH, 'utf8') } catch { return false }
  const line = `protocol: ${selected}`
  let next
  if (/^protocol:\s*.*$/m.test(text)) next = text.replace(/^protocol:\s*.*$/m, line)
  else if (/^credentials-file:.*$/m.test(text)) next = text.replace(/^(credentials-file:.*)$/m, `$1\n${line}`)
  else if (/^tunnel:.*$/m.test(text)) next = text.replace(/^(tunnel:.*)$/m, `$1\n${line}`)
  else next = `${line}\n${text}`
  if (next === text) return false
  try { writeFileSync(`${CF_CONFIG_PATH}.bak-${Date.now()}`, text, 'utf8') } catch {}
  const temp = `${CF_CONFIG_PATH}.${process.pid}.tmp`
  writeFileSync(temp, next, 'utf8')
  renameSync(temp, CF_CONFIG_PATH)
  return true
}

// Read the transport protocol cloudflared actually negotiated from its log:
// "Registered tunnel connection" lines carry `"protocol":"http2"|"quic"`.
function detectObservedTunnelProtocol() {
  const candidates = [join(RUN_DIR, 'cloudflared.log')]
  try {
    const cfg = readYamlScalars(CF_CONFIG_PATH)
    if (cfg.logfile) candidates.push(cfg.logfile)
  } catch {}
  try {
    for (const name of readdirSync(CF_DIR)) {
      if (name.toLowerCase().endsWith('.log')) candidates.push(join(CF_DIR, name))
    }
  } catch {}
  const files = [...new Set(candidates)]
    .map(file => { try { return { file, mtime: statSync(file).mtimeMs } } catch { return null } })
    .filter(Boolean)
    .sort((a, b) => a.mtime - b.mtime)
  let observed = ''
  for (const { file } of files) {
    try {
      const text = readFileSync(file, 'utf8').slice(-500000)
      for (const rawLine of text.split(/\r?\n/)) {
        if (!rawLine) continue
        const line = rawLine.trim()
        if (line.startsWith('{')) {
          try {
            const entry = JSON.parse(line)
            if (entry?.message === 'Registered tunnel connection' && (entry.protocol === 'http2' || entry.protocol === 'quic')) observed = entry.protocol
            else if (typeof entry?.message === 'string' && /^Initial protocol (http2|quic)$/i.test(entry.message)) observed = entry.message.split(' ').pop().toLowerCase()
          } catch {}
        }
      }
    } catch {}
  }
  return observed
}

// Separate from tunnel-side health: probes whether THIS machine can reach the
// public entry over its current network/DNS route. Never feeds self-healing.
async function probeLocalEntryReachability(domain, timeoutMs = 6000) {
  const clean = bareAuthority(domain)
  if (!clean) return { localEntryReachable: null, localEntryError: '未确定公网主域名，未探测入口', localEntryDomain: '' }
  try {
    const response = await fetch(`https://${clean}/`, {
      method: 'GET',
      redirect: 'manual',
      headers: { 'User-Agent': 'dsh-tunnel-console-health/1.0' },
      signal: AbortSignal.timeout(timeoutMs),
    })
    // Drain a tiny prefix and cancel so sockets close promptly.
    try { await response.body?.cancel() } catch {}
    const status = response.status
    if (status >= 500 || status === 530) {
      return {
        localEntryReachable: false,
        localEntryError: `公网入口返回 HTTP ${status}（Cloudflare 或源站异常）`,
        localEntryDomain: clean,
      }
    }
    // 200 / 401 / 403 / 303 all mean the entry answered; login is DSH's own layer.
    return { localEntryReachable: true, localEntryError: null, localEntryDomain: clean }
  } catch (error) {
    const msg = error?.name === 'TimeoutError' || error?.name === 'AbortError'
      ? `连接超时（${timeoutMs}ms）`
      : (error?.cause?.code || error?.message || String(error))
    return {
      localEntryReachable: false,
      localEntryError: `本机访问公网入口失败：${msg}`,
      localEntryDomain: clean,
    }
  }
}

function readZeroNewsConfig() {
  const file = join(homedir(), '.dsh', 'zeronews-run', 'config.yml')
  const scalars = readYamlScalars(file)
  return { file, authtoken: scalars.authtoken ?? '', clientId: scalars.client_id ?? '' }
}

function readWebInfo() {
  try {
    return JSON.parse(readFileSync(WEB_INFO_PATH, 'utf8'))
  } catch {
    return null
  }
}

function readShortTokens() {
  try {
    const parsed = JSON.parse(readFileSync(SHORT_TOKEN_PATH, 'utf8'))
    const items = Array.isArray(parsed?.tokens) ? parsed.tokens : []
    const now = Date.now()
    const active = items.filter(item => !item.expiresAt || Date.parse(item.expiresAt) > now)
    if (active.length !== items.length) {
      writeFileSync(SHORT_TOKEN_PATH, JSON.stringify({ ...parsed, tokens: active }, null, 2))
    }
    return active
  } catch {
    return []
  }
}

function writeShortTokens(tokens) {
  mkdirSync(dirname(SHORT_TOKEN_PATH), { recursive: true })
  writeFileSync(SHORT_TOKEN_PATH, JSON.stringify({ tokens }, null, 2))
}

function listShortTokens() {
  const now = Date.now()
  return readShortTokens().map(item => ({
    id: item.id,
    code: String(item.code),
    minutes: item.minutes,
    createdAt: item.createdAt,
    expiresAt: item.expiresAt,
    active: item.active !== false,
    secondsLeft: item.expiresAt ? Math.max(0, Math.floor((Date.parse(item.expiresAt) - now) / 1000)) : null,
  }))
}

function runSync(exe, args) {
  if (!exe) return { error: 'executable-not-found' }
  const result = spawnSync(exe, args, {
    encoding: 'utf8',
    timeout: 10000,
    windowsHide: true,
    maxBuffer: 4 * 1024 * 1024,
  })
  if (result.error) return { error: result.error.message }
  return {
    status: result.status,
    stdout: result.stdout ?? '',
    stderr: result.stderr ?? '',
    json: readJson(result.stdout ?? ''),
  }
}

function runAsync(exe, args, timeout = 6000) {
  return new Promise(resolve => {
    if (!exe) return resolve({ status: null, stdout: '', stderr: '', error: 'executable-not-found', json: null })
    let child
    try {
      child = spawn(exe, args, { windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] })
    } catch (error) {
      return resolve({ status: null, stdout: '', stderr: '', error: error?.message ?? String(error), json: null })
    }
    let stdout = ''
    let stderr = ''
    let done = false
    let timer
    const settle = extra => {
      if (done) return
      done = true
      clearTimeout(timer)
      resolve({ status: null, ...extra, stdout, stderr, json: readJson(stdout) })
    }
    timer = setTimeout(() => {
      try { child.kill() } catch {}
      settle({ error: 'timeout' })
    }, timeout)
    child.stdout?.on('data', chunk => { if (stdout.length < 1024 * 1024) stdout += chunk })
    child.stderr?.on('data', chunk => { if (stderr.length < 1024 * 1024) stderr += chunk })
    child.on('error', error => settle({ error: error?.message ?? String(error) }))
    child.on('close', status => settle({ status }))
  })
}

function psAsync(script, timeout = 5000) {
  return runAsync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', script], timeout)
}

// TCP connect avoids the 2-second `Get-NetTCPConnection` PowerShell call on every status poll.
function isPortListening(port, host = '127.0.0.1') {
  return new Promise(resolve => {
    const socket = createConnection({ host, port })
    let done = false
    const finish = value => {
      if (done) return
      done = true
      socket.destroy()
      resolve(value)
    }
    socket.setTimeout(400)
    socket.once('connect', () => finish(true))
    socket.once('timeout', () => finish(false))
    socket.once('error', () => finish(false))
  })
}

// Used only by start/stop actions, which need the owning PID.
function proxyProcessAsync() {
  if (platform() !== 'win32') return Promise.resolve({ stdout: '' })
  return psAsync(
    `$c=Get-NetTCPConnection -State Listen -LocalPort ${PROXY_PORT} -ErrorAction SilentlyContinue | Where-Object {$_.LocalAddress -eq '127.0.0.1'} | Select-Object -First 1; ` +
    `if($c){ $p=Get-CimInstance Win32_Process -Filter "ProcessId=$($c.OwningProcess)"; $st=''; try { $st=(Get-Process -Id $($c.OwningProcess)).StartTime.ToUniversalTime().ToString('o') } catch {}; "PROXY_PID=$($c.OwningProcess) PROXY_CMD=$($p.CommandLine)"; "PROXY_STARTED=$st" }`,
  )
}

// A single CIM query (~0.4s) gives both the PID and the executable path of the running tunnel.
function cloudflaredProcessAsync() {
  if (platform() !== 'win32') return Promise.resolve({ stdout: '' })
  return psAsync(
    `$cf=Get-CimInstance Win32_Process -Filter "Name='cloudflared.exe'" | Where-Object { $_.CommandLine -like '*config.yml*' -or $_.CommandLine -like '*--token*' } | Select-Object -First 1; ` +
    `if($cf){ "CF_PID=$($cf.ProcessId) CF_CMD=$($cf.CommandLine)" }`,
    4000,
  )
}

function parseProcessState(result, prefix) {
  const output = String(result?.stdout ?? '')
  return {
    pid: Number(new RegExp(`${prefix}_PID=(\\d+)`).exec(output)?.[1] ?? 0),
    cmd: new RegExp(`${prefix}_CMD=(.*)$`, 'm').exec(output)?.[1]?.trim() ?? '',
    started: new RegExp(`${prefix}_STARTED=(\\S*)`).exec(output)?.[1] ?? '',
  }
}

function runningExecutableOf(commandLine) {
  const match = /^"([^"]+)"\s/.exec(commandLine) ?? /^(\S+)\s/.exec(commandLine)
  return match?.[1]?.replace(/^"|"$/g, '') || ''
}

// The npm bundle ships only index.js/client.js, so the plugin generates its
// runtime proxy and launcher scripts from embedded assets into ~/.dsh/cloudflare-run.
const PROXY_ASSET_PATH = join(RUN_DIR, 'dsh-origin-proxy.mjs')
const LAUNCHER_ASSET_PATH = join(RUN_DIR, 'start-dsh-tunnel.ps1')
const EMBEDDED_PROXY_SCRIPT = 'aW1wb3J0IGh0dHAgZnJvbSAnbm9kZTpodHRwJwppbXBvcnQgeyBzcGF3blN5bmMgfSBmcm9tICdub2RlOmNoaWxkX3Byb2Nlc3MnCmltcG9ydCB7IGNyZWF0ZUhtYWMsIHJhbmRvbUJ5dGVzLCB0aW1pbmdTYWZlRXF1YWwgfSBmcm9tICdub2RlOmNyeXB0bycKaW1wb3J0IHsgZXhpc3RzU3luYywgcmVhZEZpbGVTeW5jLCB3YXRjaEZpbGUsIHdyaXRlRmlsZVN5bmMgfSBmcm9tICdub2RlOmZzJwppbXBvcnQgeyBob21lZGlyIH0gZnJvbSAnbm9kZTpvcycKaW1wb3J0IHsgam9pbiB9IGZyb20gJ25vZGU6cGF0aCcKCmNvbnN0IFRBUkdFVF9IT1NUID0gJzEyNy4wLjAuMScKY29uc3QgTElTVEVOX1BPUlQgPSA2MzYwMApjb25zdCBGQUxMQkFDS19QT1JUID0gNjM1NjcKY29uc3QgV0VCX0lORk9fUEFUSCA9IGpvaW4oaG9tZWRpcigpLCAnLmRzaCcsICdkc2gtd2ViLWluZm8uanNvbicpCmNvbnN0IFNIT1JUX1RPS0VOX1BBVEggPSBqb2luKGhvbWVkaXIoKSwgJy5kc2gnLCAnZHNoLXdlYi1zaG9ydC10b2tlbnMuanNvbicpCmNvbnN0IFNFQ1JFVF9QQVRIID0gam9pbihob21lZGlyKCksICcuZHNoJywgJ2RzaC13ZWItc2hvcnQtc2VjcmV0JykKY29uc3QgUEFJUklOR19JUF9QQVRIID0gam9pbihob21lZGlyKCksICcuZHNoJywgJ2RzaC1wYWlyaW5nLWlwcy5qc29uJykKY29uc3QgQ09PS0lFID0gJ2RzaF9zaG9ydCcKCmZ1bmN0aW9uIHBvcnRGcm9tV2ViSW5mbygpIHsKICB0cnkgewogICAgY29uc3QgaW5mbyA9IEpTT04ucGFyc2UocmVhZEZpbGVTeW5jKFdFQl9JTkZPX1BBVEgsICd1dGY4JykpCiAgICBjb25zdCBwb3J0ID0gTnVtYmVyKGluZm8/LnBvcnQpCiAgICByZXR1cm4gcG9ydCA+PSAxMDI0ICYmIHBvcnQgPD0gNjU1MzUgPyBwb3J0IDogMAogIH0gY2F0Y2ggewogICAgcmV0dXJuIDAKICB9Cn0KCi8vIERTSCBwaWNrcyBhIGZyZXNoIGxvY2FsaG9zdCBwb3J0IGV2ZXJ5IHRpbWUgdGhlIEhvc3QgcmVzdGFydHMuIERpc2NvdmVyIHRoZQovLyBwb3J0IG93bmVkIGJ5IHRoZSBkc2gtZGVza3RvcC1ob3N0IHByb2Nlc3MgaW5zdGVhZCBvZiBoYXJkY29kaW5nIGl0LgpmdW5jdGlvbiBkaXNjb3ZlclBvcnQoKSB7CiAgY29uc3QgZnJvbUZpbGUgPSBwb3J0RnJvbVdlYkluZm8oKQogIGlmIChmcm9tRmlsZSkgcmV0dXJuIGZyb21GaWxlCiAgaWYgKHByb2Nlc3MucGxhdGZvcm0gIT09ICd3aW4zMicpIHJldHVybiAwCiAgY29uc3Qgc2NyaXB0ID0gWwogICAgIiRwID0gR2V0LUNpbUluc3RhbmNlIFdpbjMyX1Byb2Nlc3MgfCBXaGVyZS1PYmplY3QgeyAkXy5Db21tYW5kTGluZSAtbGlrZSAnKmRzaC1kZXNrdG9wLWhvc3QqJyB9IHwgU2VsZWN0LU9iamVjdCAtRmlyc3QgMSAtRXhwYW5kUHJvcGVydHkgUHJvY2Vzc0lkIiwKICAgICJpZiAoJHApIHsgR2V0LU5ldFRDUENvbm5lY3Rpb24gLVN0YXRlIExpc3RlbiAtT3duaW5nUHJvY2VzcyAkcCAtRXJyb3JBY3Rpb24gU2lsZW50bHlDb250aW51ZSB8IFdoZXJlLU9iamVjdCB7ICRfLkxvY2FsQWRkcmVzcyAtaW4gQCgnMTI3LjAuMC4xJywnMC4wLjAuMCcsJzo6MScpIH0gfCBTZWxlY3QtT2JqZWN0IC1GaXJzdCAxIC1FeHBhbmRQcm9wZXJ0eSBMb2NhbFBvcnQgfSIsCiAgXS5qb2luKCc7ICcpCiAgY29uc3QgcmVzdWx0ID0gc3Bhd25TeW5jKCdwb3dlcnNoZWxsLmV4ZScsIFsnLU5vUHJvZmlsZScsICctTm9uSW50ZXJhY3RpdmUnLCAnLUNvbW1hbmQnLCBzY3JpcHRdLCB7CiAgICBlbmNvZGluZzogJ3V0ZjgnLAogICAgdGltZW91dDogNTAwMCwKICAgIHdpbmRvd3NIaWRlOiB0cnVlLAogIH0pCiAgY29uc3QgcG9ydCA9IE51bWJlcigocmVzdWx0LnN0ZG91dCA/PyAnJykudHJpbSgpLnNwbGl0KC9ccj9cbi8pLm1hcChsaW5lID0+IGxpbmUudHJpbSgpKS5maW5kKGxpbmUgPT4gL15cZCskLy50ZXN0KGxpbmUpKSkKICByZXR1cm4gcG9ydCA+PSAxMDI0ICYmIHBvcnQgPD0gNjU1MzUgPyBwb3J0IDogMAp9CgpsZXQgdGFyZ2V0UG9ydCA9IE51bWJlcihwcm9jZXNzLmVudi5EU0hfVEFSR0VUX1BPUlQpIHx8IGRpc2NvdmVyUG9ydCgpIHx8IEZBTExCQUNLX1BPUlQKY29uc29sZS5sb2coYERTSCBvcmlnaW4gcHJveHkgdGFyZ2V0OiAke1RBUkdFVF9IT1NUfToke3RhcmdldFBvcnR9YCkKCmZ1bmN0aW9uIHNldFRhcmdldFBvcnQocG9ydCwgc291cmNlKSB7CiAgY29uc3QgbmV4dCA9IE51bWJlcihwb3J0KQogIGlmICghTnVtYmVyLmlzSW50ZWdlcihuZXh0KSB8fCBuZXh0IDwgMTAyNCB8fCBuZXh0ID4gNjU1MzUpIHJldHVybiBmYWxzZQogIGlmIChuZXh0ID09PSB0YXJnZXRQb3J0KSByZXR1cm4gZmFsc2UKICB0YXJnZXRQb3J0ID0gbmV4dAogIGNvbnNvbGUubG9nKGBEU0ggb3JpZ2luIHByb3h5IHRhcmdldCBjaGFuZ2VkIHRvICR7VEFSR0VUX0hPU1R9OiR7dGFyZ2V0UG9ydH0gKCR7c291cmNlfSlgKQogIHJldHVybiB0cnVlCn0KCi8vIEV2ZW50LWRyaXZlbjogb25seSByZS1yZWFkIHRoZSBwb3J0IHdoZW4gdGhlIHBsdWdpbiBhY3R1YWxseSByZXdyaXRlcwovLyBkc2gtd2ViLWluZm8uanNvbi4gTm8gMTUtc2Vjb25kIHBvbGxpbmcgbG9vcCBhbmQgbm8gcmVwZWF0ZWQgUG93ZXJTaGVsbCBkaXNjb3ZlcnkuCndhdGNoRmlsZShXRUJfSU5GT19QQVRILCB7IGludGVydmFsOiAxMDAwIH0sICgpID0+IHsKICBzZXRUYXJnZXRQb3J0KHBvcnRGcm9tV2ViSW5mbygpLCAnd2ViLWluZm8nKQp9KQoKZnVuY3Rpb24gY2xlYW5IZWFkZXJzKGhlYWRlcnMpIHsKICBjb25zdCBvdXQgPSB7IC4uLmhlYWRlcnMgfQogIC8vIEtlZXAgb3JpZ2luIHJlc3BvbnNlcyB1bmNvbXByZXNzZWQgc28gdGhlIGFub255bW91cyBsb2dpbiBwYWdlIGNhbiBiZSByZXdyaXR0ZW4uCiAgZGVsZXRlIG91dFsnYWNjZXB0LWVuY29kaW5nJ10KICBjb25zdCBpbmNvbWluZ0hvc3QgPSBTdHJpbmcoaGVhZGVycy5ob3N0ID8/ICcnKQogIGNvbnN0IGF1dGhvcml0eSA9IGluY29taW5nSG9zdC5zcGxpdCgnOicpWzBdLnRvTG93ZXJDYXNlKCkKICBjb25zdCBpc0xvY2FsID0gIWF1dGhvcml0eSB8fCBhdXRob3JpdHkgPT09ICdsb2NhbGhvc3QnIHx8IGF1dGhvcml0eSA9PT0gJzEyNy4wLjAuMScgfHwgYXV0aG9yaXR5ID09PSAnOjoxJwogIGNvbnN0IGlzRGlyZWN0T3JpZ2luID0gaW5jb21pbmdIb3N0ID09PSBgJHtUQVJHRVRfSE9TVH06JHt0YXJnZXRQb3J0fWAKICBpZiAoIWlzTG9jYWwgJiYgIWlzRGlyZWN0T3JpZ2luKSB7CiAgICAvLyBQcmVzZXJ2ZSB0aGUgcHVibGljIGF1dGhvcml0eSBmcm9tIHRoZSB0dW5uZWwgSG9zdCBoZWFkZXIuIERTSCBjaGVja3MgdGhlCiAgICAvLyBIb3N0IGhlYWRlciBhZ2FpbnN0IHRoZSBhZHZlcnRpc2VkIFVSTCBkdXJpbmcgUVIvcGFpcmluZyBleGNoYW5nZSwgYW5kCiAgICAvLyB0cnVzdGVkSG9zdHMgYWRtaXRzIHRoZSBjb25maWd1cmVkIHB1YmxpYyBob3N0bmFtZS4KICAgIG91dC5ob3N0ID0gaW5jb21pbmdIb3N0CiAgICBpZiAob3V0Lm9yaWdpbikgb3V0Lm9yaWdpbiA9IGBodHRwczovLyR7aW5jb21pbmdIb3N0fWAKICB9IGVsc2UgewogICAgb3V0Lmhvc3QgPSBgJHtUQVJHRVRfSE9TVH06JHt0YXJnZXRQb3J0fWAKICAgIGlmIChvdXQub3JpZ2luKSBvdXQub3JpZ2luID0gYGh0dHA6Ly8ke291dC5ob3N0fWAKICB9CiAgcmV0dXJuIG91dAp9CgpmdW5jdGlvbiBjbGllbnRJcChyZXEpIHsKICBjb25zdCBjZiA9IFN0cmluZyhyZXEuaGVhZGVyc1snY2YtY29ubmVjdGluZy1pcCddID8/ICcnKS50cmltKCkKICBpZiAoY2YpIHJldHVybiBjZgogIGNvbnN0IGZvcndhcmRlZCA9IFN0cmluZyhyZXEuaGVhZGVyc1sneC1mb3J3YXJkZWQtZm9yJ10gPz8gJycpLnNwbGl0KCcsJylbMF0udHJpbSgpCiAgaWYgKGZvcndhcmRlZCkgcmV0dXJuIGZvcndhcmRlZAogIHJldHVybiBTdHJpbmcocmVxLnNvY2tldD8ucmVtb3RlQWRkcmVzcyA/PyAnJykucmVwbGFjZSgvXjo6ZmZmZjovLCAnJykgfHwgbnVsbAp9CgpmdW5jdGlvbiBwYXRjaFBhaXJpbmdJcChib2R5LCBpcCwgcmVxKSB7CiAgdHJ5IHsKICAgIGNvbnN0IHZhbHVlID0gSlNPTi5wYXJzZShib2R5KQogICAgaWYgKHZhbHVlICYmIHR5cGVvZiB2YWx1ZSA9PT0gJ29iamVjdCcgJiYgJ3NvdXJjZUlwJyBpbiB2YWx1ZSkgewogICAgICBpZiAoaXAgJiYgIS9eKDEyN1wufDo6MXxsb2NhbGhvc3QpL2kudGVzdChpcCkpIHZhbHVlLnNvdXJjZUlwID0gaXAKICAgICAgY29uc3QgaG9zdCA9IFN0cmluZyhyZXE/LmhlYWRlcnM/Lmhvc3QgPz8gJycpCiAgICAgIGlmICh0eXBlb2YgdmFsdWUuYXV0aG9yaXR5ID09PSAnc3RyaW5nJyAmJiB2YWx1ZS5hdXRob3JpdHkuc3RhcnRzV2l0aCgnaHR0cDovLycpICYmIGhvc3QpIHsKICAgICAgICB2YWx1ZS5hdXRob3JpdHkgPSBgaHR0cHM6Ly8ke2hvc3R9YAogICAgICB9CiAgICAgIHJldHVybiBKU09OLnN0cmluZ2lmeSh2YWx1ZSkKICAgIH0KICB9IGNhdGNoIHt9CiAgcmV0dXJuIGJvZHkKfQoKZnVuY3Rpb24gcmVhZFBhaXJpbmdJcHMoKSB7CiAgdHJ5IHsKICAgIGNvbnN0IGRhdGEgPSBKU09OLnBhcnNlKHJlYWRGaWxlU3luYyhQQUlSSU5HX0lQX1BBVEgsICd1dGY4JykpCiAgICByZXR1cm4gZGF0YSAmJiB0eXBlb2YgZGF0YSA9PT0gJ29iamVjdCcgJiYgIUFycmF5LmlzQXJyYXkoZGF0YSkgPyBkYXRhIDoge30KICB9IGNhdGNoIHsKICAgIHJldHVybiB7fQogIH0KfQoKZnVuY3Rpb24gc2F2ZVBhaXJpbmdJcChyZXF1ZXN0Qm9keSwgcmVzcG9uc2VCb2R5LCBpcCwgcmVxKSB7CiAgaWYgKCFpcCB8fCAvXigxMjdcLnw6OjF8bG9jYWxob3N0KS9pLnRlc3QoaXApKSByZXR1cm4KICBsZXQgaWQgPSAnJwogIGxldCBjb2RlID0gJycKICB0cnkgewogICAgaWQgPSBTdHJpbmcoSlNPTi5wYXJzZShyZXF1ZXN0Qm9keSk/LmlkID8/ICcnKQogICAgY29kZSA9IFN0cmluZyhKU09OLnBhcnNlKHJlc3BvbnNlQm9keSk/LmNvZGUgPz8gJycpCiAgfSBjYXRjaCB7fQogIGlmICghaWQgJiYgIWNvZGUpIHJldHVybgogIGNvbnN0IG1hcCA9IHJlYWRQYWlyaW5nSXBzKCkKICBjb25zdCBjdXRvZmYgPSBEYXRlLm5vdygpIC0gMzAgKiA2MCAqIDEwMDAKICBmb3IgKGNvbnN0IFtrZXksIGVudHJ5XSBvZiBPYmplY3QuZW50cmllcyhtYXApKSB7CiAgICBpZiAoIWVudHJ5Py5hdCB8fCBlbnRyeS5hdCA8IGN1dG9mZikgZGVsZXRlIG1hcFtrZXldCiAgfQogIGNvbnN0IGhvc3QgPSBTdHJpbmcocmVxPy5oZWFkZXJzPy5ob3N0ID8/ICcnKQogIGNvbnN0IGVudHJ5ID0geyBjb2RlLCBpcCwgYXV0aG9yaXR5OiBob3N0ID8gYGh0dHBzOi8vJHtob3N0fWAgOiAnJywgYXQ6IERhdGUubm93KCkgfQogIGlmIChpZCkgbWFwW2lkXSA9IGVudHJ5CiAgaWYgKGNvZGUgJiYgY29kZSAhPT0gaWQpIG1hcFtjb2RlXSA9IGVudHJ5CiAgd3JpdGVGaWxlU3luYyhQQUlSSU5HX0lQX1BBVEgsIEpTT04uc3RyaW5naWZ5KG1hcCkpCn0KCmZ1bmN0aW9uIHNlY3JldCgpIHsKICB0cnkgewogICAgY29uc3QgdmFsdWUgPSByZWFkRmlsZVN5bmMoU0VDUkVUX1BBVEgsICd1dGY4JykudHJpbSgpCiAgICBpZiAodmFsdWUpIHJldHVybiB2YWx1ZQogIH0gY2F0Y2gge30KICBjb25zdCB2YWx1ZSA9IHJhbmRvbUJ5dGVzKDMyKS50b1N0cmluZygnaGV4JykKICB0cnkgeyB3cml0ZUZpbGVTeW5jKFNFQ1JFVF9QQVRILCB2YWx1ZSkgfSBjYXRjaCB7fQogIHJldHVybiB2YWx1ZQp9Cgpjb25zdCBTSUdOSU5HX1NFQ1JFVCA9IHNlY3JldCgpCgpmdW5jdGlvbiBzaG9ydFN0YXRlKCkgewogIGxldCB0b2tlbnMgPSBbXQogIHRyeSB7CiAgICBjb25zdCBwYXJzZWQgPSBKU09OLnBhcnNlKHJlYWRGaWxlU3luYyhTSE9SVF9UT0tFTl9QQVRILCAndXRmOCcpKQogICAgdG9rZW5zID0gQXJyYXkuaXNBcnJheShwYXJzZWQ/LnRva2VucykgPyBwYXJzZWQudG9rZW5zIDogW10KICB9IGNhdGNoIHt9CiAgY29uc3Qgbm93ID0gRGF0ZS5ub3coKQogIHJldHVybiB7CiAgICB0b2tlbnM6IHRva2Vucy5maWx0ZXIoaXRlbSA9PiBpdGVtICYmIGl0ZW0uYWN0aXZlICE9PSBmYWxzZSAmJiAvXlxkezV9JC8udGVzdChTdHJpbmcoaXRlbS5jb2RlKSkgJiYgKCFpdGVtLmV4cGlyZXNBdCB8fCBEYXRlLnBhcnNlKGl0ZW0uZXhwaXJlc0F0KSA+IG5vdykpLAogIH0KfQoKZnVuY3Rpb24gc2lnbmF0dXJlKGNvZGUpIHsKICByZXR1cm4gY3JlYXRlSG1hYygnc2hhMjU2JywgU0lHTklOR19TRUNSRVQpLnVwZGF0ZShTdHJpbmcoY29kZSkpLmRpZ2VzdCgnaGV4JykKfQoKZnVuY3Rpb24gY29va2llVmFsdWUoY29kZSkgewogIHJldHVybiBgJHtjb2RlfS4ke3NpZ25hdHVyZShjb2RlKX1gCn0KCmZ1bmN0aW9uIHRva2VuRm9yUmVxdWVzdChyZXEsIHN0YXRlKSB7CiAgY29uc3QgcmF3ID0gU3RyaW5nKHJlcS5oZWFkZXJzLmNvb2tpZSA/PyAnJykKICBjb25zdCBtYXRjaCA9IHJhdy5zcGxpdCgnOycpLm1hcChwYXJ0ID0+IHBhcnQudHJpbSgpKS5maW5kKHBhcnQgPT4gcGFydC5zdGFydHNXaXRoKGAke0NPT0tJRX09YCkpCiAgaWYgKCFtYXRjaCkgcmV0dXJuIG51bGwKICBsZXQgdmFsdWUKICB0cnkgeyB2YWx1ZSA9IGRlY29kZVVSSUNvbXBvbmVudChtYXRjaC5zbGljZShDT09LSUUubGVuZ3RoICsgMSkpIH0gY2F0Y2ggeyByZXR1cm4gbnVsbCB9CiAgY29uc3QgW2NvZGUsIHNpZ10gPSB2YWx1ZS5zcGxpdCgnLicpCiAgaWYgKCEvXlxkezV9JC8udGVzdChjb2RlID8/ICcnKSB8fCAhc2lnKSByZXR1cm4gbnVsbAogIGNvbnN0IGV4cGVjdGVkID0gQnVmZmVyLmZyb20oc2lnbmF0dXJlKGNvZGUpKQogIGNvbnN0IGdpdmVuID0gQnVmZmVyLmZyb20oc2lnKQogIGlmIChleHBlY3RlZC5sZW5ndGggIT09IGdpdmVuLmxlbmd0aCB8fCAhdGltaW5nU2FmZUVxdWFsKGV4cGVjdGVkLCBnaXZlbikpIHJldHVybiBudWxsCiAgcmV0dXJuIHN0YXRlLnRva2Vucy5maW5kKGl0ZW0gPT4gaXRlbS5jb2RlID09PSBjb2RlKSB8fCBudWxsCn0KCi8vIERTSCdzIG93biBjcmVkZW50aWFscyBhcmUgYWx0ZXJuYXRpdmUgYWNjZXNzIG1ldGhvZHM6IGEgdmFsaWQgRFNIIHNlc3Npb24KLy8gKG9idGFpbmVkIHZpYSBsb25nLXRva2VuIGxpbmssIGRldmljZSBwYWlyaW5nLCBvciBhIHByZXZpb3VzbHkgYWNjZXB0ZWQgc2hvcnQKLy8gdG9rZW4pIGlzIGVub3VnaCBvbiBpdHMgb3duLiBHZW5lcmF0aW5nIHNob3J0IHRva2VucyBtdXN0IG5vdCBmb3JjZSB0aG9zZQovLyB2aXNpdG9ycyB0byBlbnRlciBhIHNob3J0IHRva2VuIGFnYWluLgpmdW5jdGlvbiBoYXNEc2hBdXRoQ29va2llKHJlcSkgewogIHJldHVybiBTdHJpbmcocmVxLmhlYWRlcnMuY29va2llID8/ICcnKS5zcGxpdCgnOycpLnNvbWUocGFydCA9PiB7CiAgICBjb25zdCBuYW1lID0gcGFydC50cmltKCkuc3BsaXQoJz0nKVswXQogICAgcmV0dXJuIG5hbWUuc3RhcnRzV2l0aCgnZHNoLWF1dGgtJykgfHwgbmFtZS5zdGFydHNXaXRoKCdkc2gtcmVtb3RlLScpCiAgfSkKfQoKLy8gVGhlIGdhdGUgb25seSBwcm90ZWN0cyBhbm9ueW1vdXMgdmlzaXRvcnMgd2hlbiBhdCBsZWFzdCBvbmUgc2hvcnQgdG9rZW4gaXMKLy8gYWN0aXZlLiBMb25nLXRva2VuIGxpbmtzLCBkZXZpY2UgcGFpcmluZyBwYXRocywgYW5kIGV4aXN0aW5nIERTSCBzZXNzaW9ucwovLyBhbHdheXMgd29yayB3aXRob3V0IGEgc2hvcnQgdG9rZW4uCmZ1bmN0aW9uIGJ5cGFzc1Nob3J0VG9rZW4ocmVxLCB1cmwpIHsKICBpZiAoaGFzRHNoQXV0aENvb2tpZShyZXEpKSByZXR1cm4gdHJ1ZQogIGlmICh1cmwucGF0aG5hbWUgPT09ICcvJyAmJiB1cmwuc2VhcmNoUGFyYW1zLmhhcygndG9rZW4nKSkgcmV0dXJuIHRydWUKICBpZiAoL15cL3BhaXJpbmdcLy8udGVzdCh1cmwucGF0aG5hbWUpKSByZXR1cm4gdHJ1ZQogIHJldHVybiBmYWxzZQp9CgpmdW5jdGlvbiBsYXVuY2hUb2tlbigpIHsKICB0cnkgewogICAgcmV0dXJuIEpTT04ucGFyc2UocmVhZEZpbGVTeW5jKFdFQl9JTkZPX1BBVEgsICd1dGY4JykpPy50b2tlbiA/PyAnJwogIH0gY2F0Y2ggewogICAgcmV0dXJuICcnCiAgfQp9CgovLyBPdXRlciBlZGdlIGlzIENsb3VkZmxhcmUgSFRUUFMgd2hpbGUgbG9jYWwgcHJveHkgaXMgcGxhaW4gSFRUUC4KZnVuY3Rpb24gaXNFeHRlcm5hbEh0dHBzKHJlcSkgewogIGlmIChyZXEuc29ja2V0Py5lbmNyeXB0ZWQpIHJldHVybiB0cnVlCiAgaWYgKC8ic2NoZW1lIlxzKjpccyoiaHR0cHMiL2kudGVzdChTdHJpbmcocmVxLmhlYWRlcnNbJ2NmLXZpc2l0b3InXSA/PyAnJykpKSByZXR1cm4gdHJ1ZQogIHJldHVybiBTdHJpbmcocmVxLmhlYWRlcnNbJ3gtZm9yd2FyZGVkLXByb3RvJ10gPz8gJycpLnNwbGl0KCcsJylbMF0udHJpbSgpLnRvTG93ZXJDYXNlKCkgPT09ICdodHRwcycKfQoKZnVuY3Rpb24gd2l0aFNlY3VyZUNvb2tpZVZhbHVlKHZhbHVlKSB7CiAgY29uc3QgbGlzdCA9IEFycmF5LmlzQXJyYXkodmFsdWUpID8gdmFsdWUgOiBbdmFsdWVdCiAgcmV0dXJuIGxpc3QubWFwKGl0ZW0gPT4gewogICAgY29uc3QgdGV4dCA9IFN0cmluZyhpdGVtKQogICAgcmV0dXJuIC87XHMqc2VjdXJlKD86XHMqO3xccyokKS9pLnRlc3QodGV4dCkgPyB0ZXh0IDogYCR7dGV4dH07IFNlY3VyZWAKICB9KQp9CgpmdW5jdGlvbiBzZWN1cmVIZWFkZXJNYXAoc291cmNlKSB7CiAgaWYgKCFzb3VyY2UpIHJldHVybiBzb3VyY2UKICBjb25zdCBvdXQgPSB7IC4uLnNvdXJjZSB9CiAgZm9yIChjb25zdCBrZXkgb2YgT2JqZWN0LmtleXMob3V0KSkgewogICAgaWYgKGtleS50b0xvd2VyQ2FzZSgpID09PSAnc2V0LWNvb2tpZScpIG91dFtrZXldID0gd2l0aFNlY3VyZUNvb2tpZVZhbHVlKG91dFtrZXldKQogIH0KICByZXR1cm4gb3V0Cn0KCi8vIEVuc3VyZSBhbGwgU2V0LUNvb2tpZSBoZWFkZXJzIHNlbnQgdG8gYW4gSFRUUFMgdmlzaXRvciBjYXJyeSBTZWN1cmUuCmZ1bmN0aW9uIGVuYWJsZVNlY3VyZUNvb2tpZXNPblJlc3BvbnNlKHJlcSwgcmVzKSB7CiAgaWYgKCFpc0V4dGVybmFsSHR0cHMocmVxKSkgcmV0dXJuCiAgY29uc3Qgb3JpZ2luYWxXcml0ZUhlYWQgPSByZXMud3JpdGVIZWFkLmJpbmQocmVzKQogIGNvbnN0IG9yaWdpbmFsU2V0SGVhZGVyID0gcmVzLnNldEhlYWRlci5iaW5kKHJlcykKICByZXMuc2V0SGVhZGVyID0gKG5hbWUsIHZhbHVlKSA9PiBTdHJpbmcobmFtZSkudG9Mb3dlckNhc2UoKSA9PT0gJ3NldC1jb29raWUnCiAgICA/IG9yaWdpbmFsU2V0SGVhZGVyKG5hbWUsIHdpdGhTZWN1cmVDb29raWVWYWx1ZSh2YWx1ZSkpCiAgICA6IG9yaWdpbmFsU2V0SGVhZGVyKG5hbWUsIHZhbHVlKQogIHJlcy53cml0ZUhlYWQgPSBmdW5jdGlvbiAoc3RhdHVzQ29kZSwgcmVhc29uT3JIZWFkZXJzLCBtYXliZUhlYWRlcnMpIHsKICAgIGNvbnN0IGFyZ3MgPSBBcnJheS5mcm9tKGFyZ3VtZW50cykKICAgIGlmICh0eXBlb2YgcmVhc29uT3JIZWFkZXJzID09PSAnc3RyaW5nJykgewogICAgICBpZiAoQXJyYXkuaXNBcnJheShtYXliZUhlYWRlcnMpKSB7CiAgICAgICAgY29uc3Qgb3V0ID0gW10KICAgICAgICBmb3IgKGxldCBpID0gMDsgaSA8IG1heWJlSGVhZGVycy5sZW5ndGg7IGkgKz0gMikgewogICAgICAgICAgb3V0LnB1c2gobWF5YmVIZWFkZXJzW2ldLCBTdHJpbmcobWF5YmVIZWFkZXJzW2ldKS50b0xvd2VyQ2FzZSgpID09PSAnc2V0LWNvb2tpZScgPyB3aXRoU2VjdXJlQ29va2llVmFsdWUobWF5YmVIZWFkZXJzW2kgKyAxXSkgOiBtYXliZUhlYWRlcnNbaSArIDFdKQogICAgICAgIH0KICAgICAgICBhcmdzWzJdID0gb3V0CiAgICAgIH0gZWxzZSBpZiAobWF5YmVIZWFkZXJzICYmIHR5cGVvZiBtYXliZUhlYWRlcnMgPT09ICdvYmplY3QnKSB7CiAgICAgICAgYXJnc1syXSA9IHNlY3VyZUhlYWRlck1hcChtYXliZUhlYWRlcnMpCiAgICAgIH0KICAgIH0gZWxzZSBpZiAoQXJyYXkuaXNBcnJheShyZWFzb25PckhlYWRlcnMpKSB7CiAgICAgIGNvbnN0IG91dCA9IFtdCiAgICAgIGZvciAobGV0IGkgPSAwOyBpIDwgcmVhc29uT3JIZWFkZXJzLmxlbmd0aDsgaSArPSAyKSB7CiAgICAgICAgb3V0LnB1c2gocmVhc29uT3JIZWFkZXJzW2ldLCBTdHJpbmcocmVhc29uT3JIZWFkZXJzW2ldKS50b0xvd2VyQ2FzZSgpID09PSAnc2V0LWNvb2tpZScgPyB3aXRoU2VjdXJlQ29va2llVmFsdWUocmVhc29uT3JIZWFkZXJzW2kgKyAxXSkgOiByZWFzb25PckhlYWRlcnNbaSArIDFdKQogICAgICB9CiAgICAgIGFyZ3NbMV0gPSBvdXQKICAgIH0gZWxzZSBpZiAocmVhc29uT3JIZWFkZXJzICYmIHR5cGVvZiByZWFzb25PckhlYWRlcnMgPT09ICdvYmplY3QnKSB7CiAgICAgIGFyZ3NbMV0gPSBzZWN1cmVIZWFkZXJNYXAocmVhc29uT3JIZWFkZXJzKQogICAgfSBlbHNlIHsKICAgICAgY29uc3QgZXhpc3RpbmcgPSByZXMuZ2V0SGVhZGVyKCdzZXQtY29va2llJykKICAgICAgaWYgKGV4aXN0aW5nKSBhcmdzLnB1c2goeyAnU2V0LUNvb2tpZSc6IHdpdGhTZWN1cmVDb29raWVWYWx1ZShleGlzdGluZykgfSkKICAgIH0KICAgIHJldHVybiBvcmlnaW5hbFdyaXRlSGVhZCguLi5hcmdzKQogIH0KfQoKZnVuY3Rpb24gbG9naW5QYWdlKGVycm9yID0gJycsIGhhc1Rva2VucyA9IHRydWUpIHsKICBjb25zdCBmb3JtID0gaGFzVG9rZW5zCiAgICA/IGA8Zm9ybSBjbGFzcz0iY2FyZCIgbWV0aG9kPSJwb3N0IiBhY3Rpb249Ii9fX3Nob3J0LXRva2VuL2xvZ2luIj4KPGgxPui/nOeoi+mAmumBk+mqjOivgTwvaDE+PHA+6K+36L6T5YWlIDUg5L2N6ZmQ5pe255+t5Luk54mM44CC5a6D5ZKM6ZW/5Luk54mM562J5pWI77yM5LuF5Zyo5pyJ5pWI5pyf5YaF5Y+v55So77yb5Lmf5Y+v5Lul5pS555So6ZW/5Luk54mM6ZO+5o6l5oiW5Zyo6K6+5aSH5LiK5a6M5oiQ6YWN5a+55o6I5p2D77yM5peg6ZyA6L6T5YWl55+t5Luk54mM44CCPC9wPgo8aW5wdXQgbmFtZT0iY29kZSIgaW5wdXRtb2RlPSJudW1lcmljIiBwYXR0ZXJuPSJbMC05XXs1fSIgbWF4bGVuZ3RoPSI1IiBhdXRvY29tcGxldGU9Im9uZS10aW1lLWNvZGUiIGF1dG9mb2N1cyByZXF1aXJlZD4KPGJ1dHRvbiB0eXBlPSJzdWJtaXQiPumqjOivgeW5tui/m+WFpTwvYnV0dG9uPgoke2Vycm9yID8gYDxkaXYgY2xhc3M9ImVycm9yIj4ke2Vycm9yfTwvZGl2PmAgOiAnJ30KPC9mb3JtPmAKICAgIDogYDxkaXYgY2xhc3M9ImNhcmQiPgo8aDE+5pqC5peg5pyJ5pWI55+t5Luk54mMPC9oMT48cD7lvZPliY3msqHmnInmnInmlYjnmoTnvZHpobXnn63ku6TniYzjgILkvaDku43lj6/nm7TmjqXmiZPlvIDplb/ku6TniYzpk77mjqXvvIzmiJblnKjorr7lpIfkuIrkvb/nlKjphY3lr7nmjojmnYPvvJvlpoLpnIDnlKjnn63ku6TniYzov5vlhaXvvIzor7flnKjmnKzmnLogRFNIIOeahOOAjOi/nOeoi+mAmumBk+aOp+WItuWPsCDihpIg572R6aG155+t5Luk54mM44CN55Sf5oiQ5LiA5Liq6ZmQ5pe25Luk54mM44CCPC9wPgo8L2Rpdj5gCiAgcmV0dXJuIGA8IWRvY3R5cGUgaHRtbD4KPGh0bWwgbGFuZz0iemgtQ04iPjxoZWFkPjxtZXRhIGNoYXJzZXQ9InV0Zi04Ij48bWV0YSBuYW1lPSJ2aWV3cG9ydCIgY29udGVudD0id2lkdGg9ZGV2aWNlLXdpZHRoLGluaXRpYWwtc2NhbGU9MSI+Cjx0aXRsZT7ov5znqIvpgJrpgZPpqozor4E8L3RpdGxlPgo8c3R5bGU+Cip7Ym94LXNpemluZzpib3JkZXItYm94fWJvZHl7bWFyZ2luOjA7bWluLWhlaWdodDoxMDB2aDtkaXNwbGF5OmZsZXg7YWxpZ24taXRlbXM6Y2VudGVyO2p1c3RpZnktY29udGVudDpjZW50ZXI7YmFja2dyb3VuZDojMGQxMTE3O2NvbG9yOiNlNmVkZjM7Zm9udC1mYW1pbHk6c3lzdGVtLXVpLC1hcHBsZS1zeXN0ZW0sIlNlZ29lIFVJIixzYW5zLXNlcmlmfQouY2FyZHt3aWR0aDptaW4oOTJ2dywzNjBweCk7cGFkZGluZzoyOHB4O2JvcmRlcjoxcHggc29saWQgIzMwMzYzZDtib3JkZXItcmFkaXVzOjE2cHg7YmFja2dyb3VuZDojMTYxYjIyO2JveC1zaGFkb3c6MCAxOHB4IDUwcHggcmdiYSgwLDAsMCwuMzUpfQpoMXttYXJnaW46MCAwIDhweDtmb250LXNpemU6MjBweH1we21hcmdpbjowIDAgMjBweDtmb250LXNpemU6MTNweDtvcGFjaXR5Oi42NTtsaW5lLWhlaWdodDoxLjZ9CmlucHV0e3dpZHRoOjEwMCU7cGFkZGluZzoxMnB4O2JvcmRlcjoxcHggc29saWQgIzMwMzYzZDtib3JkZXItcmFkaXVzOjlweDtiYWNrZ3JvdW5kOiMwZDExMTc7Y29sb3I6I2U2ZWRmMztmb250LXNpemU6MjJweDtsZXR0ZXItc3BhY2luZzo4cHg7dGV4dC1hbGlnbjpjZW50ZXI7Zm9udC1mYW1pbHk6dWktbW9ub3NwYWNlLENvbnNvbGFzLG1vbm9zcGFjZX0KYnV0dG9ue3dpZHRoOjEwMCU7bWFyZ2luLXRvcDoxNHB4O3BhZGRpbmc6MTFweDtib3JkZXI6MDtib3JkZXItcmFkaXVzOjlweDtiYWNrZ3JvdW5kOiMxZjZmZWI7Y29sb3I6I2ZmZjtmb250LXNpemU6MTRweDtjdXJzb3I6cG9pbnRlcn0KLmVycm9ye21hcmdpbi10b3A6MTJweDtjb2xvcjojZjg1MTQ5O2ZvbnQtc2l6ZToxMnB4fQo8L3N0eWxlPjwvaGVhZD48Ym9keT4ke2Zvcm19PC9ib2R5PjwvaHRtbD5gCn0KCmZ1bmN0aW9uIHNob3J0Q2FyZEh0bWwobGFuZyA9ICd6aCcsIGVycm9yID0gJycpIHsKICBjb25zdCB6aCA9IGxhbmcgPT09ICd6aCcKICBjb25zdCBtZXNzYWdlID0gZXJyb3IgPT09ICcxJwogICAgPyAoemggPyAn55+t5Luk54mM56CB6ZSZ6K+v5oiW5bey6L+H5pyf77yM6K+36YeN5paw6L6T5YWl44CCJyA6ICdUaGUgYWNjZXNzIGNvZGUgaXMgaW52YWxpZCBvciBleHBpcmVkLiBUcnkgYWdhaW4uJykKICAgIDogJycKICByZXR1cm4gYDxmb3JtIGlkPSJzaG9ydC10b2tlbi1mb3JtIiBhY3Rpb249Ii9fX3Nob3J0LXRva2VuL2xvZ2luIiBtZXRob2Q9InBvc3QiIGFyaWEtbGFiZWxsZWRieT0ic2hvcnQtdG9rZW4tdGl0bGUiPmAgKwogICAgYDxoMiBpZD0ic2hvcnQtdG9rZW4tdGl0bGUiPiR7emggPyAn6L6T5YWlIDUg5L2N55+t5Luk54mMJyA6ICdFbnRlciBhIDUtZGlnaXQgYWNjZXNzIGNvZGUnfTwvaDI+YCArCiAgICBgPHAgaWQ9InNob3J0LXRva2VuLWhpbnQiIGNsYXNzPSJoaW50Ij4ke3poCiAgICA/ICflj6/pgInnmoTpmZDml7borr/pl67noIHvvIzkuI7plb/ku6TniYznrYnmlYjvvJvplb/ku6TniYzpk77mjqXjgIHorr7lpIfphY3lr7nmjojmnYPlkozlt7LnmbvlvZXnmoQgRFNIIOS8muivneaXoOmcgOi+k+WFpeefreS7pOeJjOOAgicKICAgIDogJ09wdGlvbmFsIHRpbWUtbGltaXRlZCBhY2Nlc3MgY29kZSBlcXVpdmFsZW50IHRvIHRoZSBsb25nIHRva2VuOyBsb25nLXRva2VuIGxpbmtzLCBkZXZpY2UgcGFpcmluZyBhbmQgZXhpc3RpbmcgRFNIIHNlc3Npb25zIGRvIG5vdCBuZWVkIGl0Lid9PC9wPmAgKwogICAgYDxpbnB1dCBpZD0ic2hvcnQtdG9rZW4iIG5hbWU9ImNvZGUiIHR5cGU9InRleHQiIGlucHV0bW9kZT0ibnVtZXJpYyIgcGF0dGVybj0iWzAtOV17NX0iIG1heGxlbmd0aD0iNSIgcGxhY2Vob2xkZXI9IjUg5L2N5pWw5a2XIiBgICsKICAgIGBhcmlhLWRlc2NyaWJlZGJ5PSJzaG9ydC10b2tlbi1oaW50IHNob3J0LXRva2VuLWVycm9yIiBgICsKICAgIGByZXF1aXJlZCBhdXRvY29tcGxldGU9Im9uZS10aW1lLWNvZGUiIHN0eWxlPSJ0ZXh0LWFsaWduOmNlbnRlcjtsZXR0ZXItc3BhY2luZzo2cHg7Zm9udC1mYW1pbHk6dWktbW9ub3NwYWNlLENvbnNvbGFzLG1vbm9zcGFjZSI+YCArCiAgICBgPHAgaWQ9InNob3J0LXRva2VuLWVycm9yIiBjbGFzcz0iZXJyb3IiIHJvbGU9ImFsZXJ0Ij4ke21lc3NhZ2V9PC9wPmAgKwogICAgYDxidXR0b24gaWQ9InNob3J0LXRva2VuLXN1Ym1pdCIgdHlwZT0ic3VibWl0Ij4ke3poID8gJ+mqjOivgeW5tui/m+WFpScgOiAnVmVyaWZ5IGFuZCBjb250aW51ZSd9PC9idXR0b24+YCArCiAgICBgPC9mb3JtPmAKfQoKZnVuY3Rpb24gaW5qZWN0U2hvcnRDYXJkKGh0bWwsIGxhbmcsIGVycm9yID0gJycpIHsKICBjb25zdCBtZXRob2RzID0gJzxkaXYgY2xhc3M9Im1ldGhvZHMiPicKICBjb25zdCBzdGFydCA9IGh0bWwuaW5kZXhPZihtZXRob2RzKQogIGlmIChzdGFydCA8IDApIHJldHVybiBodG1sCiAgY29uc3QgZW5kID0gaHRtbC5pbmRleE9mKCc8L2Rpdj48L3NlY3Rpb24+Jywgc3RhcnQpCiAgaWYgKGVuZCA8IDApIHJldHVybiBodG1sCiAgaWYgKGh0bWwuc2xpY2Uoc3RhcnQsIGVuZCkuaW5jbHVkZXMoJ2lkPSJzaG9ydC10b2tlbi1mb3JtIicpKSByZXR1cm4gaHRtbAogIHJldHVybiBodG1sLnNsaWNlKDAsIGVuZCkgKyBzaG9ydENhcmRIdG1sKGxhbmcsIGVycm9yKSArIGh0bWwuc2xpY2UoZW5kKQp9CgpmdW5jdGlvbiByZWFkQm9keShyZXEpIHsKICByZXR1cm4gbmV3IFByb21pc2UocmVzb2x2ZSA9PiB7CiAgICBsZXQgZGF0YSA9ICcnCiAgICByZXEub24oJ2RhdGEnLCBjaHVuayA9PiB7IGRhdGEgKz0gY2h1bmsgfSkKICAgIHJlcS5vbignZW5kJywgKCkgPT4gcmVzb2x2ZShkYXRhKSkKICAgIHJlcS5vbignZXJyb3InLCAoKSA9PiByZXNvbHZlKGRhdGEpKQogIH0pCn0KCmZ1bmN0aW9uIGhhbmRsZVNob3J0VG9rZW5Sb3V0ZShyZXEsIHJlcywgc3RhdGUpIHsKICBjb25zdCB1cmwgPSBuZXcgVVJMKHJlcS51cmwsICdodHRwOi8vbG9jYWxob3N0JykKICBpZiAodXJsLnBhdGhuYW1lID09PSAnL19fc2hvcnQtdG9rZW4vbG9naW4nICYmIHJlcS5tZXRob2QgPT09ICdHRVQnKSB7CiAgICByZXMud3JpdGVIZWFkKDIwMCwgeyAnY29udGVudC10eXBlJzogJ3RleHQvaHRtbDsgY2hhcnNldD11dGYtOCcsICdjYWNoZS1jb250cm9sJzogJ25vLXN0b3JlJyB9KQogICAgcmVzLmVuZChsb2dpblBhZ2UoJycsIHN0YXRlLnRva2Vucy5sZW5ndGggPiAwKSkKICAgIHJldHVybiB0cnVlCiAgfQogIGlmICh1cmwucGF0aG5hbWUgPT09ICcvX19zaG9ydC10b2tlbi9sb2dpbicgJiYgcmVxLm1ldGhvZCA9PT0gJ1BPU1QnKSB7CiAgICB2b2lkIHJlYWRCb2R5KHJlcSkudGhlbihib2R5ID0+IHsKICAgICAgY29uc3QgcGFyYW1zID0gbmV3IFVSTFNlYXJjaFBhcmFtcyhib2R5KQogICAgICBjb25zdCBjb2RlID0gKHBhcmFtcy5nZXQoJ2NvZGUnKSA/PyAnJykudHJpbSgpCiAgICAgIGNvbnN0IG1hdGNoZWQgPSAvXlxkezV9JC8udGVzdChjb2RlKSA/IHN0YXRlLnRva2Vucy5maW5kKGl0ZW0gPT4gaXRlbS5jb2RlID09PSBjb2RlKSA6IG51bGwKICAgICAgaWYgKCFtYXRjaGVkKSB7CiAgICAgICAgcmVzLndyaXRlSGVhZCgzMDIsIHsgbG9jYXRpb246ICcvP3Nob3J0X2Vycm9yPTEnLCAnY2FjaGUtY29udHJvbCc6ICduby1zdG9yZScgfSkKICAgICAgICByZXMuZW5kKCkKICAgICAgICByZXR1cm4KICAgICAgfQogICAgICBjb25zdCB0b2tlbiA9IGxhdW5jaFRva2VuKCkKICAgICAgY29uc3QgdGFyZ2V0ID0gdG9rZW4gPyBgLz90b2tlbj0ke2VuY29kZVVSSUNvbXBvbmVudCh0b2tlbil9YCA6ICcvJwogICAgICBjb25zdCBleHBpcmVzQXQgPSBtYXRjaGVkLmV4cGlyZXNBdCA/IERhdGUucGFyc2UobWF0Y2hlZC5leHBpcmVzQXQpIDogTmFOCiAgICAgIGNvbnN0IG1heEFnZSA9IE51bWJlci5pc0Zpbml0ZShleHBpcmVzQXQpCiAgICAgICAgPyBNYXRoLm1heCgxLCBNYXRoLmZsb29yKChleHBpcmVzQXQgLSBEYXRlLm5vdygpKSAvIDEwMDApKQogICAgICAgIDogODY0MDAKICAgICAgcmVzLndyaXRlSGVhZCgzMDIsIHsKICAgICAgICBsb2NhdGlvbjogdGFyZ2V0LAogICAgICAgICdzZXQtY29va2llJzogYCR7Q09PS0lFfT0ke2VuY29kZVVSSUNvbXBvbmVudChjb29raWVWYWx1ZShjb2RlKSl9OyBQYXRoPS87IEh0dHBPbmx5OyBTYW1lU2l0ZT1MYXg7IE1heC1BZ2U9JHttYXhBZ2V9YCwKICAgICAgICAnY2FjaGUtY29udHJvbCc6ICduby1zdG9yZScsCiAgICAgIH0pCiAgICAgIHJlcy5lbmQoKQogICAgfSkKICAgIHJldHVybiB0cnVlCiAgfQogIGlmICh1cmwucGF0aG5hbWUgPT09ICcvX19zaG9ydC10b2tlbi9sb2dvdXQnKSB7CiAgICByZXMud3JpdGVIZWFkKDMwMiwgewogICAgICBsb2NhdGlvbjogJy8nLAogICAgICAnc2V0LWNvb2tpZSc6IGAke0NPT0tJRX09OyBQYXRoPS87IEh0dHBPbmx5OyBTYW1lU2l0ZT1MYXg7IE1heC1BZ2U9MGAsCiAgICAgICdjYWNoZS1jb250cm9sJzogJ25vLXN0b3JlJywKICAgIH0pCiAgICByZXMuZW5kKCkKICAgIHJldHVybiB0cnVlCiAgfQogIHJldHVybiBmYWxzZQp9Cgpjb25zdCBzZXJ2ZXIgPSBodHRwLmNyZWF0ZVNlcnZlcigocmVxLCByZXMpID0+IHsKICBlbmFibGVTZWN1cmVDb29raWVzT25SZXNwb25zZShyZXEsIHJlcykKICBjb25zdCByZXF1ZXN0ZWQgPSBuZXcgVVJMKHJlcS51cmwsICdodHRwOi8vbG9jYWxob3N0JykKICBpZiAocmVxdWVzdGVkLnBhdGhuYW1lID09PSAnL19fdHVubmVsLWNvbnNvbGUvdGFyZ2V0JykgewogICAgY29uc3QgZnJvbUVkZ2UgPSBCb29sZWFuKAogICAgICByZXEuaGVhZGVyc1snY2YtY29ubmVjdGluZy1pcCddIHx8IHJlcS5oZWFkZXJzWydjZi1yYXknXQogICAgICB8fCByZXEuaGVhZGVyc1snY2YtdmlzaXRvciddIHx8IHJlcS5oZWFkZXJzWyd4LWZvcndhcmRlZC1mb3InXSwKICAgICkKICAgIGlmIChyZXEubWV0aG9kICE9PSAnUE9TVCcgfHwgZnJvbUVkZ2UpIHsKICAgICAgcmVzLndyaXRlSGVhZChmcm9tRWRnZSA/IDQwMyA6IDQwNSwgeyAnY29udGVudC10eXBlJzogJ3RleHQvcGxhaW47IGNoYXJzZXQ9dXRmLTgnLCAnY2FjaGUtY29udHJvbCc6ICduby1zdG9yZScgfSkKICAgICAgcmVzLmVuZChmcm9tRWRnZSA/ICdmb3JiaWRkZW4nIDogJ21ldGhvZCBub3QgYWxsb3dlZCcpCiAgICAgIHJldHVybgogICAgfQogICAgbGV0IGJvZHkgPSAnJwogICAgcmVxLm9uKCdkYXRhJywgY2h1bmsgPT4gewogICAgICBpZiAoYm9keS5sZW5ndGggPCA0MDk2KSBib2R5ICs9IGNodW5rCiAgICB9KQogICAgcmVxLm9uKCdlbmQnLCAoKSA9PiB7CiAgICAgIGxldCBwb3J0ID0gMAogICAgICB0cnkgeyBwb3J0ID0gTnVtYmVyKEpTT04ucGFyc2UoYm9keSk/LnBvcnQpIH0gY2F0Y2gge30KICAgICAgY29uc3QgY2hhbmdlZCA9IHNldFRhcmdldFBvcnQocG9ydCwgJ3B1c2gnKQogICAgICByZXMud3JpdGVIZWFkKDIwMCwgeyAnY29udGVudC10eXBlJzogJ2FwcGxpY2F0aW9uL2pzb247IGNoYXJzZXQ9dXRmLTgnLCAnY2FjaGUtY29udHJvbCc6ICduby1zdG9yZScgfSkKICAgICAgcmVzLmVuZChKU09OLnN0cmluZ2lmeSh7IG9rOiB0cnVlLCBwb3J0OiB0YXJnZXRQb3J0LCBjaGFuZ2VkIH0pKQogICAgfSkKICAgIHJldHVybgogIH0KICBjb25zdCBzdGF0ZSA9IHNob3J0U3RhdGUoKQogIGlmIChoYW5kbGVTaG9ydFRva2VuUm91dGUocmVxLCByZXMsIHN0YXRlKSkgcmV0dXJuCiAgY29uc3QgdXJsID0gbmV3IFVSTChyZXEudXJsLCAnaHR0cDovL2xvY2FsaG9zdCcpCiAgLy8gT3B0aW9uYWwgc2hvcnQtdG9rZW4gZ2F0ZTogb25seSBhbm9ueW1vdXMgdmlzaXRvcnMgYXJlIGFza2VkIGZvciBhIHNob3J0CiAgLy8gdG9rZW4gd2hlbiBhY3RpdmUgc2hvcnQgdG9rZW5zIGV4aXN0LiBMb25nLXRva2VuIGxpbmtzLCBkZXZpY2UgcGFpcmluZwogIC8vIHBhdGhzIGFuZCBleGlzdGluZyBEU0ggc2Vzc2lvbnMgYnlwYXNzIGl0LCBzbyB1c2VycyBtYXkgY2hvb3NlIGFueSBvbmUgb2YKICAvLyB0aGUgdGhyZWUgYWNjZXNzIG1ldGhvZHMgKGxvbmcgdG9rZW4gLyBzaG9ydCB0b2tlbiAvIGRldmljZSBwYWlyaW5nKS4KICBpZiAoc3RhdGUudG9rZW5zLmxlbmd0aCA+IDAgJiYgIWJ5cGFzc1Nob3J0VG9rZW4ocmVxLCB1cmwpICYmICF0b2tlbkZvclJlcXVlc3QocmVxLCBzdGF0ZSkpIHsKICAgIC8vIFRoZSByb290IEhUTUwgcGFnZSBhbHdheXMgZ29lcyB0aHJvdWdoIHRvIERTSCBzbyBhbm9ueW1vdXMgdmlzaXRvcnMgY2FuCiAgICAvLyBjaG9vc2UgZnJlZWx5IGJldHdlZW4gRFNIJ3MgYnVpbHQtaW4gbG9naW4gdG9rZW4sIGRldmljZSBwYWlyaW5nLCBvciB0aGUKICAgIC8vIG9wdGlvbmFsIHNob3J0LXRva2VuIGNhcmQgaW5qZWN0ZWQgYmVsb3cuIE5vbi1wYWdlL0FQSS9hc3NldCByZXF1ZXN0cwogICAgLy8gd2l0aG91dCBhbnkgYWNjZXB0ZWQgY3JlZGVudGlhbCBzdGF5IGJsb2NrZWQuCiAgICBpZiAoIShyZXEubWV0aG9kID09PSAnR0VUJyAmJiB1cmwucGF0aG5hbWUgPT09ICcvJykpIHsKICAgICAgcmVzLndyaXRlSGVhZCg0MDMsIHsgJ2NvbnRlbnQtdHlwZSc6ICd0ZXh0L3BsYWluOyBjaGFyc2V0PXV0Zi04JywgJ2NhY2hlLWNvbnRyb2wnOiAnbm8tc3RvcmUnIH0pCiAgICAgIHJlcy5lbmQoJ3Nob3J0IHRva2VuIHJlcXVpcmVkJykKICAgICAgcmV0dXJuCiAgICB9CiAgfQogIGlmIChyZXEubWV0aG9kID09PSAnR0VUJyAmJiB1cmwucGF0aG5hbWUgPT09ICcvX19wYWlyaW5nLWlwcycpIHsKICAgIHJlcy53cml0ZUhlYWQoMjAwLCB7ICdjb250ZW50LXR5cGUnOiAnYXBwbGljYXRpb24vanNvbjsgY2hhcnNldD11dGYtOCcsICdjYWNoZS1jb250cm9sJzogJ25vLXN0b3JlJyB9KQogICAgcmVzLmVuZChKU09OLnN0cmluZ2lmeShyZWFkUGFpcmluZ0lwcygpKSkKICAgIHJldHVybgogIH0KICBsZXQgcmVxdWVzdEJvZHkgPSAnJwogIGNvbnN0IGNhcHR1cmVSZXF1ZXN0ID0gcmVxLm1ldGhvZCA9PT0gJ1BPU1QnICYmIC9eXC9wYWlyaW5nXC8ocmVxdWVzdHxzdGF0dXMpKFw/fCQpLy50ZXN0KHJlcS51cmwpCiAgaWYgKGNhcHR1cmVSZXF1ZXN0KSB7CiAgICByZXEub24oJ2RhdGEnLCBjaHVuayA9PiB7IHJlcXVlc3RCb2R5ICs9IGNodW5rIH0pCiAgfQogIGNvbnN0IHVwc3RyZWFtID0gaHR0cC5yZXF1ZXN0KHsKICAgIGhvc3RuYW1lOiBUQVJHRVRfSE9TVCwKICAgIHBvcnQ6IHRhcmdldFBvcnQsCiAgICBtZXRob2Q6IHJlcS5tZXRob2QsCiAgICBwYXRoOiByZXEudXJsLAogICAgaGVhZGVyczogY2xlYW5IZWFkZXJzKHJlcS5oZWFkZXJzKSwKICB9LCB1cCA9PiB7CiAgICBjb25zdCB1cmwgPSBuZXcgVVJMKHJlcS51cmwsICdodHRwOi8vbG9jYWxob3N0JykKICAgIGNvbnN0IGxhbmcgPSBTdHJpbmcocmVxLmhlYWRlcnNbJ2FjY2VwdC1sYW5ndWFnZSddID8/ICcnKS50b0xvd2VyQ2FzZSgpLnN0YXJ0c1dpdGgoJ3poJykgPyAnemgnIDogJ2VuJwogICAgY29uc3QgcGFpcmluZ1Jlc3BvbnNlID0gcmVxLm1ldGhvZCA9PT0gJ1BPU1QnICYmIC9eXC9wYWlyaW5nXC8ocmVxdWVzdHxzdGF0dXMpJC8udGVzdCh1cmwucGF0aG5hbWUpCiAgICBjb25zdCBpbmplY3RhYmxlID0KICAgICAgcmVxLm1ldGhvZCA9PT0gJ0dFVCcKICAgICAgJiYgdXJsLnBhdGhuYW1lID09PSAnLycKICAgICAgJiYgdXAuc3RhdHVzQ29kZSA9PT0gNDAxCiAgICAgICYmIFN0cmluZyh1cC5oZWFkZXJzWydjb250ZW50LXR5cGUnXSA/PyAnJykuaW5jbHVkZXMoJ3RleHQvaHRtbCcpCiAgICAgICYmICF1cC5oZWFkZXJzWydjb250ZW50LWVuY29kaW5nJ10KICAgIGlmIChwYWlyaW5nUmVzcG9uc2UgJiYgdXAuc3RhdHVzQ29kZSA9PT0gMjAwKSB7CiAgICAgIGNvbnNvbGUubG9nKGBwYWlyaW5nICR7dXJsLnBhdGhuYW1lfSBjbGllbnRJcD0ke2NsaWVudElwKHJlcSl9IGNmPSR7cmVxLmhlYWRlcnNbJ2NmLWNvbm5lY3RpbmctaXAnXSA/PyAnLSd9YCkKICAgICAgbGV0IGJvZHkgPSAnJwogICAgICB1cC5zZXRFbmNvZGluZygndXRmOCcpCiAgICAgIHVwLm9uKCdkYXRhJywgY2h1bmsgPT4geyBib2R5ICs9IGNodW5rIH0pCiAgICAgIHVwLm9uKCdlbmQnLCAoKSA9PiB7CiAgICAgICAgc2F2ZVBhaXJpbmdJcChyZXF1ZXN0Qm9keSwgYm9keSwgY2xpZW50SXAocmVxKSwgcmVxKQogICAgICAgIGNvbnN0IHBhdGNoZWQgPSBwYXRjaFBhaXJpbmdJcChib2R5LCBjbGllbnRJcChyZXEpLCByZXEpCiAgICAgICAgY29uc3QgaGVhZGVycyA9IHsgLi4udXAuaGVhZGVycywgJ2NvbnRlbnQtbGVuZ3RoJzogU3RyaW5nKEJ1ZmZlci5ieXRlTGVuZ3RoKHBhdGNoZWQpKSB9CiAgICAgICAgZGVsZXRlIGhlYWRlcnNbJ3RyYW5zZmVyLWVuY29kaW5nJ10KICAgICAgICByZXMud3JpdGVIZWFkKDIwMCwgaGVhZGVycykKICAgICAgICByZXMuZW5kKHBhdGNoZWQpCiAgICAgIH0pCiAgICAgIHVwLm9uKCdlcnJvcicsIGVyciA9PiB7CiAgICAgICAgaWYgKCFyZXMuaGVhZGVyc1NlbnQpIHsKICAgICAgICAgIHJlcy53cml0ZUhlYWQoNTAyLCB7ICdjb250ZW50LXR5cGUnOiAndGV4dC9wbGFpbicgfSkKICAgICAgICAgIHJlcy5lbmQoYHByb3h5IGVycm9yOiAke2Vyci5tZXNzYWdlfWApCiAgICAgICAgfSBlbHNlIHJlcy5kZXN0cm95KCkKICAgICAgfSkKICAgICAgcmV0dXJuCiAgICB9CiAgICBpZiAoIWluamVjdGFibGUpIHsKICAgICAgcmVzLndyaXRlSGVhZCh1cC5zdGF0dXNDb2RlID8/IDUwMiwgdXAuaGVhZGVycykKICAgICAgdXAucGlwZShyZXMpCiAgICAgIHJldHVybgogICAgfQogICAgbGV0IGJvZHkgPSAnJwogICAgdXAuc2V0RW5jb2RpbmcoJ3V0ZjgnKQogICAgdXAub24oJ2RhdGEnLCBjaHVuayA9PiB7IGJvZHkgKz0gY2h1bmsgfSkKICAgIHVwLm9uKCdlbmQnLCAoKSA9PiB7CiAgICAgIGNvbnN0IHBhdGNoZWQgPSBzdGF0ZS50b2tlbnMubGVuZ3RoID4gMCA/IGluamVjdFNob3J0Q2FyZChib2R5LCBsYW5nLCB1cmwuc2VhcmNoUGFyYW1zLmdldCgnc2hvcnRfZXJyb3InKSkgOiBib2R5CiAgICAgIGNvbnN0IGhlYWRlcnMgPSB7IC4uLnVwLmhlYWRlcnMsICdjb250ZW50LWxlbmd0aCc6IFN0cmluZyhCdWZmZXIuYnl0ZUxlbmd0aChwYXRjaGVkKSkgfQogICAgICBkZWxldGUgaGVhZGVyc1sndHJhbnNmZXItZW5jb2RpbmcnXQogICAgICByZXMud3JpdGVIZWFkKHVwLnN0YXR1c0NvZGUgPz8gNTAyLCBoZWFkZXJzKQogICAgICByZXMuZW5kKHBhdGNoZWQpCiAgICB9KQogICAgdXAub24oJ2Vycm9yJywgZXJyID0+IHsKICAgICAgaWYgKCFyZXMuaGVhZGVyc1NlbnQpIHsKICAgICAgICByZXMud3JpdGVIZWFkKDUwMiwgeyAnY29udGVudC10eXBlJzogJ3RleHQvcGxhaW4nIH0pCiAgICAgICAgcmVzLmVuZChgcHJveHkgZXJyb3I6ICR7ZXJyLm1lc3NhZ2V9YCkKICAgICAgfSBlbHNlIHsKICAgICAgICByZXMuZGVzdHJveSgpCiAgICAgIH0KICAgIH0pCiAgfSkKICB1cHN0cmVhbS5vbignZXJyb3InLCBlcnIgPT4gewogICAgaWYgKCFyZXMuaGVhZGVyc1NlbnQpIHsKICAgICAgcmVzLndyaXRlSGVhZCg1MDIsIHsgJ2NvbnRlbnQtdHlwZSc6ICd0ZXh0L3BsYWluJyB9KQogICAgICByZXMuZW5kKGBwcm94eSBlcnJvcjogJHtlcnIubWVzc2FnZX0gKHRhcmdldCAke1RBUkdFVF9IT1NUfToke3RhcmdldFBvcnR9KWApCiAgICB9IGVsc2UgewogICAgICByZXMuZGVzdHJveSgpCiAgICB9CiAgfSkKICByZXEucGlwZSh1cHN0cmVhbSkKfSkKCnNlcnZlci5vbigndXBncmFkZScsIChyZXEsIGNsaWVudFNvY2tldCwgaGVhZCkgPT4gewogIGNvbnN0IHN0YXRlID0gc2hvcnRTdGF0ZSgpCiAgY29uc3QgdXBncmFkZUlwID0gY2xpZW50SXAocmVxKQogIGNvbnN0IGNvb2tpZU5hbWVzID0gU3RyaW5nKHJlcS5oZWFkZXJzLmNvb2tpZSA/PyAnJykuc3BsaXQoJzsnKS5tYXAocGFydCA9PiBwYXJ0LnRyaW0oKS5zcGxpdCgnPScpWzBdKS5maWx0ZXIoQm9vbGVhbikuam9pbignLCcpCiAgY29uc3QgdXBncmFkZVRva2VuID0gdG9rZW5Gb3JSZXF1ZXN0KHJlcSwgc3RhdGUpCiAgaWYgKHN0YXRlLnRva2Vucy5sZW5ndGggPiAwICYmICFieXBhc3NTaG9ydFRva2VuKHJlcSwgbmV3IFVSTChyZXEudXJsLCAnaHR0cDovL2xvY2FsaG9zdCcpKSAmJiAhdXBncmFkZVRva2VuKSB7CiAgICBjb25zb2xlLmxvZyhgdXBncmFkZSBkZW5pZWQgc2hvcnQtdG9rZW4gaXA9JHt1cGdyYWRlSXB9IGNvb2tpZXM9JHtjb29raWVOYW1lcyB8fCAnLSd9YCkKICAgIGNsaWVudFNvY2tldC53cml0ZSgnSFRUUC8xLjEgNDAzIEZvcmJpZGRlblxyXG5Db25uZWN0aW9uOiBjbG9zZVxyXG5cclxuJykKICAgIGNsaWVudFNvY2tldC5kZXN0cm95KCkKICAgIHJldHVybgogIH0KICBsZXQgdXBTb2NrZXQKICBjb25zdCB1cHN0cmVhbSA9IGh0dHAucmVxdWVzdCh7CiAgICBob3N0bmFtZTogVEFSR0VUX0hPU1QsCiAgICBwb3J0OiB0YXJnZXRQb3J0LAogICAgbWV0aG9kOiByZXEubWV0aG9kLAogICAgcGF0aDogcmVxLnVybCwKICAgIGhlYWRlcnM6IGNsZWFuSGVhZGVycyhyZXEuaGVhZGVycyksCiAgfSkKICB1cHN0cmVhbS5vbigndXBncmFkZScsICh1cFJlcywgdXBzdHJlYW1Tb2NrZXQsIHVwSGVhZCkgPT4gewogICAgY29uc29sZS5sb2coYHVwZ3JhZGUgb2sgJHtyZXEudXJsfSBpcD0ke3VwZ3JhZGVJcH0gY29va2llcz0ke2Nvb2tpZU5hbWVzIHx8ICctJ31gKQogICAgdXBTb2NrZXQgPSB1cHN0cmVhbVNvY2tldAogICAgY2xpZW50U29ja2V0LndyaXRlKCdIVFRQLzEuMSAxMDEgU3dpdGNoaW5nIFByb3RvY29sc1xyXG4nKQogICAgZm9yIChjb25zdCBba2V5LCB2YWx1ZV0gb2YgT2JqZWN0LmVudHJpZXModXBSZXMuaGVhZGVycykpIHsKICAgICAgaWYgKEFycmF5LmlzQXJyYXkodmFsdWUpKSBjbGllbnRTb2NrZXQud3JpdGUoYCR7a2V5fTogJHt2YWx1ZS5qb2luKCcsICcpfVxyXG5gKQogICAgICBlbHNlIGlmICh2YWx1ZSAhPT0gdW5kZWZpbmVkKSBjbGllbnRTb2NrZXQud3JpdGUoYCR7a2V5fTogJHt2YWx1ZX1cclxuYCkKICAgIH0KICAgIGNsaWVudFNvY2tldC53cml0ZSgnXHJcbicpCiAgICBpZiAodXBIZWFkPy5sZW5ndGgpIGNsaWVudFNvY2tldC53cml0ZSh1cEhlYWQpCiAgICB1cFNvY2tldC5vbignZXJyb3InLCAoKSA9PiBjbGllbnRTb2NrZXQuZGVzdHJveSgpKQogICAgY2xpZW50U29ja2V0Lm9uKCdlcnJvcicsICgpID0+IHVwU29ja2V0LmRlc3Ryb3koKSkKICAgIHVwU29ja2V0LnBpcGUoY2xpZW50U29ja2V0KQogICAgY2xpZW50U29ja2V0LnBpcGUodXBTb2NrZXQpCiAgfSkKICAvLyBBIG5vbi0xMDEgcmVwbHkgZnJvbSBEU0ggKGUuZy4gNDAxIHdoZW4gdGhlIGJyb3dzZXIgbG9naW4gY29va2llIGlzCiAgLy8gbWlzc2luZy9yZXZva2VkKSBtdXN0IGJlIGZvcndhcmRlZCBhbmQgdGhlIHNvY2tldCBjbG9zZWQuIFdpdGhvdXQgdGhpcywKICAvLyB0aGUgYnJvd3NlciBXZWJTb2NrZXQgaGFuZHNoYWtlIGhhbmdzIGZvcmV2ZXIgYW5kIHRoZSBVSSBzdGF5cyAiY29ubmVjdGluZyIuCiAgdXBzdHJlYW0ub24oJ3Jlc3BvbnNlJywgdXBSZXMgPT4gewogICAgY29uc29sZS5sb2coYHVwZ3JhZGUgcmVqZWN0ZWQgJHtyZXEudXJsfSBzdGF0dXM9JHt1cFJlcy5zdGF0dXNDb2RlfSBpcD0ke3VwZ3JhZGVJcH0gY29va2llcz0ke2Nvb2tpZU5hbWVzIHx8ICctJ31gKQogICAgY29uc3QgaGVhZGVycyA9IHsgLi4udXBSZXMuaGVhZGVycyB9CiAgICBkZWxldGUgaGVhZGVyc1sndHJhbnNmZXItZW5jb2RpbmcnXQogICAgaWYgKCFoZWFkZXJzWydjb250ZW50LWxlbmd0aCddKSBoZWFkZXJzWydjb250ZW50LWxlbmd0aCddID0gJzAnCiAgICBpZiAoIWNsaWVudFNvY2tldC5kZXN0cm95ZWQpIHsKICAgICAgY29uc3Qgc3RhdHVzID0gdXBSZXMuc3RhdHVzQ29kZSA/PyA1MDIKICAgICAgY2xpZW50U29ja2V0LndyaXRlKGBIVFRQLzEuMSAke3N0YXR1c30gJHtodHRwLlNUQVRVU19DT0RFU1tzdGF0dXNdID8/ICdCYWQgR2F0ZXdheSd9XHJcbmApCiAgICAgIGZvciAoY29uc3QgW2tleSwgdmFsdWVdIG9mIE9iamVjdC5lbnRyaWVzKGhlYWRlcnMpKSB7CiAgICAgICAgaWYgKEFycmF5LmlzQXJyYXkodmFsdWUpKSBjbGllbnRTb2NrZXQud3JpdGUoYCR7a2V5fTogJHt2YWx1ZS5qb2luKCcsICcpfVxyXG5gKQogICAgICAgIGVsc2UgaWYgKHZhbHVlICE9PSB1bmRlZmluZWQpIGNsaWVudFNvY2tldC53cml0ZShgJHtrZXl9OiAke3ZhbHVlfVxyXG5gKQogICAgICB9CiAgICAgIGNsaWVudFNvY2tldC53cml0ZSgnXHJcbicpCiAgICAgIHVwUmVzLm9uKCdlbmQnLCAoKSA9PiBjbGllbnRTb2NrZXQuZGVzdHJveSgpKQogICAgICB1cFJlcy5waXBlKGNsaWVudFNvY2tldCwgeyBlbmQ6IGZhbHNlIH0pCiAgICB9IGVsc2UgewogICAgICB1cFJlcy5yZXN1bWUoKQogICAgfQogICAgdXBSZXMub24oJ2Vycm9yJywgKCkgPT4gY2xpZW50U29ja2V0LmRlc3Ryb3koKSkKICB9KQogIHVwc3RyZWFtLnNldFRpbWVvdXQoMTUwMDAsICgpID0+IHsKICAgIGNvbnNvbGUubG9nKGB1cGdyYWRlIHRpbWVvdXQgJHtyZXEudXJsfSBpcD0ke3VwZ3JhZGVJcH1gKQogICAgdXBzdHJlYW0uZGVzdHJveSgpCiAgICBjbGllbnRTb2NrZXQuZGVzdHJveSgpCiAgfSkKICBjbGllbnRTb2NrZXQub24oJ2Nsb3NlJywgKCkgPT4gdXBzdHJlYW0uZGVzdHJveSgpKQogIHVwc3RyZWFtLm9uKCdlcnJvcicsIGVyciA9PiB7CiAgICBjb25zb2xlLmxvZyhgdXBncmFkZSBlcnJvciAke3JlcS51cmx9IGlwPSR7dXBncmFkZUlwfSAke2Vyci5tZXNzYWdlfWApCiAgICBjbGllbnRTb2NrZXQuZGVzdHJveSgpCiAgfSkKICBpZiAoaGVhZD8ubGVuZ3RoKSB1cHN0cmVhbS53cml0ZShoZWFkKQogIHVwc3RyZWFtLmVuZCgpCn0pCgpzZXJ2ZXIubGlzdGVuKExJU1RFTl9QT1JULCAnMTI3LjAuMC4xJywgKCkgPT4gewogIGNvbnNvbGUubG9nKGBEU0ggb3JpZ2luIHByb3h5IGxpc3RlbmluZyBvbiBodHRwOi8vMTI3LjAuMC4xOiR7TElTVEVOX1BPUlR9IC0+ICR7VEFSR0VUX0hPU1R9OiR7dGFyZ2V0UG9ydH1gKQp9KQo='
const EMBEDDED_LAUNCHER_SCRIPT = 'JEVycm9yQWN0aW9uUHJlZmVyZW5jZSA9ICdTaWxlbnRseUNvbnRpbnVlJwokcnVuRGlyID0gSm9pbi1QYXRoICRlbnY6VVNFUlBST0ZJTEUgJy5kc2hcY2xvdWRmbGFyZS1ydW4nCiRwcm94eVNjcmlwdCA9IEpvaW4tUGF0aCAkcnVuRGlyICdkc2gtb3JpZ2luLXByb3h5Lm1qcycKJHRva2VuRmlsZSA9IEpvaW4tUGF0aCAkcnVuRGlyICd0dW5uZWwudG9rZW4nCiRwcm90b2NvbEZpbGUgPSBKb2luLVBhdGggJHJ1bkRpciAndHVubmVsLXByb3RvY29sLnR4dCcKJGJ1bmRsZWROb2RlID0gSm9pbi1QYXRoICRlbnY6VVNFUlBST0ZJTEUgJy5kc2hcZHNoLXJ1bnRpbWVzXGRzaC1wcmltYXJ5LXJ1bnRpbWVcZGVwZW5kZW5jaWVzXG5vZGVcYmluXG5vZGUuZXhlJwokbGlzdGVuUG9ydCA9IDYzNjAwCiRjZkV4ZSA9IEpvaW4tUGF0aCAkZW52OlVTRVJQUk9GSUxFICcuY2xvdWRmbGFyZWRcY2xvdWRmbGFyZWQuZXhlJwppZiAoLW5vdCAoVGVzdC1QYXRoIC1MaXRlcmFsUGF0aCAkY2ZFeGUpKSB7ICRjZkV4ZSA9ICdDOlxQcm9ncmFtIEZpbGVzXGNsb3VkZmxhcmVkXGNsb3VkZmxhcmVkLmV4ZScgfQppZiAoLW5vdCAoVGVzdC1QYXRoIC1MaXRlcmFsUGF0aCAkY2ZFeGUpKSB7ICRjZkV4ZSA9ICdDOlxQcm9ncmFtIEZpbGVzICh4ODYpXGNsb3VkZmxhcmVkXGNsb3VkZmxhcmVkLmV4ZScgfQppZiAoLW5vdCAoVGVzdC1QYXRoIC1MaXRlcmFsUGF0aCAkY2ZFeGUpKSB7ICRjZkV4ZSA9ICdjbG91ZGZsYXJlZCcgfQokY2ZDb25maWcgPSBKb2luLVBhdGggJGVudjpVU0VSUFJPRklMRSAnLmNsb3VkZmxhcmVkXGNvbmZpZy55bWwnCk5ldy1JdGVtIC1JdGVtVHlwZSBEaXJlY3RvcnkgLVBhdGggJHJ1bkRpciAtRm9yY2UgfCBPdXQtTnVsbAoKJHByb3RvY29sID0gJ2h0dHAyJwppZiAoVGVzdC1QYXRoIC1MaXRlcmFsUGF0aCAkcHJvdG9jb2xGaWxlKSB7CiAgICAkc2F2ZWQgPSAoR2V0LUNvbnRlbnQgLUxpdGVyYWxQYXRoICRwcm90b2NvbEZpbGUgLVJhdykuVHJpbSgpLlRvTG93ZXJJbnZhcmlhbnQoKQogICAgaWYgKCRzYXZlZCAtaW4gQCgnaHR0cDInLCdxdWljJywnYXV0bycpKSB7ICRwcm90b2NvbCA9ICRzYXZlZCB9Cn0gZWxzZWlmIChUZXN0LVBhdGggLUxpdGVyYWxQYXRoICRjZkNvbmZpZykgewogICAgJGxpbmUgPSBHZXQtQ29udGVudCAtTGl0ZXJhbFBhdGggJGNmQ29uZmlnIHwgV2hlcmUtT2JqZWN0IHsgJF8gLW1hdGNoICdeXHMqcHJvdG9jb2xccyo6JyB9IHwgU2VsZWN0LU9iamVjdCAtRmlyc3QgMQogICAgaWYgKCRsaW5lKSB7CiAgICAgICAgJGZyb21DZmcgPSAoJGxpbmUgLXJlcGxhY2UgJ15ccypwcm90b2NvbFxzKjpccyonLCcnKS5UcmltKCkuVHJpbSgnIicpLlRyaW0oIiciKS5Ub0xvd2VySW52YXJpYW50KCkKICAgICAgICBpZiAoJGZyb21DZmcgLWluIEAoJ2h0dHAyJywncXVpYycsJ2F1dG8nKSkgeyAkcHJvdG9jb2wgPSAkZnJvbUNmZyB9CiAgICB9Cn0KJGVudjpUVU5ORUxfVFJBTlNQT1JUX1BST1RPQ09MID0gJHByb3RvY29sCgpmdW5jdGlvbiBUZXN0LVByb3h5UG9ydCB7CiAgICByZXR1cm4gW2Jvb2xdKEdldC1OZXRUQ1BDb25uZWN0aW9uIC1TdGF0ZSBMaXN0ZW4gLUxvY2FsUG9ydCAkbGlzdGVuUG9ydCAtRXJyb3JBY3Rpb24gU2lsZW50bHlDb250aW51ZSB8CiAgICAgICAgV2hlcmUtT2JqZWN0IHsgJF8uTG9jYWxBZGRyZXNzIC1lcSAnMTI3LjAuMC4xJyB9KQp9CgppZiAoLW5vdCAoVGVzdC1Qcm94eVBvcnQpKSB7CiAgICBpZiAoVGVzdC1QYXRoIC1MaXRlcmFsUGF0aCAkYnVuZGxlZE5vZGUpIHsKICAgICAgICAkbm9kZUV4ZSA9ICRidW5kbGVkTm9kZQogICAgICAgIFJlbW92ZS1JdGVtIEVudjpFTEVDVFJPTl9SVU5fQVNfTk9ERSAtRXJyb3JBY3Rpb24gU2lsZW50bHlDb250aW51ZQogICAgfSBlbHNlIHsKICAgICAgICAkbm9kZUV4ZSA9ICdub2RlJwogICAgfQogICAgU3RhcnQtUHJvY2VzcyAtRmlsZVBhdGggJG5vZGVFeGUgLUFyZ3VtZW50TGlzdCAoJyInICsgJHByb3h5U2NyaXB0ICsgJyInKSAtV2luZG93U3R5bGUgSGlkZGVuIGAKICAgICAgICAtUmVkaXJlY3RTdGFuZGFyZE91dHB1dCAoSm9pbi1QYXRoICRydW5EaXIgJ3Byb3h5LW91dC5sb2cnKSBgCiAgICAgICAgLVJlZGlyZWN0U3RhbmRhcmRFcnJvciAoSm9pbi1QYXRoICRydW5EaXIgJ3Byb3h5LWVyci5sb2cnKQogICAgZm9yICgkaSA9IDA7ICRpIC1sdCAzMCAtYW5kIC1ub3QgKFRlc3QtUHJveHlQb3J0KTsgJGkrKykgewogICAgICAgIFN0YXJ0LVNsZWVwIC1NaWxsaXNlY29uZHMgNTAwCiAgICB9Cn0KCiRjZlJ1bm5pbmcgPSBHZXQtQ2ltSW5zdGFuY2UgV2luMzJfUHJvY2VzcyAtRmlsdGVyICJOYW1lPSdjbG91ZGZsYXJlZC5leGUnIiB8CiAgICBXaGVyZS1PYmplY3QgeyAkXy5Db21tYW5kTGluZSAtbGlrZSAoJyonICsgJGNmQ29uZmlnICsgJyonKSAtb3IgJF8uQ29tbWFuZExpbmUgLWxpa2UgJyotLXRva2VuKicgfQppZiAoLW5vdCAkY2ZSdW5uaW5nKSB7CiAgICAkdG9rZW4gPSAnJwogICAgaWYgKFRlc3QtUGF0aCAtTGl0ZXJhbFBhdGggJHRva2VuRmlsZSkgeyAkdG9rZW4gPSAoR2V0LUNvbnRlbnQgLUxpdGVyYWxQYXRoICR0b2tlbkZpbGUgLVJhdykuVHJpbSgpIH0KICAgIGlmICgkdG9rZW4pIHsKICAgICAgICBTdGFydC1Qcm9jZXNzIC1GaWxlUGF0aCAkY2ZFeGUgLUFyZ3VtZW50TGlzdCBAKCd0dW5uZWwnLCAnLS1uby1hdXRvdXBkYXRlJywgJ3J1bicsICctLXRva2VuJywgJHRva2VuKSAtV2luZG93U3R5bGUgSGlkZGVuCiAgICB9IGVsc2VpZiAoVGVzdC1QYXRoIC1MaXRlcmFsUGF0aCAkY2ZDb25maWcpIHsKICAgICAgICBTdGFydC1Qcm9jZXNzIC1GaWxlUGF0aCAkY2ZFeGUgLUFyZ3VtZW50TGlzdCBAKCd0dW5uZWwnLCAnLS1jb25maWcnLCAkY2ZDb25maWcsICdydW4nKSAtV2luZG93U3R5bGUgSGlkZGVuCiAgICB9Cn0K'

function writeAssetIfChanged(file, content) {
  try {
    if (existsSync(file) && readFileSync(file, 'utf8') === content) return false
    mkdirSync(dirname(file), { recursive: true })
    const temp = `${file}.${process.pid}.tmp`
    writeFileSync(temp, content, 'utf8')
    renameSync(temp, file)
    return true
  } catch {
    return false
  }
}

function ensureProxyAssets() {
  return generateProxyAssets()
}

function proxyAssetSources() {
  return [
    { name: 'dsh-origin-proxy.mjs', file: PROXY_ASSET_PATH, content: Buffer.from(EMBEDDED_PROXY_SCRIPT, 'base64').toString('utf8') },
    { name: 'start-dsh-tunnel.ps1', file: LAUNCHER_ASSET_PATH, content: Buffer.from(EMBEDDED_LAUNCHER_SCRIPT, 'base64').toString('utf8') },
  ]
}

function proxyAssetState() {
  return proxyAssetSources().map(asset => {
    let exists = false
    let bytes = 0
    let matches = false
    try {
      const stat = statSync(asset.file)
      exists = stat.isFile()
      bytes = stat.size
    } catch {}
    try { matches = exists && readFileSync(asset.file, 'utf8') === asset.content } catch {}
    return { name: asset.name, path: asset.file, exists, bytes, matches }
  })
}

// Writes the embedded runtime assets into ~/.dsh/cloudflare-run, reporting
// which files were newly created/updated and which were already current.
function generateProxyAssets() {
  mkdirSync(RUN_DIR, { recursive: true })
  const files = proxyAssetSources().map(asset => {
    let changed = false
    let error = null
    try {
      changed = writeAssetIfChanged(asset.file, asset.content)
    } catch (writeError) {
      error = writeError?.message ?? String(writeError)
    }
    let bytes = 0
    try { bytes = statSync(asset.file).size } catch {}
    return { name: asset.name, path: asset.file, bytes, changed, error }
  })
  return {
    directory: RUN_DIR,
    files,
    changed: files.filter(file => file.changed).map(file => file.name),
    unchanged: files.filter(file => !file.changed && !file.error).map(file => file.name),
    failed: files.filter(file => file.error),
  }
}

function proxyScriptPath() {
  return PROXY_ASSET_PATH
}

function nodeExecutable() {
  const bundled = join(homedir(), '.dsh', 'dsh-runtimes', 'dsh-primary-runtime', 'dependencies', 'node', 'bin', 'node.exe')
  if (existsSync(bundled)) return { exe: bundled, asNode: false }
  return { exe: process.execPath, asNode: platform() === 'win32' }
}

async function proxyState(options = {}) {
  if (platform() !== 'win32') return { running: false, listening: false, port: PROXY_PORT, reason: 'windows-only' }
  let pid = 0
  let cmd = ''
  let started = ''
  let listening = false
  if (options.full) {
    const parsed = parseProcessState(await proxyProcessAsync(), 'PROXY')
    pid = parsed.pid
    cmd = parsed.cmd
    started = parsed.started
    listening = pid > 0
  } else if (options.process) {
    pid = options.process.pid
    cmd = options.process.cmd
    listening = pid > 0
  } else {
    listening = await isPortListening(PROXY_PORT)
  }
  const script = proxyScriptPath()
  const assets = proxyAssetState()
  const running = options.full ? (pid > 0 && cmd.includes('dsh-origin-proxy.mjs')) : listening
  let targetPort = null
  try {
    const log = readFileSync(join(RUN_DIR, 'proxy-out.log'), 'utf8')
    const matches = [...log.matchAll(/DSH origin proxy target: 127\.0\.0\.1:(\d+)/g)]
    targetPort = Number(matches.at(-1)?.[1]) || null
  } catch {}
  return {
    running, listening, port: PROXY_PORT, pid: running ? pid || null : null, targetPort, script,
    startedAt: started || null,
    assets,
    assetsReady: assets.every(asset => asset.exists && asset.matches),
  }
}

async function cloudflaredState(options = {}) {
  const exe = findExecutable('cloudflared')
  const cfg = join(homedir(), '.cloudflared', 'config.yml')
  let cfPid = 0
  let cfCmd = ''
  if (platform() === 'win32') {
    const parsed = options.process ?? parseProcessState(await cloudflaredProcessAsync(), 'CF')
    cfPid = parsed.pid
    cfCmd = parsed.cmd
  }
  const cf = readCloudflareConfig()
  return {
    running: cfPid > 0,
    pid: cfPid || null,
    executable: exe,
    runningExecutable: runningExecutableOf(cfCmd),
    config: cfg,
    hostname: cf.domains[0] ?? '',
    tunnel: cf.tunnel,
  }
}

function autostartState() {
  const enabled = existsSync(STARTUP_VBS)
  let script = ''
  if (enabled) {
    try {
      script = /-File\s+"([^"]+)"/.exec(readFileSync(STARTUP_VBS, 'utf8'))?.[1] ?? ''
    } catch {}
  }
  return { enabled, script }
}

async function startProxy() {
  ensureProxyAssets()
  const state = await proxyState({ full: true })
  if (state.running) return { started: false, already: true, pid: state.pid }
  mkdirSync(RUN_DIR, { recursive: true })
  const { exe, asNode } = nodeExecutable()
  const env = { ...process.env }
  if (asNode) env.ELECTRON_RUN_AS_NODE = '1'
  else delete env.ELECTRON_RUN_AS_NODE
  const outFd = openSync(join(RUN_DIR, 'proxy-out.log'), 'a')
  const errFd = openSync(join(RUN_DIR, 'proxy-err.log'), 'a')
  try {
    const child = spawn(exe, [state.script], { detached: true, stdio: ['ignore', outFd, errFd], windowsHide: true, env })
    child.unref()
    return { started: true, pid: child.pid ?? null }
  } finally {
    closeSync(outFd)
    closeSync(errFd)
  }
}

async function stopProxy() {
  const state = await proxyState({ full: true })
  if (!state.running) return { stopped: false, reason: state.listening ? 'port-not-owned' : 'not-running' }
  await psAsync(`Stop-Process -Id ${state.pid} -Force -ErrorAction SilentlyContinue; Wait-Process -Id ${state.pid} -Timeout 10 -ErrorAction SilentlyContinue`, 12000)
  return { stopped: true, pid: state.pid }
}

async function startCloudflared(managedToken = null, protocol = DEFAULT_TUNNEL_PROTOCOL) {
  const state = await cloudflaredState()
  if (state.running) return { started: false, already: true, pid: state.pid }
  if (!state.executable) return { started: false, error: 'executable-not-found' }
  const token = typeof managedToken === 'string' && managedToken.trim() ? managedToken.trim() : ''
  if (!token && !existsSync(state.config)) return { started: false, error: 'config-not-found' }
  const selectedProtocol = normalizeTunnelProtocol(protocol)
  const args = token
    ? ['tunnel', '--no-autoupdate', 'run', '--token', token]
    : ['tunnel', '--config', state.config, 'run']
  let logFd = null
  try {
    mkdirSync(RUN_DIR, { recursive: true })
    logFd = openSync(join(RUN_DIR, 'cloudflared.log'), 'a')
  } catch {}
  const child = spawn(state.executable, args, {
    detached: true,
    stdio: ['ignore', logFd ?? 'ignore', logFd ?? 'ignore'],
    windowsHide: true,
    // Applies to both config-file tunnels and Dashboard-managed `--token` tunnels.
    env: { ...process.env, TUNNEL_TRANSPORT_PROTOCOL: selectedProtocol },
  })
  if (logFd !== null) {
    try { closeSync(logFd) } catch {}
  }
  child.unref()
  return { started: true, pid: child.pid ?? null, protocol: selectedProtocol }
}

async function stopCloudflared() {
  const state = await cloudflaredState()
  if (!state.running) return { stopped: false, reason: 'not-running' }
  // Wait-Process blocks until the OS fully reaps the process so an immediate
  // startCloudflared() cannot mistake the dying process for "already running".
  // Stop every matching tunnel connector so stale instances cannot linger.
  const stopScript = platform() === 'win32'
    ? `$p=Get-CimInstance Win32_Process -Filter "Name='cloudflared.exe'" | Where-Object { $_.CommandLine -like '*config.yml*' -or $_.CommandLine -like '*--token*' }; if($p){ $ids=@($p | ForEach-Object { $_.ProcessId }); Stop-Process -Id $ids -Force -ErrorAction SilentlyContinue; Wait-Process -Id $ids -Timeout 10 -ErrorAction SilentlyContinue }`
    : `kill -TERM ${state.pid} 2>/dev/null || true`
  await psAsync(stopScript, 12000)
  return { stopped: true, pid: state.pid }
}

function setAutostart(enabled) {
  if (platform() !== 'win32') return { enabled: false, error: 'windows-only' }
  if (!enabled) {
    try { unlinkSync(STARTUP_VBS) } catch {}
    return autostartState()
  }
  ensureProxyAssets()
  const launcher = LAUNCHER_ASSET_PATH
  mkdirSync(dirname(STARTUP_VBS), { recursive: true })
  const vbs = [
    "' Launch the DSH dynamic origin proxy and Cloudflare Tunnel at logon.",
    'On Error Resume Next',
    'Set ws = CreateObject("WScript.Shell")',
    'ws.Run "powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File """ & "' + launcher + '" & """", 0, False',
  ].join('\r\n')
  writeFileSync(STARTUP_VBS, vbs, 'ascii')
  return autostartState()
}

async function versionOf(exe) {
  if (!exe) return ''
  const result = await runAsync(exe, ['--version'], 5000)
  const text = result.stdout || result.stderr || ''
  return /(\d{4}\.\d+\.\d+|\d+\.\d+\.\d+)/.exec(text)?.[1] ?? ''
}

const versionCache = new Map()
async function cachedVersionOf(exe) {
  if (!exe) return ''
  if (!versionCache.has(exe)) versionCache.set(exe, versionOf(exe))
  return versionCache.get(exe)
}

async function downloadFile(url, destination) {
  mkdirSync(dirname(destination), { recursive: true })
  const temp = `${destination}.${process.pid}.tmp`
  try {
    const response = await fetch(url, {
      redirect: 'follow',
      headers: { 'User-Agent': 'dsh-tunnel-console/1.0' },
      signal: AbortSignal.timeout(60000),
    })
  if (!response.ok || !response.body) throw new Error(`下载失败：HTTP ${response.status}`)
    await pipeline(Readable.fromWeb(response.body), createWriteStream(temp))
    renameSync(temp, destination)
  } finally {
    try { unlinkSync(temp) } catch {}
  }
}

async function addToUserPath(directory) {
  if (platform() !== 'win32') return
  const escaped = directory.replace(/'/g, "''")
  const script = `$p=[Environment]::GetEnvironmentVariable('Path','User'); if ($p -notlike '*${escaped}*') { [Environment]::SetEnvironmentVariable('Path', ($p + ';${escaped}').Trim(';'), 'User') }`
  await psAsync(script)
}

function ok(data) {
  return { kind: 'success', text: typeof data === 'string' ? data : JSON.stringify(data) }
}

function fail(text) {
  return { kind: 'error', text }
}

const PLUGIN_NAME = 'dsh-tunnel-console'
const PLUGIN_PACKAGE = (() => {
  try {
    return JSON.parse(readFileSync(join(dirname(fileURLToPath(import.meta.url)), 'package.json'), 'utf8'))
  } catch {
    return {}
  }
})()
const UPDATE_TTL_MS = 60 * 60 * 1000
const UPDATE_RETRY_MS = 10 * 60 * 1000
let updateCache = null
let updateInflight = null

function versionTuple(value) {
  return String(value ?? '').replace(/^v/i, '').split(/[.-]/).map(part => {
    const number = Number.parseInt(part, 10)
    return Number.isFinite(number) ? number : 0
  })
}

function isNewerVersion(latest, installed) {
  const a = versionTuple(latest)
  const b = versionTuple(installed)
  if (!a.length || !b.length || !String(latest ?? '').trim()) return false
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    const x = a[i] ?? 0
    const y = b[i] ?? 0
    if (x > y) return true
    if (x < y) return false
  }
  return false
}

async function fetchJsonWithFallback(urls, timeout = 2000) {
  let lastError = ''
  for (const url of urls) {
    try {
      const response = await fetch(url, {
        signal: AbortSignal.timeout(timeout),
        headers: { 'User-Agent': 'dsh-tunnel-console/1.0' },
      })
      if (!response.ok) { lastError = `HTTP ${response.status}`; continue }
      return await response.json()
    } catch (error) {
      lastError = error?.message ?? String(error)
    }
  }
  throw new Error(lastError || 'network unavailable')
}

async function checkUpdates(force = false) {
  const now = Date.now()
  const ttl = updateCache?.error ? UPDATE_RETRY_MS : UPDATE_TTL_MS
  if (!force && updateCache && now - updateCache.at < ttl) return updateCache.data
  if (updateInflight) return updateInflight
  updateInflight = (async () => {
    const installedPlugin = String(PLUGIN_PACKAGE.version ?? 'unknown')
    const installedCf = await cachedVersionOf(findExecutable('cloudflared'))
    const [pluginResult, cfResult] = await Promise.allSettled([
      fetchJsonWithFallback([
        `https://registry.npmjs.org/${PLUGIN_NAME}/latest`,
        `https://registry.npmmirror.com/${PLUGIN_NAME}/latest`,
      ]),
      fetchJsonWithFallback([
        'https://api.github.com/repos/cloudflare/cloudflared/releases/latest',
        'https://gh-proxy.com/https://api.github.com/repos/cloudflare/cloudflared/releases/latest',
      ]),
    ])
    const pluginLatest = pluginResult.status === 'fulfilled' ? String(pluginResult.value?.version ?? '') : ''
    const cfLatest = String(cfResult.status === 'fulfilled' ? cfResult.value?.tag_name ?? '' : '').replace(/^v/i, '')
    const data = {
      at: Date.now(),
      plugin: {
        name: PLUGIN_NAME,
        installed: installedPlugin,
        latest: pluginLatest || null,
        updateAvailable: isNewerVersion(pluginLatest, installedPlugin),
        error: pluginResult.status === 'rejected' ? pluginResult.reason?.message ?? String(pluginResult.reason) : null,
      },
      cloudflared: {
        installed: installedCf,
        latest: cfLatest || null,
        updateAvailable: isNewerVersion(cfLatest, installedCf),
        error: cfResult.status === 'rejected' ? cfResult.reason?.message ?? String(pluginResult.reason) : null,
      },
    }
    updateCache = { at: data.at, data, error: Boolean(data.plugin.error && data.cloudflared.error) }
    return data
  })().finally(() => { updateInflight = null })
  return updateInflight
}

export function apply(ctx, config) {
  const assetsAtLoad = ensureProxyAssets()
  try {
    const protocolFile = join(RUN_DIR, 'tunnel-protocol.txt')
    if (!existsSync(protocolFile)) writeFileSync(protocolFile, `${normalizeTunnelProtocol(config.tunnelProtocol)}\n`, 'utf8')
  } catch {}
  const commands = ctx.commands ?? ctx.get('commands')
  const credentials = ctx.credentials ?? ctx.get('credentials')
  const configEditor = ctx.configEditor ?? ctx.get('configEditor')
  const webServer = ctx.webServer ?? ctx.get('webServer')
  if (!commands || !credentials || !configEditor || !webServer) {
    throw new Error('tunnel-console: commands, credentials, configEditor and webServer services are required')
  }

  const children = new Set()
  ctx.effect(() => () => {
    for (const child of children) {
      try { child.kill() } catch {}
    }
    children.clear()
  }, 'tunnel-console: stop launched login processes')

  // Upgrading the plugin replaces the generated proxy script on disk, but a
  // previously started local proxy keeps running the old code in memory (for
  // example the v1.2.6 forced short-token gate). Restart it once automatically
  // when the script is newer than the running process / was just rewritten.
  if (process.env.DSH_TUNNEL_CONSOLE_NO_SERVICES !== '1') {
    const proxyRestartTimer = setTimeout(async () => {
      try {
        const state = await proxyState({ full: true })
        if (!state.running) return
        const startedMs = state.startedAt ? Date.parse(state.startedAt) : 0
        let scriptMtime = 0
        try { scriptMtime = statSync(PROXY_ASSET_PATH).mtimeMs } catch {}
        if (assetsAtLoad.changed.includes('dsh-origin-proxy.mjs') || (startedMs > 0 && scriptMtime > startedMs + 500)) {
          await stopProxy()
          await startProxy()
        }
      } catch {}
    }, 1500)
    proxyRestartTimer.unref?.()
    ctx.effect(() => () => clearTimeout(proxyRestartTimer), 'tunnel-console: restart proxy for updated script')
  }

  const domainsOf = (extraCfHosts = []) => {
    const saved = Array.isArray(config.domains) ? config.domains : []
    const cf = readCloudflareConfig()
    const discovered = [...new Set([...cf.domains, ...extraCfHosts])].map(domain => ({
      provider: 'cf',
      domain,
      port: '63600',
      type: 'https',
      source: 'system',
    }))
    const seen = new Set(saved.map(item => `${item.provider}:${item.domain}`))
    return [...saved, ...discovered.filter(item => !seen.has(`${item.provider}:${item.domain}`))]
  }

  // Publish the currently bound DSH Web port and launch token to a local file.
  // DSH picks a fresh port on every restart and rotates the token, so both the
  // proxy and the user need a reliable, freshly refreshed source of truth.
  // The token is the same value the mobile plugin obtains from
  // `webserver/entry-url`; it is only written to the user-owned .dsh folder.
  let lastPublished = null
  const pushTargetPort = port => {
    const payload = JSON.stringify({ port })
    const request = http.request({
      hostname: '127.0.0.1',
      port: PROXY_PORT,
      path: '/__tunnel-console/target',
      method: 'POST',
      timeout: 800,
      headers: { 'content-type': 'application/json', 'content-length': Buffer.byteLength(payload) },
    }, response => { response.resume() })
    request.on('timeout', () => request.destroy())
    request.on('error', () => {})
    request.end(payload)
  }
  const publishWebInfo = () => {
    const port = Number(webServer?.port)
    if (!port) return { available: false, reason: 'no-port' }
    const entries = []
    try {
      ctx.emit(webServer, 'webserver/entry-url', `http://127.0.0.1:${port}`, entries)
    } catch {
      // Other listeners may throw while entries are still filled; keep going.
    }
    let token = null
    for (const entry of Array.isArray(entries) ? entries : []) {
      try {
        const url = new URL(entry?.url)
        if (url.protocol !== 'http:') continue
        if (url.hostname !== '127.0.0.1' && url.hostname !== 'localhost') continue
        if (url.port !== String(port)) continue
        const value = url.searchParams.get('token')
        if (value) { token = value; break }
      } catch {
        // Ignore malformed entries contributed by unrelated listeners.
      }
    }
    const info = { port, token, available: Boolean(token), updatedAt: new Date().toISOString() }
    if (lastPublished && lastPublished.port === port && lastPublished.token === token) return lastPublished
    lastPublished = info
    try {
      writeFileSync(WEB_INFO_PATH, JSON.stringify(info, null, 2))
    } catch {
      // A read-only .dsh folder must not break the rest of the plugin.
    }
    pushTargetPort(port)
    return info
  }

  // Bounded startup retries only while the Web listener has not bound yet.
  // Once the correct port is published, nothing polls for a new port.
  const retryTimers = []
  const publishWithRetry = (attempt = 0) => {
    const info = publishWebInfo()
    if (info.available || attempt >= 4) return
    const timer = setTimeout(() => publishWithRetry(attempt + 1), [500, 1500, 3000, 5000][attempt] ?? 5000)
    timer.unref?.()
    retryTimers.push(timer)
  }
  publishWithRetry()
  ctx.effect(() => () => {
    for (const timer of retryTimers) clearTimeout(timer)
  }, 'tunnel-console: stop web info retries')

  // Delayed so npm/GitHub probes do not contend with the first status request.
  const updateTimer = setTimeout(() => { void checkUpdates().catch(() => {}) }, 3000)
  updateTimer.unref?.()
  ctx.effect(() => () => clearTimeout(updateTimer), 'tunnel-console: stop update timer')
  ctx.effect(() => ctx.webServer.register({
    kind: 'exact',
    path: '/__tunnel-console/status',
    auth: 'required',
    handler: async (req, res) => {
      const force = new URL(req.url, 'http://localhost').searchParams.get('force') === '1'
      const payload = (await status(force ? ['force'] : [])).text
      res.writeHead(200, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' })
      res.end(payload)
    },
  }), 'tunnel-console: status route')
  ctx.effect(() => ctx.webServer.register({
    kind: 'exact',
    path: '/__tunnel-console/action',
    auth: 'required',
    handler: async (req, res) => {
      if (req.method !== 'POST') {
        res.writeHead(405, { 'cache-control': 'no-store' })
        res.end()
        return
      }
      let body = ''
      for await (const chunk of req) {
        if (body.length > 65536) break
        body += chunk
      }
      let action = ''
      let args = []
      try {
        const parsed = JSON.parse(body)
        action = String(parsed?.action ?? '')
        args = Array.isArray(parsed?.args) ? parsed.args.map(String) : []
      } catch {}
      const handler = handlers[action]
      if (!handler) {
        res.writeHead(400, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' })
        res.end(JSON.stringify({ kind: 'error', text: `未知操作：${action}` }))
        return
      }
      const result = await handler(args)
      res.writeHead(200, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' })
      res.end(JSON.stringify(result))
    },
  }), 'tunnel-console: action route')

  const saveDomains = async domains => {
    const entry = ctx.fiber?.entry
    if (!entry) throw new Error('Configuration cannot be saved in this profile')
    await configEditor.edit(entry, current => ({ ...current, domains }))
    config.domains = domains
  }

  const savePluginConfig = async patch => {
    const entry = ctx.fiber?.entry
    if (!entry) throw new Error('Configuration cannot be saved in this profile')
    await configEditor.edit(entry, current => ({ ...current, ...patch }))
    Object.assign(config, patch)
    statusCache = null
  }

  const setTunnelProtocol = async (inputProtocol, { restart = true } = {}) => {
    const raw = String(inputProtocol ?? '').trim().toLowerCase()
    if (!TUNNEL_PROTOCOLS.includes(raw)) {
      throw new Error(`协议必须是 ${TUNNEL_PROTOCOLS.join(' / ')}（http2 优先，quic 使用 UDP，auto 自动选择）`)
    }
    await savePluginConfig({ tunnelProtocol: raw })
    const yamlChanged = updateConfigFileProtocol(raw)
    // Persist protocol choice for the logon launcher (also applies to --token mode).
    try {
      mkdirSync(RUN_DIR, { recursive: true })
      writeFileSync(join(RUN_DIR, 'tunnel-protocol.txt'), `${raw}\n`, 'utf8')
    } catch {}
    setHealthState({
      protocol: { ...(tunnelHealth.protocol ?? {}), preferred: raw, configured: raw },
    })
    let restarted = false
    if (restart && process.env.DSH_TUNNEL_CONSOLE_NO_SERVICES !== '1') {
      const state = await cloudflaredState()
      if (state.running) await stopCloudflared()
      const started = await startTunnel()
      restarted = started.started || started.already || false
      setHealthState({ lastRestartAt: Date.now(), consecutiveFailures: 0 })
      if (!started.started && !started.already) throw new Error(`协议已设为 ${raw}，但启动隧道失败：${started.error ?? 'unknown'}`)
      if (raw === 'http2' || raw === 'quic' || raw === 'auto') {
        setHealthState({
          protocol: { ...(tunnelHealth.protocol ?? {}), preferred: raw, configured: raw, effective: raw === 'auto' ? (tunnelHealth.protocol?.effective || raw) : raw },
          checkedAt: 0,
        })
      }
    }
    return { protocol: raw, yamlChanged, restarted }
  }

  const findEntry = ids => {
    const wanted = new Set(ids)
    const rows = configEditor.entries()
    return rows.find(row => {
      const id = String(row.options?.id ?? '')
      const name = String(row.options?.name ?? '')
      return wanted.has(id) || wanted.has(name) || wanted.has(id.replace(/^.*:/, ''))
    })
  }

  // Effective config = inherited defaults below the profile patch + explicit override.
  // configEditor.edit validates the returned object, so required defaults (for example
  // web-runtime's surfaceContext/openBrowser/printUrl) must be restated in the patch.
  const effectiveConfigOf = entry => {
    try {
      const rows = typeof configEditor.configuration === 'function' ? configEditor.configuration() : []
      const hit = Array.isArray(rows)
        ? rows.find(item => item.entry === entry || item.entry?.options?.id === entry.options?.id)
        : null
      if (hit) return { ...(hit.inherited ?? {}), ...(hit.override ?? {}) }
    } catch {}
    return { ...(entry.options?.config ?? {}) }
  }

  const ensureTrustedHosts = async extraHosts => {
    const hosts = [...new Set(extraHosts.map(bareAuthority).filter(Boolean))]
    if (!hosts.length) return { changed: false, hosts: [], syncedPlugins: [] }
    let changed = false
    let error
    const entry = findEntry(['connection', '@deepseek-ai/dsh-client-connection'])
    if (entry) {
      const effective = effectiveConfigOf(entry)
      const existing = Array.isArray(effective.trustedHosts) ? effective.trustedHosts : []
      const next = [...new Set([...existing, ...hosts])]
      changed = next.length !== existing.length || next.some((host, i) => host !== existing[i])
      if (changed) {
        await configEditor.edit(entry, (current, inherited) => {
          const base = { ...(inherited ?? {}), ...(current ?? {}) }
          const prior = Array.isArray(base.trustedHosts) ? base.trustedHosts : []
          return { ...base, trustedHosts: [...new Set([...prior, ...hosts])] }
        })
      }
    } else {
      error = 'connection entry not found'
    }

    // Also sync third-party plugins that declare their own `trustedHosts` array
    // (e.g. dsh-connect-workbuddy's independent host-not-trusted gate). Plugins
    // that do not declare an array `trustedHosts` are left untouched.
    const syncedPlugins = []
    const pluginErrors = []
    let candidates = []
    try {
      if (typeof configEditor.configuration === 'function') {
        candidates = configEditor.configuration().map(item => item.entry)
      } else {
        candidates = configEditor.entries()
      }
    } catch {}
    for (const row of candidates) {
      const id = String(row?.options?.id ?? '')
      const name = String(row?.options?.name ?? '')
      if (!id || id === 'connection' || name === '@deepseek-ai/dsh-client-connection' || row === entry) continue
      if (id === 'tunnel-console' || name === '@local/tunnel-console' || name === 'dsh-tunnel-console') continue
      const effective = effectiveConfigOf(row)
      // Detect schema-declared `trustedHosts` via the resolved fiber config (which
      // includes zod defaults like `[]`) or raw config; inherited/override alone do
      // not contain schema defaults on Cordis entries.
      const resolved = row?.fiber?.effectiveConfig ?? null
      const declaredInSchema = Array.isArray(resolved?.trustedHosts)
        || (Object.prototype.hasOwnProperty.call(effective, 'trustedHosts') && Array.isArray(effective.trustedHosts))
        || schemaShapeFields(row?.fiber?.runtime?.Config ?? row?.schema).has('trustedHosts')
      if (!declaredInSchema) continue
      const existing = Array.isArray(effective.trustedHosts) ? effective.trustedHosts : (Array.isArray(resolved?.trustedHosts) ? resolved.trustedHosts : [])
      const next = [...new Set([...existing, ...hosts])]
      if (next.length === existing.length) continue
      try {
        const changeFn = (current, inherited) => {
          const base = { ...(inherited ?? {}), ...(current ?? {}) }
          const prior = Array.isArray(base.trustedHosts) ? base.trustedHosts : []
          return { ...base, trustedHosts: [...new Set([...prior, ...hosts])] }
        }
        if (row?.fiber || typeof configEditor.editRow !== 'function') await configEditor.edit(row, changeFn)
        else await configEditor.editRow(row, changeFn)
        syncedPlugins.push(id)
        changed = true
      } catch (editError) {
        pluginErrors.push(`${id}: ${editError?.message ?? String(editError)}`)
      }
    }
    lastTrustedHostSync = { hosts, syncedPlugins, pluginErrors, at: Date.now() }
    return { changed, hosts, syncedPlugins, pluginErrors, ...(error ? { error } : {}) }
  }

  const ensurePublicUrl = async url => {
    if (!url) return { changed: false }
    const entry = findEntry(['web-runtime', '@deepseek-ai/dsh-web-app', '@deepseek-ai/dsh-web-runtime'])
    if (!entry) return { changed: false, error: 'web-runtime entry not found' }
    const changed = effectiveConfigOf(entry).publicUrl !== url
    if (changed) {
      await configEditor.edit(entry, (current, inherited) => ({
        ...(inherited ?? {}),
        ...(current ?? {}),
        publicUrl: url,
      }))
    }
    return { changed, url }
  }

  // ---- Multi-domain policy (P3) ----
  // Primary domain selection order:
  //   1) explicit `config.primaryDomain` chosen via `domain-primary`
  //   2) first saved Cloudflare `https` mapping (or first cf mapping)
  //   3) first local config.yml hostname / extra host
  const allCfDomains = (extra = []) => {
    const saved = (Array.isArray(config.domains) ? config.domains : [])
      .filter(item => item?.provider === 'cf' && item?.domain).map(item => item.domain)
    const local = readCloudflareConfig().domains ?? []
    return [...new Set([...saved, ...local, ...extra].map(bareAuthority).filter(Boolean))]
  }
  const computePrimaryDomain = extra => {
    const explicit = bareAuthority(config.primaryDomain ?? '')
    if (explicit) return explicit
    const savedCf = (Array.isArray(config.domains) ? config.domains : []).filter(item => item?.provider === 'cf' && item?.domain)
    const firstHttps = savedCf.find(item => item.type === 'https') ?? savedCf[0]
    if (firstHttps?.domain) return bareAuthority(firstHttps.domain)
    const local = readCloudflareConfig().domains ?? []
    if (local[0]) return bareAuthority(local[0])
    return (extra && extra.length ? bareAuthority(extra[0]) : '')
  }
  const syncMultiDomains = async (extra = [], { applyIngress = true } = {}) => {
    const hosts = allCfDomains(extra)
    const primary = computePrimaryDomain(hosts)
    const trusted = await ensureTrustedHosts(hosts)
    const publicUrl = primary ? await ensurePublicUrl(`https://${primary}`) : { changed: false }
    const localIngressChanged = applyIngress && hosts.length ? ensureLocalIngressHostnames(hosts) : false
    const localCfg = readCloudflareConfig()
    let remote = null
    const managed = await readManagedTunnel()
    if (applyIngress && managed?.accountId && managed?.tunnelId && (localCfg.hasToken || managed.source !== 'config')) {
      remote = await alignManagedIngress(managed, hosts).catch(error => ({ changed: false, warning: error?.message ?? String(error) }))
      if (Array.isArray(remote?.hostnames)) remoteHostCache = { at: Date.now(), tunnelId: managed.tunnelId, hostnames: remote.hostnames }
    }
    return { primary, hosts, trusted, publicUrl, localIngressChanged, remote }
  }

  const listTokens = async () => {
    const listed = await credentials.listRecords()
    const entries = await Promise.all(listed.filter(item => isTokenKey(item.key)).map(async record => {
      const key = record.key
      const [scope, id] = key.split('/')
      const provider = id.startsWith('cf-') ? 'cf' : id.startsWith('zn-') ? 'zn' : 'other'
      const name = id.slice(provider.length + 1)
      let detail = {}
      try {
        const stored = await credentials.readRecord(key)
        detail = stored?.payload ?? {}
      } catch {
        detail = {}
      }
      return {
        key,
        provider,
        name,
        kind: record.kind,
        token: mask(detail.token),
        clientId: detail.clientId ?? '',
        updatedAt: detail.updatedAt ?? '',
      }
    }))
    const items = [...entries]
    const web = readWebInfo()
    if (web?.token) {
      items.push({
        key: 'web/launch-token',
        provider: 'web',
        name: 'DSH Web',
        kind: 'system',
        token: mask(web.token),
        clientId: String(web.port ?? ''),
        updatedAt: web.updatedAt ?? '',
      })
    }
    const cf = readCloudflareConfig()
    if (cf.tunnel) {
      items.push({
        key: 'cloudflared/tunnel',
        provider: 'cf',
        name: 'tunnel',
        kind: 'system',
        token: mask(cf.tunnel),
        clientId: '',
        updatedAt: '',
      })
    }
    const zn = readZeroNewsConfig()
    if (zn.authtoken) {
      items.push({
        key: 'zeronews/authtoken',
        provider: 'zn',
        name: 'authtoken',
        kind: 'system',
        token: mask(zn.authtoken),
        clientId: zn.clientId,
        updatedAt: '',
      })
    }
    return items
  }

  const MANAGED_TOKEN_KEY = `${SCOPE}/cf-managed`
  const readManagedTunnel = async () => {
    try {
      const record = await credentials.readRecord(MANAGED_TOKEN_KEY)
      const token = record?.payload?.token
      if (typeof token === 'string' && token.trim()) {
        return { ...decodeTunnelToken(token), source: 'credential' }
      }
    } catch {
      // Credential store unavailable — fall back to config.yml token below.
    }
    // Stock / migrated machines often have `token:` written directly in config.yml
    // without `tunnel:` or a DSH credential entry. Decode it so health monitoring,
    // self-healing, and remote ingress alignment work on them too.
    const configToken = readConfigFileToken()
    if (configToken) {
      try {
        return { ...decodeTunnelToken(configToken), source: 'config' }
      } catch {
        return null
      }
    }
    return null
  }
  const saveManagedTunnel = async token => {
    const info = decodeTunnelToken(token)
    await credentials.modifyRecord(MANAGED_TOKEN_KEY, async () => ({
      kind: 'grant',
      payload: {
        token: info.token,
        managed: true,
        accountId: info.accountId,
        tunnelId: info.tunnelId,
        updatedAt: new Date().toISOString(),
      },
    }))
    statusCache = null
    slowProbeCache = null
    return info
  }
  // Reuse a tunnel token the user already saved through token-add (managed tunnels
  // present as a base64 JSON token with a/t/s fields).
  const findStoredTunnelToken = async () => {
    const direct = await readManagedTunnel()
    if (direct) return direct
    try {
      const listed = await credentials.listRecords()
      for (const record of listed.filter(item => isTokenKey(item.key) && item.key.split('/')[1]?.startsWith('cf-'))) {
        try {
          const stored = await credentials.readRecord(record.key)
          const token = stored?.payload?.token
          if (typeof token === 'string' && token.trim()) {
            const decoded = decodeTunnelToken(token)
            return decoded
          }
        } catch {}
      }
    } catch {}
    return null
  }
  // startCloudflared in managed (token) mode when a managed tunnel token is stored.
  const startTunnel = async () => {
    const managed = await readManagedTunnel()
    const cfg = readCloudflareConfig()
    // Prefer config.yml when present: cloudflared natively reads `token:` from it and
    // keeps its local ingress/protocol settings intact.
    const preferred = cfg.protocol ? normalizeTunnelProtocol(cfg.protocol) : normalizeTunnelProtocol(config.tunnelProtocol)
    if (cfg.configExists) return startCloudflared(null, preferred)
    return startCloudflared(managed?.token ?? null, preferred)
  }

  // Remote hostnames from the managed tunnel's Cloudflare ingress config. Cached so
  // status/domains stay cheap; supports token-mode tunnels that have no local ingress: section.
  let remoteHostCache = { at: 0, tunnelId: '', hostnames: [] }
  let remoteHostInflight = null
  const loadRemoteHostnames = async managed => {
    if (!managed?.accountId || !managed?.tunnelId) return []
    const sameTunnel = remoteHostCache.tunnelId === managed.tunnelId
    if (sameTunnel && Date.now() - remoteHostCache.at < 60000) return remoteHostCache.hostnames
    const auth = readCertAuthorization()
    if (!auth) return sameTunnel ? remoteHostCache.hostnames : []
    if (remoteHostInflight) return remoteHostInflight
    remoteHostInflight = (async () => {
      try {
        const payload = await cfApi(auth.apiToken, 'GET', `/accounts/${encodeURIComponent(managed.accountId)}/cfd_tunnel/${encodeURIComponent(managed.tunnelId)}/configurations`)
        const result = payload.result ?? {}
        const config = result.config && typeof result.config === 'object' && !Array.isArray(result.config) ? result.config : result
        const ingress = Array.isArray(config.ingress) ? config.ingress : []
        const hostnames = ingress.filter(rule => rule && typeof rule === 'object' && typeof rule.hostname === 'string' && rule.hostname).map(rule => rule.hostname)
        remoteHostCache = { at: Date.now(), tunnelId: managed.tunnelId, hostnames }
        return hostnames
      } catch {
        return sameTunnel ? remoteHostCache.hostnames : []
      } finally {
        remoteHostInflight = null
      }
    })()
    return remoteHostInflight
  }

  // One-click setup wizard state (single-flight). `pendingSetup` guards concurrent runs;
  // `setupState` is exposed in every status response so the client can poll progress.
  let setupState = {
    pending: false, provider: null, domain: null, step: 'idle', message: '', error: null, url: null, detail: null, updatedAt: 0,
  }
  let pendingSetup = null
  let setupTimer = null
  let setupGeneration = 0
  const setSetupState = patch => {
    setupState = { ...setupState, ...patch, updatedAt: Date.now() }
    statusCache = null
  }

  // ---- Tunnel health monitor: active edge connections, protocol observation, alerting & self-heal ----
  // Performance: checks are deliberately infrequent (every 5 minutes while healthy,
  // first check 20s after plugin load). Status/UI polling only reads the cached
  // snapshot. Only while a failure is being confirmed/recovered does the monitor
  // retry every 20s; after a healthy result it returns to the 5-minute cadence.
  const HEALTH_INTERVAL_MS = Number(process.env.DSH_TUNNEL_CONSOLE_HEALTH_INTERVAL_MS) > 0
    ? Number(process.env.DSH_TUNNEL_CONSOLE_HEALTH_INTERVAL_MS)
    : 5 * 60 * 1000
  const HEALTH_RETRY_MS = Number(process.env.DSH_TUNNEL_CONSOLE_HEALTH_RETRY_MS) > 0
    ? Number(process.env.DSH_TUNNEL_CONSOLE_HEALTH_RETRY_MS)
    : 30 * 1000
  // After a restart the tunnel needs time to run precheck + register edge connections.
  // Never restart again before this grace window has elapsed (prevents kill-loops).
  const HEALTH_GRACE_MS = Number(process.env.DSH_TUNNEL_CONSOLE_HEALTH_GRACE_MS) > 0
    ? Number(process.env.DSH_TUNNEL_CONSOLE_HEALTH_GRACE_MS)
    : 60 * 1000
  const HEALTH_START_DELAY_MS = Number(process.env.DSH_TUNNEL_CONSOLE_HEALTH_START_MS) > 0
    ? Number(process.env.DSH_TUNNEL_CONSOLE_HEALTH_START_MS)
    : 20 * 1000
  let tunnelHealth = {
    state: 'unknown',
    checkedAt: 0,
    lastHealthyAt: 0,
    processRunning: false,
    activeConnections: null,
    pendingReconnect: 0,
    colos: [],
    connections: [],
    cloudflareStatus: '',
    tunnelId: '',
    accountId: '',
    apiAvailable: false,
    apiError: null,
    connsActiveAt: null,
    localEntryReachable: null,
    localEntryError: null,
    localEntryDomain: '',
    localEntryCheckedAt: 0,
    protocol: {
      preferred: normalizeTunnelProtocol(config.tunnelProtocol),
      configured: '',
      observed: '',
      effective: normalizeTunnelProtocol(config.tunnelProtocol),
    },
    consecutiveFailures: 0,
    restarts: 0,
    lastRestartAt: 0,
    lastRestartReason: '',
    alert: { active: false, level: null, message: '', since: 0 },
    events: [],
    updatedAt: 0,
  }
  let healthCheckInflight = null
  let healthTimer = null
  let healthDisposed = false
  let healthNextDelay = HEALTH_INTERVAL_MS
  let healthAccountCache = { key: '', accountId: '', at: 0 }
  const recordHealthEvent = (type, message, time = Date.now()) => {
    tunnelHealth.events = [...(tunnelHealth.events ?? []), { time, type, message }].slice(-12)
  }
  const setHealthState = patch => {
    tunnelHealth = { ...tunnelHealth, ...patch, updatedAt: Date.now() }
    statusCache = null
  }

  const resolveHealthProvider = () => {
    if (config.provider === 'zn' || config.provider === 'cf') return config.provider
    const firstSaved = Array.isArray(config.domains) ? config.domains.find(item => item?.provider === 'zn' || item?.provider === 'cf') : null
    if (firstSaved?.provider) return firstSaved.provider
    const cf = readCloudflareConfig()
    if (!cf.tunnel && !cf.hasToken) {
      const znCfg = readZeroNewsConfig()
      if (znCfg.authtoken || existsSync(znCfg.file)) return 'zn'
    }
    return 'cf'
  }

  // ZeroNews health & self-heal (real CLI capabilities: `status --json` exposes
  // login/connected/endpoint_count; `reload --json` reconnects; `start` starts host).
  const runZeroNewsHealth = async (provider, now, heal) => {
    const prev = tunnelHealth
    const znExe = findExecutable('zeronews')
    const capabilities = { provider: 'zn', activeConnections: false, protocolSwitch: false, selfHeal: Boolean(znExe), selfHealKind: 'reload-or-start', label: 'ZeroNews 登录与连接状态（不提供边缘连接数）' }
    let processPid = 0
    try {
      const r = await psAsync(`$p=Get-CimInstance Win32_Process -Filter "Name='zeronews.exe'" | Select-Object -First 1 -ExpandProperty ProcessId; if($p){ "ZPID=$p" }`, 3000)
      processPid = Number(/ZPID=(\d+)/.exec(r.stdout ?? '')?.[1] ?? 0)
    } catch {}
    let info = null
    let probeErr = null
    if (znExe) {
      const probe = await runAsync(znExe, ['status', '--json'], 4000)
      info = probe?.json ?? null
      if (!info && probe?.error) probeErr = probe.error
    }
    const loggedIn = info ? (info.login === true || info.loggedIn === true || info.login_pending === true) : false
    const connected = info?.connected === true
    const endpoints = typeof info?.endpoint_count === 'number' ? info.endpoint_count : null
    const processRunning = processPid > 0 || Boolean(info && !probeErr)
    let state = 'unknown'
    let failureReason = ''
    if (!znExe) {
      state = 'unconfigured'
    } else if (!processRunning) {
      state = 'down'
      failureReason = 'ZeroNews 客户端进程未运行'
    } else if (!loggedIn) {
      // Not logged in — report honestly, never trigger self-heal for auth state.
      state = 'unknown'
    } else if (connected) {
      state = 'healthy'
    } else {
      state = 'down'
      failureReason = 'ZeroNews 未连接到云端服务器（已登录但离线）'
    }
    const prevGrace = prev.lastRestartAt > 0 && now - prev.lastRestartAt < HEALTH_GRACE_MS
    if (prevGrace && state === 'down') state = 'recovering'
    const failing = state === 'down'
    const failures = failing ? (prev.consecutiveFailures ?? 0) + 1 : 0
    let alert = { ...(prev.alert ?? { active: false, level: null, message: '', since: 0 }) }
    if (failing) {
      if (!alert.active || alert.message !== failureReason) {
        if (!alert.active) recordHealthEvent('alert', `ZeroNews：${failureReason}`, now)
        alert = { active: true, level: 'critical', message: `ZeroNews：${failureReason}`, since: alert.since || now }
      }
    } else if (state === 'healthy' && alert.active) {
      recordHealthEvent('recovered', `ZeroNews 已恢复连接（映射 ${endpoints ?? '—'}）`, now)
      alert = { active: false, level: null, message: '', since: 0, lastResolvedAt: now }
    } else if (state === 'unknown' && !loggedIn && alert.active) {
      alert = { active: false, level: null, message: '', since: 0 }
    }
    if (prev.state !== state) recordHealthEvent('state', `ZeroNews ${prev.state} → ${state}`, now)
    let nextDelay = HEALTH_INTERVAL_MS
    let restarts = prev.restarts ?? 0
    let lastRestartAt = prev.lastRestartAt ?? 0
    let lastRestartReason = prev.lastRestartReason ?? ''
    let didHeal = false
    const autoHeal = config.autoHeal !== false && process.env.DSH_TUNNEL_CONSOLE_AUTO_HEAL !== '0'
    const healThreshold = Number(process.env.DSH_TUNNEL_CONSOLE_HEAL_THRESHOLD) > 0 ? Number(process.env.DSH_TUNNEL_CONSOLE_HEAL_THRESHOLD) : 2
    const cooldown = Number(process.env.DSH_TUNNEL_CONSOLE_HEAL_COOLDOWN_MS) > 0 ? Number(process.env.DSH_TUNNEL_CONSOLE_HEAL_COOLDOWN_MS) : 2 * 60 * 1000
    if (prevGrace && state === 'recovering') {
      nextDelay = Math.max(5000, HEALTH_GRACE_MS - (now - lastRestartAt) + 2000)
    } else if (heal && autoHeal && failing && loggedIn && capabilities.selfHeal && failures >= healThreshold && now - lastRestartAt > cooldown
      && process.env.DSH_TUNNEL_CONSOLE_NO_SERVICES !== '1') {
      didHeal = true
      lastRestartAt = now
      restarts += 1
      lastRestartReason = failureReason
      nextDelay = Math.max(HEALTH_RETRY_MS, HEALTH_GRACE_MS)
      if (processRunning) {
        recordHealthEvent('heal', `ZeroNews 离线，执行 zeronews reload 重连（第 ${restarts} 次）`, now)
        const reload = await runAsync(znExe, ['reload', '--json'], 15000)
        lastRestartReason = reload?.error || (reload?.status === 0 ? failureReason : (reload?.stderr || failureReason))
      } else {
        recordHealthEvent('heal', `ZeroNews 进程未运行，执行 zeronews start 启动（第 ${restarts} 次）`, now)
        try {
          const child = spawn(znExe, ['start'], { detached: true, stdio: 'ignore', windowsHide: true })
          child.unref()
        } catch {}
      }
      alert = { active: true, level: 'warning', message: `${failureReason}，已执行自愈（重连/启动，第 ${restarts} 次）`, since: alert.since || now }
    } else if (failing) {
      nextDelay = HEALTH_RETRY_MS
    }
    healthNextDelay = nextDelay
    setHealthState({
      provider: 'zn',
      capabilities,
      state,
      checkedAt: now,
      lastHealthyAt: state === 'healthy' ? now : (prev.lastHealthyAt ?? 0),
      processRunning,
      processPid: processPid || null,
      activeConnections: null, // ZeroNews does not expose CF edge connections — never fake a number.
      connected,
      loggedIn,
      endpoints,
      lastPongAt: info?.last_pong_at ?? '',
      clientVersion: info?.version ?? '',
      colos: [],
      connections: [],
      cloudflareStatus: connected ? 'connected' : '',
      tunnelId: '',
      accountId: '',
      apiAvailable: Boolean(info),
      apiError: !znExe ? '未找到 zeronews 客户端' : (info ? null : (probeErr || 'zeronews status --json 无有效输出')),
      healthNote: !loggedIn && znExe && processRunning
        ? 'ZeroNews 尚未登录，请先在「授权」中登录；未登录状态不会触发自愈。'
        : 'ZeroNews 提供登录状态、云端连接状态与映射数；自愈通过 zeronews reload / zeronews start 执行。',
      protocol: { ...(prev.protocol ?? {}), observed: '', effective: '—' },
      localEntryReachable: null,
      localEntryError: null,
      localEntryCheckedAt: 0,
      consecutiveFailures: didHeal ? 0 : failures,
      restarts,
      lastRestartAt,
      lastRestartReason,
      alert,
    })
    return tunnelHealth
  }
  const runTunnelHealthCheck = async ({ heal = false } = {}) => {
    if (healthCheckInflight) return healthCheckInflight
    healthCheckInflight = (async () => {
      const now = Date.now()
      const provider = resolveHealthProvider()
      if (provider === 'zn') return await runZeroNewsHealth(provider, now, heal)
      const managed = await readManagedTunnel().catch(() => null)
      const cfg = readCloudflareConfig()
      let proc = { running: false }
      try { proc = await cloudflaredState() } catch {}
      const tunnelId = managed?.tunnelId || cfg.tunnel || ''
      const preferred = normalizeTunnelProtocol(config.tunnelProtocol)
      const observed = detectObservedTunnelProtocol()
      const protocolInfo = {
        preferred,
        configured: cfg.protocol || '',
        observed,
        effective: observed || cfg.protocol || preferred,
      }
      if (!tunnelId) {
        setHealthState({
          provider: 'cf',
          capabilities: { provider: 'cf', activeConnections: true, protocolSwitch: true, selfHeal: true, selfHealKind: 'restart-tunnel', label: 'Cloudflare 边缘连接' },
          state: cfg.configExists || managed ? 'unknown' : 'unconfigured',
          processRunning: Boolean(proc.running), tunnelId: '', accountId: '',
          activeConnections: null, pendingReconnect: 0, colos: [], connections: [],
          cloudflareStatus: '', apiAvailable: false, apiError: '未找到隧道配置或托管 token',
          protocol: protocolInfo, consecutiveFailures: 0, lastHealthyAt: tunnelHealth.lastHealthyAt ?? 0,
        })
        healthNextDelay = HEALTH_INTERVAL_MS
        return tunnelHealth
      }
      let accountId = managed?.accountId || ''
      let api = {
        available: false, error: null, activeConnections: null, pendingReconnect: 0,
        colos: [], connections: [], cloudflareStatus: '', connsActiveAt: null,
      }
      const auth = readCertAuthorization()
      if (!auth) {
        api.error = '缺少 cert.pem 授权，无法查询活跃连接'
      } else {
        if (!accountId) {
          if (healthAccountCache.key === auth.zoneID && now - healthAccountCache.at < 60 * 60 * 1000 && healthAccountCache.accountId) {
            accountId = healthAccountCache.accountId
          } else {
            try {
              const zonePayload = await cfApi(auth.apiToken, 'GET', `/zones/${encodeURIComponent(auth.zoneID)}`)
              accountId = String(zonePayload.result?.account?.id ?? '')
              if (accountId) healthAccountCache = { key: auth.zoneID, accountId, at: now }
            } catch (error) {
              api.error = error?.message ?? String(error)
            }
          }
        }
        if (accountId) {
          try {
            const payload = await cfApi(auth.apiToken, 'GET', `/accounts/${encodeURIComponent(accountId)}/cfd_tunnel/${encodeURIComponent(tunnelId)}`)
            const result = payload.result ?? {}
            const rawConnections = Array.isArray(result.connections) ? result.connections : []
            const active = rawConnections.filter(connection => connection && connection.is_pending_reconnect !== true)
            api = {
              available: true,
              error: null,
              activeConnections: active.length,
              pendingReconnect: rawConnections.length - active.length,
              colos: [...new Set(active.map(connection => connection.colo_name || connection.coloName).filter(Boolean))],
              connections: active.slice(0, 20).map(connection => ({
                colo: connection.colo_name || connection.coloName || '',
                clientVersion: connection.client_version || '',
                openedAt: connection.opened_at || '',
              })),
              cloudflareStatus: String(result.status ?? ''),
              connsActiveAt: result.conns_active_at ?? null,
            }
          } catch (error) {
            api.error = error?.message ?? String(error)
          }
        } else if (!api.error) {
          api.error = '无法解析 Cloudflare account id'
        }
      }
      let state
      let failureReason = ''
      if (!proc.running) {
        state = 'down'
        failureReason = 'cloudflared 进程未运行'
      } else if (api.available && api.activeConnections === 0) {
        state = 'down'
        failureReason = '隧道没有活跃的边缘连接'
      } else if (api.available && api.activeConnections > 0) {
        state = ['degraded', 'down', 'inactive'].includes(api.cloudflareStatus) ? 'degraded' : 'healthy'
        if (state === 'degraded') failureReason = `Cloudflare 报告隧道状态 ${api.cloudflareStatus}`
      } else {
        // Process is running but API visibility is unavailable — do not restart blindly.
        state = 'unknown'
      }
      const prev = tunnelHealth
      const inGrace = prev.lastRestartAt > 0 && now - prev.lastRestartAt < HEALTH_GRACE_MS
      if (inGrace && state === 'down' && prev.state !== 'recovering') {
        state = 'recovering'
        failureReason = '重启后连接建立中（宽限期内）'
      }
      const failing = !inGrace && (state === 'down' || state === 'degraded')
      const failures = failing ? (prev.consecutiveFailures ?? 0) + 1 : (inGrace ? (prev.consecutiveFailures ?? 0) : 0)
      let alert = { ...(prev.alert ?? { active: false, level: null, message: '', since: 0 }) }
      if (failing) {
        if (!alert.active) {
          alert = { active: true, level: 'critical', message: failureReason, since: now }
          recordHealthEvent('alert', failureReason, now)
        } else if (alert.message !== failureReason) {
          alert = { ...alert, message: failureReason }
        }
      } else if (state === 'healthy' && alert.active) {
        recordHealthEvent('recovered', `隧道已恢复（活跃连接 ${api.activeConnections}，协议 ${protocolInfo.effective}）`, now)
        alert = { active: false, level: null, message: '', since: 0, lastResolvedAt: now }
      } else if (inGrace && !alert.active) {
        // Do not raise a new alert during the post-restart grace window.
      }
      if (prev.state !== state) recordHealthEvent('state', `${prev.state} → ${state}`, now)
      let nextDelay = HEALTH_INTERVAL_MS
      let restarts = prev.restarts ?? 0
      let lastRestartAt = prev.lastRestartAt ?? 0
      let lastRestartReason = prev.lastRestartReason ?? ''
      let didHeal = false
      const autoHeal = config.autoHeal !== false && process.env.DSH_TUNNEL_CONSOLE_AUTO_HEAL !== '0'
      const healThreshold = Number(process.env.DSH_TUNNEL_CONSOLE_HEAL_THRESHOLD) > 0 ? Number(process.env.DSH_TUNNEL_CONSOLE_HEAL_THRESHOLD) : 2
      const cooldownBase = Number(process.env.DSH_TUNNEL_CONSOLE_HEAL_COOLDOWN_MS) > 0 ? Number(process.env.DSH_TUNNEL_CONSOLE_HEAL_COOLDOWN_MS) : 2 * 60 * 1000
      const cooldown = Math.min(cooldownBase * Math.pow(2, Math.max(0, restarts - 1)), 30 * 60 * 1000)
      if (inGrace && state !== 'healthy') {
        nextDelay = Math.max(5000, HEALTH_GRACE_MS - (now - lastRestartAt) + 2000)
      } else if (inGrace && state === 'healthy') {
        nextDelay = HEALTH_INTERVAL_MS
      } else if (failing && now - lastRestartAt <= cooldown) {
        // Inside post-restart cooldown (outside grace): just re-check at retry cadence.
        nextDelay = HEALTH_RETRY_MS
      }
      if (heal && autoHeal && failing && failures >= healThreshold && now - lastRestartAt > cooldown
        && process.env.DSH_TUNNEL_CONSOLE_NO_SERVICES !== '1') {
        lastRestartAt = now
        lastRestartReason = failureReason
        restarts += 1
        didHeal = true
        recordHealthEvent('heal', `检测到「${failureReason}」，自动重启隧道（第 ${restarts} 次）`, now)
        try {
          if (proc.running) await stopCloudflared()
          const started = await startTunnel()
          if (!started.started && !started.already) lastRestartReason += `；重启失败：${started.error ?? 'unknown'}`
        } catch (error) {
          lastRestartReason += `；重启异常：${error?.message ?? String(error)}`
        }
        alert = { ...alert, active: true, level: 'warning', message: `${failureReason}，已自动重启隧道（第 ${restarts} 次）`, since: alert.since || now }
        nextDelay = Math.max(HEALTH_RETRY_MS, HEALTH_GRACE_MS)
        // If restarts alone do not bring active connections back, fall back to the
        // alternate transport protocol once (http2 <-> quic), rate-limited to 30 min.
        const currentPreferred = normalizeTunnelProtocol(config.tunnelProtocol)
        const lastProtocolSwitch = tunnelHealth.protocol?.lastSwitchAt ?? 0
        if ((currentPreferred === 'http2' || currentPreferred === 'quic') && restarts >= 3 && now - lastProtocolSwitch > 30 * 60 * 1000) {
          const fallback = currentPreferred === 'http2' ? 'quic' : 'http2'
          try {
            await setTunnelProtocol(fallback, { restart: false })
            recordHealthEvent('protocol-fallback', `多次重启仍无活跃连接，传输协议回退为 ${fallback}`, now)
            alert = { ...alert, active: true, level: 'warning', message: `${alert.message}；已尝试切换协议为 ${fallback}`, since: alert.since || now }
            setHealthState({ protocol: { ...(tunnelHealth.protocol ?? {}), lastSwitchAt: now } })
          } catch (error) {
            recordHealthEvent('protocol-fallback-failed', `协议回退失败：${error?.message ?? String(error)}`, now)
          }
        }
      } else if (failing) {
        nextDelay = HEALTH_RETRY_MS
      } else if (state === 'unknown') {
        nextDelay = Math.max(HEALTH_INTERVAL_MS / 2, 60 * 1000)
      }
      healthNextDelay = nextDelay
      // Run local-entry reachability probe concurrently with finishing up; its
      // result is reported separately and NEVER changes state or triggers heal.
      const savedCfDomain = (Array.isArray(config.domains) ? config.domains : [])
        .find(item => item && item.provider === 'cf' && item.type === 'https' && item.domain)?.domain
        || (Array.isArray(config.domains) ? config.domains.find(item => item && item.provider === 'cf' && item.domain)?.domain : '')
      const entryDomain = (Array.isArray(cfg.domains) && cfg.domains[0]) || savedCfDomain || remoteHostCache?.hostnames?.[0] || ''
      let entryResult = {
        localEntryReachable: tunnelHealth.localEntryReachable ?? null,
        localEntryError: tunnelHealth.localEntryError ?? null,
        localEntryDomain: entryDomain || tunnelHealth.localEntryDomain || '',
        localEntryCheckedAt: tunnelHealth.localEntryCheckedAt || 0,
      }
      if (entryDomain) {
        const probed = await probeLocalEntryReachability(entryDomain)
        entryResult = { ...probed, localEntryCheckedAt: Date.now() }
      }
      setHealthState({
        provider: 'cf',
        capabilities: { provider: 'cf', activeConnections: true, protocolSwitch: true, selfHeal: true, selfHealKind: 'restart-tunnel', label: 'Cloudflare 边缘连接' },
        state,
        checkedAt: now,
        lastHealthyAt: state === 'healthy' ? now : (prev.lastHealthyAt ?? 0),
        processRunning: Boolean(proc.running),
        activeConnections: api.available ? api.activeConnections : null,
        pendingReconnect: api.pendingReconnect,
        colos: api.colos,
        connections: api.connections,
        cloudflareStatus: api.cloudflareStatus,
        connsActiveAt: api.connsActiveAt,
        tunnelId,
        accountId,
        apiAvailable: api.available,
        apiError: api.error,
        protocol: protocolInfo,
        consecutiveFailures: didHeal ? 0 : failures,
        restarts,
        lastRestartAt,
        lastRestartReason,
        alert,
        ...entryResult,
      })
      return tunnelHealth
    })()
    try { return await healthCheckInflight } finally { healthCheckInflight = null }
  }
  const scheduleHealthCheck = delay => {
    if (healthDisposed || process.env.DSH_TUNNEL_CONSOLE_NO_SERVICES === '1') return
    if (healthTimer) { clearTimeout(healthTimer); healthTimer = null }
    healthTimer = setTimeout(async () => {
      healthTimer = null
      try { await runTunnelHealthCheck({ heal: true }) } catch {}
      if (!healthDisposed) scheduleHealthCheck(healthNextDelay)
    }, Math.max(1000, Number(delay) || HEALTH_INTERVAL_MS))
    healthTimer.unref?.()
  }
  ctx.effect(() => () => {
    healthDisposed = true
    if (healthTimer) { clearTimeout(healthTimer); healthTimer = null }
  }, 'tunnel-console: stop tunnel health monitor')
  scheduleHealthCheck(HEALTH_START_DELAY_MS)

  let statusCache = null
  let lastTrustedHostSync = { hosts: [], syncedPlugins: [], pluginErrors: [], at: 0 }
  let statusInflight = null
  let slowProbeCache = null
  let cfProcessCache = null
  let cfProcessInflight = null
  const STATUS_TTL_MS = 1500
  const SLOW_PROBE_TTL_MS = 30000
  const PROCESS_TTL_MS = 30000

  const refreshCfProcess = () => {
    if (cfProcessInflight) return cfProcessInflight
    cfProcessInflight = cloudflaredProcessAsync().then(process => {
      cfProcessCache = { at: Date.now(), process }
      return process
    }).finally(() => { cfProcessInflight = null })
    return cfProcessInflight
  }

  const status = async (args = []) => {
    const force = args.includes('force') || args.includes('full')
    const now = Date.now()
    if (!force && statusCache && now - statusCache.at < STATUS_TTL_MS) return statusCache.response
    if (statusInflight) return statusInflight
    statusInflight = (async () => {
      const cfExe = findExecutable('cloudflared')
      const znExe = findExecutable('zeronews')
      const cert = join(homedir(), '.cloudflared', 'cert.pem')
      const needProbes = force || !slowProbeCache || now - slowProbeCache.at >= SLOW_PROBE_TTL_MS
      const probesPromise = needProbes
        ? Promise.all([
          cfExe && existsSync(cert) ? runAsync(cfExe, ['tunnel', 'list'], 6000) : Promise.resolve(null),
          znExe ? runAsync(znExe, ['status', '--json'], 4000) : Promise.resolve(null),
        ])
        : Promise.resolve(null)
      // The CIM query costs ~1s; serve cached process state on light polls and
      // refresh it in the background so status responds in milliseconds locally.
      let cfProcess
      if (force) cfProcess = await refreshCfProcess()
      else if (!cfProcessCache) {
        void refreshCfProcess().catch(() => {})
        cfProcess = { stdout: '' }
      } else {
        cfProcess = cfProcessCache.process
        if (now - cfProcessCache.at >= PROCESS_TTL_MS) void refreshCfProcess().catch(() => {})
      }
      const [tokens, probes, managed] = await Promise.all([listTokens(), probesPromise, readManagedTunnel()])
      const savedHosts = (Array.isArray(config.domains) ? config.domains : [])
        .filter(item => item && item.provider === 'cf' && typeof item.domain === 'string' && item.domain.trim())
        .map(item => item.domain.trim())
      const configRead = readCloudflareConfig()
      let remoteHosts = []
      if (managed) {
        const cachedFresh = remoteHostCache.tunnelId === managed.tunnelId && Date.now() - remoteHostCache.at < 60000
        if (!cachedFresh) {
          if (savedHosts.length === 0 && configRead.domains.length === 0) remoteHosts = await loadRemoteHostnames(managed)
          else {
            void loadRemoteHostnames(managed).catch(() => {})
            remoteHosts = remoteHostCache.tunnelId === managed.tunnelId ? remoteHostCache.hostnames : []
          }
        } else remoteHosts = remoteHostCache.hostnames
      }
      const effectiveHostnames = [...new Set([...savedHosts, ...configRead.domains, ...remoteHosts])]
      const orderedHostnames = [...new Set([computePrimaryDomain(effectiveHostnames), ...effectiveHostnames].filter(Boolean))]
      const primaryHostname = orderedHostnames[0] || ''
      const webRuntimeEntry = findEntry(['web-runtime', '@deepseek-ai/dsh-web-app', '@deepseek-ai/dsh-web-runtime'])
      const effectivePublicUrl = (webRuntimeEntry ? effectiveConfigOf(webRuntimeEntry).publicUrl : '') || (primaryHostname ? `https://${primaryHostname}` : '')
      const configView = {
        ...configRead,
        tunnel: configRead.tunnel || managed?.tunnelId || '',
        domains: orderedHostnames,
      }
      if (probes) {
        const [cfProbe, znProbe] = probes
        slowProbeCache = {
          at: Date.now(),
          cfTunnels: cfProbe ? { stdout: cfProbe.stdout.trim(), stderr: cfProbe.stderr.trim(), error: cfProbe.error } : null,
          znStatus: znProbe ? (znProbe.json ?? { stdout: znProbe.stdout.trim(), stderr: znProbe.stderr.trim(), error: znProbe.error }) : null,
        }
      }
      const cfProcessState = parseProcessState(cfProcess, 'CF')
      const [cfProxy, cfTunnel] = await Promise.all([
        proxyState(),
        cloudflaredState({ process: cfProcessState }),
      ])
      const runningOutdated = Boolean(
        cfTunnel.runningExecutable && cfTunnel.executable
        && cfTunnel.runningExecutable.toLowerCase() !== cfTunnel.executable.toLowerCase(),
      )
      const runningVersion = runningOutdated ? await cachedVersionOf(cfTunnel.runningExecutable) : ''
      const baseUpdate = updateCache?.data ?? {
        at: 0,
        plugin: { name: PLUGIN_NAME, installed: String(PLUGIN_PACKAGE.version ?? 'unknown'), latest: null, updateAvailable: false, error: null },
        cloudflared: { installed: '', latest: null, updateAvailable: false, error: null },
      }
      const response = ok({
        web: readWebInfo(),
        webTokens: listShortTokens(),
        proxy: cfProxy,
        tunnel: {
          ...cfTunnel,
          tunnel: configRead.tunnel || managed?.tunnelId || cfTunnel.tunnel || '',
          hostname: primaryHostname,
          hostnames: orderedHostnames,
          managed: Boolean(managed),
          managedSource: managed?.source ?? '',
          managedTunnelId: managed?.tunnelId ?? '',
        },
        publicUrl: effectivePublicUrl,
        primaryDomain: primaryHostname,
        autostart: autostartState(),
        setup: { ...setupState },
        trustedHostsSync: lastTrustedHostSync,
        health: {
          ...tunnelHealth,
          provider: tunnelHealth.provider ?? resolveHealthProvider(),
          protocol: {
            ...tunnelHealth.protocol,
            preferred: normalizeTunnelProtocol(config.tunnelProtocol),
            configured: configRead.protocol || tunnelHealth.protocol.configured || '',
          },
          autoHeal: config.autoHeal !== false,
          intervalMs: HEALTH_INTERVAL_MS,
        },
        update: {
          ...baseUpdate,
          cloudflared: {
            ...baseUpdate.cloudflared,
            runningVersion,
            runningOutdated,
          },
        },
        cloudflare: {
          executable: cfExe,
          certificate: existsSync(cert),
          certificatePath: cert,
          config: configView,
          tunnels: slowProbeCache?.cfTunnels ?? null,
        },
        zeronews: {
          executable: znExe,
          config: readZeroNewsConfig(),
          status: slowProbeCache?.znStatus ?? null,
        },
        tokens,
        domains: domainsOf(remoteHosts),
      })
      statusCache = { at: Date.now(), response }
      return response
    })().finally(() => { statusInflight = null })
    return statusInflight
  }

  const launch = (exe, args) => {
    if (process.env.DSH_TUNNEL_CONSOLE_NO_SERVICES === '1') return
    const child = spawn(exe, args, {
      detached: true,
      stdio: 'ignore',
      windowsHide: true,
    })
    child.on('exit', () => children.delete(child))
    child.on('error', () => children.delete(child))
    children.add(child)
    child.unref()
  }

  const installProvider = async (provider, force = false) => {
    if (!['cf', 'zn'].includes(provider)) return fail('provider 必须是 cf 或 zn')
    if (platform() !== 'win32') return fail('一键安装目前仅支持 Windows')
    const command = provider === 'cf' ? 'cloudflared' : 'zeronews'
    const destination = installTargets[command]
    const existing = findExecutable(command)
    const cfState = provider === 'cf' ? await cloudflaredState() : null
    const runningExe = provider === 'cf' ? cfState.runningExecutable : ''
    const samePath = (a, b) => Boolean(a && b) && a.toLowerCase() === b.toLowerCase()
    // A newer local binary is useless while the tunnel still runs an older one.
    const needsAlign = provider === 'cf' && cfState.running && runningExe && existing && !samePath(runningExe, existing)
    if (existing && !force && !needsAlign) {
      return ok({ installed: true, executable: existing, version: await versionOf(existing), note: '已安装，无需重复安装' })
    }
    let stoppedForReplace = false
    if (provider === 'cf' && cfState.running && samePath(runningExe, destination) && (force || needsAlign)) {
      await stopCloudflared()
      stoppedForReplace = true
    }
    const urls = downloadUrls[command]
    let lastError = ''
    let downloaded = false
    for (const url of urls) {
      try {
        await downloadFile(url, destination)
        downloaded = true
        break
      } catch (error) {
        lastError = error?.message ?? String(error)
      }
    }
    if (!downloaded && !(existing && provider === 'cf')) {
      if (stoppedForReplace) await startTunnel()
      return fail(`下载失败：${lastError}`)
    }
    const active = downloaded ? destination : existing
    await addToUserPath(dirname(destination))
    const version = await versionOf(active)
    if (!version) {
      if (stoppedForReplace) await startTunnel()
      return fail('安装完成，但无法验证版本；请手动运行该文件检查。')
    }
    let restarted = false
    if (provider === 'cf' && (downloaded || needsAlign) && cfState.running) {
      if (!stoppedForReplace) await stopCloudflared()
      const started = await startTunnel()
      restarted = started.started === true || started.already === true
    }
    return ok({
      installed: true,
      executable: active,
      version,
      restarted,
      note: downloaded
        ? (restarted ? '安装完成，已重启隧道生效' : '安装完成')
        : (restarted ? '下载失败，已切换到本地已安装版本并重启隧道生效' : '下载失败，已使用本地已安装版本'),
    })
  }

  // Fresh-machine bootstrap: make sure ~/.cloudflared has a usable config.yml
  // and a tunnel credentials JSON. Reuses anything already present; never
  // overwrites a complete configuration and never deletes existing tunnels/DNS.
  const ensureCloudflareRuntime = async () => {
    mkdirSync(CF_DIR, { recursive: true })
    const savedCfDomains = (Array.isArray(config.domains) ? config.domains : [])
      .filter(item => item && item.provider === 'cf' && typeof item.domain === 'string' && item.domain.trim())
      .map(item => item.domain.trim())
    let current = readCloudflareConfig()
    const credentials = listLocalCfCredentials()
    let hostname = current.domains[0] || savedCfDomains[0] || ''
    const actions = []
    const warnings = []

    const syncDshPublic = async targetHost => {
      try {
        const sync = await syncMultiDomains(targetHost ? [targetHost] : [])
        const { trusted, publicUrl, primary } = sync
        if (trusted?.error) warnings.push(`更新 trustedHosts 失败：${trusted.error}`)
        else if (trusted?.changed) actions.push(`已将 ${sync.hosts.length} 个域名加入 DSH trustedHosts（含主域名 ${primary}）`)
        if (trusted?.syncedPlugins?.length) actions.push(`已同步第三方插件 trustedHosts：${trusted.syncedPlugins.join('、')}`)
        for (const pe of trusted?.pluginErrors ?? []) warnings.push(`插件 trustedHosts 同步失败：${pe}`)
        if (publicUrl?.error) warnings.push(`更新 publicUrl 失败：${publicUrl.error}`)
        else if (publicUrl?.changed) actions.push(`已将 publicUrl 绑定主域名 https://${primary}`)
        if (sync.localIngressChanged) actions.push(`本地 config.yml ingress 已补齐 ${sync.hosts.length} 个域名（主域名 ${primary} 优先）`)
        if (sync.remote?.warning) warnings.push(sync.remote.warning)
        else if (sync.remote?.changed) actions.push(`远端 ingress 已包含全部 ${sync.hosts.length} 个域名`)
      } catch (error) {
        warnings.push(`同步 DSH 公网地址失败：${error?.message ?? String(error)}`)
      }
    }

    const writeLocalConfig = yaml => {
      let existingText = ''
      try { existingText = readFileSync(CF_CONFIG_PATH, 'utf8') } catch {}
      if (existingText === yaml) return false
      if (existingText.trim()) {
        try { writeFileSync(`${CF_CONFIG_PATH}.bak-${Date.now()}`, existingText, 'utf8') } catch {}
      }
      const temp = `${CF_CONFIG_PATH}.${process.pid}.tmp`
      writeFileSync(temp, yaml, 'utf8')
      renameSync(temp, CF_CONFIG_PATH)
      actions.push(`已生成 ${CF_CONFIG_PATH}`)
      return true
    }

    // Dashboard-managed tunnel: run via token, materialize local config/credentials
    // for inspection and align the REMOTE ingress to the fixed local proxy port.
    const materializeManaged = async managed => {
      const tunnelId = managed.tunnelId
      const credentialsFile = join(CF_DIR, `${tunnelId}.json`)
      let wroteCredentials = false
      let wroteToken = false
      const fromExistingConfig = managed.source === 'config' && existsSync(CF_CONFIG_PATH) && Boolean(readConfigFileToken())
      if (!fromExistingConfig && !existsSync(credentialsFile)) {
        const payload = { AccountTag: managed.accountId, TunnelSecret: managed.secret, TunnelID: tunnelId }
        const temp = `${credentialsFile}.${process.pid}.tmp`
        writeFileSync(temp, `${JSON.stringify(payload, null, 2)}\n`, { encoding: 'utf8', mode: 0o600 })
        renameSync(temp, credentialsFile)
        wroteCredentials = true
        actions.push(`已从托管隧道 token 生成凭据 ${credentialsFile}`)
      }
      // Never rewrite a stock config.yml that already carries its own `token:`
      // (preserve its token, local ingress mirror and protocol settings).
      const wroteConfig = fromExistingConfig
        ? false
        : writeLocalConfig(renderCloudflareConfig(tunnelId, credentialsFile, hostname, normalizeTunnelProtocol(config.tunnelProtocol), allCfDomains([hostname]).filter(h => h !== hostname)))
      if (fromExistingConfig) actions.push('已保留现有 config.yml（token、ingress、protocol 不改动）')
      // The generated logon launcher cannot read DSH's credential store, so keep a
      // local 0600 token file it can pass to `cloudflared tunnel run --token`.
      try {
        const tokenPath = join(RUN_DIR, 'tunnel.token')
        const priorToken = existsSync(tokenPath) ? readFileSync(tokenPath, 'utf8').trim() : ''
        if (priorToken !== managed.token) {
          mkdirSync(RUN_DIR, { recursive: true })
          writeFileSync(tokenPath, `${managed.token}\n`, { encoding: 'utf8', mode: 0o600 })
          wroteToken = true
          actions.push('已写入托管隧道 token 文件（供开机自启读取）')
        }
      } catch (error) {
        warnings.push(`写入开机自启 token 文件失败：${error?.message ?? String(error)}`)
      }
      const aligned = await alignManagedIngress(managed, allCfDomains([hostname]))
      if (Array.isArray(aligned.hostnames)) {
        remoteHostCache = { at: Date.now(), tunnelId, hostnames: aligned.hostnames }
      }
      if (aligned.changed) {
        actions.push(`已将托管隧道远端 ingress 对齐到 ${hostname} → ${aligned.service}${aligned.previous?.length ? `（原 ${aligned.previous.join('、')}）` : ''}`)
      } else if (aligned.warning) {
        warnings.push(aligned.warning)
      }
      await syncDshPublic(hostname)
      return {
        changed: wroteCredentials || wroteConfig || wroteToken || aligned.changed,
        createdTunnel: false,
        managed: true,
        hostname,
        tunnelId,
        summary: `Cloudflare 托管隧道已就绪（tunnel ${tunnelId.slice(0, 8)}… → ${hostname}）`,
        actions,
        warnings,
      }
    }

    // A previously imported managed tunnel token (or a matching one saved in 令牌管理) takes precedence.
    let managedBefore = await readManagedTunnel()
    if (!managedBefore) {
      const storedManaged = await findStoredTunnelToken()
      if (storedManaged) {
        await saveManagedTunnel(storedManaged.token)
        managedBefore = storedManaged
        actions.push('已导入令牌管理中保存的 Cloudflare 托管隧道 token')
      }
    }
    if (managedBefore) {
      if (!hostname) hostname = (await loadRemoteHostnames(managedBefore))[0] || ''
      if (!hostname) throw new Error('缺少公网域名：请先在「更多配置」→「域名 / 端口映射」添加 Cloudflare 域名，再点击「生成运行代理配置」')
      return await materializeManaged(managedBefore)
    }
    try {
      const staleToken = join(RUN_DIR, 'tunnel.token')
      if (existsSync(staleToken)) unlinkSync(staleToken)
    } catch {}

    if (current.tunnel && current.domains.length && current.credentialsExists) {
      await syncDshPublic(current.domains[0])
      return {
        changed: false, createdTunnel: false, hostname: current.domains[0], tunnelId: current.tunnel,
        summary: `Cloudflare 配置已就绪（tunnel ${current.tunnel.slice(0, 8)}… → ${current.domains[0]}）`,
        actions, warnings,
      }
    }
    if (current.tunnel && current.domains.length && !current.credentialsExists) {
      throw new Error(`已有 config.yml（tunnel ${current.tunnel}）但缺少凭据文件 ${current.credentialsFile}；Cloudflare 不会再次返回已有隧道的 secret，请恢复该 JSON 文件，或备份并移除旧 config.yml 后重试`)
    }
    if (!hostname) {
      throw new Error('缺少公网域名：请先展开「更多配置」→「域名 / 端口映射」，添加一个 Cloudflare 域名（例如 ssh.example.com），再点击「生成运行代理配置」')
    }

    let tunnelId = ''
    let credentialsFile = ''
    let createdTunnel = false
    if (current.tunnel) {
      tunnelId = current.tunnel
      credentialsFile = current.credentialsFile
    } else if (credentials.length > 0) {
      tunnelId = credentials[0].TunnelID
      credentialsFile = credentials[0].file
      actions.push(`复用本机 cloudflared 凭据（${tunnelId.slice(0, 8)}…）`)
    } else {
      const exe = findExecutable('cloudflared')
      if (!exe) throw new Error('未安装 cloudflared：请先点击「安装 / 更新 CF」，安装完成后再点击「生成运行代理配置」')
      const auth = readCertAuthorization()
      if (!auth) {
        launch(exe, ['tunnel', 'login'])
        throw new Error('尚未授权 Cloudflare：已打开授权页面，请在浏览器登录并授权要使用的域名，然后再次点击「生成运行代理配置」')
      }
      const zonePayload = await cfApi(auth.apiToken, 'GET', `/zones/${encodeURIComponent(auth.zoneID)}`)
      const zone = zonePayload.result
      const zoneName = String(zone?.name ?? '')
      const accountId = String(zone?.account?.id ?? '')
      if (!zoneName || !accountId) throw new Error('无法从 Cloudflare 授权读取 zone/account 信息，请重新点击「CF 授权」')
      if (hostname !== zoneName && !hostname.endsWith(`.${zoneName}`)) {
        throw new Error(`域名 ${hostname} 不在已授权的 Cloudflare zone ${zoneName} 内：请重新点击「CF 授权」并选择包含该域名的 zone`)
      }
      // Prefer adopting an existing Dashboard-managed tunnel that already serves this hostname.
      const adopted = await findManagedTunnelForHostname(auth.apiToken, accountId, hostname)
      if (adopted?.id) {
        const tokenPayload = await cfApi(auth.apiToken, 'GET', `/accounts/${encodeURIComponent(accountId)}/cfd_tunnel/${encodeURIComponent(adopted.id)}/token`)
        const adoptedToken = typeof tokenPayload.result === 'string' ? tokenPayload.result : ''
        if (!adoptedToken) throw new Error(`发现托管隧道 ${adopted.name ?? adopted.id}，但 Cloudflare 未返回其 token`)
        const saved = await saveManagedTunnel(adoptedToken)
        actions.push(`已接管 Dashboard 托管隧道 ${adopted.name ?? adopted.id} 并保存 token`)
        return await materializeManaged(saved)
      }
      const tunnelSecret = randomBytes(32).toString('base64')
      const baseName = `dsh-${hostname.replace(/[^a-zA-Z0-9-]/g, '-').slice(0, 40)}`.replace(/-+/g, '-').replace(/-$/, '')
      // A fresh tunnel per bootstrap keeps existing tunnels/DNS untouched.
      const tunnelName = `${baseName}-${randomBytes(2).toString('hex')}`
      const created = await cfApi(auth.apiToken, 'POST', `/accounts/${encodeURIComponent(accountId)}/cfd_tunnel`, {
        name: tunnelName,
        tunnel_secret: tunnelSecret,
        config_src: 'local',
      })
      const result = created.result
      tunnelId = String(result?.id ?? '')
      if (!tunnelId) throw new Error('Cloudflare 未返回新建隧道的 ID')
      createdTunnel = true
      credentialsFile = join(CF_DIR, `${tunnelId}.json`)
      const credentialsPayload = {
        AccountTag: accountId,
        TunnelSecret: typeof result?.secret === 'string' && result.secret ? result.secret : tunnelSecret,
        TunnelID: tunnelId,
      }
      const credentialsTemp = `${credentialsFile}.${process.pid}.tmp`
      writeFileSync(credentialsTemp, `${JSON.stringify(credentialsPayload, null, 2)}\n`, { encoding: 'utf8', mode: 0o600 })
      renameSync(credentialsTemp, credentialsFile)
      actions.push(`已创建 Cloudflare 隧道 ${tunnelName}，并生成凭据 ${credentialsFile}`)

      const recordTarget = `${tunnelId}.cfargotunnel.com`
      let dnsRecords = []
      try {
        const dnsList = await cfApi(auth.apiToken, 'GET', `/zones/${encodeURIComponent(zone.id)}/dns_records?name=${encodeURIComponent(hostname)}`)
        dnsRecords = Array.isArray(dnsList.result) ? dnsList.result : []
      } catch (error) {
        warnings.push(`读取 DNS 记录失败：${error?.message ?? String(error)}`)
      }
      if (dnsRecords.length === 0) {
        try {
          await cfApi(auth.apiToken, 'POST', `/zones/${encodeURIComponent(zone.id)}/dns_records`, {
            type: 'CNAME', name: hostname, content: recordTarget, proxied: true, ttl: 1,
          })
          actions.push(`已创建 DNS 路由 ${hostname} → ${recordTarget}`)
        } catch (error) {
          warnings.push(`自动创建 DNS 路由失败：${error?.message ?? String(error)}；请在 Cloudflare 控制台把 ${hostname} 的 CNAME 指向 ${recordTarget}`)
        }
      } else {
        const existing = dnsRecords[0]
        if (existing?.type === 'CNAME' && existing?.content === recordTarget) {
          actions.push(`DNS 路由已指向该隧道（${hostname}）`)
        } else {
          warnings.push(`已存在其他 DNS 记录（${existing?.type ?? '?'} → ${existing?.content ?? '?'}），未修改；请手动将其指向 ${recordTarget}`)
        }
      }
    }

    const yaml = renderCloudflareConfig(tunnelId, credentialsFile, hostname, normalizeTunnelProtocol(config.tunnelProtocol), allCfDomains([hostname]).filter(h => h !== hostname))
    const changed = writeLocalConfig(yaml)

    await syncDshPublic(hostname)
    return {
      changed: changed || createdTunnel,
      createdTunnel,
      hostname,
      tunnelId,
      summary: `Cloudflare 配置已就绪（tunnel ${tunnelId.slice(0, 8)}… → ${hostname}）`,
      actions,
      warnings,
    }
  }

  // ---- One-click setup wizard (single-flight, background authorization wait) ----
  const waitForSetupAuthorization = (generation, check, timeoutMs) => new Promise(resolve => {
    const deadline = Date.now() + timeoutMs
    const tick = async () => {
      if (!pendingSetup || pendingSetup.generation !== generation) return resolve(false)
      let done = false
      try { done = Boolean(await check()) } catch {}
      if (done) return resolve(true)
      if (!pendingSetup || pendingSetup.generation !== generation) return resolve(false)
      if (Date.now() >= deadline) return resolve(false)
      setupTimer = setTimeout(() => { void tick() }, 2000)
      setupTimer.unref?.()
    }
    void tick()
  })

  const runSetupTask = async ({ provider, domain, generation }) => {
    const isCurrent = () => Boolean(pendingSetup && pendingSetup.generation === generation)
    try {
      const command = provider === 'cf' ? 'cloudflared' : 'zeronews'
      let exe = findExecutable(command)
      if (!exe) {
        setSetupState({ pending: true, step: 'installing', message: `正在安装 ${provider === 'cf' ? 'cloudflared' : 'ZeroNews'}…` })
        const installed = await installProvider(provider)
        if (!isCurrent()) return
        if (installed?.kind === 'error') throw new Error(installed.text || '安装失败')
        exe = findExecutable(command)
        if (!exe) throw new Error(`安装完成但未找到 ${command} 可执行文件`)
      }
      const timeoutMs = Number(process.env.DSH_TUNNEL_CONSOLE_SETUP_TIMEOUT_MS) > 0
        ? Number(process.env.DSH_TUNNEL_CONSOLE_SETUP_TIMEOUT_MS)
        : 5 * 60 * 1000
      if (provider === 'cf') {
        const cert = join(homedir(), '.cloudflared', 'cert.pem')
        let beforeMtime = 0
        try { beforeMtime = statSync(cert).mtimeMs } catch {}
        setSetupState({ pending: true, step: 'waiting-auth', message: '已打开授权页面，正在等待授权完成…', error: null, url: null })
        launch(exe, ['tunnel', 'login'])
        const authorized = await waitForSetupAuthorization(generation, () => {
          try {
            const current = statSync(cert).mtimeMs
            return current > 0 && current !== beforeMtime
          } catch {
            return false
          }
        }, timeoutMs)
        if (!isCurrent()) return
        if (!authorized) {
          pendingSetup = null
          setSetupState({
            pending: false, step: 'timeout', message: 'Cloudflare 授权超时（5 分钟）',
            error: '授权超时（5 分钟）：未检测到 cert.pem 更新。请确认浏览器中已完成 Cloudflare 登录授权，然后重试。', url: null,
          })
          return
        }
        setSetupState({ pending: true, step: 'configuring', message: 'Cloudflare 授权完成，正在配置代理、隧道、DNS、ingress 与 DSH 信任域…' })
        const result = await handlers['proxy-generate']([])
        if (!isCurrent()) return
        if (result?.kind === 'error') throw new Error(result.text || 'Cloudflare 运行配置失败')
        await savePluginConfig({ autoHeal: true }).catch(() => {})
        pendingSetup = null
        setSetupState({
          pending: false, step: 'done', message: `配置完成：https://${domain}`,
          error: null, url: `https://${domain}`, detail: result?.text ?? '',
        })
        return
      }

      setSetupState({ pending: true, step: 'waiting-auth', message: '已打开 ZeroNews 授权页面，正在等待登录完成…', error: null, url: null })
      launch(exe, ['login'])
      const authorized = await waitForSetupAuthorization(generation, async () => {
        const probe = await runAsync(exe, ['status', '--json'], 4000)
        const info = probe?.json
        return Boolean(
          info && (info.login === true || info.loggedIn === true
            || info.data?.login === true || info.data?.loggedIn === true),
        )
      }, timeoutMs)
      if (!isCurrent()) return
      if (!authorized) {
        pendingSetup = null
        setSetupState({
          pending: false, step: 'timeout', message: 'ZeroNews 授权超时（5 分钟）',
          error: '授权超时（5 分钟）：未检测到 ZeroNews 登录完成。请确认浏览器中已完成登录后重试。', url: null,
        })
        return
      }
      setSetupState({ pending: true, step: 'configuring', message: 'ZeroNews 授权完成，正在添加域名映射并启动服务…' })
      const added = await handlers['domain-add'](['zn', domain, '63600', 'https'])
      if (!isCurrent()) return
      if (added?.kind === 'error') throw new Error(added.text || '添加 ZeroNews 域名映射失败')
      const startedProxy = await startProxy()
      if (!isCurrent()) return
      setAutostart(true)
      await ensureTrustedHosts([domain])
      await ensurePublicUrl(`https://${domain}`)
      await savePluginConfig({ autoHeal: true }).catch(() => {})
      if (!isCurrent()) return
      pendingSetup = null
      setSetupState({
        pending: false, step: 'done', message: `配置完成：https://${domain}`,
        error: null, url: `https://${domain}`, detail: added?.text ?? (startedProxy?.started ? '已启动本机反向代理' : ''),
      })
    } catch (error) {
      if (pendingSetup && pendingSetup.generation === generation) {
        pendingSetup = null
        if (setupTimer) { clearTimeout(setupTimer); setupTimer = null }
        setSetupState({
          pending: false, step: 'error', message: '配置失败',
          error: error?.message ?? String(error), url: null,
        })
      }
    }
  }

  ctx.effect(() => () => {
    setupGeneration++
    pendingSetup = null
    if (setupTimer) { clearTimeout(setupTimer); setupTimer = null }
    if (setupState.pending) setupState = { ...setupState, pending: false }
  }, 'tunnel-console: cancel setup authorization polling')

  const handlers = {
    status: async args => status(args),

    // New-user wizard: normalize + persist the domain first, then open provider
    // login and finish the rest automatically after authorization (background).
    setup: async ([providerArg, ...domainParts]) => {
      const provider = String(providerArg ?? '').trim().toLowerCase()
      if (!['cf', 'zn'].includes(provider)) return fail('用法：setup <cf|zn> <domain>')
      const domain = normalizeSetupDomain(domainParts.join(''))
      if (!isValidSetupDomain(domain)) return fail('域名格式无效：请输入公网域名，例如 ssh.example.com')
      if (pendingSetup) return fail(`已有配置任务进行中（${pendingSetup.provider} ${pendingSetup.domain}），请等待完成或超时后重试`)
      try {
        const nextDomains = domainsOf().filter(item => !(item.provider === provider && item.domain === domain))
        nextDomains.push({ provider, domain, port: 63600, type: 'https', createdAt: new Date().toISOString() })
        await saveDomains(nextDomains)
        await savePluginConfig({ provider }).catch(() => {})
      } catch (error) {
        return fail(`保存域名映射失败：${error?.message ?? String(error)}`)
      }
      const generation = ++setupGeneration
      pendingSetup = { provider, domain, generation }
      setSetupState({
        pending: true, provider, domain, step: 'starting',
        message: '正在准备一键配置…', error: null, url: null, detail: null,
      })
      void runSetupTask({ provider, domain, generation })
      return ok(provider === 'cf'
        ? `已保存域名 ${domain}，正在打开 Cloudflare 授权页面，授权完成后将自动配置隧道、DNS、ingress、DSH 信任域和开机自启…`
        : `已保存域名 ${domain}，正在打开 ZeroNews 授权页面，授权完成后将自动添加映射、启动代理并配置 DSH 信任域和开机自启…`)
    },

    // Fresh-machine bootstrap: regenerate runtime proxy scripts, and generate
    // missing ~/.cloudflared/config.yml + tunnel credentials when possible.
    'proxy-generate': async () => {
      let result
      try {
        result = generateProxyAssets()
      } catch (error) {
        return fail(`生成运行代理配置失败：${error?.message ?? String(error)}`)
      }
      if (result.failed.length) return fail(`生成运行代理配置失败：${result.failed.map(file => `${file.name}: ${file.error}`).join('；')}`)
      const lines = []
      if (result.changed.length) lines.push(`已生成运行代理脚本：${result.changed.join('、')} → ${RUN_DIR}`)
      else lines.push(`运行代理脚本已是最新：${result.files.map(file => file.name).join('、')} → ${RUN_DIR}`)

      let cf
      try {
        cf = await ensureCloudflareRuntime()
      } catch (error) {
        statusCache = null
        return fail(`${lines.join('；')}；但 Cloudflare 运行配置未完成：${error?.message ?? String(error)}`)
      }
      lines.push(cf.summary)
      for (const action of cf.actions) lines.push(`· ${action}`)
      for (const warning of cf.warnings) lines.push(`⚠ ${warning}`)

      // Apply what was just generated: start the local proxy and make sure the
      // tunnel runs from the generated config. Existing healthy processes are left alone.
      if (process.env.DSH_TUNNEL_CONSOLE_NO_SERVICES === '1') {
        lines.push('（测试模式：已跳过服务启动）')
      } else try {
        const proxyListening = await isPortListening(PROXY_PORT)
        if (proxyListening && result.changed.length) {
          await stopProxy()
          const started = await startProxy()
          if (started.started) lines.push('已重启本机反向代理以加载新脚本')
        } else if (!proxyListening) {
          const started = await startProxy()
          if (started.started) lines.push('已启动本机反向代理')
          else if (started.error) lines.push(`⚠ 本机反向代理未启动：${started.error}`)
        }
        const tunnelState = await cloudflaredState()
        if (cf.changed && tunnelState.running) await stopCloudflared()
        const startedTunnel = await startTunnel()
        if (startedTunnel.started) lines.push(cf.managed ? '已启动 Cloudflare Tunnel（托管 token 模式）' : '已启动 Cloudflare Tunnel')
        else if (startedTunnel.error) lines.push(`⚠ Cloudflare Tunnel 未启动：${startedTunnel.error}`)
        if ((result.changed.length || cf.changed) && !existsSync(STARTUP_VBS)) {
          try {
            const auto = setAutostart(true)
            if (auto?.enabled) lines.push('已启用开机自启（dsh-tunnel.vbs）')
          } catch (error) {
            lines.push(`⚠ 开机自启创建失败：${error?.message ?? String(error)}`)
          }
        } else if (!existsSync(STARTUP_VBS)) {
          lines.push('⚠ 开机自启尚未启用：可在服务开关点「启用」或执行 /tunnel-console autostart-on')
        }
      } catch (error) {
        lines.push(`⚠ 启动服务失败：${error?.message ?? String(error)}`)
      }
      statusCache = null
      slowProbeCache = null
      cfProcessCache = null
      return ok(lines.join('；').replace(/；· /g, '；'))
    },

    // Import a Dashboard-managed tunnel token (from Cloudflare dashboard / API):
    // stores it in DSH credentials, writes config.yml + credentials JSON, aligns
    // remote ingress to the fixed proxy port, syncs trustedHosts/publicUrl and restarts.
    'cf-import-token': async ([inputToken]) => {
      let managed
      try {
        if (inputToken) managed = await saveManagedTunnel(inputToken)
        else {
          managed = await findStoredTunnelToken()
          if (!managed) return fail('用法：cf-import-token <tunnel-token>；或先在「令牌管理」保存 Cloudflare 隧道 token')
          if (!(await readManagedTunnel())) await saveManagedTunnel(managed.token)
        }
      } catch (error) {
        return fail(`导入隧道 token 失败：${error?.message ?? String(error)}`)
      }
      try { generateProxyAssets() } catch {}
      let cf
      try {
        cf = await ensureCloudflareRuntime()
      } catch (error) {
        return fail(`已保存托管隧道 token（${managed.tunnelId.slice(0, 8)}…），但运行配置未完成：${error?.message ?? String(error)}`)
      }
      const lines = [cf.summary]
      for (const action of cf.actions) lines.push(`· ${action}`)
      for (const warning of cf.warnings) lines.push(`⚠ ${warning}`)
      if (process.env.DSH_TUNNEL_CONSOLE_NO_SERVICES !== '1') {
        try {
          if (!(await isPortListening(PROXY_PORT))) {
            const proxy = await startProxy()
            if (proxy.started) lines.push('已启动本机反向代理')
          }
          const tunnelState = await cloudflaredState()
          if (tunnelState.running) await stopCloudflared()
          const started = await startTunnel()
          if (started.started) lines.push('已启动 Cloudflare Tunnel（托管 token 模式）')
          else if (started.error) lines.push(`⚠ Cloudflare Tunnel 未启动：${started.error}`)
          if (!existsSync(STARTUP_VBS)) {
            const auto = setAutostart(true)
            if (auto?.enabled) lines.push('已启用开机自启（dsh-tunnel.vbs）')
          }
        } catch (error) {
          lines.push(`⚠ 启动服务失败：${error?.message ?? String(error)}`)
        }
      }
      statusCache = null
      slowProbeCache = null
      cfProcessCache = null
      return ok(lines.join('；').replace(/；· /g, '；'))
    },

    'proxy-start': async () => ok(await startProxy()),
    'proxy-stop': async () => ok(await stopProxy()),
    'proxy-restart': async () => {
      const stopped = await stopProxy()
      return ok({ stopped, started: await startProxy() })
    },

    'tunnel-start': async () => ok(await startTunnel()),
    'tunnel-stop': async () => ok(await stopCloudflared()),
    'tunnel-restart': async () => {
      const stopped = await stopCloudflared()
      return ok({ stopped, started: await startTunnel() })
    },

    'tunnel-up': async () => ok({ proxy: await startProxy(), cloudflared: await startTunnel() }),
    'tunnel-down': async () => ok({ proxy: await stopProxy(), cloudflared: await stopCloudflared() }),

    'autostart-on': async () => ok(setAutostart(true)),
    'autostart-off': async () => ok(setAutostart(false)),

    // On-demand health check (never triggered by ordinary status polling).
    'tunnel-health-check': async () => {
      const result = await runTunnelHealthCheck({ heal: false })
      const text = result.state === 'healthy'
        ? `隧道健康：活跃连接 ${result.activeConnections}，节点 ${(result.colos ?? []).join('/') || '—'}，协议 ${result.protocol?.effective ?? '—'}`
        : result.state === 'unknown'
          ? `无法确认活跃连接：${result.apiError || '未知原因'}；进程${result.processRunning ? '运行中' : '未运行'}`
          : `隧道异常（${result.state}）：${result.alert?.message || result.apiError || '无活跃连接'}`
      return ok(text)
    },
    'protocol-switch': async ([input]) => {
      try {
        const result = await setTunnelProtocol(input, { restart: true })
        scheduleHealthCheck(45000)
        return ok(`已切换传输协议为 ${result.protocol} 并重启隧道；本地 config.yml ${result.yamlChanged ? '已更新' : '未变化/不存在'}`)
      } catch (error) {
        return fail(error?.message ?? String(error))
      }
    },
    'autoheal-on': async () => {
      await savePluginConfig({ autoHeal: true })
      return ok('已开启隧道自愈（异常确认后自动重启，多次失败自动回退传输协议）')
    },
    'autoheal-off': async () => {
      await savePluginConfig({ autoHeal: false })
      return ok('已关闭隧道自动重启与协议回退（仍会低频检测并在面板告警）')
    },
    'alert-clear': async () => {
      setHealthState({ alert: { active: false, level: null, message: '', since: 0, lastClearedAt: Date.now() } })
      return ok('告警已标记为已读；若异常仍存在，下次周期检测会重新报告')
    },

    // Redacted self-service diagnostics bundle (never includes tokens/secrets).
    'diagnostics-export': async () => {
      const readLogTail = (file, maxLines) => {
        try {
          const lines = readFileSync(file, 'utf8').split(/\r?\n/).filter(Boolean).slice(-maxLines).join('\n')
          return scrubDiagnosticText(lines)
        } catch { return '' }
      }
      const cfg = readCloudflareConfig()
      const managed = await readManagedTunnel().catch(() => null)
      const h = tunnelHealth
      const bundle = {
        kind: 'dsh-tunnel-console-diagnostics',
        version: 1,
        generatedAt: new Date().toISOString(),
        pluginVersion: String(PLUGIN_PACKAGE.version ?? ''),
        provider: resolveHealthProvider(),
        configSummary: {
          provider: config.provider ?? null,
          tunnelProtocol: normalizeTunnelProtocol(config.tunnelProtocol),
          autoHeal: config.autoHeal !== false,
          domainMappings: (Array.isArray(config.domains) ? config.domains : []).map(d => ({ provider: d?.provider, domain: d?.domain, type: d?.type })),
          primaryDomain: computePrimaryDomain(),
        },
        cloudflareSummary: {
          configExists: cfg.configExists,
          hasTokenInConfig: cfg.hasToken,
          protocolInConfig: cfg.protocol || null,
          tunnelId: (managed?.tunnelId || cfg.tunnel) ? `${String(managed?.tunnelId || cfg.tunnel).slice(0, 8)}…` : '',
          managedSource: managed?.source || null,
          domains: cfg.domains,
        },
        health: {
          state: h.state, provider: h.provider, checkedAt: h.checkedAt, lastHealthyAt: h.lastHealthyAt,
          processRunning: h.processRunning,
          activeConnections: h.activeConnections ?? null, colos: h.colos ?? [],
          connected: h.connected ?? null, loggedIn: h.loggedIn ?? null, endpoints: h.endpoints ?? null,
          consecutiveFailures: h.consecutiveFailures, restarts: h.restarts,
          alert: h.alert, protocol: h.protocol,
          localEntryReachable: h.localEntryReachable, localEntryError: h.localEntryError,
        },
        recentHealthEvents: (h.events ?? []).map(ev => ({ time: ev.time, type: ev.type, message: scrubDiagnosticText(ev.message) })),
        proxy: {
          port: PROXY_PORT, assetsReady: proxyAssetState().every(a => a.exists && a.matches),
          logTail: readLogTail(join(RUN_DIR, 'proxy-out.log'), 40),
          errorLogTail: readLogTail(join(RUN_DIR, 'proxy-err.log'), 20),
        },
      }
      const raw = JSON.stringify(bundle, null, 2)
      let safe = scrubDiagnosticText(raw)
      try { JSON.parse(safe) } catch { safe = raw } // never emit invalid JSON
      return ok(safe)
    },

    'cf-install': async ([force]) => installProvider('cf', force === 'force' || force === 'true'),
    'cf-update': async () => installProvider('cf', true),
    'cf-align': async () => {
      const state = await cloudflaredState()
      const exe = findExecutable('cloudflared')
      if (!exe) return fail('未找到 cloudflared')
      if (!existsSync(state.config)) return fail('cloudflared 配置文件不存在')
      const same = state.runningExecutable && state.runningExecutable.toLowerCase() === exe.toLowerCase()
      if (state.running && same) {
        return ok({ restarted: false, executable: exe, version: await cachedVersionOf(exe), note: '运行版本已是本地已安装版本' })
      }
      if (state.running) await stopCloudflared()
      const started = await startTunnel()
      return ok({
        restarted: Boolean(started.started),
        executable: exe,
        version: await cachedVersionOf(exe),
        note: started.started ? '已切换到本地已安装版本并重启隧道' : `切换失败：${started.error ?? started.already ?? 'unknown'}`,
      })
    },
    'plugin-update': async () => {
      const data = await checkUpdates(true)
      if (!data.plugin.updateAvailable || !data.plugin.latest) {
        return ok({ updated: false, version: data.plugin.installed, note: '插件已是最新版本' })
      }
      let manager = null
      try { manager = ctx.get('pluginManager') } catch {}
      if (!manager?.updateBundle) return fail('当前 DSH 未提供插件更新服务，请到插件管理中更新')
      const result = await manager.updateBundle('dsh-tunnel-console', data.plugin.latest)
      return ok(result)
    },

    'zn-install': async ([force]) => installProvider('zn', force === 'force' || force === 'true'),

    'update-check': async () => {
      const data = await checkUpdates(true)
      return ok(data)
    },

    install: async ([provider, force]) => installProvider(provider, force === 'force' || force === 'true'),

    'cf-login': async () => {
      const exe = findExecutable('cloudflared')
      if (!exe) return fail('未找到 cloudflared。请先安装：https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/downloads/')
      launch(exe, ['tunnel', 'login'])
      return ok('已启动 cloudflared tunnel login；请在浏览器中完成 Cloudflare 授权。')
    },

    'zn-login': async () => {
      const exe = findExecutable('zeronews')
      if (!exe) return fail('未找到 zeronews 客户端。请先安装：https://zeronews.cc/download')
      launch(exe, ['login'])
      return ok('已启动 zeronews login；请在浏览器中完成 ZeroNews 授权。')
    },

    'token-add': async ([provider, name, value, clientId]) => {
      if (!['cf', 'zn'].includes(provider)) return fail('provider 必须是 cf 或 zn')
      if (!name || !value) return fail('用法：token-add <cf|zn> <name> <value> [clientId]')
      const key = tokenKey(provider, name)
      await credentials.modifyRecord(key, async () => ({
        kind: 'grant',
        payload: {
          token: value,
          clientId: clientId || undefined,
          updatedAt: new Date().toISOString(),
        },
      }))
      return ok({ saved: key })
    },

    'token-list': async () => ok(await listTokens()),

    'token-delete': async ([provider, name]) => {
      if (!['cf', 'zn'].includes(provider)) return fail('provider 必须是 cf 或 zn')
      await credentials.deleteRecord(tokenKey(provider, name))
      return ok({ deleted: tokenKey(provider, name) })
    },

    'token-apply': async ([provider, name]) => {
      if (!['cf', 'zn'].includes(provider)) return fail('provider 必须是 cf 或 zn')
      const key = tokenKey(provider, name)
      const record = await credentials.readRecord(key)
      if (!record?.payload?.token) return fail(`令牌不存在：${key}`)
      const token = record.payload.token
      const clientId = record.payload.clientId
      if (provider === 'zn') {
        const exe = findExecutable('zeronews')
        if (!exe) return fail('未找到 zeronews 客户端')
        const args = ['authtoken', token]
        if (clientId) args.push(clientId)
        const result = await runAsync(exe, args, 10000)
        if (result.error || result.status !== 0) return fail(result.stderr || result.error || 'zeronews authtoken 失败')
        return ok('ZeroNews 令牌已应用。')
      }
      const exe = findExecutable('cloudflared')
      if (!exe) return fail('未找到 cloudflared')
      launch(exe, ['tunnel', 'run', '--token', token])
      return ok('已启动 cloudflared token 隧道。')
    },

    'domain-add': async ([provider, domain, port, type]) => {
      if (!['cf', 'zn'].includes(provider)) return fail('provider 必须是 cf 或 zn')
      domain = bareAuthority(domain)
      if (!domain || !port || !/^\d+$/.test(port)) return fail('用法：domain-add <cf|zn> <domain> <port> [type]')
      const entry = {
        provider,
        domain,
        port: Number(port),
        type: type || 'https',
        createdAt: new Date().toISOString(),
      }
      const domains = domainsOf().filter(item => !(item.provider === provider && item.domain === domain))
      domains.push(entry)
      await saveDomains(domains)
      if (provider === 'zn') {
        const exe = findExecutable('zeronews')
        if (exe) {
          const result = await runAsync(exe, ['add', entry.type, '--port', String(entry.port), '--domain', domain, '--json'], 10000)
          if (result.error || result.status !== 0) {
            return ok({ saved: entry, live: `已保存映射，但 zeronews add 失败：${result.stderr || result.error || 'unknown'}` })
          }
          return ok({ saved: entry, live: result.stdout.trim() })
        }
        return ok({ saved: entry, live: '映射已保存；未找到 zeronews 客户端，未创建在线隧道。' })
      }
      let synced = ''
      try {
        const sync = await syncMultiDomains([domain])
        const details = []
        if (sync.trusted?.changed) details.push(`${sync.hosts.length} 个域名已写入 trustedHosts（含第三方插件）`)
        if (sync.publicUrl?.changed) details.push(`publicUrl 绑定主域名 https://${sync.primary}`)
        if (sync.localIngressChanged) details.push('本地 config.yml ingress 已包含全部 CF 域名')
        if (sync.remote?.changed) details.push('远端 ingress 已对齐全部 CF 域名')
        const failed = [sync.trusted?.error, sync.publicUrl?.error, ...(sync.trusted?.pluginErrors ?? [])].filter(Boolean)
        synced = failed.length ? `；DSH 同步警告：${failed.join('；')}` : (details.length ? `；${details.join('，')}` : '；DSH 可信主机、publicUrl 与 ingress 已是最新')
        synced += `；当前主域名：${sync.primary}`
      } catch (error) {
        synced = `；但同步 DSH 可信主机失败：${error?.message ?? String(error)}`
      }
      return ok(`Cloudflare 域名映射已保存：${domain}${synced}。`)
    },

    'domain-list': async () => ok(domainsOf()),

    'domain-primary': async ([inputDomain]) => {
      const domain = bareAuthority(inputDomain)
      if (!domain) return fail('用法：domain-primary <domain>')
      try {
        const rest = domainsOf().filter(item => !(item.provider === 'cf' && item.domain === domain))
        const nextDomains = [{ provider: 'cf', domain, port: 63600, type: 'https', createdAt: new Date().toISOString() }, ...rest]
        const seen = new Set()
        const deduped = nextDomains.filter(item => {
          const key = `${item.provider}:${item.domain}`
          if (seen.has(key)) return false
          seen.add(key); return true
        })
        await savePluginConfig({ primaryDomain: domain, domains: deduped })
        const sync = await syncMultiDomains([domain])
        if (process.env.DSH_TUNNEL_CONSOLE_NO_SERVICES !== '1' && sync.localIngressChanged) {
          const cf = await cloudflaredState()
          if (cf.running) await stopCloudflared()
          await startTunnel()
        }
        statusCache = null
        return ok(`已设 ${domain} 为主域名：publicUrl=https://${sync.primary}，${sync.hosts.length} 个域名全部在 trustedHosts 与 ingress 中生效`)
      } catch (error) {
        return fail(`设置主域名失败：${error?.message ?? String(error)}`)
      }
    },

    'domain-delete': async ([provider, domain]) => {
      domain = bareAuthority(domain)
      const domains = domainsOf().filter(item => !(item.provider === provider && item.domain === domain))
      await saveDomains(domains)
      if (provider === 'cf') {
        const patch = config.primaryDomain && bareAuthority(config.primaryDomain) === domain ? { primaryDomain: '' } : {}
        if (Object.keys(patch).length) await savePluginConfig(patch).catch(() => {})
        const sync = await syncMultiDomains([]).catch(error => ({ error: error?.message ?? String(error) }))
        statusCache = null
        return ok({ deleted: { provider, domain }, remaining: domains.length, primary: sync.primary ?? '' })
      }
      return ok({ deleted: { provider, domain }, remaining: domains.length })
    },

    'dsh-trust-host': async ([...hosts]) => {
      if (!hosts.length) return fail('用法：dsh-trust-host <host> [host…]')
      const result = await ensureTrustedHosts(hosts)
      return ok(result)
    },

    'dsh-public-url': async ([url]) => {
      if (!url) return fail('用法：dsh-public-url <https://domain>')
      const result = await ensurePublicUrl(url)
      return ok(result)
    },

    'dsh-web-info': async () => ok(publishWebInfo()),

    'web-token-add': async ([inputCode, inputMinutes]) => {
      let code = String(inputCode ?? '').trim()
      if (!code || code === 'random' || code === 'r') code = String(randomInt(10000, 100000))
      if (!/^\d{5}$/.test(code)) return fail('令牌码必须是 5 位数字（可留空随机生成）')
      const minutes = Number(inputMinutes)
      if (!Number.isFinite(minutes) || minutes < 1 || minutes > 60 * 24 * 30) return fail('有效时长必须是 1 到 43200 分钟')
      const tokens = readShortTokens()
      if (tokens.some(item => item.code === code && item.active !== false)) return fail('该令牌码已存在')
      const now = new Date()
      const entry = {
        id: `${now.getTime()}-${code}`,
        code,
        minutes,
        createdAt: now.toISOString(),
        expiresAt: new Date(now.getTime() + minutes * 60_000).toISOString(),
        active: true,
      }
      tokens.push(entry)
      writeShortTokens(tokens)
      return ok({ id: entry.id, code, expiresAt: entry.expiresAt, minutes })
    },

    'web-token-list': async () => ok(listShortTokens()),

    'web-token-delete': async ([id]) => {
      if (!id) return fail('用法：web-token-delete <id>')
      const tokens = readShortTokens()
      const next = tokens.filter(item => item.id !== id)
      if (next.length === tokens.length) return fail('令牌不存在')
      writeShortTokens(next)
      return ok({ deleted: id, remaining: next.length })
    },

    'web-token-toggle': async ([id, state]) => {
      if (!id) return fail('用法：web-token-toggle <id> [on|off]')
      const tokens = readShortTokens()
      const item = tokens.find(token => token.id === id)
      if (!item) return fail('令牌不存在')
      item.active = state === undefined ? item.active === false : state !== 'off'
      writeShortTokens(tokens)
      return ok({ id, active: item.active })
    },

    'web-token-renew': async ([id, inputMinutes]) => {
      if (!id) return fail('用法：web-token-renew <id> [minutes]')
      const tokens = readShortTokens()
      const item = tokens.find(token => token.id === id)
      if (!item) return fail('令牌不存在')
      const minutes = Number(inputMinutes) || item.minutes
      if (!Number.isFinite(minutes) || minutes < 1 || minutes > 60 * 24 * 30) return fail('有效时长必须是 1 到 43200 分钟')
      item.minutes = minutes
      item.expiresAt = new Date(Date.now() + minutes * 60_000).toISOString()
      item.active = true
      writeShortTokens(tokens)
      return ok({ id, expiresAt: item.expiresAt, minutes })
    },
  }

  const dispose = commands.register({
    name: 'tunnel-console',
    description: 'Cloudflare / ZeroNews 隧道、令牌与域名管理',
    input: { hint: '<setup [cf|zn] [domain]|status [force]|proxy-generate|cf-import-token [token]|proxy-start|proxy-stop|proxy-restart|tunnel-start|tunnel-stop|tunnel-restart|tunnel-up|tunnel-down|autostart-on|autostart-off|tunnel-health-check|protocol-switch [http2|quic|auto]|autoheal-on|autoheal-off|alert-clear|diagnostics-export|update-check|plugin-update|cf-update|cf-align|cf-install [force]|zn-install [force]|cf-login|zn-login|token-add|token-list|token-delete|token-apply|domain-add|domain-list|domain-primary|domain-delete|dsh-trust-host|dsh-public-url|dsh-web-info|web-token-add|web-token-list|web-token-delete|web-token-toggle|web-token-renew> [args…]' },
    handler: async ({ rawInput }) => {
      try {
        const parts = String(rawInput ?? '').trim().split(/\s+/).filter(Boolean)
        const action = parts.shift() || 'status'
        const handler = handlers[action]
        if (!handler) return fail(`未知操作：${action}`)
        return await handler(parts)
      } catch (error) {
        return fail(error?.message ?? String(error))
      }
    },
  })

  ctx.effect(() => () => dispose?.(), 'tunnel-console: unregister command')

  // Keep the DSH Host/Origin trust fence and advertised public URL in step with
  // the domains this plugin manages. Editing through configEditor applies the
  // new config through Loader's normal live lifecycle, so no full DSH restart
  // is needed.
  setTimeout(() => {
    const domains = domainsOf()
    const cfHosts = domains.filter(item => item.provider === 'cf').map(item => item.domain)
    const publicUrl = domains.find(item => item.provider === 'cf' && item.type === 'https')?.domain
    Promise.all([
      ensureTrustedHosts(cfHosts).catch(error => ({ error: error?.message ?? String(error) })),
      publicUrl ? ensurePublicUrl(`https://${publicUrl}`).catch(error => ({ error: error?.message ?? String(error) })) : Promise.resolve({ skipped: true }),
    ]).catch(() => {})
  }, 2000)
}
