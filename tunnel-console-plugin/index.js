import http from 'node:http'
import { spawn, spawnSync } from 'node:child_process'
import { createHmac, randomBytes, randomInt, timingSafeEqual } from 'node:crypto'
import { chmodSync, closeSync, createWriteStream, existsSync, mkdirSync, openSync, readFileSync, readdirSync, renameSync, statSync, unlinkSync, writeFileSync } from 'node:fs'
import net, { createConnection } from 'node:net'
import dns from 'node:dns/promises'
import { arch, homedir, platform } from 'node:os'
import { dirname, join } from 'node:path'
import { Readable } from 'node:stream'
import { pipeline } from 'node:stream/promises'
import { fileURLToPath } from 'node:url'

const SCOPE = 'tunnel-console'
const WEB_INFO_PATH = join(homedir(), '.dsh', 'dsh-web-info.json')
const SHORT_TOKEN_PATH = join(homedir(), '.dsh', 'dsh-web-short-tokens.json')
const TEMP_LINKS_PATH = join(homedir(), '.dsh', 'dsh-web-temp-links.json')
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

function isLanHostExcludedValue(config, host) {
  const h = bareAuthority(host)
  if (!h) return false
  if (bareAuthority(config?.lanDomain || '') === h) return true
  const history = Array.isArray(config?.lanHostnames) ? config.lanHostnames : []
  return history.some(item => bareAuthority(item) === h)
}

function bareAuthority(input) {
  let value = String(input ?? '').trim().toLowerCase()
  value = value.replace(/^[a-z][a-z0-9+.-]*:\/\//, '').split(/[/?#]/, 1)[0]
  return value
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

// ---- LAN free-access helpers (private-network only, loopback-safe) ----
const LAN_PROXY_PORT_DEFAULT = 63601
const LAN_SECRET_PATH = join(homedir(), '.dsh', 'dsh-lan-proxy-secret')

function lanIsPrivateIpv4(ip) {
  const parts = String(ip).split('.').map(Number)
  if (parts.length !== 4 || parts.some(n => !Number.isInteger(n) || n < 0 || n > 255)) return false
  const [a, b] = parts
  if (a === 127 || a === 10) return true
  if (a === 172 && b >= 16 && b <= 31) return true
  if (a === 192 && b === 168) return true
  if (a === 169 && b === 254) return ip !== '169.254.169.254'
  return false
}

function lanIsPrivateIpv6(ip) {
  const raw = String(ip).trim().toLowerCase()
  if (!raw.includes(':')) return false
  const double = raw.split('::')
  if (double.length > 2) return false
  const parseGroup = group => {
    if (!group) return []
    const out = []
    for (const piece of group.split(':').filter(Boolean)) {
      if (piece.includes('.')) {
        const v4 = piece.split('.').map(Number)
        if (v4.length !== 4 || v4.some(n => !Number.isInteger(n) || n < 0 || n > 255)) return null
        out.push((v4[0] << 8) | v4[1], (v4[2] << 8) | v4[3])
      } else {
        if (!/^[0-9a-f]{1,4}$/.test(piece)) return null
        out.push(parseInt(piece, 16))
      }
    }
    return out
  }
  const left = parseGroup(double[0]); if (!left) return false
  const right = parseGroup(double[1]); if (!right) return false
  const fill = double.length === 2 ? 8 - left.length - right.length : 0
  if (fill < (double.length === 2 ? 1 : 0)) return false
  const words = [...left, ...new Array(fill).fill(0), ...right]
  if (words.length !== 8) return false
  if (words.slice(0, 5).every(w => w === 0) && words[5] === 0xffff) {
    return lanIsPrivateIpv4(`${words[6] >> 8}.${words[6] & 255}.${words[7] >> 8}.${words[7] & 255}`)
  }
  if (words.slice(0, 7).every(w => w === 0) && words[7] === 1) return true
  if (words[0] === 0xfd00 && words[1] === 0x0ec2 && words[7] === 0x0254) return false
  return (words[0] & 0xfe00) === 0xfc00 || (words[0] & 0xffc0) === 0xfe80
}

function lanIsPrivateAddress(ip) {
  const family = net.isIP(String(ip ?? '').replace(/^\[|\]$/g, ''))
  if (family === 4) return lanIsPrivateIpv4(ip)
  if (family === 6) return lanIsPrivateIpv6(String(ip).replace(/^\[|\]$/g, ''))
  return false
}

function parseLanLinkInput(input) {
  const raw = String(input ?? '').trim()
  if (!raw) throw new Error('请输入内网地址，例如 http://127.0.0.1:3000 或 192.168.1.50:8080/admin')
  if (raw.includes('@')) throw new Error('内网地址不允许包含凭据（@）')
  const withScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(raw) ? raw : `http://${raw}`
  let parsed
  try { parsed = new URL(withScheme) } catch { throw new Error('内网地址格式不正确') }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') throw new Error('只支持 http 或 https 目标')
  if (parsed.username || parsed.password) throw new Error('内网地址不允许包含用户名或密码')
  const scheme = parsed.protocol === 'https:' ? 'https' : 'http'
  const host = parsed.hostname.replace(/^\[|\]$/g, '')
  const port = parsed.port ? Number(parsed.port) : (scheme === 'https' ? 443 : 80)
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('端口必须在 1–65535 之间')
  const hostPart = net.isIP(host) === 6 ? `[${host}]` : host
  const authority = `${hostPart}:${port}`
  const pathAndQuery = `${parsed.pathname || '/'}${parsed.searchParams.size ? `?${parsed.searchParams.toString()}` : ''}`
  return { scheme, host, port, authority, pathAndQuery, searchParams: parsed.searchParams }
}

async function assertLanPrivateTarget(host) {
  if (net.isIP(host)) {
    if (!lanIsPrivateAddress(host)) throw new Error('只允许内网地址（拒绝公网 IP 目标）')
    return
  }
  let records
  try { records = await dns.lookup(host, { all: true, verbatim: true }) } catch { throw new Error(`无法解析内网主机名：${host}`) }
  if (!Array.isArray(records) || !records.length || !records.every(r => lanIsPrivateAddress(r.address))) {
    throw new Error('主机名解析到了非内网 IP，已拒绝')
  }
}

// Insert LAN rule into local config.yml ingress ONLY when missing; never touch
// main-domain rules, token or protocol. Existing different-service rule -> conflict.
function ensureLanLocalIngress(hostname, service) {
  let text
  try { text = readFileSync(CF_CONFIG_PATH, 'utf8') } catch { return 'missing' }
  const lines = text.split(/\r?\n/)
  const ingressIdx = lines.findIndex(l => /^ingress:\s*$/.test(l))
  if (ingressIdx < 0) {
    const next = [...text.replace(/\s*$/, '').split(/\r?\n/), 'ingress:', `  - hostname: ${hostname}`, `    service: ${service}`, '  - service: http_status:404', ''].join('\n')
    try { writeFileSync(`${CF_CONFIG_PATH}.bak-${Date.now()}`, text, 'utf8') } catch {}
    writeFileSync(`${CF_CONFIG_PATH}.${process.pid}.tmp`, next, 'utf8')
    renameSync(`${CF_CONFIG_PATH}.${process.pid}.tmp`, CF_CONFIG_PATH)
    return 'added'
  }
  let endIdx = lines.length
  for (let i = ingressIdx + 1; i < lines.length; i++) {
    if (/^[A-Za-z_][A-Za-z0-9_-]*\s*:/.test(lines[i])) { endIdx = i; break }
  }
  let ruleIdx = -1
  for (let i = ingressIdx + 1; i < endIdx; i++) {
    const m = /^\s*-\s*hostname:\s*(.+?)\s*$/.exec(lines[i])
    if (m && m[1].replace(/^['"]|['"]$/g, '') === hostname) { ruleIdx = i; break }
  }
  if (ruleIdx >= 0) {
    for (let j = ruleIdx + 1; j < Math.min(endIdx, ruleIdx + 5); j++) {
      const sm = /^\s+service:\s*(.+?)\s*$/.exec(lines[j])
      if (sm) return sm[1] === service ? 'unchanged' : 'conflict'
      if (/^\s*-\s*hostname:/.test(lines[j])) break
    }
    return 'conflict'
  }
  const block = [`  - hostname: ${hostname}`, `    service: ${service}`]
  let insertAt = -1
  for (let i = ingressIdx + 1; i < endIdx; i++) {
    if (/^\s*-\s*service:\s*http_status:404/.test(lines[i])) { insertAt = i; break }
  }
  if (insertAt < 0) insertAt = endIdx
  const nextLines = [...lines.slice(0, insertAt), ...block, ...lines.slice(insertAt)]
  try { writeFileSync(`${CF_CONFIG_PATH}.bak-${Date.now()}`, text, 'utf8') } catch {}
  writeFileSync(`${CF_CONFIG_PATH}.${process.pid}.tmp`, nextLines.join('\n'), 'utf8')
  renameSync(`${CF_CONFIG_PATH}.${process.pid}.tmp`, CF_CONFIG_PATH)
  return 'added'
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

function readTempLinkEntries() {
  try {
    const parsed = JSON.parse(readFileSync(TEMP_LINKS_PATH, 'utf8'))
    const items = Array.isArray(parsed?.items) ? parsed.items : []
    const cutoff = Date.now() - 24 * 60 * 60 * 1000
    // Keep recently-expired rows briefly for admin visibility, prune ancient ones.
    return items.filter(item => !item.expiresAt || Date.parse(item.expiresAt) > cutoff)
  } catch {
    return []
  }
}

function writeTempLinkEntries(items) {
  mkdirSync(dirname(TEMP_LINKS_PATH), { recursive: true })
  const temp = `${TEMP_LINKS_PATH}.${process.pid}.tmp`
  writeFileSync(temp, JSON.stringify({ items }, null, 2), { encoding: 'utf8', mode: 0o600 })
  renameSync(temp, TEMP_LINKS_PATH)
}

function readShortTokens() {
  // Active (non-expired) short tokens. Reading never mutates the file, so
  // expired entries stay available for "renew" and concurrent proxy reads
  // never race with an implicit rewrite.
  const now = Date.now()
  return readAllShortTokens().filter(item => !item.expiresAt || Date.parse(item.expiresAt) > now)
}

function readAllShortTokens() {
  try {
    const parsed = JSON.parse(readFileSync(SHORT_TOKEN_PATH, 'utf8'))
    return Array.isArray(parsed?.tokens) ? parsed.tokens : []
  } catch {
    return []
  }
}

function writeShortTokens(tokens) {
  const cutoff = Date.now() - 7 * 24 * 60 * 60 * 1000
  const kept = tokens.filter(item => !item.expiresAt || Date.parse(item.expiresAt) > cutoff)
  mkdirSync(dirname(SHORT_TOKEN_PATH), { recursive: true })
  writeFileSync(SHORT_TOKEN_PATH, JSON.stringify({ tokens: kept }, null, 2))
}

function listShortTokens() {
  const now = Date.now()
  return readAllShortTokens().map(item => ({
    id: item.id,
    code: String(item.code),
    minutes: item.minutes,
    createdAt: item.createdAt,
    expiresAt: item.expiresAt,
    active: item.active !== false && (!item.expiresAt || Date.parse(item.expiresAt) > now),
    enabled: item.active !== false,
    expired: Boolean(item.expiresAt && Date.parse(item.expiresAt) <= now),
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
    10000,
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

function processProbeError(result) {
  if (!result) return null
  if (result.error) return String(result.error)
  if (typeof result.status === 'number' && result.status !== 0) {
    const detail = String(result.stderr ?? '').trim().slice(0, 120)
    return `powershell-exit-${result.status}${detail ? `: ${detail}` : ''}`
  }
  return null
}

function runningExecutableOf(commandLine) {
  const match = /^"([^"]+)"\s/.exec(commandLine) ?? /^(\S+)\s/.exec(commandLine)
  return match?.[1]?.replace(/^"|"$/g, '') || ''
}

// The npm bundle ships only index.js/client.js, so the plugin generates its
// runtime proxy and launcher scripts from embedded assets into ~/.dsh/cloudflare-run.
const PROXY_ASSET_PATH = join(RUN_DIR, 'dsh-origin-proxy.mjs')
const LAUNCHER_ASSET_PATH = join(RUN_DIR, 'start-dsh-tunnel.ps1')
const LAN_PROXY_ASSET_PATH = join(RUN_DIR, 'dsh-lan-proxy.mjs')
const EMBEDDED_LAN_PROXY_SCRIPT = 'aW1wb3J0IGh0dHAgZnJvbSAnbm9kZTpodHRwJwppbXBvcnQgaHR0cHMgZnJvbSAnbm9kZTpodHRwcycKaW1wb3J0IG5ldCBmcm9tICdub2RlOm5ldCcKaW1wb3J0IGRucyBmcm9tICdub2RlOmRucy9wcm9taXNlcycKaW1wb3J0IHsgY3JlYXRlSG1hYywgdGltaW5nU2FmZUVxdWFsIH0gZnJvbSAnbm9kZTpjcnlwdG8nCmltcG9ydCB7IGFwcGVuZEZpbGVTeW5jLCBleGlzdHNTeW5jLCByZWFkRmlsZVN5bmMsIHN0YXRTeW5jIH0gZnJvbSAnbm9kZTpmcycKaW1wb3J0IHsgaG9tZWRpciB9IGZyb20gJ25vZGU6b3MnCmltcG9ydCB7IGpvaW4gfSBmcm9tICdub2RlOnBhdGgnCgovLyBkc2gtbGFuLXByb3h5Lm1qcyDigJQgRHluYW1pYyBMQU4gSFRUUChTKSByZXZlcnNlIHByb3h5IChsb29wYmFjayBsaXN0ZW5lciBvbmx5KS4KLy8gUHVibGljIGVudHJ5OiBodHRwczovL2xhbi48ZG9tYWluPi88aHR0cHxodHRwcz4vPGhvc3Q+Ojxwb3J0Pi88cGF0aD4/X19kc2hfbGFuPTx0b2tlbj4KLy8gU2VjdXJpdHk6Ci8vICAxLiBFdmVyeSByZXF1ZXN0IGlzIHZlcmlmaWVkIGJvdGggYnkgbG9jYWwgSE1BQyAodGltaW5nU2FmZUVxdWFsKSBBTkQgYnkgYQovLyAgICAgbG9vcGJhY2stb25seSB2ZXJpZmljYXRpb24gZW5kcG9pbnQgb3duZWQgYnkgdGhlIHBsdWdpbiwgd2hpY2ggY2hlY2tzIHRoZQovLyAgICAgc2Vzc2lvbi1ib3VuZCB0b2tlbiBhZ2FpbnN0IGEgbGl2ZSBEU0ggb3duZXIgc2Vzc2lvbi4KLy8gIDIuIFRhcmdldHMgYXJlIHN0cmljdGx5IGxpbWl0ZWQgdG8gcHJpdmF0ZS9sb29wYmFjayByYW5nZXM7IGFueSBwdWJsaWMgSVAKLy8gICAgIChsaXRlcmFsIG9yIEROUy1yZXNvbHZlZCkgaXMgcmVqZWN0ZWQgd2l0aCA0MDMgZXh0ZXJuYWwtdGFyZ2V0LW5vdC1hbGxvd2VkLgoKY29uc3QgTElTVEVOX1BPUlQgPSBOdW1iZXIocHJvY2Vzcy5lbnYuRFNIX0xBTl9QUk9YWV9QT1JUKSA+IDAgPyBOdW1iZXIocHJvY2Vzcy5lbnYuRFNIX0xBTl9QUk9YWV9QT1JUKSA6IDYzNjAxCmNvbnN0IFJVTl9ESVIgPSBqb2luKGhvbWVkaXIoKSwgJy5kc2gnLCAnY2xvdWRmbGFyZS1ydW4nKQpjb25zdCBTRUNSRVRfUEFUSCA9IGpvaW4oaG9tZWRpcigpLCAnLmRzaCcsICdkc2gtbGFuLXByb3h5LXNlY3JldCcpCmNvbnN0IFZFUklGWV9GSUxFID0gam9pbihSVU5fRElSLCAnbGFuLXZlcmlmeS5qc29uJykKY29uc3QgUlVOVElNRV9GSUxFID0gam9pbihSVU5fRElSLCAnbGFuLXByb3h5LWhvc3RzLmpzb24nKQpjb25zdCBMT0dfRklMRSA9IGpvaW4oUlVOX0RJUiwgJ2RzaC1sYW4tcHJveHktbG9nLnR4dCcpCmNvbnN0IENPT0tJRV9OQU1FID0gJ2RzaF9sYW4nCmNvbnN0IE1BWF9IVE1MX0JZVEVTID0gMTYgKiAxMDI0ICogMTAyNAoKY29uc3QgdmVyaWZ5QWdlbnQgPSBuZXcgaHR0cC5BZ2VudCh7IGtlZXBBbGl2ZTogdHJ1ZSwgbWF4U29ja2V0czogMzIgfSkKCmxldCBzZWNyZXRDYWNoZSA9IHsgbXRpbWVNczogLTEsIHZhbHVlOiAnJyB9CmZ1bmN0aW9uIHJlYWRTZWNyZXQoKSB7CiAgdHJ5IHsKICAgIGNvbnN0IHN0ID0gc3RhdFN5bmMoU0VDUkVUX1BBVEgpCiAgICBpZiAoc2VjcmV0Q2FjaGUubXRpbWVNcyAhPT0gc3QubXRpbWVNcyB8fCAhc2VjcmV0Q2FjaGUudmFsdWUpIHsKICAgICAgc2VjcmV0Q2FjaGUgPSB7IG10aW1lTXM6IHN0Lm10aW1lTXMsIHZhbHVlOiByZWFkRmlsZVN5bmMoU0VDUkVUX1BBVEgsICd1dGY4JykudHJpbSgpIH0KICAgIH0KICAgIHJldHVybiBzZWNyZXRDYWNoZS52YWx1ZQogIH0gY2F0Y2ggewogICAgcmV0dXJuICcnCiAgfQp9CgpsZXQgcnVudGltZUNhY2hlID0geyBtdGltZU1zOiAtMSwgdmFsdWU6IHt9IH0KZnVuY3Rpb24gcmVhZFJ1bnRpbWVJbmZvKCkgewogIHRyeSB7CiAgICBjb25zdCBzdCA9IHN0YXRTeW5jKFJVTlRJTUVfRklMRSkKICAgIGlmIChydW50aW1lQ2FjaGUubXRpbWVNcyAhPT0gc3QubXRpbWVNcykgewogICAgICBydW50aW1lQ2FjaGUgPSB7IG10aW1lTXM6IHN0Lm10aW1lTXMsIHZhbHVlOiBKU09OLnBhcnNlKHJlYWRGaWxlU3luYyhSVU5USU1FX0ZJTEUsICd1dGY4JykpIH0KICAgIH0KICAgIHJldHVybiBydW50aW1lQ2FjaGUudmFsdWUgfHwge30KICB9IGNhdGNoIHsKICAgIHJldHVybiB7fQogIH0KfQoKZnVuY3Rpb24gcmVhZFZlcmlmeVBvcnQoKSB7CiAgaWYgKE51bWJlcihwcm9jZXNzLmVudi5EU0hfTEFOX1ZFUklGWV9QT1JUKSA+IDApIHJldHVybiBOdW1iZXIocHJvY2Vzcy5lbnYuRFNIX0xBTl9WRVJJRllfUE9SVCkKICB0cnkgewogICAgY29uc3QgcGFyc2VkID0gSlNPTi5wYXJzZShyZWFkRmlsZVN5bmMoVkVSSUZZX0ZJTEUsICd1dGY4JykpCiAgICByZXR1cm4gTnVtYmVyKHBhcnNlZD8ucG9ydCkgPiAwID8gTnVtYmVyKHBhcnNlZC5wb3J0KSA6IDAKICB9IGNhdGNoIHsKICAgIHJldHVybiAwCiAgfQp9CgpmdW5jdGlvbiBsb2dMaW5lKGxpbmUpIHsKICB0cnkgewogICAgaWYgKGV4aXN0c1N5bmMoTE9HX0ZJTEUpICYmIHN0YXRTeW5jKExPR19GSUxFKS5zaXplID4gMjU2ICogMTAyNCkgewogICAgICAvLyBTaW1wbGUgY2FwOiBsZXQgbG9nZ2VyIGNvbnRpbnVlIGNsZWFubHkgd2l0aG91dCBncm93aW5nIHVuYm91bmRlZC4KICAgIH0KICAgIGFwcGVuZEZpbGVTeW5jKExPR19GSUxFLCBgJHtuZXcgRGF0ZSgpLnRvSVNPU3RyaW5nKCl9ICR7bGluZX1cbmAsICd1dGY4JykKICB9IGNhdGNoIHt9Cn0KCmZ1bmN0aW9uIHNlbmRUZXh0KHJlcywgc3RhdHVzLCB0ZXh0LCBleHRyYUhlYWRlcnMgPSB7fSkgewogIGNvbnN0IGJvZHkgPSBCdWZmZXIuZnJvbSh0ZXh0LCAndXRmOCcpCiAgcmVzLndyaXRlSGVhZChzdGF0dXMsIHsKICAgICdjb250ZW50LXR5cGUnOiAndGV4dC9wbGFpbjsgY2hhcnNldD11dGYtOCcsCiAgICAnY29udGVudC1sZW5ndGgnOiBTdHJpbmcoYm9keS5sZW5ndGgpLAogICAgJ2NhY2hlLWNvbnRyb2wnOiAnbm8tc3RvcmUnLAogICAgLi4uZXh0cmFIZWFkZXJzLAogIH0pCiAgcmVzLmVuZChib2R5KQp9CgovLyAtLS0tIElQIHJhbmdlIGNoZWNrcyAtLS0tCmZ1bmN0aW9uIGlzUHJpdmF0ZUlwdjQoaXApIHsKICBjb25zdCBwYXJ0cyA9IFN0cmluZyhpcCkuc3BsaXQoJy4nKS5tYXAoTnVtYmVyKQogIGlmIChwYXJ0cy5sZW5ndGggIT09IDQgfHwgcGFydHMuc29tZShuID0+ICFOdW1iZXIuaXNJbnRlZ2VyKG4pIHx8IG4gPCAwIHx8IG4gPiAyNTUpKSByZXR1cm4gZmFsc2UKICBjb25zdCBbYSwgYl0gPSBwYXJ0cwogIGlmIChhID09PSAxMjcgfHwgYSA9PT0gMTApIHJldHVybiB0cnVlCiAgaWYgKGEgPT09IDE3MiAmJiBiID49IDE2ICYmIGIgPD0gMzEpIHJldHVybiB0cnVlCiAgaWYgKGEgPT09IDE5MiAmJiBiID09PSAxNjgpIHJldHVybiB0cnVlCiAgaWYgKGEgPT09IDE2OSAmJiBiID09PSAyNTQpIHJldHVybiBpcCAhPT0gJzE2OS4yNTQuMTY5LjI1NCcgLy8gZXhjbHVkZSBjbG91ZCBtZXRhZGF0YQogIHJldHVybiBmYWxzZQp9CgpmdW5jdGlvbiBwYXJzZUlwdjZXb3JkcyhpcCkgewogIGNvbnN0IHJhdyA9IFN0cmluZyhpcCkudHJpbSgpLnRvTG93ZXJDYXNlKCkKICBpZiAoIXJhdy5pbmNsdWRlcygnOicpKSByZXR1cm4gbnVsbAogIGNvbnN0IGRvdWJsZSA9IHJhdy5zcGxpdCgnOjonKQogIGlmIChkb3VibGUubGVuZ3RoID4gMikgcmV0dXJuIG51bGwKICBjb25zdCBwYXJzZUdyb3VwID0gZ3JvdXAgPT4gewogICAgaWYgKCFncm91cCkgcmV0dXJuIFtdCiAgICBjb25zdCBwaWVjZXMgPSBncm91cC5zcGxpdCgnOicpLmZpbHRlcihCb29sZWFuKQogICAgY29uc3Qgb3V0ID0gW10KICAgIGZvciAoY29uc3QgcGllY2Ugb2YgcGllY2VzKSB7CiAgICAgIGlmIChwaWVjZS5pbmNsdWRlcygnLicpKSB7CiAgICAgICAgY29uc3QgdjQgPSBwaWVjZS5zcGxpdCgnLicpLm1hcChOdW1iZXIpCiAgICAgICAgaWYgKHY0Lmxlbmd0aCAhPT0gNCB8fCB2NC5zb21lKG4gPT4gIU51bWJlci5pc0ludGVnZXIobikgfHwgbiA8IDAgfHwgbiA+IDI1NSkpIHJldHVybiBudWxsCiAgICAgICAgb3V0LnB1c2goKHY0WzBdIDw8IDgpIHwgdjRbMV0sICh2NFsyXSA8PCA4KSB8IHY0WzNdKQogICAgICB9IGVsc2UgewogICAgICAgIGlmICghL15bMC05YS1mXXsxLDR9JC8udGVzdChwaWVjZSkpIHJldHVybiBudWxsCiAgICAgICAgb3V0LnB1c2gocGFyc2VJbnQocGllY2UsIDE2KSkKICAgICAgfQogICAgfQogICAgcmV0dXJuIG91dAogIH0KICBjb25zdCBsZWZ0ID0gcGFyc2VHcm91cChkb3VibGVbMF0pCiAgaWYgKCFsZWZ0KSByZXR1cm4gbnVsbAogIGlmIChkb3VibGUubGVuZ3RoID09PSAxKSByZXR1cm4gbGVmdC5sZW5ndGggPT09IDggPyBsZWZ0IDogbnVsbAogIGNvbnN0IHJpZ2h0ID0gcGFyc2VHcm91cChkb3VibGVbMV0pCiAgaWYgKCFyaWdodCkgcmV0dXJuIG51bGwKICBjb25zdCBmaWxsID0gOCAtIGxlZnQubGVuZ3RoIC0gcmlnaHQubGVuZ3RoCiAgaWYgKGZpbGwgPCAxKSByZXR1cm4gbnVsbAogIHJldHVybiBbLi4ubGVmdCwgLi4ubmV3IEFycmF5KGZpbGwpLmZpbGwoMCksIC4uLnJpZ2h0XQp9CgpmdW5jdGlvbiBpc1ByaXZhdGVJcHY2KGlwKSB7CiAgY29uc3Qgd29yZHMgPSBwYXJzZUlwdjZXb3JkcyhpcCkKICBpZiAoIXdvcmRzKSByZXR1cm4gZmFsc2UKICAvLyBJUHY0LW1hcHBlZCA6OmZmZmY6YS5iLmMuZAogIGlmICh3b3Jkcy5zbGljZSgwLCA1KS5ldmVyeSh3ID0+IHcgPT09IDApICYmIHdvcmRzWzVdID09PSAweGZmZmYpIHsKICAgIGNvbnN0IHY0ID0gYCR7d29yZHNbNl0gPj4gOH0uJHt3b3Jkc1s2XSAmIDI1NX0uJHt3b3Jkc1s3XSA+PiA4fS4ke3dvcmRzWzddICYgMjU1fWAKICAgIHJldHVybiBpc1ByaXZhdGVJcHY0KHY0KQogIH0KICBpZiAod29yZHMuc2xpY2UoMCwgNykuZXZlcnkodyA9PiB3ID09PSAwKSAmJiB3b3Jkc1s3XSA9PT0gMSkgcmV0dXJuIHRydWUgLy8gOjoxCiAgLy8gQ2xvdWQgbWV0YWRhdGEgb3ZlciBJUHY2IChmZDAwOmVjMjo6MjU0KQogIGlmICh3b3Jkc1swXSA9PT0gMHhmZDAwICYmIHdvcmRzWzFdID09PSAweDBlYzIgJiYgd29yZHNbN10gPT09IDB4MDI1NCkgcmV0dXJuIGZhbHNlCiAgaWYgKCh3b3Jkc1swXSAmIDB4ZmUwMCkgPT09IDB4ZmMwMCkgcmV0dXJuIHRydWUgLy8gZmMwMDo6LzcKICBpZiAoKHdvcmRzWzBdICYgMHhmZmMwKSA9PT0gMHhmZTgwKSByZXR1cm4gdHJ1ZSAvLyBmZTgwOjovMTAKICByZXR1cm4gZmFsc2UKfQoKZnVuY3Rpb24gaXNQcml2YXRlQWRkcmVzcyhhZGRyZXNzKSB7CiAgY29uc3QgZmFtaWx5ID0gbmV0LmlzSVAoYWRkcmVzcykKICBpZiAoZmFtaWx5ID09PSA0KSByZXR1cm4gaXNQcml2YXRlSXB2NChhZGRyZXNzKQogIGlmIChmYW1pbHkgPT09IDYpIHJldHVybiBpc1ByaXZhdGVJcHY2KGFkZHJlc3MpCiAgcmV0dXJuIGZhbHNlCn0KCmZ1bmN0aW9uIHBhcnNlQXV0aG9yaXR5KHJhd0F1dGhvcml0eSwgc2NoZW1lKSB7CiAgaWYgKCFyYXdBdXRob3JpdHkgfHwgcmF3QXV0aG9yaXR5LmluY2x1ZGVzKCdAJykpIHJldHVybiBudWxsCiAgbGV0IGhvc3QsIHBvcnRUZXh0CiAgY29uc3QgbTYgPSAvXlxbKFswLTlhLWZBLUY6Ll0rKVxdKD86OihcZHsxLDV9KSk/JC8uZXhlYyhyYXdBdXRob3JpdHkpCiAgY29uc3QgbTQgPSAvXihbYS16QS1aMC05Li1dKykoPzo6KFxkezEsNX0pKT8kLy5leGVjKHJhd0F1dGhvcml0eSkKICBpZiAobTYpIHsgaG9zdCA9IG02WzFdOyBwb3J0VGV4dCA9IG02WzJdIH0KICBlbHNlIGlmIChtNCkgeyBob3N0ID0gbTRbMV07IHBvcnRUZXh0ID0gbTRbMl0gfQogIGVsc2UgcmV0dXJuIG51bGwKICBjb25zdCBwb3J0ID0gcG9ydFRleHQgPyBOdW1iZXIocG9ydFRleHQpIDogKHNjaGVtZSA9PT0gJ2h0dHBzJyA/IDQ0MyA6IDgwKQogIGlmICghTnVtYmVyLmlzSW50ZWdlcihwb3J0KSB8fCBwb3J0IDwgMSB8fCBwb3J0ID4gNjU1MzUpIHJldHVybiBudWxsCiAgaWYgKCFob3N0IHx8IGhvc3Quc3RhcnRzV2l0aCgnLicpIHx8IGhvc3QuZW5kc1dpdGgoJy4nKSkgewogICAgaWYgKG5ldC5pc0lQKGhvc3QpICE9PSA2KSByZXR1cm4gbnVsbAogIH0KICByZXR1cm4geyBob3N0LCBwb3J0IH0KfQoKYXN5bmMgZnVuY3Rpb24gdmFsaWRhdGVUYXJnZXQoc2NoZW1lLCByYXdBdXRob3JpdHksIHJ1bnRpbWVJbmZvKSB7CiAgY29uc3QgcGFyc2VkID0gcGFyc2VBdXRob3JpdHkocmF3QXV0aG9yaXR5LCBzY2hlbWUpCiAgaWYgKCFwYXJzZWQpIHJldHVybiB7IG9rOiBmYWxzZSwgc3RhdHVzOiA0MDAsIGNvZGU6ICdpbnZhbGlkLXRhcmdldCcgfQogIGNvbnN0IHsgaG9zdCwgcG9ydCB9ID0gcGFyc2VkCiAgY29uc3QgbG9vcEhvc3RzID0gbmV3IFNldCgKICAgIFtydW50aW1lSW5mby5sYW5Ib3N0LCBydW50aW1lSW5mby5tYWluSG9zdCwgcnVudGltZUluZm8ubWFpbkRvbWFpbl0KICAgICAgLmZpbHRlcihCb29sZWFuKS5tYXAodiA9PiBTdHJpbmcodikuc3BsaXQoJzonKVswXS50b0xvd2VyQ2FzZSgpKSwKICApCiAgLy8gTG9vcCBwcmV2ZW50aW9uOiBvd24gaW5ncmVzcyBob3N0cyBvciBvdXIgb3duIGxpc3RlbiBwb3J0LgogIGlmIChsb29wSG9zdHMuaGFzKGhvc3QudG9Mb3dlckNhc2UoKSkgfHwgcG9ydCA9PT0gTElTVEVOX1BPUlQpIHsKICAgIHJldHVybiB7IG9rOiBmYWxzZSwgc3RhdHVzOiA0MDAsIGNvZGU6ICdpbnZhbGlkLXRhcmdldCcgfQogIH0KICBsZXQgY29ubmVjdEhvc3QgPSBob3N0CiAgbGV0IHNlcnZlcm5hbWUKICBsZXQgY2FuZGlkYXRlcyA9IFtob3N0XQogIGNvbnN0IGZhbWlseSA9IG5ldC5pc0lQKGhvc3QpCiAgaWYgKGZhbWlseSA9PT0gNCB8fCBmYW1pbHkgPT09IDYpIHsKICAgIGlmICghaXNQcml2YXRlQWRkcmVzcyhob3N0KSkgcmV0dXJuIHsgb2s6IGZhbHNlLCBzdGF0dXM6IDQwMywgY29kZTogJ2V4dGVybmFsLXRhcmdldC1ub3QtYWxsb3dlZCcgfQogIH0gZWxzZSB7CiAgICBsZXQgYWRkcmVzc2VzCiAgICB0cnkgewogICAgICBhZGRyZXNzZXMgPSBhd2FpdCBkbnMubG9va3VwKGhvc3QsIHsgYWxsOiB0cnVlLCB2ZXJiYXRpbTogdHJ1ZSB9KQogICAgfSBjYXRjaCB7CiAgICAgIHJldHVybiB7IG9rOiBmYWxzZSwgc3RhdHVzOiA1MDIsIGNvZGU6ICd1cHN0cmVhbS1yZXNvbHZlLWZhaWxlZCcgfQogICAgfQogICAgaWYgKCFBcnJheS5pc0FycmF5KGFkZHJlc3NlcykgfHwgYWRkcmVzc2VzLmxlbmd0aCA9PT0gMCkgewogICAgICByZXR1cm4geyBvazogZmFsc2UsIHN0YXR1czogNTAyLCBjb2RlOiAndXBzdHJlYW0tcmVzb2x2ZS1mYWlsZWQnIH0KICAgIH0KICAgIC8vIEV2ZXJ5IHJldHVybmVkIElQIG11c3QgYmUgcHJpdmF0ZSDigJQgcHJldmVudHMgcmViaW5kaW5nIHRvIGEgcHVibGljIElQLgogICAgaWYgKCFhZGRyZXNzZXMuZXZlcnkoaXRlbSA9PiBpc1ByaXZhdGVBZGRyZXNzKGl0ZW0uYWRkcmVzcykpKSB7CiAgICAgIHJldHVybiB7IG9rOiBmYWxzZSwgc3RhdHVzOiA0MDMsIGNvZGU6ICdleHRlcm5hbC10YXJnZXQtbm90LWFsbG93ZWQnIH0KICAgIH0KICAgIGNvbm5lY3RIb3N0ID0gYWRkcmVzc2VzWzBdLmFkZHJlc3MgLy8gcGluIGNvbm5lY3Rpb24gdG8gdmVyaWZpZWQgcHJpdmF0ZSBJUAogICAgc2VydmVybmFtZSA9IGhvc3QgLy8gcmV0YWluIFNOSSBmb3IgSFRUUFMKICAgIGNhbmRpZGF0ZXMgPSBhZGRyZXNzZXMubWFwKGl0ZW0gPT4gaXRlbS5hZGRyZXNzKQogIH0KICBjb25zdCBpc0RlZmF1bHRQb3J0ID0gKHNjaGVtZSA9PT0gJ2h0dHAnICYmIHBvcnQgPT09IDgwKSB8fCAoc2NoZW1lID09PSAnaHR0cHMnICYmIHBvcnQgPT09IDQ0MykKICBjb25zdCBob3N0SGVhZGVyID0gbmV0LmlzSVAoaG9zdCkgPT09IDYKICAgID8gKGlzRGVmYXVsdFBvcnQgPyBgWyR7aG9zdH1dYCA6IGBbJHtob3N0fV06JHtwb3J0fWApCiAgICA6IChpc0RlZmF1bHRQb3J0ID8gaG9zdCA6IGAke2hvc3R9OiR7cG9ydH1gKQogIHJldHVybiB7CiAgICBvazogdHJ1ZSwgc2NoZW1lLCBob3N0LCBwb3J0LCBjb25uZWN0SG9zdCwgc2VydmVybmFtZSwgY2FuZGlkYXRlcywgaG9zdEhlYWRlciwKICAgIGF1dGhvcml0eTogbmV0LmlzSVAoaG9zdCkgPT09IDYgPyBgWyR7aG9zdH1dYCA6IGhvc3QsCiAgICBwcmVmaXg6IGAvJHtzY2hlbWV9LyR7bmV0LmlzSVAoaG9zdCkgPT09IDYgPyBgWyR7aG9zdH1dYCA6IGhvc3R9JHtpc0RlZmF1bHRQb3J0ID8gJycgOiBgOiR7cG9ydH1gfWAsCiAgfQp9CgpmdW5jdGlvbiBwYXJzZUNvb2tpZXMoaGVhZGVyKSB7CiAgY29uc3Qgb3V0ID0ge30KICBmb3IgKGNvbnN0IHBhcnQgb2YgU3RyaW5nKGhlYWRlciA/PyAnJykuc3BsaXQoJzsnKSkgewogICAgY29uc3QgaWR4ID0gcGFydC5pbmRleE9mKCc9JykKICAgIGlmIChpZHggPD0gMCkgY29udGludWUKICAgIG91dFtwYXJ0LnNsaWNlKDAsIGlkeCkudHJpbSgpXSA9IHBhcnQuc2xpY2UoaWR4ICsgMSkudHJpbSgpCiAgfQogIHJldHVybiBvdXQKfQoKZnVuY3Rpb24gZXh0cmFjdFRva2VuRnJvbVJlcXVlc3QocmVxKSB7CiAgY29uc3QgdXJsID0gbmV3IFVSTChyZXEudXJsLCAnaHR0cDovL2xvY2FsaG9zdCcpCiAgY29uc3QgZnJvbVF1ZXJ5ID0gdXJsLnNlYXJjaFBhcmFtcy5nZXQoJ19fZHNoX2xhbicpCiAgaWYgKGZyb21RdWVyeSkgcmV0dXJuIHsgdG9rZW46IGZyb21RdWVyeSwgZnJvbVF1ZXJ5OiB0cnVlIH0KICBjb25zdCBjb29raWUgPSBwYXJzZUNvb2tpZXMocmVxLmhlYWRlcnMuY29va2llKVtDT09LSUVfTkFNRV0KICByZXR1cm4geyB0b2tlbjogY29va2llIHx8ICcnLCBmcm9tUXVlcnk6IGZhbHNlIH0KfQoKZnVuY3Rpb24gdmVyaWZ5TG9jYWxIbWFjKHRva2VuLCBzZWNyZXQpIHsKICBjb25zdCBwYXJ0cyA9IFN0cmluZyh0b2tlbiB8fCAnJykuc3BsaXQoJy4nKQogIGlmIChwYXJ0cy5sZW5ndGggIT09IDMgfHwgIXNlY3JldCkgcmV0dXJuIG51bGwKICBjb25zdCBbZXhwVGV4dCwgc2Vzc2lvbklkLCBobWFjXSA9IHBhcnRzCiAgaWYgKCEvXlxkezEwLDE2fSQvLnRlc3QoZXhwVGV4dCkgfHwgIS9eW0EtWmEtejAtOV8tXXs2LDgwfSQvLnRlc3Qoc2Vzc2lvbklkKSB8fCAhL15bMC05YS1mXXs2NH0kLy50ZXN0KGhtYWMpKSByZXR1cm4gbnVsbAogIGNvbnN0IGV4cGVjdGVkID0gY3JlYXRlSG1hYygnc2hhMjU2Jywgc2VjcmV0KS51cGRhdGUoYCR7ZXhwVGV4dH18JHtzZXNzaW9uSWR9YCkuZGlnZXN0KCdoZXgnKQogIGNvbnN0IGEgPSBCdWZmZXIuZnJvbShobWFjLCAndXRmOCcpCiAgY29uc3QgYiA9IEJ1ZmZlci5mcm9tKGV4cGVjdGVkLCAndXRmOCcpCiAgaWYgKGEubGVuZ3RoICE9PSBiLmxlbmd0aCB8fCAhdGltaW5nU2FmZUVxdWFsKGEsIGIpKSByZXR1cm4gbnVsbAogIGlmIChOdW1iZXIoZXhwVGV4dCkgPD0gRGF0ZS5ub3coKSkgcmV0dXJuIG51bGwKICByZXR1cm4geyBleHBNczogTnVtYmVyKGV4cFRleHQpLCBzZXNzaW9uSWQsIGhtYWMgfQp9CgovLyBFdmVyeSByZXF1ZXN0IGlzIGNoZWNrZWQgd2l0aCB0aGUgcGx1Z2luJ3MgbG9vcGJhY2stb25seSBsaXZlLXNlc3Npb24gZW5kcG9pbnQuCmZ1bmN0aW9uIHZlcmlmeVRva2VuV2l0aFBsdWdpbih0b2tlbikgewogIHJldHVybiBuZXcgUHJvbWlzZShyZXNvbHZlID0+IHsKICAgIGNvbnN0IGxvY2FsID0gdmVyaWZ5TG9jYWxIbWFjKHRva2VuLCByZWFkU2VjcmV0KCkpCiAgICBpZiAoIWxvY2FsKSB7IHJlc29sdmUoZmFsc2UpOyByZXR1cm4gfQogICAgY29uc3QgdmVyaWZ5UG9ydCA9IHJlYWRWZXJpZnlQb3J0KCkKICAgIGlmICghdmVyaWZ5UG9ydCkgeyByZXNvbHZlKGZhbHNlKTsgcmV0dXJuIH0KICAgIGNvbnN0IHBheWxvYWQgPSBCdWZmZXIuZnJvbShKU09OLnN0cmluZ2lmeSh7IGV4cDogbG9jYWwuZXhwTXMsIHNlc3Npb25JZDogbG9jYWwuc2Vzc2lvbklkLCBobWFjOiBsb2NhbC5obWFjIH0pLCAndXRmOCcpCiAgICBjb25zdCByZXEgPSBodHRwLnJlcXVlc3QoewogICAgICBob3N0OiAnMTI3LjAuMC4xJywgcG9ydDogdmVyaWZ5UG9ydCwgcGF0aDogJy92ZXJpZnknLCBtZXRob2Q6ICdQT1NUJywKICAgICAgaGVhZGVyczogeyAnY29udGVudC10eXBlJzogJ2FwcGxpY2F0aW9uL2pzb24nLCAnY29udGVudC1sZW5ndGgnOiBTdHJpbmcocGF5bG9hZC5sZW5ndGgpIH0sCiAgICAgIHRpbWVvdXQ6IDI1MDAsIGFnZW50OiB2ZXJpZnlBZ2VudCwKICAgIH0sIHJlcyA9PiB7CiAgICAgIGxldCBib2R5ID0gJycKICAgICAgcmVzLnNldEVuY29kaW5nKCd1dGY4JykKICAgICAgcmVzLm9uKCdkYXRhJywgY2h1bmsgPT4geyBpZiAoYm9keS5sZW5ndGggPCAxNjM4NCkgYm9keSArPSBjaHVuayB9KQogICAgICByZXMub24oJ2VuZCcsICgpID0+IHsKICAgICAgICB0cnkgeyByZXNvbHZlKHJlcy5zdGF0dXNDb2RlID09PSAyMDAgJiYgSlNPTi5wYXJzZShib2R5KT8ub2sgPT09IHRydWUpIH0gY2F0Y2ggeyByZXNvbHZlKGZhbHNlKSB9CiAgICAgIH0pCiAgICB9KQogICAgcmVxLm9uKCd0aW1lb3V0JywgKCkgPT4gcmVxLmRlc3Ryb3koKSkKICAgIHJlcS5vbignZXJyb3InLCAoKSA9PiByZXNvbHZlKGZhbHNlKSkKICAgIHJlcS5lbmQocGF5bG9hZCkKICB9KQp9CgovLyBFeGNoYW5nZSBhIHNob3J0LWxpdmVkIG9uZS10aW1lIHRpY2tldCBmb3IgYW4gSHR0cE9ubHkgU2VjdXJlIHNlc3Npb24gY29va2llLgpmdW5jdGlvbiBleGNoYW5nZVRpY2tldCh0aWNrZXQpIHsKICByZXR1cm4gbmV3IFByb21pc2UocmVzb2x2ZSA9PiB7CiAgICBjb25zdCB2ZXJpZnlQb3J0ID0gcmVhZFZlcmlmeVBvcnQoKQogICAgaWYgKCF2ZXJpZnlQb3J0IHx8ICF0aWNrZXQpIHsgcmVzb2x2ZShudWxsKTsgcmV0dXJuIH0KICAgIGNvbnN0IHBheWxvYWQgPSBCdWZmZXIuZnJvbShKU09OLnN0cmluZ2lmeSh7IGtpbmQ6ICd0aWNrZXQnLCB0aWNrZXQgfSksICd1dGY4JykKICAgIGNvbnN0IHJlcSA9IGh0dHAucmVxdWVzdCh7CiAgICAgIGhvc3Q6ICcxMjcuMC4wLjEnLCBwb3J0OiB2ZXJpZnlQb3J0LCBwYXRoOiAnL2VudGVyJywgbWV0aG9kOiAnUE9TVCcsCiAgICAgIGhlYWRlcnM6IHsgJ2NvbnRlbnQtdHlwZSc6ICdhcHBsaWNhdGlvbi9qc29uJywgJ2NvbnRlbnQtbGVuZ3RoJzogU3RyaW5nKHBheWxvYWQubGVuZ3RoKSB9LAogICAgICB0aW1lb3V0OiAyNTAwLAogICAgfSwgcmVzID0+IHsKICAgICAgbGV0IGJvZHkgPSAnJwogICAgICByZXMuc2V0RW5jb2RpbmcoJ3V0ZjgnKQogICAgICByZXMub24oJ2RhdGEnLCBjaHVuayA9PiB7IGlmIChib2R5Lmxlbmd0aCA8IDMyNzY4KSBib2R5ICs9IGNodW5rIH0pCiAgICAgIHJlcy5vbignZW5kJywgKCkgPT4gewogICAgICAgIHRyeSB7CiAgICAgICAgICBjb25zdCBkYXRhID0gSlNPTi5wYXJzZShib2R5KQogICAgICAgICAgcmVzb2x2ZShyZXMuc3RhdHVzQ29kZSA9PT0gMjAwICYmIGRhdGE/Lm9rID09PSB0cnVlICYmIGRhdGEudG9rZW4gPyBkYXRhLnRva2VuIDogbnVsbCkKICAgICAgICB9IGNhdGNoIHsgcmVzb2x2ZShudWxsKSB9CiAgICAgIH0pCiAgICB9KQogICAgcmVxLm9uKCd0aW1lb3V0JywgKCkgPT4gcmVxLmRlc3Ryb3koKSkKICAgIHJlcS5vbignZXJyb3InLCAoKSA9PiByZXNvbHZlKG51bGwpKQogICAgcmVxLmVuZChwYXlsb2FkKQogIH0pCn0KCmZ1bmN0aW9uIGJ1aWxkVGFyZ2V0VXJsUGFydHModXJsLCBtYXRjaCkgewogIGNvbnN0IHNjaGVtZSA9IG1hdGNoWzFdCiAgY29uc3QgcmF3QXV0aG9yaXR5ID0gbWF0Y2hbMl0KICBjb25zdCByYXdQcmVmaXggPSBgLyR7c2NoZW1lfS8ke3Jhd0F1dGhvcml0eX1gCiAgbGV0IHJlc3QgPSB1cmwucGF0aG5hbWUuc2xpY2UocmF3UHJlZml4Lmxlbmd0aCkKICBpZiAoIXJlc3QgfHwgIXJlc3Quc3RhcnRzV2l0aCgnLycpKSByZXN0ID0gYC8ke3Jlc3R9YAogIGNvbnN0IHEgPSBuZXcgVVJMU2VhcmNoUGFyYW1zKHVybC5zZWFyY2hQYXJhbXMpCiAgcS5kZWxldGUoJ19fZHNoX2xhbicpCiAgY29uc3QgcXMgPSBxLnRvU3RyaW5nKCkKICByZXR1cm4geyBzY2hlbWUsIHJhd0F1dGhvcml0eSwgdXBzdHJlYW1QYXRoOiByZXN0LCB1cHN0cmVhbVF1ZXJ5OiBxcyB9Cn0KCmZ1bmN0aW9uIGNsZWFuRm9yd2FyZEhlYWRlcnMoaGVhZGVycywgaG9zdEhlYWRlcikgewogIGNvbnN0IG91dCA9IHt9CiAgZm9yIChjb25zdCBba2V5LCB2YWx1ZV0gb2YgT2JqZWN0LmVudHJpZXMoaGVhZGVycykpIHsKICAgIGNvbnN0IGxvd2VyID0ga2V5LnRvTG93ZXJDYXNlKCkKICAgIGlmIChsb3dlciA9PT0gJ2hvc3QnIHx8IGxvd2VyID09PSAnY29va2llJyB8fCBsb3dlciA9PT0gJ2FjY2VwdC1lbmNvZGluZycgfHwgbG93ZXIgPT09ICdjb25uZWN0aW9uJykgY29udGludWUKICAgIG91dFtrZXldID0gdmFsdWUKICB9CiAgb3V0Lmhvc3QgPSBob3N0SGVhZGVyCiAgb3V0WydhY2NlcHQtZW5jb2RpbmcnXSA9ICdpZGVudGl0eScKICByZXR1cm4gb3V0Cn0KCmZ1bmN0aW9uIHJld3JpdGVDb29raWVQYXRocyhzZXRDb29raWUsIHByZWZpeCkgewogIGNvbnN0IGxpc3QgPSBBcnJheS5pc0FycmF5KHNldENvb2tpZSkgPyBzZXRDb29raWUgOiBbc2V0Q29va2llXQogIHJldHVybiBsaXN0LmZpbHRlcihCb29sZWFuKS5tYXAoY29va2llID0+IHsKICAgIGNvbnN0IHN0ciA9IFN0cmluZyhjb29raWUpCiAgICByZXR1cm4gLztccypwYXRoXHMqPVteO10qL2kudGVzdChzdHIpCiAgICAgID8gc3RyLnJlcGxhY2UoLztccypwYXRoXHMqPVteO10qL2ksIGA7IFBhdGg9JHtwcmVmaXh9L2ApCiAgICAgIDogYCR7c3RyfTsgUGF0aD0ke3ByZWZpeH0vYAogIH0pLm1hcChzdHIgPT4gc3RyLnJlcGxhY2UoLztccypkb21haW5ccyo9W147XSovZ2ksICcnKSkKfQoKZnVuY3Rpb24gcmV3cml0ZUxvY2F0aW9uKGxvY2F0aW9uLCB0YXJnZXQsIHByZWZpeCkgewogIGlmICghbG9jYXRpb24pIHJldHVybiBsb2NhdGlvbgogIGNvbnN0IGxvYyA9IFN0cmluZyhsb2NhdGlvbikKICBpZiAobG9jLnN0YXJ0c1dpdGgoJy8vJykpIHJldHVybiBsb2MKICBpZiAobG9jLnN0YXJ0c1dpdGgoJy8nKSkgcmV0dXJuIGAke3ByZWZpeH0ke2xvY31gCiAgdHJ5IHsKICAgIGNvbnN0IGFicyA9IG5ldyBVUkwobG9jKQogICAgaWYgKGFicy5ob3N0bmFtZS50b0xvd2VyQ2FzZSgpID09PSB0YXJnZXQuaG9zdC50b0xvd2VyQ2FzZSgpICYmIE51bWJlcihhYnMucG9ydCB8fCAoYWJzLnByb3RvY29sID09PSAnaHR0cHM6JyA/IDQ0MyA6IDgwKSkgPT09IHRhcmdldC5wb3J0KSB7CiAgICAgIHJldHVybiBgJHtwcmVmaXh9JHthYnMucGF0aG5hbWV9JHthYnMuc2VhcmNofWAKICAgIH0KICB9IGNhdGNoIHt9CiAgcmV0dXJuIGxvYwp9CgpmdW5jdGlvbiBpbmplY3RCYXNlVGFnKGh0bWwsIHByZWZpeCkgewogIGlmICgvPGJhc2VcYi9pLnRlc3QoaHRtbCkpIHJldHVybiBodG1sCiAgY29uc3QgdGFnID0gYDxiYXNlIGhyZWY9IiR7cHJlZml4fS8iPmAKICBjb25zdCBoZWFkTWF0Y2ggPSAvPGhlYWQoPzpcc1tePl0qKT8+L2kuZXhlYyhodG1sKQogIGlmIChoZWFkTWF0Y2gpIHJldHVybiBodG1sLnNsaWNlKDAsIGhlYWRNYXRjaC5pbmRleCArIGhlYWRNYXRjaFswXS5sZW5ndGgpICsgdGFnICsgaHRtbC5zbGljZShoZWFkTWF0Y2guaW5kZXggKyBoZWFkTWF0Y2hbMF0ubGVuZ3RoKQogIHJldHVybiB0YWcgKyBodG1sCn0KCmZ1bmN0aW9uIHN0cmlwQ3NwRnJhbWVBbmNlc3RvcnMoY3NwKSB7CiAgcmV0dXJuIFN0cmluZyhjc3ApLnNwbGl0KCc7JykubWFwKGQgPT4gZC50cmltKCkpLmZpbHRlcihkID0+IGQgJiYgIS9eZnJhbWUtYW5jZXN0b3JzXGIvaS50ZXN0KGQpKS5qb2luKCc7ICcpCn0KCgpmdW5jdGlvbiBzZXNzaW9uQ29va2llRm9yKHRva2VuKSB7CiAgY29uc3QgbG9jYWwgPSB2ZXJpZnlMb2NhbEhtYWModG9rZW4sIHJlYWRTZWNyZXQoKSkKICBjb25zdCBtYXhBZ2UgPSBNYXRoLm1heCg2MCwgTWF0aC5mbG9vcigoKGxvY2FsPy5leHBNcyA/PyAoRGF0ZS5ub3coKSArIDYwMDAwMCkpIC0gRGF0ZS5ub3coKSkgLyAxMDAwKSkKICByZXR1cm4gYCR7Q09PS0lFX05BTUV9PSR7dG9rZW59OyBQYXRoPS87IEh0dHBPbmx5OyBTZWN1cmU7IFNhbWVTaXRlPU5vbmU7IE1heC1BZ2U9JHttYXhBZ2V9YAp9CgpmdW5jdGlvbiBhcHBlbmRDb29raWVIZWFkZXIoaGVhZGVycywgY29va2llU3RyKSB7CiAgY29uc3QgcHJpb3IgPSBoZWFkZXJzWydzZXQtY29va2llJ10KICBoZWFkZXJzWydzZXQtY29va2llJ10gPSBwcmlvciA/IFsuLi4oQXJyYXkuaXNBcnJheShwcmlvcikgPyBwcmlvciA6IFtwcmlvcl0pLCBjb29raWVTdHJdIDogW2Nvb2tpZVN0cl0KfQoKZnVuY3Rpb24gZmV0Y2hQb3J0YWxTZXJ2aWNlcygpIHsKICByZXR1cm4gbmV3IFByb21pc2UocmVzb2x2ZSA9PiB7CiAgICBjb25zdCB2ZXJpZnlQb3J0ID0gcmVhZFZlcmlmeVBvcnQoKQogICAgaWYgKCF2ZXJpZnlQb3J0KSB7IHJlc29sdmUoW10pOyByZXR1cm4gfQogICAgY29uc3QgcGF5bG9hZCA9IEJ1ZmZlci5mcm9tKEpTT04uc3RyaW5naWZ5KHsga2luZDogJ3NlcnZpY2VzJyB9KSwgJ3V0ZjgnKQogICAgY29uc3QgcmVxID0gaHR0cC5yZXF1ZXN0KHsKICAgICAgaG9zdDogJzEyNy4wLjAuMScsIHBvcnQ6IHZlcmlmeVBvcnQsIHBhdGg6ICcvcG9ydGFsLXNlcnZpY2VzJywgbWV0aG9kOiAnUE9TVCcsCiAgICAgIGhlYWRlcnM6IHsgJ2NvbnRlbnQtdHlwZSc6ICdhcHBsaWNhdGlvbi9qc29uJywgJ2NvbnRlbnQtbGVuZ3RoJzogU3RyaW5nKHBheWxvYWQubGVuZ3RoKSB9LAogICAgICB0aW1lb3V0OiA2MDAwLCBhZ2VudDogdmVyaWZ5QWdlbnQsCiAgICB9LCByZXMgPT4gewogICAgICBsZXQgYm9keSA9ICcnCiAgICAgIHJlcy5zZXRFbmNvZGluZygndXRmOCcpCiAgICAgIHJlcy5vbignZGF0YScsIGNodW5rID0+IHsgaWYgKGJvZHkubGVuZ3RoIDwgMTMxMDcyKSBib2R5ICs9IGNodW5rIH0pCiAgICAgIHJlcy5vbignZW5kJywgKCkgPT4gewogICAgICAgIHRyeSB7IGNvbnN0IGRhdGEgPSBKU09OLnBhcnNlKGJvZHkpOyByZXNvbHZlKEFycmF5LmlzQXJyYXkoZGF0YT8uc2VydmljZXMpID8gZGF0YS5zZXJ2aWNlcyA6IFtdKSB9IGNhdGNoIHsgcmVzb2x2ZShbXSkgfQogICAgICB9KQogICAgfSkKICAgIHJlcS5vbigndGltZW91dCcsICgpID0+IHJlcS5kZXN0cm95KCkpCiAgICByZXEub24oJ2Vycm9yJywgKCkgPT4gcmVzb2x2ZShbXSkpCiAgICByZXEuZW5kKHBheWxvYWQpCiAgfSkKfQoKY29uc3QgUE9SVEFMX0hUTUwgPSAiPCFkb2N0eXBlIGh0bWw+PGh0bWwgbGFuZz1cInpoLUNOXCI+PGhlYWQ+PG1ldGEgY2hhcnNldD1cInV0Zi04XCI+PG1ldGEgbmFtZT1cInZpZXdwb3J0XCIgY29udGVudD1cIndpZHRoPWRldmljZS13aWR0aCxpbml0aWFsLXNjYWxlPTFcIj5cbjx0aXRsZT5EU0gg5YaF572R6Zeo5oi3PC90aXRsZT5cbjxzdHlsZT5cbip7Ym94LXNpemluZzpib3JkZXItYm94fWJvZHl7bWFyZ2luOjA7Zm9udC1mYW1pbHk6LWFwcGxlLXN5c3RlbSxCbGlua01hY1N5c3RlbUZvbnQsXCJTZWdvZSBVSVwiLFwiTWljcm9zb2Z0IFlhSGVpXCIsc2Fucy1zZXJpZjtiYWNrZ3JvdW5kOiMwZjE0MWI7Y29sb3I6I2U2ZWRmMztwYWRkaW5nOjIwcHg7bGluZS1oZWlnaHQ6MS41fVxuLndyYXB7bWF4LXdpZHRoOjg4MHB4O21hcmdpbjowIGF1dG99aDF7Zm9udC1zaXplOjIwcHg7bWFyZ2luOjAgMCA0cHh9cC5zdWJ7b3BhY2l0eTouNjU7Zm9udC1zaXplOjEzcHg7bWFyZ2luOjAgMCAxNnB4fVxuLmJhcntkaXNwbGF5OmZsZXg7Z2FwOjhweDttYXJnaW4tYm90dG9tOjE2cHh9aW5wdXR7ZmxleDoxO3BhZGRpbmc6MTBweCAxMnB4O2JvcmRlci1yYWRpdXM6OHB4O2JvcmRlcjoxcHggc29saWQgIzMwMzYzZDtiYWNrZ3JvdW5kOiMxNjFiMjI7Y29sb3I6I2U2ZWRmMztmb250LXNpemU6MTRweH1pbnB1dDpmb2N1c3tvdXRsaW5lOm5vbmU7Ym9yZGVyLWNvbG9yOiM1OGE2ZmZ9XG5idXR0b24sLmJ0bntjdXJzb3I6cG9pbnRlcjtwYWRkaW5nOjEwcHggMTRweDtib3JkZXItcmFkaXVzOjhweDtib3JkZXI6MXB4IHNvbGlkICMzMDM2M2Q7YmFja2dyb3VuZDojMjEyNjJkO2NvbG9yOiNlNmVkZjM7Zm9udC1zaXplOjEzcHg7dGV4dC1kZWNvcmF0aW9uOm5vbmU7ZGlzcGxheTppbmxpbmUtZmxleDthbGlnbi1pdGVtczpjZW50ZXI7Z2FwOjZweH1cbmJ1dHRvbi5wcmltYXJ5e2JhY2tncm91bmQ6IzFmNmZlYjtib3JkZXItY29sb3I6IzFmNmZlYjtjb2xvcjojZmZmO2ZvbnQtd2VpZ2h0OjYwMH1cbnNlY3Rpb257bWFyZ2luOjE4cHggMH1oMntmb250LXNpemU6MTRweDtvcGFjaXR5Oi44NTttYXJnaW46MCAwIDEwcHg7ZGlzcGxheTpmbGV4O2FsaWduLWl0ZW1zOmNlbnRlcjtqdXN0aWZ5LWNvbnRlbnQ6c3BhY2UtYmV0d2Vlbn1cbi5ncmlke2Rpc3BsYXk6Z3JpZDtncmlkLXRlbXBsYXRlLWNvbHVtbnM6cmVwZWF0KGF1dG8tZmlsbCxtaW5tYXgoMjMwcHgsMWZyKSk7Z2FwOjEwcHh9XG4uY2FyZHtwYWRkaW5nOjEycHg7Ym9yZGVyLXJhZGl1czoxMHB4O2JhY2tncm91bmQ6IzE2MWIyMjtib3JkZXI6MXB4IHNvbGlkICMzMDM2M2Q7ZGlzcGxheTpmbGV4O2FsaWduLWl0ZW1zOmNlbnRlcjtqdXN0aWZ5LWNvbnRlbnQ6c3BhY2UtYmV0d2VlbjtnYXA6OHB4O2N1cnNvcjpwb2ludGVyO3RyYW5zaXRpb246Ym9yZGVyLWNvbG9yIC4xNXN9XG4uY2FyZDpob3Zlcntib3JkZXItY29sb3I6IzU4YTZmZn0ubWV0YXttaW4td2lkdGg6MH0udHtmb250LXNpemU6MTNweDtmb250LXdlaWdodDo2MDB9LnV7Zm9udC1zaXplOjExcHg7b3BhY2l0eTouNjtmb250LWZhbWlseTptb25vc3BhY2U7b3ZlcmZsb3c6aGlkZGVuO3RleHQtb3ZlcmZsb3c6ZWxsaXBzaXM7d2hpdGUtc3BhY2U6bm93cmFwfVxuLnN0YXJ7YmFja2dyb3VuZDp0cmFuc3BhcmVudDtib3JkZXI6MDtjb2xvcjojOGI5NDllO3BhZGRpbmc6MnB4IDZweDtmb250LXNpemU6MTVweH0uc3Rhci5vbntjb2xvcjojZjJjYzYwfVxuLmVtcHR5e29wYWNpdHk6LjU1O2ZvbnQtc2l6ZToxMnB4O3BhZGRpbmc6MTBweCAwfS5ub3Rle2ZvbnQtc2l6ZToxMnB4O29wYWNpdHk6LjY7bWFyZ2luLXRvcDoyMHB4O2JvcmRlci10b3A6MXB4IHNvbGlkICMyMTI2MmQ7cGFkZGluZy10b3A6MTJweH1cbi5lcnJ7Y29sb3I6I2ZmN2I3Mjtmb250LXNpemU6MTJweDttYXJnaW4tdG9wOjZweDttaW4taGVpZ2h0OjE4cHh9XG48L3N0eWxlPjwvaGVhZD48Ym9keT48ZGl2IGNsYXNzPVwid3JhcFwiPlxuPGgxPkRTSCDlhoXnvZHpl6jmiLc8L2gxPlxuPHAgY2xhc3M9XCJzdWJcIj7lt7Lnu5HlrprlvZPliY0gRFNIIOeZu+W9leS8muivne+8muebtOaOpei+k+WFpeWGhee9keWcsOWdgOaIlueCueWHu+S4i+aWueacjeWKoeWNs+WPr+iuv+mXru+8jOaXoOmcgOmAkOS4queUn+aIkOmTvuaOpeOAgjwvcD5cbjxkaXYgY2xhc3M9XCJiYXJcIj48aW5wdXQgaWQ9XCJhZGRyXCIgcGxhY2Vob2xkZXI9XCLovpPlhaXlhoXnvZHlnLDlnYDvvIzlpoIgMTkyLjE2OC4xLjUwOjgwODAg5oiWIDEyNy4wLjAuMTozMDAwL2FkbWluXCIgYXV0b2ZvY3VzPlxuPGJ1dHRvbiBjbGFzcz1cInByaW1hcnlcIiBpZD1cImdvQnRuXCI+5YmN5b6APC9idXR0b24+PC9kaXY+XG48ZGl2IGNsYXNzPVwiZXJyXCIgaWQ9XCJlcnJcIj48L2Rpdj5cbjxzZWN0aW9uPjxoMj7mnKzmnLrlhoXnvZHmnI3liqHvvIjoh6rliqjlj5HnjrDvvIk8YnV0dG9uIGlkPVwicmVsb2FkU3ZjXCIgc3R5bGU9XCJwYWRkaW5nOjNweCA4cHg7Zm9udC1zaXplOjExcHhcIj7liLfmlrA8L2J1dHRvbj48L2gyPjxkaXYgY2xhc3M9XCJncmlkXCIgaWQ9XCJzdmNHcmlkXCI+PGRpdiBjbGFzcz1cImVtcHR5XCI+5q2j5Zyo5Y+R546w5pys5py65pyN5Yqh4oCmPC9kaXY+PC9kaXY+PC9zZWN0aW9uPlxuPHNlY3Rpb24+PGgyPuaUtuiXj+WkuTwvaDI+PGRpdiBjbGFzcz1cImdyaWRcIiBpZD1cImZhdkdyaWRcIj48L2Rpdj48L3NlY3Rpb24+XG48c2VjdGlvbj48aDI+5pyA6L+R6K6/6ZeuPC9oMj48ZGl2IGNsYXNzPVwiZ3JpZFwiIGlkPVwicmVjZW50R3JpZFwiPjwvZGl2Pjwvc2VjdGlvbj5cbjxkaXYgY2xhc3M9XCJub3RlXCI+5a6J5YWo6K+05piO77ya5LuF5YWB6K646K6/6Zeu5YaF572RIElQIOe9keaute+8iOWFrOe9keWcsOWdgOS8muiiq+aLkue7ne+8ieOAguS8muivneWkseaViOaIliBEU0gg6YCA5Ye655m75b2V5ZCO6Ieq5Yqo5YWz6Zet6K6/6Zeu5p2D6ZmQ44CCPC9kaXY+XG48L2Rpdj5cbjxzY3JpcHQ+XG4oZnVuY3Rpb24oKXtcbiAgdmFyIGVyckVsPWRvY3VtZW50LmdldEVsZW1lbnRCeUlkKFwiZXJyXCIpLCBpbnB1dD1kb2N1bWVudC5nZXRFbGVtZW50QnlJZChcImFkZHJcIik7XG4gIGZ1bmN0aW9uIGdldExTKGssZCl7dHJ5e3JldHVybiBKU09OLnBhcnNlKGxvY2FsU3RvcmFnZS5nZXRJdGVtKGspfHxKU09OLnN0cmluZ2lmeShkKSl9Y2F0Y2goZSl7cmV0dXJuIGR9fVxuICBmdW5jdGlvbiBzZXRMUyhrLHYpe3RyeXtsb2NhbFN0b3JhZ2Uuc2V0SXRlbShrLEpTT04uc3RyaW5naWZ5KHYpKX1jYXRjaChlKXt9fVxuICBmdW5jdGlvbiBub3JtKHQpe3Q9KHR8fFwiXCIpLnRyaW0oKTtpZighdCl0aHJvdyBuZXcgRXJyb3IoXCLor7fovpPlhaXlhoXnvZHlnLDlnYBcIik7dD10LnJlcGxhY2UoL1xccysvZyxcIlwiKTtpZighL15odHRwcz86XFwvXFwvL2kudGVzdCh0KSl0PVwiaHR0cDovL1wiK3Q7cmV0dXJuIHR9XG4gIGZ1bmN0aW9uIGRpc3BsYXlVcmwodCl7dHJ5e3ZhciB1PW5ldyBVUkwobm9ybSh0KSk7cmV0dXJuIHUuaG9zdCsodS5wYXRobmFtZSYmdS5wYXRobmFtZSE9PVwiL1wiP3UucGF0aG5hbWU6XCJcIil9Y2F0Y2goZSl7cmV0dXJuIHR9fVxuICBmdW5jdGlvbiBnbyhyYXcpe3RyeXt2YXIgdD1ub3JtKHJhdyk7ZXJyRWwudGV4dENvbnRlbnQ9XCJcIjt2YXIgcmVjZW50PWdldExTKFwibGFuX3JlY2VudFwiLFtdKS5maWx0ZXIoZnVuY3Rpb24oeCl7cmV0dXJuIHghPT10fSk7cmVjZW50LnVuc2hpZnQodCk7c2V0TFMoXCJsYW5fcmVjZW50XCIscmVjZW50LnNsaWNlKDAsMTIpKTtsb2NhdGlvbi5ocmVmPVwiL2dvP3RvPVwiK2VuY29kZVVSSUNvbXBvbmVudCh0KX1jYXRjaChlKXtlcnJFbC50ZXh0Q29udGVudD1lLm1lc3NhZ2V8fFN0cmluZyhlKX19XG4gIGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKFwiZ29CdG5cIikub25jbGljaz1mdW5jdGlvbigpe2dvKGlucHV0LnZhbHVlKX07XG4gIGlucHV0LmFkZEV2ZW50TGlzdGVuZXIoXCJrZXlkb3duXCIsZnVuY3Rpb24oZSl7aWYoZS5rZXk9PT1cIkVudGVyXCIpZ28oaW5wdXQudmFsdWUpfSk7XG4gIGZ1bmN0aW9uIGNhcmQobGFiZWwsdXJsVGV4dCxyYXdUYXJnZXQsaXNGYXYpe1xuICAgIHZhciBkPWRvY3VtZW50LmNyZWF0ZUVsZW1lbnQoXCJkaXZcIik7ZC5jbGFzc05hbWU9XCJjYXJkXCI7ZC5vbmNsaWNrPWZ1bmN0aW9uKCl7Z28ocmF3VGFyZ2V0KX07XG4gICAgdmFyIG09ZG9jdW1lbnQuY3JlYXRlRWxlbWVudChcImRpdlwiKTttLmNsYXNzTmFtZT1cIm1ldGFcIjtcbiAgICB2YXIgYT1kb2N1bWVudC5jcmVhdGVFbGVtZW50KFwiZGl2XCIpO2EuY2xhc3NOYW1lPVwidFwiO2EudGV4dENvbnRlbnQ9bGFiZWw7XG4gICAgdmFyIGI9ZG9jdW1lbnQuY3JlYXRlRWxlbWVudChcImRpdlwiKTtiLmNsYXNzTmFtZT1cInVcIjtiLnRleHRDb250ZW50PXVybFRleHQ7bS5hcHBlbmRDaGlsZChhKTttLmFwcGVuZENoaWxkKGIpO1xuICAgIHZhciBzPWRvY3VtZW50LmNyZWF0ZUVsZW1lbnQoXCJidXR0b25cIik7cy5jbGFzc05hbWU9XCJzdGFyXCIrKGlzRmF2P1wiIG9uXCI6XCJcIik7cy50ZXh0Q29udGVudD1pc0Zhdj9cIuKYhVwiOlwi4piGXCI7cy50aXRsZT1cIuaUtuiXj1wiO1xuICAgIHMub25jbGljaz1mdW5jdGlvbihlKXtlLnN0b3BQcm9wYWdhdGlvbigpO3ZhciBmPWdldExTKFwibGFuX2ZhdlwiLFtdKSxleGlzdHM9Zi5zb21lKGZ1bmN0aW9uKHgpe3JldHVybiB4LnRhcmdldD09PXJhd1RhcmdldH0pO2lmKGV4aXN0cylmPWYuZmlsdGVyKGZ1bmN0aW9uKHgpe3JldHVybiB4LnRhcmdldCE9PXJhd1RhcmdldH0pO2Vsc2UgZi51bnNoaWZ0KHtsYWJlbDpsYWJlbCx1cmw6dXJsVGV4dCx0YXJnZXQ6cmF3VGFyZ2V0fSk7c2V0TFMoXCJsYW5fZmF2XCIsZik7cmVuZGVyTGlzdHMoKX07XG4gICAgZC5hcHBlbmRDaGlsZChtKTtkLmFwcGVuZENoaWxkKHMpO3JldHVybiBkO1xuICB9XG4gIGZ1bmN0aW9uIHJlbmRlckxpc3RzKCl7XG4gICAgdmFyIGY9Z2V0TFMoXCJsYW5fZmF2XCIsW10pLHI9Z2V0TFMoXCJsYW5fcmVjZW50XCIsW10pLGZnPWRvY3VtZW50LmdldEVsZW1lbnRCeUlkKFwiZmF2R3JpZFwiKSxyZz1kb2N1bWVudC5nZXRFbGVtZW50QnlJZChcInJlY2VudEdyaWRcIik7ZmcuaW5uZXJIVE1MPVwiXCI7cmcuaW5uZXJIVE1MPVwiXCI7XG4gICAgaWYoIWYubGVuZ3RoKWZnLmlubmVySFRNTD0nPGRpdiBjbGFzcz1cImVtcHR5XCI+54K55Ye75Y2h54mH5Y+z5LiK6KeSIOKYhiDmlLbol4/luLjnlKjmnI3liqE8L2Rpdj4nO1xuICAgIGYuZm9yRWFjaChmdW5jdGlvbih4KXtmZy5hcHBlbmRDaGlsZChjYXJkKHgubGFiZWx8fGRpc3BsYXlVcmwoeC50YXJnZXQpLHgudXJsfHx4LnRhcmdldCx4LnRhcmdldCx0cnVlKSl9KTtcbiAgICBpZighci5sZW5ndGgpcmcuaW5uZXJIVE1MPSc8ZGl2IGNsYXNzPVwiZW1wdHlcIj7mmoLml6DmnIDov5Horr/pl67orrDlvZU8L2Rpdj4nO1xuICAgIHIuZm9yRWFjaChmdW5jdGlvbih1KXtyZy5hcHBlbmRDaGlsZChjYXJkKGRpc3BsYXlVcmwodSksdSx1LGZhbHNlKSl9KTtcbiAgfVxuICBmdW5jdGlvbiBsb2FkU3ZjKCl7XG4gICAgZmV0Y2goXCIvX19kc2gvcG9ydGFsLXNlcnZpY2VzXCIse2NhY2hlOlwibm8tc3RvcmVcIn0pLnRoZW4oZnVuY3Rpb24ocil7cmV0dXJuIHIuanNvbigpfSkudGhlbihmdW5jdGlvbihqKXtcbiAgICAgIHZhciBnPWRvY3VtZW50LmdldEVsZW1lbnRCeUlkKFwic3ZjR3JpZFwiKTtnLmlubmVySFRNTD1cIlwiO1xuICAgICAgdmFyIGxpc3Q9KGomJmouc2VydmljZXMpfHxbXTtpZighbGlzdC5sZW5ndGgpe2cuaW5uZXJIVE1MPSc8ZGl2IGNsYXNzPVwiZW1wdHlcIj7mmoLmnKroh6rliqjlj5HnjrDluLjop4HlhoXnvZHmnI3liqHvvIzlj6/lnKjkuIrmlrnlnLDlnYDmoI/nm7TmjqXovpPlhaXlnLDlnYDorr/pl648L2Rpdj4nO3JldHVybn1cbiAgICAgIGxpc3QuZm9yRWFjaChmdW5jdGlvbihzKXtnLmFwcGVuZENoaWxkKGNhcmQocy5sYWJlbHx8KFwi56uv5Y+jIFwiK3MucG9ydCksXCJodHRwOi8vXCIrcy5ob3N0K1wiOlwiK3MucG9ydCxcImh0dHA6Ly9cIitzLmhvc3QrXCI6XCIrcy5wb3J0K1wiL1wiLGZhbHNlKSl9KTtcbiAgICB9KS5jYXRjaChmdW5jdGlvbigpe2RvY3VtZW50LmdldEVsZW1lbnRCeUlkKFwic3ZjR3JpZFwiKS5pbm5lckhUTUw9JzxkaXYgY2xhc3M9XCJlbXB0eVwiPuacjeWKoeWPkeeOsOaaguS4jeWPr+eUqO+8jOWPr+ebtOaOpei+k+WFpeWcsOWdgOiuv+mXrjwvZGl2Pid9KTtcbiAgfVxuICBkb2N1bWVudC5nZXRFbGVtZW50QnlJZChcInJlbG9hZFN2Y1wiKS5vbmNsaWNrPWxvYWRTdmM7cmVuZGVyTGlzdHMoKTtsb2FkU3ZjKCk7XG59KSgpO1xuPC9zY3JpcHQ+PC9ib2R5PjwvaHRtbD4iCgpjb25zdCBzZXJ2ZXIgPSBodHRwLmNyZWF0ZVNlcnZlcihhc3luYyAocmVxLCByZXMpID0+IHsKICB0cnkgewogICAgY29uc3QgdXJsID0gbmV3IFVSTChyZXEudXJsLCAnaHR0cDovL2xvY2FsaG9zdCcpCiAgICBpZiAodXJsLnBhdGhuYW1lID09PSAnL19fZHNoL2VudGVyJykgewogICAgICBjb25zdCB0aWNrZXQgPSB1cmwuc2VhcmNoUGFyYW1zLmdldCgndGlja2V0JykgfHwgJycKICAgICAgY29uc3Qgc2Vzc2lvblRva2VuID0gYXdhaXQgZXhjaGFuZ2VUaWNrZXQodGlja2V0KQogICAgICBpZiAoIXNlc3Npb25Ub2tlbikgewogICAgICAgIHNlbmRUZXh0KHJlcywgNDAxLCAnbGFuLXRpY2tldC1pbnZhbGlkJykKICAgICAgICByZXR1cm4KICAgICAgfQogICAgICBsZXQgZGVzdCA9IHVybC5zZWFyY2hQYXJhbXMuZ2V0KCd0bycpIHx8ICcvJwogICAgICBpZiAoZGVzdCAhPT0gJy8nICYmICEvXlwvKGh0dHB8aHR0cHMpXC9bXi9dKy8udGVzdChkZXN0KSkgZGVzdCA9ICcvJwogICAgICBjb25zdCBtYXhBZ2UgPSBNYXRoLm1heCg2MCwgTWF0aC5mbG9vcigodmVyaWZ5TG9jYWxIbWFjKHNlc3Npb25Ub2tlbiwgcmVhZFNlY3JldCgpKT8uZXhwTXMgPz8gKERhdGUubm93KCkgKyA2MDAwMDApKSAvIDEwMDAgLSBEYXRlLm5vdygpIC8gMTAwMCkpCiAgICAgIHJlcy53cml0ZUhlYWQoMzAyLCB7CiAgICAgICAgbG9jYXRpb246IGRlc3QsCiAgICAgICAgJ3NldC1jb29raWUnOiBgJHtDT09LSUVfTkFNRX09JHtzZXNzaW9uVG9rZW59OyBQYXRoPS87IEh0dHBPbmx5OyBTZWN1cmU7IFNhbWVTaXRlPU5vbmU7IE1heC1BZ2U9JHttYXhBZ2V9YCwKICAgICAgICAnY2FjaGUtY29udHJvbCc6ICduby1zdG9yZScsCiAgICAgIH0pCiAgICAgIHJlcy5lbmQoKQogICAgICByZXR1cm4KICAgIH0KCiAgICBjb25zdCB7IHRva2VuIH0gPSBleHRyYWN0VG9rZW5Gcm9tUmVxdWVzdChyZXEpCiAgICBjb25zdCBva1Rva2VuID0gYXdhaXQgdmVyaWZ5VG9rZW5XaXRoUGx1Z2luKHRva2VuKQogICAgaWYgKCFva1Rva2VuKSB7CiAgICAgIHNlbmRUZXh0KHJlcywgNDAxLCAnbGFuLXRva2VuLXJlcXVpcmVkJykKICAgICAgcmV0dXJuCiAgICB9CgogICAgY29uc3QgeyBmcm9tUXVlcnkgfSA9IGV4dHJhY3RUb2tlbkZyb21SZXF1ZXN0KHJlcSkKCiAgICBpZiAocmVxLm1ldGhvZCA9PT0gJ0dFVCcgJiYgKHVybC5wYXRobmFtZSA9PT0gJy8nIHx8IHVybC5wYXRobmFtZSA9PT0gJy9fX2RzaC9wb3J0YWwnKSkgewogICAgICBjb25zdCBodG1sID0gUE9SVEFMX0hUTUwKICAgICAgcmVzLndyaXRlSGVhZCgyMDAsIHsKICAgICAgICAnY29udGVudC10eXBlJzogJ3RleHQvaHRtbDsgY2hhcnNldD11dGYtOCcsCiAgICAgICAgJ2NvbnRlbnQtbGVuZ3RoJzogU3RyaW5nKEJ1ZmZlci5ieXRlTGVuZ3RoKGh0bWwpKSwKICAgICAgICAnY2FjaGUtY29udHJvbCc6ICduby1zdG9yZScsCiAgICAgICAgLi4uKGZyb21RdWVyeSA/IHsgJ3NldC1jb29raWUnOiBzZXNzaW9uQ29va2llRm9yKHRva2VuKSB9IDoge30pLAogICAgICB9KQogICAgICByZXMuZW5kKGh0bWwpCiAgICAgIHJldHVybgogICAgfQoKICAgIGlmIChyZXEubWV0aG9kID09PSAnR0VUJyAmJiB1cmwucGF0aG5hbWUgPT09ICcvX19kc2gvcG9ydGFsLXNlcnZpY2VzJykgewogICAgICBjb25zdCBzZXJ2aWNlcyA9IGF3YWl0IGZldGNoUG9ydGFsU2VydmljZXMoKQogICAgICBjb25zdCBib2R5ID0gSlNPTi5zdHJpbmdpZnkoeyBvazogdHJ1ZSwgc2VydmljZXMgfSkKICAgICAgcmVzLndyaXRlSGVhZCgyMDAsIHsKICAgICAgICAnY29udGVudC10eXBlJzogJ2FwcGxpY2F0aW9uL2pzb247IGNoYXJzZXQ9dXRmLTgnLAogICAgICAgICdjb250ZW50LWxlbmd0aCc6IFN0cmluZyhCdWZmZXIuYnl0ZUxlbmd0aChib2R5KSksCiAgICAgICAgJ2NhY2hlLWNvbnRyb2wnOiAnbm8tc3RvcmUnLAogICAgICAgIC4uLihmcm9tUXVlcnkgPyB7ICdzZXQtY29va2llJzogc2Vzc2lvbkNvb2tpZUZvcih0b2tlbikgfSA6IHt9KSwKICAgICAgfSkKICAgICAgcmVzLmVuZChib2R5KQogICAgICByZXR1cm4KICAgIH0KCiAgICBpZiAocmVxLm1ldGhvZCA9PT0gJ0dFVCcgJiYgdXJsLnBhdGhuYW1lID09PSAnL2dvJykgewogICAgICBjb25zdCByYXdUbyA9IFN0cmluZyh1cmwuc2VhcmNoUGFyYW1zLmdldCgndG8nKSB8fCAnJykudHJpbSgpLnJlcGxhY2UoL1xzKy9nLCAnJykKICAgICAgY29uc3Qgd2l0aFNjaGVtZSA9IC9eaHR0cHM/OlwvXC8vaS50ZXN0KHJhd1RvKSA/IHJhd1RvIDogYGh0dHA6Ly8ke3Jhd1RvfWAKICAgICAgbGV0IHBhcnNlZAogICAgICB0cnkgeyBwYXJzZWQgPSBuZXcgVVJMKHdpdGhTY2hlbWUpIH0gY2F0Y2ggeyBzZW5kVGV4dChyZXMsIDQwMCwgJ2ludmFsaWQtdGFyZ2V0Jyk7IHJldHVybiB9CiAgICAgIGlmICgocGFyc2VkLnByb3RvY29sICE9PSAnaHR0cDonICYmIHBhcnNlZC5wcm90b2NvbCAhPT0gJ2h0dHBzOicpIHx8IHBhcnNlZC51c2VybmFtZSB8fCBwYXJzZWQucGFzc3dvcmQpIHsKICAgICAgICBzZW5kVGV4dChyZXMsIDQwMCwgJ2ludmFsaWQtdGFyZ2V0Jyk7IHJldHVybgogICAgICB9CiAgICAgIGNvbnN0IHNjaGVtZSA9IHBhcnNlZC5wcm90b2NvbCA9PT0gJ2h0dHBzOicgPyAnaHR0cHMnIDogJ2h0dHAnCiAgICAgIGNvbnN0IHRhcmdldCA9IGF3YWl0IHZhbGlkYXRlVGFyZ2V0KHNjaGVtZSwgcGFyc2VkLmhvc3QsIHJlYWRSdW50aW1lSW5mbygpKQogICAgICBpZiAoIXRhcmdldC5vaykgeyBzZW5kVGV4dChyZXMsIHRhcmdldC5zdGF0dXMsIHRhcmdldC5jb2RlKTsgcmV0dXJuIH0KICAgICAgY29uc3QgbG9jYXRpb24gPSB0YXJnZXQucHJlZml4ICsgKHBhcnNlZC5wYXRobmFtZSB8fCAnLycpICsgcGFyc2VkLnNlYXJjaAogICAgICByZXMud3JpdGVIZWFkKDMwMiwgewogICAgICAgIGxvY2F0aW9uLAogICAgICAgICdjYWNoZS1jb250cm9sJzogJ25vLXN0b3JlJywKICAgICAgICAuLi4oZnJvbVF1ZXJ5ID8geyAnc2V0LWNvb2tpZSc6IHNlc3Npb25Db29raWVGb3IodG9rZW4pIH0gOiB7fSksCiAgICAgIH0pCiAgICAgIHJlcy5lbmQoKQogICAgICByZXR1cm4KICAgIH0KCiAgICBjb25zdCBtYXRjaCA9IC9eXC8oaHR0cHxodHRwcylcLyhbXi9dKykoXC8uKik/JC8uZXhlYyh1cmwucGF0aG5hbWUpCiAgICBpZiAoIW1hdGNoKSB7CiAgICAgIHNlbmRUZXh0KHJlcywgNDAwLCAnaW52YWxpZC10YXJnZXQnKQogICAgICByZXR1cm4KICAgIH0KICAgIGxldCByYXdBdXRob3JpdHkKICAgIHRyeSB7IHJhd0F1dGhvcml0eSA9IGRlY29kZVVSSUNvbXBvbmVudChtYXRjaFsyXSkgfSBjYXRjaCB7IHJhd0F1dGhvcml0eSA9IG1hdGNoWzJdIH0KICAgIGNvbnN0IHBhcnRzID0gYnVpbGRUYXJnZXRVcmxQYXJ0cyh1cmwsIFttYXRjaFswXSwgbWF0Y2hbMV0sIG1hdGNoWzJdXSkKICAgIHBhcnRzLnJhd0F1dGhvcml0eSA9IHJhd0F1dGhvcml0eQogICAgY29uc3QgcnVudGltZUluZm8gPSByZWFkUnVudGltZUluZm8oKQogICAgY29uc3QgdGFyZ2V0ID0gYXdhaXQgdmFsaWRhdGVUYXJnZXQocGFydHMuc2NoZW1lLCByYXdBdXRob3JpdHksIHJ1bnRpbWVJbmZvKQogICAgaWYgKCF0YXJnZXQub2spIHsKICAgICAgc2VuZFRleHQocmVzLCB0YXJnZXQuc3RhdHVzLCB0YXJnZXQuY29kZSkKICAgICAgcmV0dXJuCiAgICB9CgogICAgY29uc3QgdHJhbnNwb3J0ID0gdGFyZ2V0LnNjaGVtZSA9PT0gJ2h0dHBzJyA/IGh0dHBzIDogaHR0cAogICAgY29uc3QgYm9keUNodW5rcyA9IFtdCiAgICBsZXQgYm9keUJ5dGVzID0gMAogICAgcmVxLm9uKCdkYXRhJywgY2h1bmsgPT4gewogICAgICBpZiAoYm9keUJ5dGVzIDwgMTYgKiAxMDI0ICogMTAyNCkgeyBib2R5Qnl0ZXMgKz0gY2h1bmsubGVuZ3RoOyBib2R5Q2h1bmtzLnB1c2goY2h1bmspIH0KICAgIH0pCiAgICByZXEub24oJ2VuZCcsICgpID0+IHsKICAgICAgY29uc3QgYm9keUJ1ZiA9IEJ1ZmZlci5jb25jYXQoYm9keUNodW5rcykKICAgICAgY29uc3QgdHJ5Q2FuZGlkYXRlID0gaWR4ID0+IHsKICAgICAgICBjb25zdCBjb25uZWN0SG9zdCA9IHRhcmdldC5jYW5kaWRhdGVzW2lkeF0gfHwgdGFyZ2V0LmNvbm5lY3RIb3N0CiAgICAgICAgY29uc3QgdXBIZWFkZXJzID0gY2xlYW5Gb3J3YXJkSGVhZGVycyhyZXEuaGVhZGVycywgdGFyZ2V0Lmhvc3RIZWFkZXIpCiAgICAgICAgdXBIZWFkZXJzWydjb250ZW50LWxlbmd0aCddID0gU3RyaW5nKGJvZHlCdWYubGVuZ3RoKQogICAgICAgIGNvbnN0IHVwID0gdHJhbnNwb3J0LnJlcXVlc3QoewogICAgICAgICAgaG9zdG5hbWU6IGNvbm5lY3RIb3N0LAogICAgICAgICAgcG9ydDogdGFyZ2V0LnBvcnQsCiAgICAgICAgICBtZXRob2Q6IHJlcS5tZXRob2QsCiAgICAgICAgICBwYXRoOiBwYXJ0cy51cHN0cmVhbVBhdGggKyAocGFydHMudXBzdHJlYW1RdWVyeSA/IGA/JHtwYXJ0cy51cHN0cmVhbVF1ZXJ5fWAgOiAnJyksCiAgICAgICAgICBoZWFkZXJzOiB1cEhlYWRlcnMsCiAgICAgICAgICBzZXJ2ZXJuYW1lOiB0YXJnZXQuc2VydmVybmFtZSwKICAgICAgICAgIHJlamVjdFVuYXV0aG9yaXplZDogZmFsc2UsIC8vIGludHJhbmV0IHNlbGYtc2lnbmVkIEhUVFBTIGNvbXBhdGliaWxpdHkKICAgICAgICB9LCB1cCA9PiB7CiAgICAgICAgICBjb25zdCBzdGF0dXMgPSB1cC5zdGF0dXNDb2RlID8/IDUwMgogICAgICAgICAgY29uc3QgaGVhZGVycyA9IHsgLi4udXAuaGVhZGVycyB9CiAgICAgICAgICBkZWxldGUgaGVhZGVyc1sneC1mcmFtZS1vcHRpb25zJ10KICAgICAgICAgIGRlbGV0ZSBoZWFkZXJzWydzdHJpY3QtdHJhbnNwb3J0LXNlY3VyaXR5J10KICAgICAgICAgIGlmIChoZWFkZXJzWydjb250ZW50LXNlY3VyaXR5LXBvbGljeSddKSB7CiAgICAgICAgICAgIGNvbnN0IGNzcCA9IHN0cmlwQ3NwRnJhbWVBbmNlc3RvcnMoaGVhZGVyc1snY29udGVudC1zZWN1cml0eS1wb2xpY3knXSkKICAgICAgICAgICAgaWYgKGNzcCkgaGVhZGVyc1snY29udGVudC1zZWN1cml0eS1wb2xpY3knXSA9IGNzcAogICAgICAgICAgICBlbHNlIGRlbGV0ZSBoZWFkZXJzWydjb250ZW50LXNlY3VyaXR5LXBvbGljeSddCiAgICAgICAgICB9CiAgICAgICAgICBkZWxldGUgaGVhZGVyc1snY29udGVudC1lbmNvZGluZyddCiAgICAgICAgICBpZiAoaGVhZGVycy5sb2NhdGlvbikgaGVhZGVycy5sb2NhdGlvbiA9IHJld3JpdGVMb2NhdGlvbihoZWFkZXJzLmxvY2F0aW9uLCB0YXJnZXQsIHRhcmdldC5wcmVmaXgpCiAgICAgICAgICBpZiAoaGVhZGVyc1snc2V0LWNvb2tpZSddKSBoZWFkZXJzWydzZXQtY29va2llJ10gPSByZXdyaXRlQ29va2llUGF0aHMoaGVhZGVyc1snc2V0LWNvb2tpZSddLCB0YXJnZXQucHJlZml4KQogICAgICBpZiAoZnJvbVF1ZXJ5ICYmIHJlcS5tZXRob2QgIT09ICdIRUFEJykgYXBwZW5kQ29va2llSGVhZGVyKGhlYWRlcnMsIHNlc3Npb25Db29raWVGb3IodG9rZW4pKQoKICAgICAgICAgIGNvbnN0IGNvbnRlbnRUeXBlID0gU3RyaW5nKGhlYWRlcnNbJ2NvbnRlbnQtdHlwZSddID8/ICcnKS50b0xvd2VyQ2FzZSgpCiAgICAgICAgICBjb25zdCBpc0h0bWwgPSBjb250ZW50VHlwZS5pbmNsdWRlcygndGV4dC9odG1sJykKICAgICAgICAgIGxvZ0xpbmUoYEhUVFAgJHtyZXEubWV0aG9kfSAke3RhcmdldC5zY2hlbWV9Oi8vJHt0YXJnZXQuaG9zdH06JHt0YXJnZXQucG9ydH0gLT4gJHtzdGF0dXN9YCkKCiAgICAgICAgICBpZiAoIWlzSHRtbCB8fCByZXEubWV0aG9kID09PSAnSEVBRCcgfHwgc3RhdHVzID09PSAyMDQgfHwgc3RhdHVzID09PSAzMDQpIHsKICAgICAgICAgICAgcmVzLndyaXRlSGVhZChzdGF0dXMsIGhlYWRlcnMpCiAgICAgICAgICAgIHVwLnBpcGUocmVzKQogICAgICAgICAgICByZXR1cm4KICAgICAgICAgIH0KCiAgICAgICAgICBjb25zdCBjaHVua3MgPSBbXQogICAgICAgICAgbGV0IHNpemUgPSAwCiAgICAgICAgICB1cC5vbignZGF0YScsIGNodW5rID0+IHsKICAgICAgICAgICAgc2l6ZSArPSBjaHVuay5sZW5ndGgKICAgICAgICAgICAgaWYgKHNpemUgPD0gTUFYX0hUTUxfQllURVMpIGNodW5rcy5wdXNoKGNodW5rKQogICAgICAgICAgfSkKICAgICAgICAgIHVwLm9uKCdlbmQnLCAoKSA9PiB7CiAgICAgICAgICAgIGNvbnN0IG9yaWdpbmFsID0gQnVmZmVyLmNvbmNhdChjaHVua3MpCiAgICAgICAgICAgIGNvbnN0IGh0bWwgPSBpbmplY3RCYXNlVGFnKG9yaWdpbmFsLnRvU3RyaW5nKCd1dGY4JyksIHRhcmdldC5wcmVmaXgpCiAgICAgICAgICAgIGNvbnN0IGJvZHkgPSBCdWZmZXIuZnJvbShodG1sLCAndXRmOCcpCiAgICAgICAgICAgIGRlbGV0ZSBoZWFkZXJzWyd0cmFuc2Zlci1lbmNvZGluZyddCiAgICAgICAgICAgIGhlYWRlcnNbJ2NvbnRlbnQtbGVuZ3RoJ10gPSBTdHJpbmcoYm9keS5sZW5ndGgpCiAgICAgICAgICAgIHJlcy53cml0ZUhlYWQoc3RhdHVzLCBoZWFkZXJzKQogICAgICAgICAgICByZXMuZW5kKHJlcS5tZXRob2QgPT09ICdIRUFEJyA/IHVuZGVmaW5lZCA6IGJvZHkpCiAgICAgICAgICB9KQogICAgICAgICAgdXAub24oJ2Vycm9yJywgKCkgPT4gewogICAgICAgICAgICBpZiAoIXJlcy5oZWFkZXJzU2VudCkgc2VuZFRleHQocmVzLCA1MDIsICdsYW4tdXBzdHJlYW0tZXJyb3InKQogICAgICAgICAgICBlbHNlIHJlcy5kZXN0cm95KCkKICAgICAgICAgIH0pCiAgICAgICAgfSkKCiAgICAgICAgdXAuc2V0VGltZW91dCgzMDAwMCwgKCkgPT4gdXAuZGVzdHJveShuZXcgRXJyb3IoJ3Vwc3RyZWFtIHRpbWVvdXQnKSkpCiAgICAgICAgdXAub24oJ2Vycm9yJywgKCkgPT4gewogICAgICAgICAgLy8gRmFpbG92ZXIgdG8gbmV4dCB2ZXJpZmllZCBwcml2YXRlIElQIChlLmcuIDo6MSByZWZ1c2VkIC0+IDEyNy4wLjAuMSkuCiAgICAgICAgICBpZiAoIXJlcy5oZWFkZXJzU2VudCAmJiBpZHggKyAxIDwgdGFyZ2V0LmNhbmRpZGF0ZXMubGVuZ3RoKSB7IHRyeUNhbmRpZGF0ZShpZHggKyAxKTsgcmV0dXJuIH0KICAgICAgICAgIGlmICghcmVzLmhlYWRlcnNTZW50KSBzZW5kVGV4dChyZXMsIDUwMiwgJ2xhbi11cHN0cmVhbS1lcnJvcicpCiAgICAgICAgICBlbHNlIHJlcy5kZXN0cm95KCkKICAgICAgICB9KQogICAgICAgIHVwLmVuZChib2R5QnVmKQogICAgICB9CiAgICAgIHRyeUNhbmRpZGF0ZSgwKQogICAgfSkKICB9IGNhdGNoIChlcnJvcikgewogICAgaWYgKCFyZXMuaGVhZGVyc1NlbnQpIHNlbmRUZXh0KHJlcywgNTAwLCAnbGFuLXByb3h5LWVycm9yJykKICAgIGVsc2UgcmVzLmRlc3Ryb3koKQogIH0KfSkKCnNlcnZlci5vbigndXBncmFkZScsIGFzeW5jIChyZXEsIHNvY2tldCwgaGVhZCkgPT4gewogIHRyeSB7CiAgICBjb25zdCB7IHRva2VuIH0gPSBleHRyYWN0VG9rZW5Gcm9tUmVxdWVzdChyZXEpCiAgICBjb25zdCBva1Rva2VuID0gYXdhaXQgdmVyaWZ5VG9rZW5XaXRoUGx1Z2luKHRva2VuKQogICAgaWYgKCFva1Rva2VuKSB7CiAgICAgIHNvY2tldC53cml0ZSgnSFRUUC8xLjEgNDAxIFVuYXV0aG9yaXplZFxyXG5Db250ZW50LUxlbmd0aDogMThcclxuQ29ubmVjdGlvbjogY2xvc2VcclxuXHJcbmxhbi10b2tlbi1yZXF1aXJlZFxuJykKICAgICAgc29ja2V0LmRlc3Ryb3koKQogICAgICByZXR1cm4KICAgIH0KICAgIGNvbnN0IHVybCA9IG5ldyBVUkwocmVxLnVybCwgJ2h0dHA6Ly9sb2NhbGhvc3QnKQogICAgY29uc3QgbWF0Y2ggPSAvXlwvKGh0dHB8aHR0cHMpXC8oW14vXSspKFwvLiopPyQvLmV4ZWModXJsLnBhdGhuYW1lKQogICAgaWYgKCFtYXRjaCkgewogICAgICBzb2NrZXQud3JpdGUoJ0hUVFAvMS4xIDQwMCBCYWQgUmVxdWVzdFxyXG5Db250ZW50LUxlbmd0aDogMFxyXG5Db25uZWN0aW9uOiBjbG9zZVxyXG5cclxuJykKICAgICAgc29ja2V0LmRlc3Ryb3koKQogICAgICByZXR1cm4KICAgIH0KICAgIGxldCByYXdBdXRob3JpdHkKICAgIHRyeSB7IHJhd0F1dGhvcml0eSA9IGRlY29kZVVSSUNvbXBvbmVudChtYXRjaFsyXSkgfSBjYXRjaCB7IHJhd0F1dGhvcml0eSA9IG1hdGNoWzJdIH0KICAgIGNvbnN0IHBhcnRzID0gYnVpbGRUYXJnZXRVcmxQYXJ0cyh1cmwsIFttYXRjaFswXSwgbWF0Y2hbMV0sIG1hdGNoWzJdXSkKICAgIGNvbnN0IHRhcmdldCA9IGF3YWl0IHZhbGlkYXRlVGFyZ2V0KHBhcnRzLnNjaGVtZSwgcmF3QXV0aG9yaXR5LCByZWFkUnVudGltZUluZm8oKSkKICAgIGlmICghdGFyZ2V0Lm9rKSB7CiAgICAgIGNvbnN0IHJlYXNvbiA9IHRhcmdldC5zdGF0dXMgPT09IDQwMyA/ICdGb3JiaWRkZW4nIDogJ0JhZCBSZXF1ZXN0JwogICAgICBzb2NrZXQud3JpdGUoYEhUVFAvMS4xICR7dGFyZ2V0LnN0YXR1c30gJHtyZWFzb259XHJcbkNvbnRlbnQtTGVuZ3RoOiAwXHJcbkNvbm5lY3Rpb246IGNsb3NlXHJcblxyXG5gKQogICAgICBzb2NrZXQuZGVzdHJveSgpCiAgICAgIHJldHVybgogICAgfQogICAgY29uc3QgdHJhbnNwb3J0ID0gdGFyZ2V0LnNjaGVtZSA9PT0gJ2h0dHBzJyA/IGh0dHBzIDogaHR0cAogICAgY29uc3QgdXBIZWFkZXJzID0gY2xlYW5Gb3J3YXJkSGVhZGVycyhyZXEuaGVhZGVycywgdGFyZ2V0Lmhvc3RIZWFkZXIpCiAgICB1cEhlYWRlcnMudXBncmFkZSA9IHJlcS5oZWFkZXJzLnVwZ3JhZGUgfHwgJ3dlYnNvY2tldCcKICAgIGlmIChyZXEuaGVhZGVycy5jb25uZWN0aW9uKSB1cEhlYWRlcnMuY29ubmVjdGlvbiA9IHJlcS5oZWFkZXJzLmNvbm5lY3Rpb24KICAgIGNvbnN0IHVwID0gdHJhbnNwb3J0LnJlcXVlc3QoewogICAgICBob3N0bmFtZTogdGFyZ2V0LmNvbm5lY3RIb3N0LAogICAgICBwb3J0OiB0YXJnZXQucG9ydCwKICAgICAgbWV0aG9kOiByZXEubWV0aG9kLAogICAgICBwYXRoOiBwYXJ0cy51cHN0cmVhbVBhdGggKyAocGFydHMudXBzdHJlYW1RdWVyeSA/IGA/JHtwYXJ0cy51cHN0cmVhbVF1ZXJ5fWAgOiAnJyksCiAgICAgIGhlYWRlcnM6IHVwSGVhZGVycywKICAgICAgc2VydmVybmFtZTogdGFyZ2V0LnNlcnZlcm5hbWUsCiAgICAgIHJlamVjdFVuYXV0aG9yaXplZDogZmFsc2UsCiAgICB9KQogICAgdXAub24oJ3VwZ3JhZGUnLCAodXBSZXMsIHVwU29ja2V0LCB1cEhlYWQpID0+IHsKICAgICAgY29uc3QgbGluZXMgPSBbYEhUVFAvMS4xICR7dXBSZXMuc3RhdHVzQ29kZSB8fCAxMDF9ICR7dXBSZXMuc3RhdHVzTWVzc2FnZSB8fCAnU3dpdGNoaW5nIFByb3RvY29scyd9YF0KICAgICAgZm9yIChjb25zdCBba2V5LCB2YWx1ZV0gb2YgT2JqZWN0LmVudHJpZXModXBSZXMuaGVhZGVycykpIHsKICAgICAgICBpZiAodmFsdWUgPT09IHVuZGVmaW5lZCkgY29udGludWUKICAgICAgICBpZiAoQXJyYXkuaXNBcnJheSh2YWx1ZSkpIGZvciAoY29uc3QgdiBvZiB2YWx1ZSkgbGluZXMucHVzaChgJHtrZXl9OiAke3Z9YCkKICAgICAgICBlbHNlIGxpbmVzLnB1c2goYCR7a2V5fTogJHt2YWx1ZX1gKQogICAgICB9CiAgICAgIGxpbmVzLnB1c2goJycsICcnKQogICAgICBzb2NrZXQud3JpdGUobGluZXMuam9pbignXHJcbicpKQogICAgICBpZiAodXBIZWFkPy5sZW5ndGgpIHNvY2tldC53cml0ZSh1cEhlYWQpCiAgICAgIGlmIChoZWFkPy5sZW5ndGgpIHVwU29ja2V0LndyaXRlKGhlYWQpCiAgICAgIHVwU29ja2V0LnBpcGUoc29ja2V0KQogICAgICBzb2NrZXQucGlwZSh1cFNvY2tldCkKICAgICAgdXBTb2NrZXQub24oJ2Vycm9yJywgKCkgPT4gc29ja2V0LmRlc3Ryb3koKSkKICAgICAgc29ja2V0Lm9uKCdlcnJvcicsICgpID0+IHVwU29ja2V0LmRlc3Ryb3koKSkKICAgIH0pCiAgICB1cC5vbigncmVzcG9uc2UnLCByZXMgPT4gewogICAgICBjb25zdCBsaW5lcyA9IFtgSFRUUC8xLjEgJHtyZXMuc3RhdHVzQ29kZX0gJHtyZXMuc3RhdHVzTWVzc2FnZX1gXQogICAgICBmb3IgKGNvbnN0IFtrZXksIHZhbHVlXSBvZiBPYmplY3QuZW50cmllcyhyZXMuaGVhZGVycykpIHsKICAgICAgICBpZiAodmFsdWUgPT09IHVuZGVmaW5lZCkgY29udGludWUKICAgICAgICBpZiAoQXJyYXkuaXNBcnJheSh2YWx1ZSkpIGZvciAoY29uc3QgdiBvZiB2YWx1ZSkgbGluZXMucHVzaChgJHtrZXl9OiAke3Z9YCkKICAgICAgICBlbHNlIGxpbmVzLnB1c2goYCR7a2V5fTogJHt2YWx1ZX1gKQogICAgICB9CiAgICAgIGxpbmVzLnB1c2goJycsICcnKQogICAgICBzb2NrZXQud3JpdGUobGluZXMuam9pbignXHJcbicpKQogICAgICByZXMucGlwZShzb2NrZXQpCiAgICAgIHJlcy5vbignZW5kJywgKCkgPT4gc29ja2V0LmVuZCgpKQogICAgfSkKICAgIHVwLm9uKCdlcnJvcicsICgpID0+IHsKICAgICAgdHJ5IHsgc29ja2V0LndyaXRlKCdIVFRQLzEuMSA1MDIgQmFkIEdhdGV3YXlcclxuQ29udGVudC1MZW5ndGg6IDBcclxuQ29ubmVjdGlvbjogY2xvc2VcclxuXHJcbicpIH0gY2F0Y2gge30KICAgICAgc29ja2V0LmRlc3Ryb3koKQogICAgfSkKICAgIHVwLnNldFRpbWVvdXQoODAwMCwgKCkgPT4gdXAuZGVzdHJveShuZXcgRXJyb3IoJ3VwZ3JhZGUgdGltZW91dCcpKSkKICAgIHVwLmVuZCgpCiAgfSBjYXRjaCB7CiAgICB0cnkgeyBzb2NrZXQuZGVzdHJveSgpIH0gY2F0Y2gge30KICB9Cn0pCgpzZXJ2ZXIubGlzdGVuKExJU1RFTl9QT1JULCAnMTI3LjAuMC4xJywgKCkgPT4gewogIGNvbnNvbGUubG9nKGBEU0ggTEFOIHByb3h5IGxpc3RlbmluZyBvbiBodHRwOi8vMTI3LjAuMC4xOiR7TElTVEVOX1BPUlR9YCkKICBsb2dMaW5lKGBsaXN0ZW5pbmcgb24gMTI3LjAuMC4xOiR7TElTVEVOX1BPUlR9YCkKfSkK'
const EMBEDDED_PROXY_SCRIPT = 'aW1wb3J0IGh0dHAgZnJvbSAnbm9kZTpodHRwJwppbXBvcnQgeyBzcGF3blN5bmMgfSBmcm9tICdub2RlOmNoaWxkX3Byb2Nlc3MnCmltcG9ydCB7IGNyZWF0ZUhtYWMsIHJhbmRvbUJ5dGVzLCB0aW1pbmdTYWZlRXF1YWwgfSBmcm9tICdub2RlOmNyeXB0bycKaW1wb3J0IHsgZXhpc3RzU3luYywgcmVhZEZpbGVTeW5jLCBzdGF0U3luYywgd2F0Y2hGaWxlLCB3cml0ZUZpbGVTeW5jIH0gZnJvbSAnbm9kZTpmcycKaW1wb3J0IHsgaG9tZWRpciB9IGZyb20gJ25vZGU6b3MnCmltcG9ydCB7IGpvaW4gfSBmcm9tICdub2RlOnBhdGgnCgpjb25zdCBUQVJHRVRfSE9TVCA9ICcxMjcuMC4wLjEnCmNvbnN0IExJU1RFTl9QT1JUID0gNjM2MDAKY29uc3QgRkFMTEJBQ0tfUE9SVCA9IDYzNTY3CmNvbnN0IFdFQl9JTkZPX1BBVEggPSBqb2luKGhvbWVkaXIoKSwgJy5kc2gnLCAnZHNoLXdlYi1pbmZvLmpzb24nKQpjb25zdCBTSE9SVF9UT0tFTl9QQVRIID0gam9pbihob21lZGlyKCksICcuZHNoJywgJ2RzaC13ZWItc2hvcnQtdG9rZW5zLmpzb24nKQpjb25zdCBTRUNSRVRfUEFUSCA9IGpvaW4oaG9tZWRpcigpLCAnLmRzaCcsICdkc2gtd2ViLXNob3J0LXNlY3JldCcpCmNvbnN0IFBBSVJJTkdfSVBfUEFUSCA9IGpvaW4oaG9tZWRpcigpLCAnLmRzaCcsICdkc2gtcGFpcmluZy1pcHMuanNvbicpCmNvbnN0IENPT0tJRSA9ICdkc2hfc2hvcnQnCmNvbnN0IFRFTVBfQ09PS0lFID0gJ2RzaF90ZW1wJwpjb25zdCBURU1QX0xJTktTX1BBVEggPSBqb2luKGhvbWVkaXIoKSwgJy5kc2gnLCAnZHNoLXdlYi10ZW1wLWxpbmtzLmpzb24nKQoKZnVuY3Rpb24gcG9ydEZyb21XZWJJbmZvKCkgewogIHRyeSB7CiAgICBjb25zdCBpbmZvID0gSlNPTi5wYXJzZShyZWFkRmlsZVN5bmMoV0VCX0lORk9fUEFUSCwgJ3V0ZjgnKSkKICAgIGNvbnN0IHBvcnQgPSBOdW1iZXIoaW5mbz8ucG9ydCkKICAgIHJldHVybiBwb3J0ID49IDEwMjQgJiYgcG9ydCA8PSA2NTUzNSA/IHBvcnQgOiAwCiAgfSBjYXRjaCB7CiAgICByZXR1cm4gMAogIH0KfQoKLy8gRFNIIHBpY2tzIGEgZnJlc2ggbG9jYWxob3N0IHBvcnQgZXZlcnkgdGltZSB0aGUgSG9zdCByZXN0YXJ0cy4gRGlzY292ZXIgdGhlCi8vIHBvcnQgb3duZWQgYnkgdGhlIGRzaC1kZXNrdG9wLWhvc3QgcHJvY2VzcyBpbnN0ZWFkIG9mIGhhcmRjb2RpbmcgaXQuCmZ1bmN0aW9uIGRpc2NvdmVyUG9ydCgpIHsKICBjb25zdCBmcm9tRmlsZSA9IHBvcnRGcm9tV2ViSW5mbygpCiAgaWYgKGZyb21GaWxlKSByZXR1cm4gZnJvbUZpbGUKICBpZiAocHJvY2Vzcy5wbGF0Zm9ybSAhPT0gJ3dpbjMyJykgcmV0dXJuIDAKICBjb25zdCBzY3JpcHQgPSBbCiAgICAiJHAgPSBHZXQtQ2ltSW5zdGFuY2UgV2luMzJfUHJvY2VzcyB8IFdoZXJlLU9iamVjdCB7ICRfLkNvbW1hbmRMaW5lIC1saWtlICcqZHNoLWRlc2t0b3AtaG9zdConIH0gfCBTZWxlY3QtT2JqZWN0IC1GaXJzdCAxIC1FeHBhbmRQcm9wZXJ0eSBQcm9jZXNzSWQiLAogICAgImlmICgkcCkgeyBHZXQtTmV0VENQQ29ubmVjdGlvbiAtU3RhdGUgTGlzdGVuIC1Pd25pbmdQcm9jZXNzICRwIC1FcnJvckFjdGlvbiBTaWxlbnRseUNvbnRpbnVlIHwgV2hlcmUtT2JqZWN0IHsgJF8uTG9jYWxBZGRyZXNzIC1pbiBAKCcxMjcuMC4wLjEnLCcwLjAuMC4wJywnOjoxJykgfSB8IFNlbGVjdC1PYmplY3QgLUZpcnN0IDEgLUV4cGFuZFByb3BlcnR5IExvY2FsUG9ydCB9IiwKICBdLmpvaW4oJzsgJykKICBjb25zdCByZXN1bHQgPSBzcGF3blN5bmMoJ3Bvd2Vyc2hlbGwuZXhlJywgWyctTm9Qcm9maWxlJywgJy1Ob25JbnRlcmFjdGl2ZScsICctQ29tbWFuZCcsIHNjcmlwdF0sIHsKICAgIGVuY29kaW5nOiAndXRmOCcsCiAgICB0aW1lb3V0OiA1MDAwLAogICAgd2luZG93c0hpZGU6IHRydWUsCiAgfSkKICBjb25zdCBwb3J0ID0gTnVtYmVyKChyZXN1bHQuc3Rkb3V0ID8/ICcnKS50cmltKCkuc3BsaXQoL1xyP1xuLykubWFwKGxpbmUgPT4gbGluZS50cmltKCkpLmZpbmQobGluZSA9PiAvXlxkKyQvLnRlc3QobGluZSkpKQogIHJldHVybiBwb3J0ID49IDEwMjQgJiYgcG9ydCA8PSA2NTUzNSA/IHBvcnQgOiAwCn0KCmxldCB0YXJnZXRQb3J0ID0gTnVtYmVyKHByb2Nlc3MuZW52LkRTSF9UQVJHRVRfUE9SVCkgfHwgZGlzY292ZXJQb3J0KCkgfHwgRkFMTEJBQ0tfUE9SVApjb25zb2xlLmxvZyhgRFNIIG9yaWdpbiBwcm94eSB0YXJnZXQ6ICR7VEFSR0VUX0hPU1R9OiR7dGFyZ2V0UG9ydH1gKQoKZnVuY3Rpb24gc2V0VGFyZ2V0UG9ydChwb3J0LCBzb3VyY2UpIHsKICBjb25zdCBuZXh0ID0gTnVtYmVyKHBvcnQpCiAgaWYgKCFOdW1iZXIuaXNJbnRlZ2VyKG5leHQpIHx8IG5leHQgPCAxMDI0IHx8IG5leHQgPiA2NTUzNSkgcmV0dXJuIGZhbHNlCiAgaWYgKG5leHQgPT09IHRhcmdldFBvcnQpIHJldHVybiBmYWxzZQogIHRhcmdldFBvcnQgPSBuZXh0CiAgY29uc29sZS5sb2coYERTSCBvcmlnaW4gcHJveHkgdGFyZ2V0IGNoYW5nZWQgdG8gJHtUQVJHRVRfSE9TVH06JHt0YXJnZXRQb3J0fSAoJHtzb3VyY2V9KWApCiAgcmV0dXJuIHRydWUKfQoKLy8gRXZlbnQtZHJpdmVuOiBvbmx5IHJlLXJlYWQgdGhlIHBvcnQgd2hlbiB0aGUgcGx1Z2luIGFjdHVhbGx5IHJld3JpdGVzCi8vIGRzaC13ZWItaW5mby5qc29uLiBObyAxNS1zZWNvbmQgcG9sbGluZyBsb29wIGFuZCBubyByZXBlYXRlZCBQb3dlclNoZWxsIGRpc2NvdmVyeS4Kd2F0Y2hGaWxlKFdFQl9JTkZPX1BBVEgsIHsgaW50ZXJ2YWw6IDEwMDAgfSwgKCkgPT4gewogIHNldFRhcmdldFBvcnQocG9ydEZyb21XZWJJbmZvKCksICd3ZWItaW5mbycpCn0pCgpmdW5jdGlvbiBjbGVhbkhlYWRlcnMoaGVhZGVycykgewogIGNvbnN0IG91dCA9IHsgLi4uaGVhZGVycyB9CiAgLy8gS2VlcCBvcmlnaW4gcmVzcG9uc2VzIHVuY29tcHJlc3NlZCBzbyB0aGUgYW5vbnltb3VzIGxvZ2luIHBhZ2UgY2FuIGJlIHJld3JpdHRlbi4KICBkZWxldGUgb3V0WydhY2NlcHQtZW5jb2RpbmcnXQogIGNvbnN0IGluY29taW5nSG9zdCA9IFN0cmluZyhoZWFkZXJzLmhvc3QgPz8gJycpCiAgY29uc3QgYXV0aG9yaXR5ID0gaW5jb21pbmdIb3N0LnNwbGl0KCc6JylbMF0udG9Mb3dlckNhc2UoKQogIGNvbnN0IGlzTG9jYWwgPSAhYXV0aG9yaXR5IHx8IGF1dGhvcml0eSA9PT0gJ2xvY2FsaG9zdCcgfHwgYXV0aG9yaXR5ID09PSAnMTI3LjAuMC4xJyB8fCBhdXRob3JpdHkgPT09ICc6OjEnCiAgY29uc3QgaXNEaXJlY3RPcmlnaW4gPSBpbmNvbWluZ0hvc3QgPT09IGAke1RBUkdFVF9IT1NUfToke3RhcmdldFBvcnR9YAogIGlmICghaXNMb2NhbCAmJiAhaXNEaXJlY3RPcmlnaW4pIHsKICAgIC8vIFByZXNlcnZlIHRoZSBwdWJsaWMgYXV0aG9yaXR5IGZyb20gdGhlIHR1bm5lbCBIb3N0IGhlYWRlci4gRFNIIGNoZWNrcyB0aGUKICAgIC8vIEhvc3QgaGVhZGVyIGFnYWluc3QgdGhlIGFkdmVydGlzZWQgVVJMIGR1cmluZyBRUi9wYWlyaW5nIGV4Y2hhbmdlLCBhbmQKICAgIC8vIHRydXN0ZWRIb3N0cyBhZG1pdHMgdGhlIGNvbmZpZ3VyZWQgcHVibGljIGhvc3RuYW1lLgogICAgb3V0Lmhvc3QgPSBpbmNvbWluZ0hvc3QKICAgIGlmIChvdXQub3JpZ2luKSBvdXQub3JpZ2luID0gYGh0dHBzOi8vJHtpbmNvbWluZ0hvc3R9YAogIH0gZWxzZSB7CiAgICBvdXQuaG9zdCA9IGAke1RBUkdFVF9IT1NUfToke3RhcmdldFBvcnR9YAogICAgaWYgKG91dC5vcmlnaW4pIG91dC5vcmlnaW4gPSBgaHR0cDovLyR7b3V0Lmhvc3R9YAogIH0KICByZXR1cm4gb3V0Cn0KCmZ1bmN0aW9uIGNsaWVudElwKHJlcSkgewogIGNvbnN0IGNmID0gU3RyaW5nKHJlcS5oZWFkZXJzWydjZi1jb25uZWN0aW5nLWlwJ10gPz8gJycpLnRyaW0oKQogIGlmIChjZikgcmV0dXJuIGNmCiAgY29uc3QgZm9yd2FyZGVkID0gU3RyaW5nKHJlcS5oZWFkZXJzWyd4LWZvcndhcmRlZC1mb3InXSA/PyAnJykuc3BsaXQoJywnKVswXS50cmltKCkKICBpZiAoZm9yd2FyZGVkKSByZXR1cm4gZm9yd2FyZGVkCiAgcmV0dXJuIFN0cmluZyhyZXEuc29ja2V0Py5yZW1vdGVBZGRyZXNzID8/ICcnKS5yZXBsYWNlKC9eOjpmZmZmOi8sICcnKSB8fCBudWxsCn0KCmZ1bmN0aW9uIHBhdGNoUGFpcmluZ0lwKGJvZHksIGlwLCByZXEpIHsKICB0cnkgewogICAgY29uc3QgdmFsdWUgPSBKU09OLnBhcnNlKGJvZHkpCiAgICBpZiAodmFsdWUgJiYgdHlwZW9mIHZhbHVlID09PSAnb2JqZWN0JyAmJiAnc291cmNlSXAnIGluIHZhbHVlKSB7CiAgICAgIGlmIChpcCAmJiAhL14oMTI3XC58OjoxfGxvY2FsaG9zdCkvaS50ZXN0KGlwKSkgdmFsdWUuc291cmNlSXAgPSBpcAogICAgICBjb25zdCBob3N0ID0gU3RyaW5nKHJlcT8uaGVhZGVycz8uaG9zdCA/PyAnJykKICAgICAgaWYgKHR5cGVvZiB2YWx1ZS5hdXRob3JpdHkgPT09ICdzdHJpbmcnICYmIHZhbHVlLmF1dGhvcml0eS5zdGFydHNXaXRoKCdodHRwOi8vJykgJiYgaG9zdCkgewogICAgICAgIHZhbHVlLmF1dGhvcml0eSA9IGBodHRwczovLyR7aG9zdH1gCiAgICAgIH0KICAgICAgcmV0dXJuIEpTT04uc3RyaW5naWZ5KHZhbHVlKQogICAgfQogIH0gY2F0Y2gge30KICByZXR1cm4gYm9keQp9CgpmdW5jdGlvbiByZWFkUGFpcmluZ0lwcygpIHsKICB0cnkgewogICAgY29uc3QgZGF0YSA9IEpTT04ucGFyc2UocmVhZEZpbGVTeW5jKFBBSVJJTkdfSVBfUEFUSCwgJ3V0ZjgnKSkKICAgIHJldHVybiBkYXRhICYmIHR5cGVvZiBkYXRhID09PSAnb2JqZWN0JyAmJiAhQXJyYXkuaXNBcnJheShkYXRhKSA/IGRhdGEgOiB7fQogIH0gY2F0Y2ggewogICAgcmV0dXJuIHt9CiAgfQp9CgpmdW5jdGlvbiBzYXZlUGFpcmluZ0lwKHJlcXVlc3RCb2R5LCByZXNwb25zZUJvZHksIGlwLCByZXEpIHsKICBpZiAoIWlwIHx8IC9eKDEyN1wufDo6MXxsb2NhbGhvc3QpL2kudGVzdChpcCkpIHJldHVybgogIGxldCBpZCA9ICcnCiAgbGV0IGNvZGUgPSAnJwogIHRyeSB7CiAgICBpZCA9IFN0cmluZyhKU09OLnBhcnNlKHJlcXVlc3RCb2R5KT8uaWQgPz8gJycpCiAgICBjb2RlID0gU3RyaW5nKEpTT04ucGFyc2UocmVzcG9uc2VCb2R5KT8uY29kZSA/PyAnJykKICB9IGNhdGNoIHt9CiAgaWYgKCFpZCAmJiAhY29kZSkgcmV0dXJuCiAgY29uc3QgbWFwID0gcmVhZFBhaXJpbmdJcHMoKQogIGNvbnN0IGN1dG9mZiA9IERhdGUubm93KCkgLSAzMCAqIDYwICogMTAwMAogIGZvciAoY29uc3QgW2tleSwgZW50cnldIG9mIE9iamVjdC5lbnRyaWVzKG1hcCkpIHsKICAgIGlmICghZW50cnk/LmF0IHx8IGVudHJ5LmF0IDwgY3V0b2ZmKSBkZWxldGUgbWFwW2tleV0KICB9CiAgY29uc3QgaG9zdCA9IFN0cmluZyhyZXE/LmhlYWRlcnM/Lmhvc3QgPz8gJycpCiAgY29uc3QgZW50cnkgPSB7IGNvZGUsIGlwLCBhdXRob3JpdHk6IGhvc3QgPyBgaHR0cHM6Ly8ke2hvc3R9YCA6ICcnLCBhdDogRGF0ZS5ub3coKSB9CiAgaWYgKGlkKSBtYXBbaWRdID0gZW50cnkKICBpZiAoY29kZSAmJiBjb2RlICE9PSBpZCkgbWFwW2NvZGVdID0gZW50cnkKICB3cml0ZUZpbGVTeW5jKFBBSVJJTkdfSVBfUEFUSCwgSlNPTi5zdHJpbmdpZnkobWFwKSkKfQoKZnVuY3Rpb24gc2VjcmV0KCkgewogIHRyeSB7CiAgICBjb25zdCB2YWx1ZSA9IHJlYWRGaWxlU3luYyhTRUNSRVRfUEFUSCwgJ3V0ZjgnKS50cmltKCkKICAgIGlmICh2YWx1ZSkgcmV0dXJuIHZhbHVlCiAgfSBjYXRjaCB7fQogIGNvbnN0IHZhbHVlID0gcmFuZG9tQnl0ZXMoMzIpLnRvU3RyaW5nKCdoZXgnKQogIHRyeSB7IHdyaXRlRmlsZVN5bmMoU0VDUkVUX1BBVEgsIHZhbHVlKSB9IGNhdGNoIHt9CiAgcmV0dXJuIHZhbHVlCn0KCmNvbnN0IFNJR05JTkdfU0VDUkVUID0gc2VjcmV0KCkKCmZ1bmN0aW9uIHNob3J0U3RhdGUoKSB7CiAgbGV0IHRva2VucyA9IFtdCiAgdHJ5IHsKICAgIGNvbnN0IHBhcnNlZCA9IEpTT04ucGFyc2UocmVhZEZpbGVTeW5jKFNIT1JUX1RPS0VOX1BBVEgsICd1dGY4JykpCiAgICB0b2tlbnMgPSBBcnJheS5pc0FycmF5KHBhcnNlZD8udG9rZW5zKSA/IHBhcnNlZC50b2tlbnMgOiBbXQogIH0gY2F0Y2gge30KICBjb25zdCBub3cgPSBEYXRlLm5vdygpCiAgcmV0dXJuIHsKICAgIGFsbDogdG9rZW5zLAogICAgdG9rZW5zOiB0b2tlbnMuZmlsdGVyKGl0ZW0gPT4gaXRlbSAmJiBpdGVtLmFjdGl2ZSAhPT0gZmFsc2UgJiYgL15cZHs1fSQvLnRlc3QoU3RyaW5nKGl0ZW0uY29kZSkpICYmICghaXRlbS5leHBpcmVzQXQgfHwgRGF0ZS5wYXJzZShpdGVtLmV4cGlyZXNBdCkgPiBub3cpKSwKICB9Cn0KCmZ1bmN0aW9uIHNpZ25hdHVyZShjb2RlKSB7CiAgcmV0dXJuIGNyZWF0ZUhtYWMoJ3NoYTI1NicsIFNJR05JTkdfU0VDUkVUKS51cGRhdGUoU3RyaW5nKGNvZGUpKS5kaWdlc3QoJ2hleCcpCn0KCmZ1bmN0aW9uIGNvb2tpZVZhbHVlKGNvZGUpIHsKICByZXR1cm4gYCR7Y29kZX0uJHtzaWduYXR1cmUoY29kZSl9YAp9CgpmdW5jdGlvbiB0b2tlbkZvclJlcXVlc3QocmVxLCBzdGF0ZSkgewogIGNvbnN0IHJhdyA9IFN0cmluZyhyZXEuaGVhZGVycy5jb29raWUgPz8gJycpCiAgY29uc3QgbWF0Y2ggPSByYXcuc3BsaXQoJzsnKS5tYXAocGFydCA9PiBwYXJ0LnRyaW0oKSkuZmluZChwYXJ0ID0+IHBhcnQuc3RhcnRzV2l0aChgJHtDT09LSUV9PWApKQogIGlmICghbWF0Y2gpIHJldHVybiBudWxsCiAgbGV0IHZhbHVlCiAgdHJ5IHsgdmFsdWUgPSBkZWNvZGVVUklDb21wb25lbnQobWF0Y2guc2xpY2UoQ09PS0lFLmxlbmd0aCArIDEpKSB9IGNhdGNoIHsgcmV0dXJuIG51bGwgfQogIGNvbnN0IFtjb2RlLCBzaWddID0gdmFsdWUuc3BsaXQoJy4nKQogIGlmICghL15cZHs1fSQvLnRlc3QoY29kZSA/PyAnJykgfHwgIXNpZykgcmV0dXJuIG51bGwKICBjb25zdCBleHBlY3RlZCA9IEJ1ZmZlci5mcm9tKHNpZ25hdHVyZShjb2RlKSkKICBjb25zdCBnaXZlbiA9IEJ1ZmZlci5mcm9tKHNpZykKICBpZiAoZXhwZWN0ZWQubGVuZ3RoICE9PSBnaXZlbi5sZW5ndGggfHwgIXRpbWluZ1NhZmVFcXVhbChleHBlY3RlZCwgZ2l2ZW4pKSByZXR1cm4gbnVsbAogIHJldHVybiBzdGF0ZS50b2tlbnMuZmluZChpdGVtID0+IGl0ZW0uY29kZSA9PT0gY29kZSkgfHwgbnVsbAp9CgovLyBUcnVlLWV4cGlyeSBzaG9ydC10b2tlbiBzZXNzaW9uczogY29va2llIGJvdW5kIHRvIGEgc3BlY2lmaWMgZW50cnkgaWQgKyBjb2RlLAovLyB3aGlsZSBleHBpcnkgaXMgcmUtY2hlY2tlZCBmcm9tIHRoZSBlbnRyeSBmaWxlIG9uIGV2ZXJ5IHJlcXVlc3QuCmZ1bmN0aW9uIGVudHJ5U2hvcnRTaWduYXR1cmUoZW50cnkpIHsKICByZXR1cm4gY3JlYXRlSG1hYygnc2hhMjU2JywgU0lHTklOR19TRUNSRVQpLnVwZGF0ZShgc2hvcnQtc2Vzc2lvbnwke2VudHJ5LmlkfXwke2VudHJ5LmNvZGV9YCkuZGlnZXN0KCdoZXgnKQp9CgpmdW5jdGlvbiBlbnRyeVNob3J0Q29va2llVmFsdWUoZW50cnkpIHsKICByZXR1cm4gYCR7ZW50cnkuaWR9LiR7ZW50cnlTaG9ydFNpZ25hdHVyZShlbnRyeSl9YAp9CgpmdW5jdGlvbiBzaG9ydFNlc3Npb25Gb3JSZXF1ZXN0KHJlcSwgc3RhdGUpIHsKICBjb25zdCByYXcgPSBTdHJpbmcocmVxLmhlYWRlcnMuY29va2llID8/ICcnKQogIGNvbnN0IHBhcnQgPSByYXcuc3BsaXQoJzsnKS5tYXAocyA9PiBzLnRyaW0oKSkuZmluZChzID0+IHMuc3RhcnRzV2l0aChgJHtDT09LSUV9PWApKQogIGlmICghcGFydCkgcmV0dXJuIHsgZW50cnk6IG51bGwsIGJhZENvb2tpZTogZmFsc2UgfQogIGxldCB2YWx1ZQogIHRyeSB7IHZhbHVlID0gZGVjb2RlVVJJQ29tcG9uZW50KHBhcnQuc2xpY2UoQ09PS0lFLmxlbmd0aCArIDEpKSB9IGNhdGNoIHsgcmV0dXJuIHsgZW50cnk6IG51bGwsIGJhZENvb2tpZTogdHJ1ZSB9IH0KICBjb25zdCBkb3QgPSB2YWx1ZS5pbmRleE9mKCcuJykKICBpZiAoZG90IDw9IDApIHJldHVybiB7IGVudHJ5OiBudWxsLCBiYWRDb29raWU6IHRydWUgfQogIGNvbnN0IGlkID0gdmFsdWUuc2xpY2UoMCwgZG90KQogIGNvbnN0IHNpZyA9IHZhbHVlLnNsaWNlKGRvdCArIDEpCiAgY29uc3QgZW50cnkgPSAoc3RhdGUuYWxsIHx8IFtdKS5maW5kKGl0ZW0gPT4gU3RyaW5nKGl0ZW0uaWQpID09PSBpZCkKICBpZiAoIWVudHJ5KSByZXR1cm4geyBlbnRyeTogbnVsbCwgYmFkQ29va2llOiB0cnVlIH0KICBjb25zdCBleHBlY3RlZCA9IEJ1ZmZlci5mcm9tKGVudHJ5U2hvcnRTaWduYXR1cmUoZW50cnkpLCAndXRmOCcpCiAgY29uc3QgZ2l2ZW4gPSBCdWZmZXIuZnJvbShzaWcsICd1dGY4JykKICBpZiAoZXhwZWN0ZWQubGVuZ3RoICE9PSBnaXZlbi5sZW5ndGggfHwgIXRpbWluZ1NhZmVFcXVhbChleHBlY3RlZCwgZ2l2ZW4pKSByZXR1cm4geyBlbnRyeTogbnVsbCwgYmFkQ29va2llOiB0cnVlIH0KICBpZiAoZW50cnkuYWN0aXZlID09PSBmYWxzZSB8fCAoZW50cnkuZXhwaXJlc0F0ICYmIERhdGUucGFyc2UoZW50cnkuZXhwaXJlc0F0KSA8PSBEYXRlLm5vdygpKSkgewogICAgcmV0dXJuIHsgZW50cnk6IG51bGwsIGJhZENvb2tpZTogdHJ1ZSB9CiAgfQogIHJldHVybiB7IGVudHJ5LCBjb29raWVWYWx1ZTogdmFsdWUsIGJhZENvb2tpZTogZmFsc2UgfQp9CgovLyAtLS0tIFRlbXBvcmFyeSBhY2Nlc3MgbGlua3MgKC9fX3RlbXAvPHNlY3JldD4pIC0tLS0KLy8gQnJvd3NlcnMgT05MWSBldmVyIHJlY2VpdmUgb3VyIEh0dHBPbmx5IGRzaF90ZW1wIGNvb2tpZSDigJQgbmV2ZXIgdGhlIGxvbmcgdG9rZW4KLy8gb3IgYSAzMC1kYXkgZHNoLWF1dGggY29va2llLiBVcHN0cmVhbSBzZXNzaW9uIGNvb2tpZXMgc3RheSBpbiBwcm94eSBtZW1vcnkgYW5kCi8vIGFyZSBpbmplY3RlZCBvbiBlYWNoIHJlcXVlc3QsIHNvIGV4cGlyeS9kaXNhYmxlL2RlbGV0ZSB0YWtlcyBlZmZlY3QgaW1tZWRpYXRlbHkuCmxldCB0ZW1wTGlua3NDYWNoZSA9IHsgbXRpbWVNczogLTEsIGl0ZW1zOiBbXSB9CmZ1bmN0aW9uIHJlYWRUZW1wTGlua3MoKSB7CiAgdHJ5IHsKICAgIGNvbnN0IHN0ID0gc3RhdFN5bmMoVEVNUF9MSU5LU19QQVRIKQogICAgaWYgKHN0Lm10aW1lTXMgIT09IHRlbXBMaW5rc0NhY2hlLm10aW1lTXMpIHsKICAgICAgY29uc3QgcGFyc2VkID0gSlNPTi5wYXJzZShyZWFkRmlsZVN5bmMoVEVNUF9MSU5LU19QQVRILCAndXRmOCcpKQogICAgICB0ZW1wTGlua3NDYWNoZSA9IHsgbXRpbWVNczogc3QubXRpbWVNcywgaXRlbXM6IEFycmF5LmlzQXJyYXkocGFyc2VkPy5pdGVtcykgPyBwYXJzZWQuaXRlbXMgOiBbXSB9CiAgICB9CiAgICByZXR1cm4gdGVtcExpbmtzQ2FjaGUuaXRlbXMKICB9IGNhdGNoIHsKICAgIHJldHVybiBbXQogIH0KfQoKZnVuY3Rpb24gdGVtcFNpZ25hdHVyZShsaW5rKSB7CiAgcmV0dXJuIGNyZWF0ZUhtYWMoJ3NoYTI1NicsIFNJR05JTkdfU0VDUkVUKS51cGRhdGUoJ3RlbXAtbGluay1zZXNzaW9ufCcgKyBTdHJpbmcobGluay50b2tlbikpLmRpZ2VzdCgnaGV4JykKfQoKZnVuY3Rpb24gdGVtcENvb2tpZVZhbHVlKGxpbmspIHsKICByZXR1cm4gYCR7bGluay5pZH0uJHt0ZW1wU2lnbmF0dXJlKGxpbmspfWAKfQoKZnVuY3Rpb24gdGVtcENvb2tpZUhlYWRlcihsaW5rKSB7CiAgY29uc3QgbWF4QWdlID0gTWF0aC5tYXgoMSwgTWF0aC5mbG9vcigoRGF0ZS5wYXJzZShsaW5rLmV4cGlyZXNBdCkgLSBEYXRlLm5vdygpKSAvIDEwMDApKQogIHJldHVybiBgJHtURU1QX0NPT0tJRX09JHtlbmNvZGVVUklDb21wb25lbnQodGVtcENvb2tpZVZhbHVlKGxpbmspKX07IFBhdGg9LzsgSHR0cE9ubHk7IFNlY3VyZTsgU2FtZVNpdGU9TGF4OyBNYXgtQWdlPSR7bWF4QWdlfWAKfQoKY29uc3QgdGVtcENsZWFyQ29va2llSGVhZGVyID0gKCkgPT4gYCR7VEVNUF9DT09LSUV9PTsgUGF0aD0vOyBIdHRwT25seTsgU2VjdXJlOyBTYW1lU2l0ZT1MYXg7IE1heC1BZ2U9MGAKY29uc3Qgc2hvcnRDbGVhckNvb2tpZUhlYWRlciA9ICgpID0+IGAke0NPT0tJRX09OyBQYXRoPS87IEh0dHBPbmx5OyBTZWN1cmU7IFNhbWVTaXRlPUxheDsgTWF4LUFnZT0wYAoKZnVuY3Rpb24gcmVzcG9uZFNob3J0SW52YWxpZChyZXEsIHJlcykgewogIHJlcy53cml0ZUhlYWQoNDAxLCB7CiAgICAnY29udGVudC10eXBlJzogJ3RleHQvcGxhaW47IGNoYXJzZXQ9dXRmLTgnLAogICAgJ2NhY2hlLWNvbnRyb2wnOiAnbm8tc3RvcmUnLAogICAgJ3NldC1jb29raWUnOiBzaG9ydENsZWFyQ29va2llSGVhZGVyKCksCiAgfSkKICByZXMuZW5kKCdzaG9ydC10b2tlbi1leHBpcmVkLW9yLWludmFsaWQnKQp9CgpmdW5jdGlvbiB0ZW1wU2Vzc2lvbkZvclJlcXVlc3QocmVxKSB7CiAgY29uc3QgcmF3ID0gU3RyaW5nKHJlcS5oZWFkZXJzLmNvb2tpZSA/PyAnJykKICBjb25zdCBwYXJ0ID0gcmF3LnNwbGl0KCc7JykubWFwKHMgPT4gcy50cmltKCkpLmZpbmQocyA9PiBzLnN0YXJ0c1dpdGgoYCR7VEVNUF9DT09LSUV9PWApKQogIGlmICghcGFydCkgcmV0dXJuIHsgbGluazogbnVsbCwgYmFkQ29va2llOiBmYWxzZSB9CiAgbGV0IHZhbHVlCiAgdHJ5IHsgdmFsdWUgPSBkZWNvZGVVUklDb21wb25lbnQocGFydC5zbGljZShURU1QX0NPT0tJRS5sZW5ndGggKyAxKSkgfSBjYXRjaCB7IHJldHVybiB7IGxpbms6IG51bGwsIGJhZENvb2tpZTogdHJ1ZSB9IH0KICBjb25zdCBkb3QgPSB2YWx1ZS5pbmRleE9mKCcuJykKICBpZiAoZG90IDw9IDApIHJldHVybiB7IGxpbms6IG51bGwsIGJhZENvb2tpZTogdHJ1ZSB9CiAgY29uc3QgaWQgPSB2YWx1ZS5zbGljZSgwLCBkb3QpCiAgY29uc3Qgc2lnID0gdmFsdWUuc2xpY2UoZG90ICsgMSkKICBjb25zdCBsaW5rID0gcmVhZFRlbXBMaW5rcygpLmZpbmQoaXRlbSA9PiBTdHJpbmcoaXRlbS5pZCkgPT09IGlkKQogIGlmICghbGluaykgcmV0dXJuIHsgbGluazogbnVsbCwgYmFkQ29va2llOiB0cnVlIH0KICBjb25zdCBleHBlY3RlZCA9IEJ1ZmZlci5mcm9tKHRlbXBTaWduYXR1cmUobGluayksICd1dGY4JykKICBjb25zdCBnaXZlbiA9IEJ1ZmZlci5mcm9tKHNpZywgJ3V0ZjgnKQogIGlmIChleHBlY3RlZC5sZW5ndGggIT09IGdpdmVuLmxlbmd0aCB8fCAhdGltaW5nU2FmZUVxdWFsKGV4cGVjdGVkLCBnaXZlbikpIHJldHVybiB7IGxpbms6IG51bGwsIGJhZENvb2tpZTogdHJ1ZSB9CiAgaWYgKGxpbmsuYWN0aXZlID09PSBmYWxzZSB8fCAhbGluay5leHBpcmVzQXQgfHwgRGF0ZS5wYXJzZShsaW5rLmV4cGlyZXNBdCkgPD0gRGF0ZS5ub3coKSkgewogICAgcmV0dXJuIHsgbGluazogbnVsbCwgYmFkQ29va2llOiB0cnVlIH0KICB9CiAgcmV0dXJuIHsgbGluaywgY29va2llVmFsdWU6IHZhbHVlLCBiYWRDb29raWU6IGZhbHNlIH0KfQoKZnVuY3Rpb24gbWFya1RlbXBWaXNpdGVkKGxpbmtJZCkgewogIHRyeSB7CiAgICBjb25zdCBwYXJzZWQgPSBKU09OLnBhcnNlKHJlYWRGaWxlU3luYyhURU1QX0xJTktTX1BBVEgsICd1dGY4JykpCiAgICBjb25zdCBpdGVtcyA9IEFycmF5LmlzQXJyYXkocGFyc2VkPy5pdGVtcykgPyBwYXJzZWQuaXRlbXMgOiBbXQogICAgY29uc3QgaGl0ID0gaXRlbXMuZmluZChpdGVtID0+IFN0cmluZyhpdGVtLmlkKSA9PT0gU3RyaW5nKGxpbmtJZCkpCiAgICBpZiAoIWhpdCkgcmV0dXJuCiAgICBoaXQudmlzaXRzID0gKE51bWJlcihoaXQudmlzaXRzKSB8fCAwKSArIDEKICAgIGhpdC5sYXN0VmlzaXRlZEF0ID0gbmV3IERhdGUoKS50b0lTT1N0cmluZygpCiAgICB3cml0ZUZpbGVTeW5jKFRFTVBfTElOS1NfUEFUSCwgSlNPTi5zdHJpbmdpZnkoeyAuLi5wYXJzZWQsIGl0ZW1zIH0sIG51bGwsIDIpKQogICAgdGVtcExpbmtzQ2FjaGUgPSB7IG10aW1lTXM6IC0xLCBpdGVtczogW10gfQogIH0gY2F0Y2gge30KfQoKY29uc3QgdGVtcFVwc3RyZWFtQ29va2llcyA9IG5ldyBNYXAoKQoKZnVuY3Rpb24gbWludFVwc3RyZWFtQ29va2llKGNiKSB7CiAgY29uc3QgdG9rZW4gPSBsYXVuY2hUb2tlbigpCiAgaWYgKCF0b2tlbikgeyBjYihuZXcgRXJyb3IoJ2xhdW5jaC10b2tlbi11bmF2YWlsYWJsZScpLCBudWxsKTsgcmV0dXJuIH0KICBjb25zdCB1cHN0cmVhbUhvc3QgPSBgJHtUQVJHRVRfSE9TVH06JHt0YXJnZXRQb3J0fWAKICBjb25zdCByZXEgPSBodHRwLnJlcXVlc3QoewogICAgaG9zdDogJzEyNy4wLjAuMScsIHBvcnQ6IHRhcmdldFBvcnQsIG1ldGhvZDogJ0dFVCcsCiAgICBwYXRoOiAnLz90b2tlbj0nICsgZW5jb2RlVVJJQ29tcG9uZW50KHRva2VuKSwKICAgIGhlYWRlcnM6IHsgaG9zdDogdXBzdHJlYW1Ib3N0LCBjb25uZWN0aW9uOiAnY2xvc2UnIH0sCiAgICB0aW1lb3V0OiA4MDAwLAogIH0sIHJlcyA9PiB7CiAgICBjb25zdCBzZXRDb29raWVzID0gcmVzLmhlYWRlcnNbJ3NldC1jb29raWUnXSA/PyBbXQogICAgY29uc3QgbGlzdCA9IEFycmF5LmlzQXJyYXkoc2V0Q29va2llcykgPyBzZXRDb29raWVzIDogW3NldENvb2tpZXNdCiAgICBjb25zdCBwYWlyID0gbGlzdC5tYXAoYyA9PiBTdHJpbmcoYykuc3BsaXQoJzsnKVswXSkuZmluZChjID0+IGMuc3RhcnRzV2l0aCgnZHNoLWF1dGgtJykpCiAgICByZXMucmVzdW1lKCkKICAgIHJlcy5vbignZW5kJywgKCkgPT4gewogICAgICBpZiAoIXBhaXIpIHsgY2IobmV3IEVycm9yKCdtaW50LWZhaWxlZC1zdGF0dXMtJyArIChyZXMuc3RhdHVzQ29kZSA/PyAwKSksIG51bGwpOyByZXR1cm4gfQogICAgICBjYihudWxsLCBwYWlyKQogICAgfSkKICB9KQogIHJlcS5vbigndGltZW91dCcsICgpID0+IHJlcS5kZXN0cm95KG5ldyBFcnJvcignbWludC10aW1lb3V0JykpKQogIHJlcS5vbignZXJyb3InLCBlcnIgPT4gY2IoZXJyLCBudWxsKSkKICByZXEuZW5kKCkKfQoKZnVuY3Rpb24gZW5zdXJlVXBzdHJlYW1Db29raWUobGlua0lkLCBjYikgewogIGlmICh0ZW1wVXBzdHJlYW1Db29raWVzLmhhcyhsaW5rSWQpKSB7IGNiKG51bGwsIHRlbXBVcHN0cmVhbUNvb2tpZXMuZ2V0KGxpbmtJZCkpOyByZXR1cm4gfQogIG1pbnRVcHN0cmVhbUNvb2tpZSgoZXJyLCBwYWlyKSA9PiB7CiAgICBpZiAocGFpcikgdGVtcFVwc3RyZWFtQ29va2llcy5zZXQobGlua0lkLCBwYWlyKQogICAgY2IoZXJyLCBwYWlyKQogIH0pCn0KCmZ1bmN0aW9uIHRlbXBVcHN0cmVhbUhlYWRlcnMocmVxLCBjb29raWVQYWlyKSB7CiAgY29uc3QgaCA9IGNsZWFuSGVhZGVycyhyZXEuaGVhZGVycykKICAvLyBQaW4gSG9zdCB0byBsb29wYmFjayBzbyB0aGUgdXBzdHJlYW0gZHNoLWF1dGggY29va2llJ3MgYXV0aG9yaXR5IG1hdGNoZXMKICAvLyBldmVyeSByZXF1ZXN0IGZvciB0aGlzIHRlbXAgc2Vzc2lvbiBhbmQgbG9vcGJhY2sgSG9zdCBpcyBhbHdheXMgdHJ1c3RlZC4KICBoLmhvc3QgPSBgJHtUQVJHRVRfSE9TVH06JHt0YXJnZXRQb3J0fWAKICBpZiAoaC5vcmlnaW4pIGgub3JpZ2luID0gYGh0dHA6Ly8ke2guaG9zdH1gCiAgaC5jb29raWUgPSBjb29raWVQYWlyCiAgcmV0dXJuIGgKfQoKZnVuY3Rpb24gc3RyaXBEc2hBdXRoRnJvbUhlYWRlcnMoaGVhZGVycykgewogIGNvbnN0IG91dCA9IHsgLi4uaGVhZGVycyB9CiAgaWYgKG91dFsnc2V0LWNvb2tpZSddKSB7CiAgICBjb25zdCBsaXN0ID0gKEFycmF5LmlzQXJyYXkob3V0WydzZXQtY29va2llJ10pID8gb3V0WydzZXQtY29va2llJ10gOiBbb3V0WydzZXQtY29va2llJ11dKQogICAgICAuZmlsdGVyKGMgPT4gIVN0cmluZyhjKS50cmltKCkudG9Mb3dlckNhc2UoKS5zdGFydHNXaXRoKCdkc2gtYXV0aC0nKSkKICAgIGlmIChsaXN0Lmxlbmd0aCkgb3V0WydzZXQtY29va2llJ10gPSBsaXN0CiAgICBlbHNlIGRlbGV0ZSBvdXRbJ3NldC1jb29raWUnXQogIH0KICByZXR1cm4gb3V0Cn0KCmZ1bmN0aW9uIHJlc3BvbmRUZW1wSW52YWxpZChyZXEsIHJlcykgewogIHJlcy53cml0ZUhlYWQoNDAxLCB7CiAgICAnY29udGVudC10eXBlJzogJ3RleHQvcGxhaW47IGNoYXJzZXQ9dXRmLTgnLAogICAgJ2NhY2hlLWNvbnRyb2wnOiAnbm8tc3RvcmUnLAogICAgJ3NldC1jb29raWUnOiB0ZW1wQ2xlYXJDb29raWVIZWFkZXIoKSwKICB9KQogIHJlcy5lbmQoJ3RlbXAtbGluay1leHBpcmVkLW9yLWludmFsaWQnKQp9CgpmdW5jdGlvbiBmb3J3YXJkV2l0aFRlbXBTZXNzaW9uKHJlcSwgcmVzLCBjYWNoZUtleSwgY29va2llUGFpciwgYWxsb3dSZXRyeSkgewogIGNvbnN0IHVwID0gaHR0cC5yZXF1ZXN0KHsKICAgIGhvc3RuYW1lOiBUQVJHRVRfSE9TVCwKICAgIHBvcnQ6IHRhcmdldFBvcnQsCiAgICBtZXRob2Q6IHJlcS5tZXRob2QsCiAgICBwYXRoOiByZXEudXJsLAogICAgaGVhZGVyczogdGVtcFVwc3RyZWFtSGVhZGVycyhyZXEsIGNvb2tpZVBhaXIpLAogIH0sIHVwUmVzID0+IHsKICAgIGlmICh1cFJlcy5zdGF0dXNDb2RlID09PSA0MDEgJiYgYWxsb3dSZXRyeSAmJiAocmVxLm1ldGhvZCA9PT0gJ0dFVCcgfHwgcmVxLm1ldGhvZCA9PT0gJ0hFQUQnKSkgewogICAgICB1cFJlcy5yZXN1bWUoKQogICAgICB0ZW1wVXBzdHJlYW1Db29raWVzLmRlbGV0ZShjYWNoZUtleSkKICAgICAgbWludFVwc3RyZWFtQ29va2llKChlcnIsIGZyZXNoUGFpcikgPT4gewogICAgICAgIGlmIChlcnIgfHwgIWZyZXNoUGFpcikgeyByZXNwb25kVGVtcEludmFsaWQocmVxLCByZXMpOyByZXR1cm4gfQogICAgICAgIHRlbXBVcHN0cmVhbUNvb2tpZXMuc2V0KGNhY2hlS2V5LCBmcmVzaFBhaXIpCiAgICAgICAgZm9yd2FyZFdpdGhUZW1wU2Vzc2lvbihyZXEsIHJlcywgY2FjaGVLZXksIGZyZXNoUGFpciwgZmFsc2UpCiAgICAgIH0pCiAgICAgIHJldHVybgogICAgfQogICAgY29uc3QgaGVhZGVycyA9IHN0cmlwRHNoQXV0aEZyb21IZWFkZXJzKHVwUmVzLmhlYWRlcnMpCiAgICByZXMud3JpdGVIZWFkKHVwUmVzLnN0YXR1c0NvZGUgPz8gNTAyLCBoZWFkZXJzKQogICAgdXBSZXMucGlwZShyZXMpCiAgfSkKICB1cC5vbignZXJyb3InLCBlcnIgPT4gewogICAgaWYgKCFyZXMuaGVhZGVyc1NlbnQpIHsKICAgICAgcmVzLndyaXRlSGVhZCg1MDIsIHsgJ2NvbnRlbnQtdHlwZSc6ICd0ZXh0L3BsYWluOyBjaGFyc2V0PXV0Zi04JyB9KQogICAgICByZXMuZW5kKGB0ZW1wIHByb3h5IGVycm9yOiAke2Vyci5tZXNzYWdlfWApCiAgICB9IGVsc2UgcmVzLmRlc3Ryb3koKQogIH0pCiAgcmVxLnBpcGUodXApCn0KCi8vIERTSCdzIG93biBjcmVkZW50aWFscyBhcmUgYWx0ZXJuYXRpdmUgYWNjZXNzIG1ldGhvZHM6IGEgdmFsaWQgRFNIIHNlc3Npb24KLy8gKG9idGFpbmVkIHZpYSBsb25nLXRva2VuIGxpbmssIGRldmljZSBwYWlyaW5nLCBvciBhIHByZXZpb3VzbHkgYWNjZXB0ZWQgc2hvcnQKLy8gdG9rZW4pIGlzIGVub3VnaCBvbiBpdHMgb3duLiBHZW5lcmF0aW5nIHNob3J0IHRva2VucyBtdXN0IG5vdCBmb3JjZSB0aG9zZQovLyB2aXNpdG9ycyB0byBlbnRlciBhIHNob3J0IHRva2VuIGFnYWluLgpmdW5jdGlvbiBoYXNEc2hBdXRoQ29va2llKHJlcSkgewogIHJldHVybiBTdHJpbmcocmVxLmhlYWRlcnMuY29va2llID8/ICcnKS5zcGxpdCgnOycpLnNvbWUocGFydCA9PiB7CiAgICBjb25zdCBuYW1lID0gcGFydC50cmltKCkuc3BsaXQoJz0nKVswXQogICAgcmV0dXJuIG5hbWUuc3RhcnRzV2l0aCgnZHNoLWF1dGgtJykgfHwgbmFtZS5zdGFydHNXaXRoKCdkc2gtcmVtb3RlLScpCiAgfSkKfQoKLy8gVGhlIGdhdGUgb25seSBwcm90ZWN0cyBhbm9ueW1vdXMgdmlzaXRvcnMgd2hlbiBhdCBsZWFzdCBvbmUgc2hvcnQgdG9rZW4gaXMKLy8gYWN0aXZlLiBMb25nLXRva2VuIGxpbmtzLCBkZXZpY2UgcGFpcmluZyBwYXRocywgYW5kIGV4aXN0aW5nIERTSCBzZXNzaW9ucwovLyBhbHdheXMgd29yayB3aXRob3V0IGEgc2hvcnQgdG9rZW4uCmZ1bmN0aW9uIGJ5cGFzc1Nob3J0VG9rZW4ocmVxLCB1cmwpIHsKICBpZiAoaGFzRHNoQXV0aENvb2tpZShyZXEpKSByZXR1cm4gdHJ1ZQogIGlmICh1cmwucGF0aG5hbWUgPT09ICcvJyAmJiBpc0N1cnJlbnRMYXVuY2hUb2tlbih1cmwuc2VhcmNoUGFyYW1zLmdldCgndG9rZW4nKSkpIHJldHVybiB0cnVlCiAgaWYgKC9eXC9wYWlyaW5nXC8vLnRlc3QodXJsLnBhdGhuYW1lKSkgcmV0dXJuIHRydWUKICByZXR1cm4gZmFsc2UKfQoKZnVuY3Rpb24gbGF1bmNoVG9rZW4oKSB7CiAgdHJ5IHsKICAgIHJldHVybiBTdHJpbmcoSlNPTi5wYXJzZShyZWFkRmlsZVN5bmMoV0VCX0lORk9fUEFUSCwgJ3V0ZjgnKSk/LnRva2VuID8/ICcnKS50cmltKCkKICB9IGNhdGNoIHsKICAgIHJldHVybiAnJwogIH0KfQoKLy8gQ29uc3RhbnQtdGltZSBjb21wYXJpc29uIGFnYWluc3QgdGhlIGN1cnJlbnQgcHVibGlzaGVkIGxhdW5jaCB0b2tlbi4KLy8gU3RhbGUvcm90YXRlZCB0b2tlbnMgbXVzdCBub3QgcGFzcyBldmVuIGlmIHRoZSBicm93c2VyIGhvbGRzIGFuIG9sZCBkc2gtYXV0aCBjb29raWUuCmZ1bmN0aW9uIGlzQ3VycmVudExhdW5jaFRva2VuKGNhbmRpZGF0ZSkgewogIGNvbnN0IGV4cGVjdGVkID0gbGF1bmNoVG9rZW4oKQogIGlmICghZXhwZWN0ZWQgfHwgdHlwZW9mIGNhbmRpZGF0ZSAhPT0gJ3N0cmluZycgfHwgIWNhbmRpZGF0ZSkgcmV0dXJuIGZhbHNlCiAgY29uc3QgYSA9IEJ1ZmZlci5mcm9tKGNhbmRpZGF0ZSwgJ3V0ZjgnKQogIGNvbnN0IGIgPSBCdWZmZXIuZnJvbShleHBlY3RlZCwgJ3V0ZjgnKQogIHJldHVybiBhLmxlbmd0aCA9PT0gYi5sZW5ndGggJiYgdGltaW5nU2FmZUVxdWFsKGEsIGIpCn0KCi8vIE91dGVyIGVkZ2UgaXMgQ2xvdWRmbGFyZSBIVFRQUyB3aGlsZSBsb2NhbCBwcm94eSBpcyBwbGFpbiBIVFRQLgpmdW5jdGlvbiBpc0V4dGVybmFsSHR0cHMocmVxKSB7CiAgaWYgKHJlcS5zb2NrZXQ/LmVuY3J5cHRlZCkgcmV0dXJuIHRydWUKICBpZiAoLyJzY2hlbWUiXHMqOlxzKiJodHRwcyIvaS50ZXN0KFN0cmluZyhyZXEuaGVhZGVyc1snY2YtdmlzaXRvciddID8/ICcnKSkpIHJldHVybiB0cnVlCiAgcmV0dXJuIFN0cmluZyhyZXEuaGVhZGVyc1sneC1mb3J3YXJkZWQtcHJvdG8nXSA/PyAnJykuc3BsaXQoJywnKVswXS50cmltKCkudG9Mb3dlckNhc2UoKSA9PT0gJ2h0dHBzJwp9CgpmdW5jdGlvbiB3aXRoU2VjdXJlQ29va2llVmFsdWUodmFsdWUpIHsKICBjb25zdCBsaXN0ID0gQXJyYXkuaXNBcnJheSh2YWx1ZSkgPyB2YWx1ZSA6IFt2YWx1ZV0KICByZXR1cm4gbGlzdC5tYXAoaXRlbSA9PiB7CiAgICBjb25zdCB0ZXh0ID0gU3RyaW5nKGl0ZW0pCiAgICByZXR1cm4gLztccypzZWN1cmUoPzpccyo7fFxzKiQpL2kudGVzdCh0ZXh0KSA/IHRleHQgOiBgJHt0ZXh0fTsgU2VjdXJlYAogIH0pCn0KCmZ1bmN0aW9uIHNlY3VyZUhlYWRlck1hcChzb3VyY2UpIHsKICBpZiAoIXNvdXJjZSkgcmV0dXJuIHNvdXJjZQogIGNvbnN0IG91dCA9IHsgLi4uc291cmNlIH0KICBmb3IgKGNvbnN0IGtleSBvZiBPYmplY3Qua2V5cyhvdXQpKSB7CiAgICBpZiAoa2V5LnRvTG93ZXJDYXNlKCkgPT09ICdzZXQtY29va2llJykgb3V0W2tleV0gPSB3aXRoU2VjdXJlQ29va2llVmFsdWUob3V0W2tleV0pCiAgfQogIHJldHVybiBvdXQKfQoKLy8gRW5zdXJlIGFsbCBTZXQtQ29va2llIGhlYWRlcnMgc2VudCB0byBhbiBIVFRQUyB2aXNpdG9yIGNhcnJ5IFNlY3VyZS4KZnVuY3Rpb24gZW5hYmxlU2VjdXJlQ29va2llc09uUmVzcG9uc2UocmVxLCByZXMpIHsKICBpZiAoIWlzRXh0ZXJuYWxIdHRwcyhyZXEpKSByZXR1cm4KICBjb25zdCBvcmlnaW5hbFdyaXRlSGVhZCA9IHJlcy53cml0ZUhlYWQuYmluZChyZXMpCiAgY29uc3Qgb3JpZ2luYWxTZXRIZWFkZXIgPSByZXMuc2V0SGVhZGVyLmJpbmQocmVzKQogIHJlcy5zZXRIZWFkZXIgPSAobmFtZSwgdmFsdWUpID0+IFN0cmluZyhuYW1lKS50b0xvd2VyQ2FzZSgpID09PSAnc2V0LWNvb2tpZScKICAgID8gb3JpZ2luYWxTZXRIZWFkZXIobmFtZSwgd2l0aFNlY3VyZUNvb2tpZVZhbHVlKHZhbHVlKSkKICAgIDogb3JpZ2luYWxTZXRIZWFkZXIobmFtZSwgdmFsdWUpCiAgcmVzLndyaXRlSGVhZCA9IGZ1bmN0aW9uIChzdGF0dXNDb2RlLCByZWFzb25PckhlYWRlcnMsIG1heWJlSGVhZGVycykgewogICAgY29uc3QgYXJncyA9IEFycmF5LmZyb20oYXJndW1lbnRzKQogICAgaWYgKHR5cGVvZiByZWFzb25PckhlYWRlcnMgPT09ICdzdHJpbmcnKSB7CiAgICAgIGlmIChBcnJheS5pc0FycmF5KG1heWJlSGVhZGVycykpIHsKICAgICAgICBjb25zdCBvdXQgPSBbXQogICAgICAgIGZvciAobGV0IGkgPSAwOyBpIDwgbWF5YmVIZWFkZXJzLmxlbmd0aDsgaSArPSAyKSB7CiAgICAgICAgICBvdXQucHVzaChtYXliZUhlYWRlcnNbaV0sIFN0cmluZyhtYXliZUhlYWRlcnNbaV0pLnRvTG93ZXJDYXNlKCkgPT09ICdzZXQtY29va2llJyA/IHdpdGhTZWN1cmVDb29raWVWYWx1ZShtYXliZUhlYWRlcnNbaSArIDFdKSA6IG1heWJlSGVhZGVyc1tpICsgMV0pCiAgICAgICAgfQogICAgICAgIGFyZ3NbMl0gPSBvdXQKICAgICAgfSBlbHNlIGlmIChtYXliZUhlYWRlcnMgJiYgdHlwZW9mIG1heWJlSGVhZGVycyA9PT0gJ29iamVjdCcpIHsKICAgICAgICBhcmdzWzJdID0gc2VjdXJlSGVhZGVyTWFwKG1heWJlSGVhZGVycykKICAgICAgfQogICAgfSBlbHNlIGlmIChBcnJheS5pc0FycmF5KHJlYXNvbk9ySGVhZGVycykpIHsKICAgICAgY29uc3Qgb3V0ID0gW10KICAgICAgZm9yIChsZXQgaSA9IDA7IGkgPCByZWFzb25PckhlYWRlcnMubGVuZ3RoOyBpICs9IDIpIHsKICAgICAgICBvdXQucHVzaChyZWFzb25PckhlYWRlcnNbaV0sIFN0cmluZyhyZWFzb25PckhlYWRlcnNbaV0pLnRvTG93ZXJDYXNlKCkgPT09ICdzZXQtY29va2llJyA/IHdpdGhTZWN1cmVDb29raWVWYWx1ZShyZWFzb25PckhlYWRlcnNbaSArIDFdKSA6IHJlYXNvbk9ySGVhZGVyc1tpICsgMV0pCiAgICAgIH0KICAgICAgYXJnc1sxXSA9IG91dAogICAgfSBlbHNlIGlmIChyZWFzb25PckhlYWRlcnMgJiYgdHlwZW9mIHJlYXNvbk9ySGVhZGVycyA9PT0gJ29iamVjdCcpIHsKICAgICAgYXJnc1sxXSA9IHNlY3VyZUhlYWRlck1hcChyZWFzb25PckhlYWRlcnMpCiAgICB9IGVsc2UgewogICAgICBjb25zdCBleGlzdGluZyA9IHJlcy5nZXRIZWFkZXIoJ3NldC1jb29raWUnKQogICAgICBpZiAoZXhpc3RpbmcpIGFyZ3MucHVzaCh7ICdTZXQtQ29va2llJzogd2l0aFNlY3VyZUNvb2tpZVZhbHVlKGV4aXN0aW5nKSB9KQogICAgfQogICAgcmV0dXJuIG9yaWdpbmFsV3JpdGVIZWFkKC4uLmFyZ3MpCiAgfQp9CgpmdW5jdGlvbiBsb2dpblBhZ2UoZXJyb3IgPSAnJywgaGFzVG9rZW5zID0gdHJ1ZSkgewogIGNvbnN0IGZvcm0gPSBoYXNUb2tlbnMKICAgID8gYDxmb3JtIGNsYXNzPSJjYXJkIiBtZXRob2Q9InBvc3QiIGFjdGlvbj0iL19fc2hvcnQtdG9rZW4vbG9naW4iPgo8aDE+6L+c56iL6YCa6YGT6aqM6K+BPC9oMT48cD7or7fovpPlhaUgNSDkvY3pmZDml7bnn63ku6TniYzjgILlroPku4XlnKjorr7lrprnmoTmnInmlYjmnJ/lhoXlj6/nlKjvvIzliLDmnJ/lkI7kvJror53oh6rliqjlpLHmlYjvvJvkuZ/lj6/ku6XmlLnnlKjplb/ku6TniYzpk77mjqXmiJblnKjorr7lpIfkuIrlrozmiJDphY3lr7nmjojmnYPjgII8L3A+CjxpbnB1dCBuYW1lPSJjb2RlIiBpbnB1dG1vZGU9Im51bWVyaWMiIHBhdHRlcm49IlswLTldezV9IiBtYXhsZW5ndGg9IjUiIGF1dG9jb21wbGV0ZT0ib25lLXRpbWUtY29kZSIgYXV0b2ZvY3VzIHJlcXVpcmVkPgo8YnV0dG9uIHR5cGU9InN1Ym1pdCI+6aqM6K+B5bm26L+b5YWlPC9idXR0b24+CiR7ZXJyb3IgPyBgPGRpdiBjbGFzcz0iZXJyb3IiPiR7ZXJyb3J9PC9kaXY+YCA6ICcnfQo8L2Zvcm0+YAogICAgOiBgPGRpdiBjbGFzcz0iY2FyZCI+CjxoMT7mmoLml6DmnInmlYjnn63ku6TniYw8L2gxPjxwPuW9k+WJjeayoeacieacieaViOeahOe9kemhteefreS7pOeJjOOAguS9oOS7jeWPr+ebtOaOpeaJk+W8gOmVv+S7pOeJjOmTvuaOpe+8jOaIluWcqOiuvuWkh+S4iuS9v+eUqOmFjeWvueaOiOadg++8m+WmgumcgOeUqOefreS7pOeJjOi/m+WFpe+8jOivt+WcqOacrOacuiBEU0gg55qE44CM6L+c56iL6YCa6YGT5o6n5Yi25Y+wIOKGkiDnvZHpobXnn63ku6TniYzjgI3nlJ/miJDkuIDkuKrpmZDml7bku6TniYzjgII8L3A+CjwvZGl2PmAKICByZXR1cm4gYDwhZG9jdHlwZSBodG1sPgo8aHRtbCBsYW5nPSJ6aC1DTiI+PGhlYWQ+PG1ldGEgY2hhcnNldD0idXRmLTgiPjxtZXRhIG5hbWU9InZpZXdwb3J0IiBjb250ZW50PSJ3aWR0aD1kZXZpY2Utd2lkdGgsaW5pdGlhbC1zY2FsZT0xIj4KPHRpdGxlPui/nOeoi+mAmumBk+mqjOivgTwvdGl0bGU+CjxzdHlsZT4KKntib3gtc2l6aW5nOmJvcmRlci1ib3h9Ym9keXttYXJnaW46MDttaW4taGVpZ2h0OjEwMHZoO2Rpc3BsYXk6ZmxleDthbGlnbi1pdGVtczpjZW50ZXI7anVzdGlmeS1jb250ZW50OmNlbnRlcjtiYWNrZ3JvdW5kOiMwZDExMTc7Y29sb3I6I2U2ZWRmMztmb250LWZhbWlseTpzeXN0ZW0tdWksLWFwcGxlLXN5c3RlbSwiU2Vnb2UgVUkiLHNhbnMtc2VyaWZ9Ci5jYXJke3dpZHRoOm1pbig5MnZ3LDM2MHB4KTtwYWRkaW5nOjI4cHg7Ym9yZGVyOjFweCBzb2xpZCAjMzAzNjNkO2JvcmRlci1yYWRpdXM6MTZweDtiYWNrZ3JvdW5kOiMxNjFiMjI7Ym94LXNoYWRvdzowIDE4cHggNTBweCByZ2JhKDAsMCwwLC4zNSl9Cmgxe21hcmdpbjowIDAgOHB4O2ZvbnQtc2l6ZToyMHB4fXB7bWFyZ2luOjAgMCAyMHB4O2ZvbnQtc2l6ZToxM3B4O29wYWNpdHk6LjY1O2xpbmUtaGVpZ2h0OjEuNn0KaW5wdXR7d2lkdGg6MTAwJTtwYWRkaW5nOjEycHg7Ym9yZGVyOjFweCBzb2xpZCAjMzAzNjNkO2JvcmRlci1yYWRpdXM6OXB4O2JhY2tncm91bmQ6IzBkMTExNztjb2xvcjojZTZlZGYzO2ZvbnQtc2l6ZToyMnB4O2xldHRlci1zcGFjaW5nOjhweDt0ZXh0LWFsaWduOmNlbnRlcjtmb250LWZhbWlseTp1aS1tb25vc3BhY2UsQ29uc29sYXMsbW9ub3NwYWNlfQpidXR0b257d2lkdGg6MTAwJTttYXJnaW4tdG9wOjE0cHg7cGFkZGluZzoxMXB4O2JvcmRlcjowO2JvcmRlci1yYWRpdXM6OXB4O2JhY2tncm91bmQ6IzFmNmZlYjtjb2xvcjojZmZmO2ZvbnQtc2l6ZToxNHB4O2N1cnNvcjpwb2ludGVyfQouZXJyb3J7bWFyZ2luLXRvcDoxMnB4O2NvbG9yOiNmODUxNDk7Zm9udC1zaXplOjEycHh9Cjwvc3R5bGU+PC9oZWFkPjxib2R5PiR7Zm9ybX08L2JvZHk+PC9odG1sPmAKfQoKZnVuY3Rpb24gc2hvcnRDYXJkSHRtbChsYW5nID0gJ3poJywgZXJyb3IgPSAnJykgewogIGNvbnN0IHpoID0gbGFuZyA9PT0gJ3poJwogIGNvbnN0IG1lc3NhZ2UgPSBlcnJvciA9PT0gJzEnCiAgICA/ICh6aCA/ICfnn63ku6TniYznoIHplJnor6/miJblt7Lov4fmnJ/vvIzor7fph43mlrDovpPlhaXjgIInIDogJ1RoZSBhY2Nlc3MgY29kZSBpcyBpbnZhbGlkIG9yIGV4cGlyZWQuIFRyeSBhZ2Fpbi4nKQogICAgOiAnJwogIHJldHVybiBgPGZvcm0gaWQ9InNob3J0LXRva2VuLWZvcm0iIGFjdGlvbj0iL19fc2hvcnQtdG9rZW4vbG9naW4iIG1ldGhvZD0icG9zdCIgYXJpYS1sYWJlbGxlZGJ5PSJzaG9ydC10b2tlbi10aXRsZSI+YCArCiAgICBgPGgyIGlkPSJzaG9ydC10b2tlbi10aXRsZSI+JHt6aCA/ICfovpPlhaUgNSDkvY3nn63ku6TniYwnIDogJ0VudGVyIGEgNS1kaWdpdCBhY2Nlc3MgY29kZSd9PC9oMj5gICsKICAgIGA8cCBpZD0ic2hvcnQtdG9rZW4taGludCIgY2xhc3M9ImhpbnQiPiR7emgKICAgID8gJ+mZkOaXtuiuv+mXruegge+8muWIsOacn+WQjuW3suW7uueri+eahOS8muivneS5n+S8muiHquWKqOWkseaViO+8m+mVv+S7pOeJjOmTvuaOpeOAgeiuvuWkh+mFjeWvueaOiOadg+WSjOW3sueZu+W9leeahOmVv+S7pOeJjOS8muivneaXoOmcgOi+k+WFpeefreS7pOeJjOOAgicKICAgIDogJ1RpbWUtbGltaXRlZCBhY2Nlc3MgY29kZTsgc2Vzc2lvbnMgb3BlbmVkIHdpdGggaXQgZXhwaXJlIHdoZW4gdGhlIGNvZGUgZXhwaXJlcy4gTG9uZy10b2tlbiBsaW5rcywgZGV2aWNlIHBhaXJpbmcgYW5kIGV4aXN0aW5nIERTSCBzZXNzaW9ucyBkbyBub3QgbmVlZCBpdC4nfTwvcD5gICsKICAgIGA8aW5wdXQgaWQ9InNob3J0LXRva2VuIiBuYW1lPSJjb2RlIiB0eXBlPSJ0ZXh0IiBpbnB1dG1vZGU9Im51bWVyaWMiIHBhdHRlcm49IlswLTldezV9IiBtYXhsZW5ndGg9IjUiIHBsYWNlaG9sZGVyPSI1IOS9jeaVsOWtlyIgYCArCiAgICBgYXJpYS1kZXNjcmliZWRieT0ic2hvcnQtdG9rZW4taGludCBzaG9ydC10b2tlbi1lcnJvciIgYCArCiAgICBgcmVxdWlyZWQgYXV0b2NvbXBsZXRlPSJvbmUtdGltZS1jb2RlIiBzdHlsZT0idGV4dC1hbGlnbjpjZW50ZXI7bGV0dGVyLXNwYWNpbmc6NnB4O2ZvbnQtZmFtaWx5OnVpLW1vbm9zcGFjZSxDb25zb2xhcyxtb25vc3BhY2UiPmAgKwogICAgYDxwIGlkPSJzaG9ydC10b2tlbi1lcnJvciIgY2xhc3M9ImVycm9yIiByb2xlPSJhbGVydCI+JHttZXNzYWdlfTwvcD5gICsKICAgIGA8YnV0dG9uIGlkPSJzaG9ydC10b2tlbi1zdWJtaXQiIHR5cGU9InN1Ym1pdCI+JHt6aCA/ICfpqozor4Hlubbov5vlhaUnIDogJ1ZlcmlmeSBhbmQgY29udGludWUnfTwvYnV0dG9uPmAgKwogICAgYDwvZm9ybT5gCn0KCmZ1bmN0aW9uIGluamVjdFNob3J0Q2FyZChodG1sLCBsYW5nLCBlcnJvciA9ICcnKSB7CiAgY29uc3QgbWV0aG9kcyA9ICc8ZGl2IGNsYXNzPSJtZXRob2RzIj4nCiAgY29uc3Qgc3RhcnQgPSBodG1sLmluZGV4T2YobWV0aG9kcykKICBpZiAoc3RhcnQgPCAwKSByZXR1cm4gaHRtbAogIGNvbnN0IGVuZCA9IGh0bWwuaW5kZXhPZignPC9kaXY+PC9zZWN0aW9uPicsIHN0YXJ0KQogIGlmIChlbmQgPCAwKSByZXR1cm4gaHRtbAogIGlmIChodG1sLnNsaWNlKHN0YXJ0LCBlbmQpLmluY2x1ZGVzKCdpZD0ic2hvcnQtdG9rZW4tZm9ybSInKSkgcmV0dXJuIGh0bWwKICByZXR1cm4gaHRtbC5zbGljZSgwLCBlbmQpICsgc2hvcnRDYXJkSHRtbChsYW5nLCBlcnJvcikgKyBodG1sLnNsaWNlKGVuZCkKfQoKZnVuY3Rpb24gcmVhZEJvZHkocmVxKSB7CiAgcmV0dXJuIG5ldyBQcm9taXNlKHJlc29sdmUgPT4gewogICAgbGV0IGRhdGEgPSAnJwogICAgcmVxLm9uKCdkYXRhJywgY2h1bmsgPT4geyBkYXRhICs9IGNodW5rIH0pCiAgICByZXEub24oJ2VuZCcsICgpID0+IHJlc29sdmUoZGF0YSkpCiAgICByZXEub24oJ2Vycm9yJywgKCkgPT4gcmVzb2x2ZShkYXRhKSkKICB9KQp9CgpmdW5jdGlvbiBoYW5kbGVTaG9ydFRva2VuUm91dGUocmVxLCByZXMsIHN0YXRlKSB7CiAgY29uc3QgdXJsID0gbmV3IFVSTChyZXEudXJsLCAnaHR0cDovL2xvY2FsaG9zdCcpCiAgaWYgKHVybC5wYXRobmFtZSA9PT0gJy9fX3Nob3J0LXRva2VuL2xvZ2luJyAmJiByZXEubWV0aG9kID09PSAnR0VUJykgewogICAgcmVzLndyaXRlSGVhZCgyMDAsIHsgJ2NvbnRlbnQtdHlwZSc6ICd0ZXh0L2h0bWw7IGNoYXJzZXQ9dXRmLTgnLCAnY2FjaGUtY29udHJvbCc6ICduby1zdG9yZScgfSkKICAgIHJlcy5lbmQobG9naW5QYWdlKCcnLCBzdGF0ZS50b2tlbnMubGVuZ3RoID4gMCkpCiAgICByZXR1cm4gdHJ1ZQogIH0KICBpZiAodXJsLnBhdGhuYW1lID09PSAnL19fc2hvcnQtdG9rZW4vbG9naW4nICYmIHJlcS5tZXRob2QgPT09ICdQT1NUJykgewogICAgdm9pZCByZWFkQm9keShyZXEpLnRoZW4oYm9keSA9PiB7CiAgICAgIGNvbnN0IHBhcmFtcyA9IG5ldyBVUkxTZWFyY2hQYXJhbXMoYm9keSkKICAgICAgY29uc3QgY29kZSA9IChwYXJhbXMuZ2V0KCdjb2RlJykgPz8gJycpLnRyaW0oKQogICAgICBjb25zdCBtYXRjaGVkID0gL15cZHs1fSQvLnRlc3QoY29kZSkgPyBzdGF0ZS50b2tlbnMuZmluZChpdGVtID0+IGl0ZW0uY29kZSA9PT0gY29kZSkgOiBudWxsCiAgICAgIGlmICghbWF0Y2hlZCkgewogICAgICAgIHJlcy53cml0ZUhlYWQoMzAyLCB7IGxvY2F0aW9uOiAnLz9zaG9ydF9lcnJvcj0xJywgJ2NhY2hlLWNvbnRyb2wnOiAnbm8tc3RvcmUnIH0pCiAgICAgICAgcmVzLmVuZCgpCiAgICAgICAgcmV0dXJuCiAgICAgIH0KICAgICAgY29uc3QgZXhwaXJlc0F0ID0gbWF0Y2hlZC5leHBpcmVzQXQgPyBEYXRlLnBhcnNlKG1hdGNoZWQuZXhwaXJlc0F0KSA6IE5hTgogICAgICBjb25zdCBtYXhBZ2UgPSBOdW1iZXIuaXNGaW5pdGUoZXhwaXJlc0F0KQogICAgICAgID8gTWF0aC5tYXgoMSwgTWF0aC5mbG9vcigoZXhwaXJlc0F0IC0gRGF0ZS5ub3coKSkgLyAxMDAwKSkKICAgICAgICA6IDg2NDAwCiAgICAgIC8vIE5ldmVyIHJlZGlyZWN0IHRvIC8/dG9rZW49Li4uICh3aGljaCB3b3VsZCBtaW50IGEgMzAtZGF5IGRzaC1hdXRoIGNvb2tpZQogICAgICAvLyBpbiB0aGUgYnJvd3NlcikuIEdpdmUgb25seSBhIHNob3J0LWxpdmVkIGRzaF9zaG9ydCBjb29raWU7IHRoZSBwcm94eQogICAgICAvLyBpbmplY3RzIHRoZSBzZXJ2ZXItaGVsZCB1cHN0cmVhbSBjb29raWUgcGVyIHJlcXVlc3QgdW50aWwgZXhwaXJ5LgogICAgICBlbnN1cmVVcHN0cmVhbUNvb2tpZSgnX19zaG9ydF9fJywgKGVycikgPT4gewogICAgICAgIGlmIChlcnIpIHsKICAgICAgICAgIHJlcy53cml0ZUhlYWQoNTAyLCB7ICdjb250ZW50LXR5cGUnOiAndGV4dC9wbGFpbjsgY2hhcnNldD11dGYtOCcsICdjYWNoZS1jb250cm9sJzogJ25vLXN0b3JlJyB9KQogICAgICAgICAgcmVzLmVuZCgnc2hvcnQtdXBzdHJlYW0tc2Vzc2lvbi11bmF2YWlsYWJsZScpCiAgICAgICAgICByZXR1cm4KICAgICAgICB9CiAgICAgICAgcmVzLndyaXRlSGVhZCgzMDIsIHsKICAgICAgICAgIGxvY2F0aW9uOiAnLycsCiAgICAgICAgICAnc2V0LWNvb2tpZSc6IGAke0NPT0tJRX09JHtlbmNvZGVVUklDb21wb25lbnQoZW50cnlTaG9ydENvb2tpZVZhbHVlKG1hdGNoZWQpKX07IFBhdGg9LzsgSHR0cE9ubHk7IFNlY3VyZTsgU2FtZVNpdGU9TGF4OyBNYXgtQWdlPSR7bWF4QWdlfWAsCiAgICAgICAgICAnY2FjaGUtY29udHJvbCc6ICduby1zdG9yZScsCiAgICAgICAgICAncmVmZXJyZXItcG9saWN5JzogJ25vLXJlZmVycmVyJywKICAgICAgICB9KQogICAgICAgIHJlcy5lbmQoKQogICAgICB9KQogICAgfSkKICAgIHJldHVybiB0cnVlCiAgfQogIGlmICh1cmwucGF0aG5hbWUgPT09ICcvX19zaG9ydC10b2tlbi9sb2dvdXQnKSB7CiAgICByZXMud3JpdGVIZWFkKDMwMiwgewogICAgICBsb2NhdGlvbjogJy8nLAogICAgICAnc2V0LWNvb2tpZSc6IGAke0NPT0tJRX09OyBQYXRoPS87IEh0dHBPbmx5OyBTYW1lU2l0ZT1MYXg7IE1heC1BZ2U9MGAsCiAgICAgICdjYWNoZS1jb250cm9sJzogJ25vLXN0b3JlJywKICAgIH0pCiAgICByZXMuZW5kKCkKICAgIHJldHVybiB0cnVlCiAgfQogIHJldHVybiBmYWxzZQp9Cgpjb25zdCBzZXJ2ZXIgPSBodHRwLmNyZWF0ZVNlcnZlcigocmVxLCByZXMpID0+IHsKICBlbmFibGVTZWN1cmVDb29raWVzT25SZXNwb25zZShyZXEsIHJlcykKICBjb25zdCByZXF1ZXN0ZWQgPSBuZXcgVVJMKHJlcS51cmwsICdodHRwOi8vbG9jYWxob3N0JykKICBpZiAocmVxdWVzdGVkLnBhdGhuYW1lID09PSAnL19fdHVubmVsLWNvbnNvbGUvdGFyZ2V0JykgewogICAgY29uc3QgZnJvbUVkZ2UgPSBCb29sZWFuKAogICAgICByZXEuaGVhZGVyc1snY2YtY29ubmVjdGluZy1pcCddIHx8IHJlcS5oZWFkZXJzWydjZi1yYXknXQogICAgICB8fCByZXEuaGVhZGVyc1snY2YtdmlzaXRvciddIHx8IHJlcS5oZWFkZXJzWyd4LWZvcndhcmRlZC1mb3InXSwKICAgICkKICAgIGlmIChyZXEubWV0aG9kICE9PSAnUE9TVCcgfHwgZnJvbUVkZ2UpIHsKICAgICAgcmVzLndyaXRlSGVhZChmcm9tRWRnZSA/IDQwMyA6IDQwNSwgeyAnY29udGVudC10eXBlJzogJ3RleHQvcGxhaW47IGNoYXJzZXQ9dXRmLTgnLCAnY2FjaGUtY29udHJvbCc6ICduby1zdG9yZScgfSkKICAgICAgcmVzLmVuZChmcm9tRWRnZSA/ICdmb3JiaWRkZW4nIDogJ21ldGhvZCBub3QgYWxsb3dlZCcpCiAgICAgIHJldHVybgogICAgfQogICAgbGV0IGJvZHkgPSAnJwogICAgcmVxLm9uKCdkYXRhJywgY2h1bmsgPT4gewogICAgICBpZiAoYm9keS5sZW5ndGggPCA0MDk2KSBib2R5ICs9IGNodW5rCiAgICB9KQogICAgcmVxLm9uKCdlbmQnLCAoKSA9PiB7CiAgICAgIGxldCBwb3J0ID0gMAogICAgICB0cnkgeyBwb3J0ID0gTnVtYmVyKEpTT04ucGFyc2UoYm9keSk/LnBvcnQpIH0gY2F0Y2gge30KICAgICAgY29uc3QgY2hhbmdlZCA9IHNldFRhcmdldFBvcnQocG9ydCwgJ3B1c2gnKQogICAgICByZXMud3JpdGVIZWFkKDIwMCwgeyAnY29udGVudC10eXBlJzogJ2FwcGxpY2F0aW9uL2pzb247IGNoYXJzZXQ9dXRmLTgnLCAnY2FjaGUtY29udHJvbCc6ICduby1zdG9yZScgfSkKICAgICAgcmVzLmVuZChKU09OLnN0cmluZ2lmeSh7IG9rOiB0cnVlLCBwb3J0OiB0YXJnZXRQb3J0LCBjaGFuZ2VkIH0pKQogICAgfSkKICAgIHJldHVybgogIH0KICAvLyBSZWplY3Qgc3RhbGUgLyBpbnZhbGlkIC8gcmVwZWF0ZWQgP3Rva2VuPSB2YWx1ZXMgdXAgZnJvbnQgd2l0aCA0MDEuCiAgLy8gV2l0aG91dCB0aGlzLCBEU0ggZXhjaGFuZ2VzIGFuIGV4aXN0aW5nIGRzaC1hdXRoIGNvb2tpZSAoMzAzIC0+IC4vKSBhbmQgbGV0cwogIC8vIGFuIGV4cGlyZWQgb3Igcm90YXRlZCBsb25nLXRva2VuIGxpbmsgaW50byB0aGUgYXBwIGFueXdheS4KICBjb25zdCB0b2tlblVybCA9IG5ldyBVUkwocmVxLnVybCwgJ2h0dHA6Ly9sb2NhbGhvc3QnKQogIGlmICh0b2tlblVybC5zZWFyY2hQYXJhbXMuaGFzKCd0b2tlbicpKSB7CiAgICBjb25zdCB0b2tlbnMgPSB0b2tlblVybC5zZWFyY2hQYXJhbXMuZ2V0QWxsKCd0b2tlbicpCiAgICBpZiAodG9rZW5zLmxlbmd0aCAhPT0gMSB8fCAhaXNDdXJyZW50TGF1bmNoVG9rZW4odG9rZW5zWzBdKSkgewogICAgICByZXMud3JpdGVIZWFkKDQwMSwgeyAnY29udGVudC10eXBlJzogJ3RleHQvcGxhaW47IGNoYXJzZXQ9dXRmLTgnLCAnY2FjaGUtY29udHJvbCc6ICduby1zdG9yZScgfSkKICAgICAgcmVzLmVuZCgndG9rZW4taW52YWxpZC1vci1leHBpcmVkJykKICAgICAgcmV0dXJuCiAgICB9CiAgfQogIC8vIFRlbXBvcmFyeSBsaW5rIGVudHJ5OiBodHRwczovLzxkb21haW4+L19fdGVtcC88c2VjcmV0PgogIGlmIChyZXF1ZXN0ZWQucGF0aG5hbWUuc3RhcnRzV2l0aCgnL19fdGVtcC8nKSkgewogICAgY29uc3QgbSA9IC9eXC9fX3RlbXBcLyhbQS1aYS16MC05Xy1dezIwLDEyOH0pJC8uZXhlYyhyZXF1ZXN0ZWQucGF0aG5hbWUpCiAgICBpZiAobSAmJiByZXEubWV0aG9kID09PSAnR0VUJykgewogICAgICBjb25zdCBwcmVzZW50ZWQgPSBCdWZmZXIuZnJvbShtWzFdLCAndXRmOCcpCiAgICAgIGNvbnN0IGxpbmsgPSByZWFkVGVtcExpbmtzKCkuZmluZChpdGVtID0+IHsKICAgICAgICBjb25zdCBhID0gQnVmZmVyLmZyb20oU3RyaW5nKGl0ZW0udG9rZW4gPz8gJycpLCAndXRmOCcpCiAgICAgICAgcmV0dXJuIGEubGVuZ3RoID09PSBwcmVzZW50ZWQubGVuZ3RoICYmIGEubGVuZ3RoID4gMCAmJiB0aW1pbmdTYWZlRXF1YWwoYSwgcHJlc2VudGVkKQogICAgICB9KQogICAgICBpZiAoIWxpbmsgfHwgbGluay5hY3RpdmUgPT09IGZhbHNlIHx8ICFsaW5rLmV4cGlyZXNBdCB8fCBEYXRlLnBhcnNlKGxpbmsuZXhwaXJlc0F0KSA8PSBEYXRlLm5vdygpKSB7CiAgICAgICAgcmVzcG9uZFRlbXBJbnZhbGlkKHJlcSwgcmVzKQogICAgICAgIHJldHVybgogICAgICB9CiAgICAgIGVuc3VyZVVwc3RyZWFtQ29va2llKGxpbmsuaWQsIChlcnIpID0+IHsKICAgICAgICBpZiAoZXJyKSB7CiAgICAgICAgICByZXMud3JpdGVIZWFkKDUwMiwgeyAnY29udGVudC10eXBlJzogJ3RleHQvcGxhaW47IGNoYXJzZXQ9dXRmLTgnLCAnY2FjaGUtY29udHJvbCc6ICduby1zdG9yZScgfSkKICAgICAgICAgIHJlcy5lbmQoJ3RlbXAtdXBzdHJlYW0tc2Vzc2lvbi11bmF2YWlsYWJsZScpCiAgICAgICAgICByZXR1cm4KICAgICAgICB9CiAgICAgICAgbWFya1RlbXBWaXNpdGVkKGxpbmsuaWQpCiAgICAgICAgcmVzLndyaXRlSGVhZCgzMDIsIHsKICAgICAgICAgIGxvY2F0aW9uOiAnLycsCiAgICAgICAgICAnc2V0LWNvb2tpZSc6IHRlbXBDb29raWVIZWFkZXIobGluayksCiAgICAgICAgICAnY2FjaGUtY29udHJvbCc6ICduby1zdG9yZScsCiAgICAgICAgICAncmVmZXJyZXItcG9saWN5JzogJ25vLXJlZmVycmVyJywKICAgICAgICB9KQogICAgICAgIHJlcy5lbmQoKQogICAgICB9KQogICAgICByZXR1cm4KICAgIH0KICAgIHJlc3BvbmRUZW1wSW52YWxpZChyZXEsIHJlcykKICAgIHJldHVybgogIH0KCiAgY29uc3Qgc3RhdGUgPSBzaG9ydFN0YXRlKCkKICBpZiAoaGFuZGxlU2hvcnRUb2tlblJvdXRlKHJlcSwgcmVzLCBzdGF0ZSkpIHJldHVybgogIGNvbnN0IHVybCA9IG5ldyBVUkwocmVxLnVybCwgJ2h0dHA6Ly9sb2NhbGhvc3QnKQogIGNvbnN0IHRlbXBTZXNzaW9uID0gdGVtcFNlc3Npb25Gb3JSZXF1ZXN0KHJlcSkKICBjb25zdCBzaG9ydFNlc3Npb24gPSBzaG9ydFNlc3Npb25Gb3JSZXF1ZXN0KHJlcSwgc3RhdGUpCiAgaWYgKHRlbXBTZXNzaW9uLmxpbmspIHsKICAgIGVuc3VyZVVwc3RyZWFtQ29va2llKHRlbXBTZXNzaW9uLmxpbmsuaWQsIChlcnIsIHBhaXIpID0+IHsKICAgICAgaWYgKGVyciB8fCAhcGFpcikgeyByZXNwb25kVGVtcEludmFsaWQocmVxLCByZXMpOyByZXR1cm4gfQogICAgICBmb3J3YXJkV2l0aFRlbXBTZXNzaW9uKHJlcSwgcmVzLCB0ZW1wU2Vzc2lvbi5saW5rLmlkLCBwYWlyLCB0cnVlKQogICAgfSkKICAgIHJldHVybgogIH0KICBpZiAoc2hvcnRTZXNzaW9uLmVudHJ5KSB7CiAgICBlbnN1cmVVcHN0cmVhbUNvb2tpZSgnX19zaG9ydF9fJywgKGVyciwgcGFpcikgPT4gewogICAgICBpZiAoZXJyIHx8ICFwYWlyKSB7IHJlc3BvbmRTaG9ydEludmFsaWQocmVxLCByZXMpOyByZXR1cm4gfQogICAgICBmb3J3YXJkV2l0aFRlbXBTZXNzaW9uKHJlcSwgcmVzLCAnX19zaG9ydF9fJywgcGFpciwgdHJ1ZSkKICAgIH0pCiAgICByZXR1cm4KICB9CiAgaWYgKCFoYXNEc2hBdXRoQ29va2llKHJlcSkgJiYgKHRlbXBTZXNzaW9uLmJhZENvb2tpZSB8fCBzaG9ydFNlc3Npb24uYmFkQ29va2llKSkgewogICAgY29uc3QgY2xlYXIgPSBbXQogICAgaWYgKHRlbXBTZXNzaW9uLmJhZENvb2tpZSkgY2xlYXIucHVzaCh0ZW1wQ2xlYXJDb29raWVIZWFkZXIoKSkKICAgIGlmIChzaG9ydFNlc3Npb24uYmFkQ29va2llKSBjbGVhci5wdXNoKHNob3J0Q2xlYXJDb29raWVIZWFkZXIoKSkKICAgIHJlcy53cml0ZUhlYWQoNDAxLCB7ICdjb250ZW50LXR5cGUnOiAndGV4dC9wbGFpbjsgY2hhcnNldD11dGYtOCcsICdjYWNoZS1jb250cm9sJzogJ25vLXN0b3JlJywgJ3NldC1jb29raWUnOiBjbGVhciB9KQogICAgcmVzLmVuZChzaG9ydFNlc3Npb24uYmFkQ29va2llID8gJ3Nob3J0LXRva2VuLWV4cGlyZWQtb3ItaW52YWxpZCcgOiAndGVtcC1saW5rLWV4cGlyZWQtb3ItaW52YWxpZCcpCiAgICByZXR1cm4KICB9CiAgLy8gT3B0aW9uYWwgc2hvcnQtdG9rZW4gZ2F0ZTogb25seSBhbm9ueW1vdXMgdmlzaXRvcnMgYXJlIGFza2VkIGZvciBhIHNob3J0CiAgLy8gdG9rZW4gd2hlbiBhY3RpdmUgc2hvcnQgdG9rZW5zIGV4aXN0LiBMb25nLXRva2VuIGxpbmtzLCBkZXZpY2UgcGFpcmluZwogIC8vIHBhdGhzIGFuZCBleGlzdGluZyBEU0ggc2Vzc2lvbnMgYnlwYXNzIGl0LCBzbyB1c2VycyBtYXkgY2hvb3NlIGFueSBvbmUgb2YKICAvLyB0aGUgdGhyZWUgYWNjZXNzIG1ldGhvZHMgKGxvbmcgdG9rZW4gLyBzaG9ydCB0b2tlbiAvIGRldmljZSBwYWlyaW5nKS4KICBpZiAoc3RhdGUudG9rZW5zLmxlbmd0aCA+IDAgJiYgIWJ5cGFzc1Nob3J0VG9rZW4ocmVxLCB1cmwpICYmICFzaG9ydFNlc3Npb24uZW50cnkpIHsKICAgIC8vIFRoZSByb290IEhUTUwgcGFnZSBhbHdheXMgZ29lcyB0aHJvdWdoIHRvIERTSCBzbyBhbm9ueW1vdXMgdmlzaXRvcnMgY2FuCiAgICAvLyBjaG9vc2UgZnJlZWx5IGJldHdlZW4gRFNIJ3MgYnVpbHQtaW4gbG9naW4gdG9rZW4sIGRldmljZSBwYWlyaW5nLCBvciB0aGUKICAgIC8vIG9wdGlvbmFsIHNob3J0LXRva2VuIGNhcmQgaW5qZWN0ZWQgYmVsb3cuIE5vbi1wYWdlL0FQSS9hc3NldCByZXF1ZXN0cwogICAgLy8gd2l0aG91dCBhbnkgYWNjZXB0ZWQgY3JlZGVudGlhbCBzdGF5IGJsb2NrZWQuCiAgICBpZiAoIShyZXEubWV0aG9kID09PSAnR0VUJyAmJiB1cmwucGF0aG5hbWUgPT09ICcvJykpIHsKICAgICAgcmVzLndyaXRlSGVhZCg0MDMsIHsgJ2NvbnRlbnQtdHlwZSc6ICd0ZXh0L3BsYWluOyBjaGFyc2V0PXV0Zi04JywgJ2NhY2hlLWNvbnRyb2wnOiAnbm8tc3RvcmUnIH0pCiAgICAgIHJlcy5lbmQoJ3Nob3J0IHRva2VuIHJlcXVpcmVkJykKICAgICAgcmV0dXJuCiAgICB9CiAgfQogIGlmIChyZXEubWV0aG9kID09PSAnR0VUJyAmJiB1cmwucGF0aG5hbWUgPT09ICcvX19wYWlyaW5nLWlwcycpIHsKICAgIHJlcy53cml0ZUhlYWQoMjAwLCB7ICdjb250ZW50LXR5cGUnOiAnYXBwbGljYXRpb24vanNvbjsgY2hhcnNldD11dGYtOCcsICdjYWNoZS1jb250cm9sJzogJ25vLXN0b3JlJyB9KQogICAgcmVzLmVuZChKU09OLnN0cmluZ2lmeShyZWFkUGFpcmluZ0lwcygpKSkKICAgIHJldHVybgogIH0KICBsZXQgcmVxdWVzdEJvZHkgPSAnJwogIGNvbnN0IGNhcHR1cmVSZXF1ZXN0ID0gcmVxLm1ldGhvZCA9PT0gJ1BPU1QnICYmIC9eXC9wYWlyaW5nXC8ocmVxdWVzdHxzdGF0dXMpKFw/fCQpLy50ZXN0KHJlcS51cmwpCiAgaWYgKGNhcHR1cmVSZXF1ZXN0KSB7CiAgICByZXEub24oJ2RhdGEnLCBjaHVuayA9PiB7IHJlcXVlc3RCb2R5ICs9IGNodW5rIH0pCiAgfQogIGNvbnN0IHVwc3RyZWFtID0gaHR0cC5yZXF1ZXN0KHsKICAgIGhvc3RuYW1lOiBUQVJHRVRfSE9TVCwKICAgIHBvcnQ6IHRhcmdldFBvcnQsCiAgICBtZXRob2Q6IHJlcS5tZXRob2QsCiAgICBwYXRoOiByZXEudXJsLAogICAgaGVhZGVyczogY2xlYW5IZWFkZXJzKHJlcS5oZWFkZXJzKSwKICB9LCB1cCA9PiB7CiAgICBjb25zdCB1cmwgPSBuZXcgVVJMKHJlcS51cmwsICdodHRwOi8vbG9jYWxob3N0JykKICAgIGNvbnN0IGxhbmcgPSBTdHJpbmcocmVxLmhlYWRlcnNbJ2FjY2VwdC1sYW5ndWFnZSddID8/ICcnKS50b0xvd2VyQ2FzZSgpLnN0YXJ0c1dpdGgoJ3poJykgPyAnemgnIDogJ2VuJwogICAgY29uc3QgcGFpcmluZ1Jlc3BvbnNlID0gcmVxLm1ldGhvZCA9PT0gJ1BPU1QnICYmIC9eXC9wYWlyaW5nXC8ocmVxdWVzdHxzdGF0dXMpJC8udGVzdCh1cmwucGF0aG5hbWUpCiAgICBjb25zdCBpbmplY3RhYmxlID0KICAgICAgcmVxLm1ldGhvZCA9PT0gJ0dFVCcKICAgICAgJiYgdXJsLnBhdGhuYW1lID09PSAnLycKICAgICAgJiYgdXAuc3RhdHVzQ29kZSA9PT0gNDAxCiAgICAgICYmIFN0cmluZyh1cC5oZWFkZXJzWydjb250ZW50LXR5cGUnXSA/PyAnJykuaW5jbHVkZXMoJ3RleHQvaHRtbCcpCiAgICAgICYmICF1cC5oZWFkZXJzWydjb250ZW50LWVuY29kaW5nJ10KICAgIGlmIChwYWlyaW5nUmVzcG9uc2UgJiYgdXAuc3RhdHVzQ29kZSA9PT0gMjAwKSB7CiAgICAgIGNvbnNvbGUubG9nKGBwYWlyaW5nICR7dXJsLnBhdGhuYW1lfSBjbGllbnRJcD0ke2NsaWVudElwKHJlcSl9IGNmPSR7cmVxLmhlYWRlcnNbJ2NmLWNvbm5lY3RpbmctaXAnXSA/PyAnLSd9YCkKICAgICAgbGV0IGJvZHkgPSAnJwogICAgICB1cC5zZXRFbmNvZGluZygndXRmOCcpCiAgICAgIHVwLm9uKCdkYXRhJywgY2h1bmsgPT4geyBib2R5ICs9IGNodW5rIH0pCiAgICAgIHVwLm9uKCdlbmQnLCAoKSA9PiB7CiAgICAgICAgc2F2ZVBhaXJpbmdJcChyZXF1ZXN0Qm9keSwgYm9keSwgY2xpZW50SXAocmVxKSwgcmVxKQogICAgICAgIGNvbnN0IHBhdGNoZWQgPSBwYXRjaFBhaXJpbmdJcChib2R5LCBjbGllbnRJcChyZXEpLCByZXEpCiAgICAgICAgY29uc3QgaGVhZGVycyA9IHsgLi4udXAuaGVhZGVycywgJ2NvbnRlbnQtbGVuZ3RoJzogU3RyaW5nKEJ1ZmZlci5ieXRlTGVuZ3RoKHBhdGNoZWQpKSB9CiAgICAgICAgZGVsZXRlIGhlYWRlcnNbJ3RyYW5zZmVyLWVuY29kaW5nJ10KICAgICAgICByZXMud3JpdGVIZWFkKDIwMCwgaGVhZGVycykKICAgICAgICByZXMuZW5kKHBhdGNoZWQpCiAgICAgIH0pCiAgICAgIHVwLm9uKCdlcnJvcicsIGVyciA9PiB7CiAgICAgICAgaWYgKCFyZXMuaGVhZGVyc1NlbnQpIHsKICAgICAgICAgIHJlcy53cml0ZUhlYWQoNTAyLCB7ICdjb250ZW50LXR5cGUnOiAndGV4dC9wbGFpbicgfSkKICAgICAgICAgIHJlcy5lbmQoYHByb3h5IGVycm9yOiAke2Vyci5tZXNzYWdlfWApCiAgICAgICAgfSBlbHNlIHJlcy5kZXN0cm95KCkKICAgICAgfSkKICAgICAgcmV0dXJuCiAgICB9CiAgICBpZiAoIWluamVjdGFibGUpIHsKICAgICAgcmVzLndyaXRlSGVhZCh1cC5zdGF0dXNDb2RlID8/IDUwMiwgdXAuaGVhZGVycykKICAgICAgdXAucGlwZShyZXMpCiAgICAgIHJldHVybgogICAgfQogICAgbGV0IGJvZHkgPSAnJwogICAgdXAuc2V0RW5jb2RpbmcoJ3V0ZjgnKQogICAgdXAub24oJ2RhdGEnLCBjaHVuayA9PiB7IGJvZHkgKz0gY2h1bmsgfSkKICAgIHVwLm9uKCdlbmQnLCAoKSA9PiB7CiAgICAgIGNvbnN0IHBhdGNoZWQgPSBzdGF0ZS50b2tlbnMubGVuZ3RoID4gMCA/IGluamVjdFNob3J0Q2FyZChib2R5LCBsYW5nLCB1cmwuc2VhcmNoUGFyYW1zLmdldCgnc2hvcnRfZXJyb3InKSkgOiBib2R5CiAgICAgIGNvbnN0IGhlYWRlcnMgPSB7IC4uLnVwLmhlYWRlcnMsICdjb250ZW50LWxlbmd0aCc6IFN0cmluZyhCdWZmZXIuYnl0ZUxlbmd0aChwYXRjaGVkKSkgfQogICAgICBkZWxldGUgaGVhZGVyc1sndHJhbnNmZXItZW5jb2RpbmcnXQogICAgICByZXMud3JpdGVIZWFkKHVwLnN0YXR1c0NvZGUgPz8gNTAyLCBoZWFkZXJzKQogICAgICByZXMuZW5kKHBhdGNoZWQpCiAgICB9KQogICAgdXAub24oJ2Vycm9yJywgZXJyID0+IHsKICAgICAgaWYgKCFyZXMuaGVhZGVyc1NlbnQpIHsKICAgICAgICByZXMud3JpdGVIZWFkKDUwMiwgeyAnY29udGVudC10eXBlJzogJ3RleHQvcGxhaW4nIH0pCiAgICAgICAgcmVzLmVuZChgcHJveHkgZXJyb3I6ICR7ZXJyLm1lc3NhZ2V9YCkKICAgICAgfSBlbHNlIHsKICAgICAgICByZXMuZGVzdHJveSgpCiAgICAgIH0KICAgIH0pCiAgfSkKICB1cHN0cmVhbS5vbignZXJyb3InLCBlcnIgPT4gewogICAgaWYgKCFyZXMuaGVhZGVyc1NlbnQpIHsKICAgICAgcmVzLndyaXRlSGVhZCg1MDIsIHsgJ2NvbnRlbnQtdHlwZSc6ICd0ZXh0L3BsYWluJyB9KQogICAgICByZXMuZW5kKGBwcm94eSBlcnJvcjogJHtlcnIubWVzc2FnZX0gKHRhcmdldCAke1RBUkdFVF9IT1NUfToke3RhcmdldFBvcnR9KWApCiAgICB9IGVsc2UgewogICAgICByZXMuZGVzdHJveSgpCiAgICB9CiAgfSkKICByZXEucGlwZSh1cHN0cmVhbSkKfSkKCnNlcnZlci5vbigndXBncmFkZScsIChyZXEsIGNsaWVudFNvY2tldCwgaGVhZCkgPT4gewogIGNvbnN0IHdzVXJsID0gbmV3IFVSTChyZXEudXJsLCAnaHR0cDovL2xvY2FsaG9zdCcpCiAgaWYgKHdzVXJsLnNlYXJjaFBhcmFtcy5oYXMoJ3Rva2VuJykpIHsKICAgIGNvbnN0IHRva2VucyA9IHdzVXJsLnNlYXJjaFBhcmFtcy5nZXRBbGwoJ3Rva2VuJykKICAgIGlmICh0b2tlbnMubGVuZ3RoICE9PSAxIHx8ICFpc0N1cnJlbnRMYXVuY2hUb2tlbih0b2tlbnNbMF0pKSB7CiAgICAgIGNsaWVudFNvY2tldC53cml0ZSgnSFRUUC8xLjEgNDAxIFVuYXV0aG9yaXplZFxyXG5Db25uZWN0aW9uOiBjbG9zZVxyXG5Db250ZW50LUxlbmd0aDogMFxyXG5cclxuJykKICAgICAgY2xpZW50U29ja2V0LmRlc3Ryb3koKQogICAgICByZXR1cm4KICAgIH0KICB9CiAgY29uc3Qgc3RhdGUgPSBzaG9ydFN0YXRlKCkKICBjb25zdCB0ZW1wV3MgPSB0ZW1wU2Vzc2lvbkZvclJlcXVlc3QocmVxKQogIGNvbnN0IHNob3J0V3MgPSBzaG9ydFNlc3Npb25Gb3JSZXF1ZXN0KHJlcSwgc3RhdGUpCiAgY29uc3QgdXBncmFkZUlwID0gY2xpZW50SXAocmVxKQogIGNvbnN0IGNvb2tpZU5hbWVzID0gU3RyaW5nKHJlcS5oZWFkZXJzLmNvb2tpZSA/PyAnJykuc3BsaXQoJzsnKS5tYXAocGFydCA9PiBwYXJ0LnRyaW0oKS5zcGxpdCgnPScpWzBdKS5maWx0ZXIoQm9vbGVhbikuam9pbignLCcpCiAgaWYgKCFoYXNEc2hBdXRoQ29va2llKHJlcSkgJiYgIXRlbXBXcy5saW5rICYmICFzaG9ydFdzLmVudHJ5ICYmICh0ZW1wV3MuYmFkQ29va2llIHx8IHNob3J0V3MuYmFkQ29va2llKSkgewogICAgY2xpZW50U29ja2V0LndyaXRlKCdIVFRQLzEuMSA0MDEgVW5hdXRob3JpemVkXHJcbkNvbm5lY3Rpb246IGNsb3NlXHJcblxyXG4nKQogICAgY2xpZW50U29ja2V0LmRlc3Ryb3koKQogICAgcmV0dXJuCiAgfQogIGlmIChzdGF0ZS50b2tlbnMubGVuZ3RoID4gMCAmJiAhdGVtcFdzLmxpbmsgJiYgIXNob3J0V3MuZW50cnkgJiYgIWJ5cGFzc1Nob3J0VG9rZW4ocmVxLCBuZXcgVVJMKHJlcS51cmwsICdodHRwOi8vbG9jYWxob3N0JykpKSB7CiAgICBjb25zb2xlLmxvZyhgdXBncmFkZSBkZW5pZWQgc2hvcnQtdG9rZW4gaXA9JHt1cGdyYWRlSXB9IGNvb2tpZXM9JHtjb29raWVOYW1lcyB8fCAnLSd9YCkKICAgIGNsaWVudFNvY2tldC53cml0ZSgnSFRUUC8xLjEgNDAzIEZvcmJpZGRlblxyXG5Db25uZWN0aW9uOiBjbG9zZVxyXG5cclxuJykKICAgIGNsaWVudFNvY2tldC5kZXN0cm95KCkKICAgIHJldHVybgogIH0KICBjb25zdCBvcGVuVXBzdHJlYW0gPSAodXBIZWFkZXJzKSA9PiB7CiAgbGV0IHVwU29ja2V0CiAgY29uc3QgdXBzdHJlYW0gPSBodHRwLnJlcXVlc3QoewogICAgaG9zdG5hbWU6IFRBUkdFVF9IT1NULAogICAgcG9ydDogdGFyZ2V0UG9ydCwKICAgIG1ldGhvZDogcmVxLm1ldGhvZCwKICAgIHBhdGg6IHJlcS51cmwsCiAgICBoZWFkZXJzOiB1cEhlYWRlcnMsCiAgfSkKICB1cHN0cmVhbS5vbigndXBncmFkZScsICh1cFJlcywgdXBzdHJlYW1Tb2NrZXQsIHVwSGVhZCkgPT4gewogICAgY29uc29sZS5sb2coYHVwZ3JhZGUgb2sgJHtyZXEudXJsfSBpcD0ke3VwZ3JhZGVJcH0gY29va2llcz0ke2Nvb2tpZU5hbWVzIHx8ICctJ31gKQogICAgdXBTb2NrZXQgPSB1cHN0cmVhbVNvY2tldAogICAgY2xpZW50U29ja2V0LndyaXRlKCdIVFRQLzEuMSAxMDEgU3dpdGNoaW5nIFByb3RvY29sc1xyXG4nKQogICAgZm9yIChjb25zdCBba2V5LCB2YWx1ZV0gb2YgT2JqZWN0LmVudHJpZXModXBSZXMuaGVhZGVycykpIHsKICAgICAgaWYgKEFycmF5LmlzQXJyYXkodmFsdWUpKSBjbGllbnRTb2NrZXQud3JpdGUoYCR7a2V5fTogJHt2YWx1ZS5qb2luKCcsICcpfVxyXG5gKQogICAgICBlbHNlIGlmICh2YWx1ZSAhPT0gdW5kZWZpbmVkKSBjbGllbnRTb2NrZXQud3JpdGUoYCR7a2V5fTogJHt2YWx1ZX1cclxuYCkKICAgIH0KICAgIGNsaWVudFNvY2tldC53cml0ZSgnXHJcbicpCiAgICBpZiAodXBIZWFkPy5sZW5ndGgpIGNsaWVudFNvY2tldC53cml0ZSh1cEhlYWQpCiAgICB1cFNvY2tldC5vbignZXJyb3InLCAoKSA9PiBjbGllbnRTb2NrZXQuZGVzdHJveSgpKQogICAgY2xpZW50U29ja2V0Lm9uKCdlcnJvcicsICgpID0+IHVwU29ja2V0LmRlc3Ryb3koKSkKICAgIHVwU29ja2V0LnBpcGUoY2xpZW50U29ja2V0KQogICAgY2xpZW50U29ja2V0LnBpcGUodXBTb2NrZXQpCiAgfSkKICAvLyBBIG5vbi0xMDEgcmVwbHkgZnJvbSBEU0ggKGUuZy4gNDAxIHdoZW4gdGhlIGJyb3dzZXIgbG9naW4gY29va2llIGlzCiAgLy8gbWlzc2luZy9yZXZva2VkKSBtdXN0IGJlIGZvcndhcmRlZCBhbmQgdGhlIHNvY2tldCBjbG9zZWQuIFdpdGhvdXQgdGhpcywKICAvLyB0aGUgYnJvd3NlciBXZWJTb2NrZXQgaGFuZHNoYWtlIGhhbmdzIGZvcmV2ZXIgYW5kIHRoZSBVSSBzdGF5cyAiY29ubmVjdGluZyIuCiAgdXBzdHJlYW0ub24oJ3Jlc3BvbnNlJywgdXBSZXMgPT4gewogICAgY29uc29sZS5sb2coYHVwZ3JhZGUgcmVqZWN0ZWQgJHtyZXEudXJsfSBzdGF0dXM9JHt1cFJlcy5zdGF0dXNDb2RlfSBpcD0ke3VwZ3JhZGVJcH0gY29va2llcz0ke2Nvb2tpZU5hbWVzIHx8ICctJ31gKQogICAgY29uc3QgaGVhZGVycyA9IHsgLi4udXBSZXMuaGVhZGVycyB9CiAgICBkZWxldGUgaGVhZGVyc1sndHJhbnNmZXItZW5jb2RpbmcnXQogICAgaWYgKCFoZWFkZXJzWydjb250ZW50LWxlbmd0aCddKSBoZWFkZXJzWydjb250ZW50LWxlbmd0aCddID0gJzAnCiAgICBpZiAoIWNsaWVudFNvY2tldC5kZXN0cm95ZWQpIHsKICAgICAgY29uc3Qgc3RhdHVzID0gdXBSZXMuc3RhdHVzQ29kZSA/PyA1MDIKICAgICAgY2xpZW50U29ja2V0LndyaXRlKGBIVFRQLzEuMSAke3N0YXR1c30gJHtodHRwLlNUQVRVU19DT0RFU1tzdGF0dXNdID8/ICdCYWQgR2F0ZXdheSd9XHJcbmApCiAgICAgIGZvciAoY29uc3QgW2tleSwgdmFsdWVdIG9mIE9iamVjdC5lbnRyaWVzKGhlYWRlcnMpKSB7CiAgICAgICAgaWYgKEFycmF5LmlzQXJyYXkodmFsdWUpKSBjbGllbnRTb2NrZXQud3JpdGUoYCR7a2V5fTogJHt2YWx1ZS5qb2luKCcsICcpfVxyXG5gKQogICAgICAgIGVsc2UgaWYgKHZhbHVlICE9PSB1bmRlZmluZWQpIGNsaWVudFNvY2tldC53cml0ZShgJHtrZXl9OiAke3ZhbHVlfVxyXG5gKQogICAgICB9CiAgICAgIGNsaWVudFNvY2tldC53cml0ZSgnXHJcbicpCiAgICAgIHVwUmVzLm9uKCdlbmQnLCAoKSA9PiBjbGllbnRTb2NrZXQuZGVzdHJveSgpKQogICAgICB1cFJlcy5waXBlKGNsaWVudFNvY2tldCwgeyBlbmQ6IGZhbHNlIH0pCiAgICB9IGVsc2UgewogICAgICB1cFJlcy5yZXN1bWUoKQogICAgfQogICAgdXBSZXMub24oJ2Vycm9yJywgKCkgPT4gY2xpZW50U29ja2V0LmRlc3Ryb3koKSkKICB9KQogIHVwc3RyZWFtLnNldFRpbWVvdXQoMTUwMDAsICgpID0+IHsKICAgIGNvbnNvbGUubG9nKGB1cGdyYWRlIHRpbWVvdXQgJHtyZXEudXJsfSBpcD0ke3VwZ3JhZGVJcH1gKQogICAgdXBzdHJlYW0uZGVzdHJveSgpCiAgICBjbGllbnRTb2NrZXQuZGVzdHJveSgpCiAgfSkKICBjbGllbnRTb2NrZXQub24oJ2Nsb3NlJywgKCkgPT4gdXBzdHJlYW0uZGVzdHJveSgpKQogIHVwc3RyZWFtLm9uKCdlcnJvcicsIGVyciA9PiB7CiAgICBjb25zb2xlLmxvZyhgdXBncmFkZSBlcnJvciAke3JlcS51cmx9IGlwPSR7dXBncmFkZUlwfSAke2Vyci5tZXNzYWdlfWApCiAgICBjbGllbnRTb2NrZXQuZGVzdHJveSgpCiAgfSkKICBpZiAoaGVhZD8ubGVuZ3RoKSB1cHN0cmVhbS53cml0ZShoZWFkKQogIHVwc3RyZWFtLmVuZCgpCn0KICBpZiAodGVtcFdzLmxpbmspIHsKICAgIGVuc3VyZVVwc3RyZWFtQ29va2llKHRlbXBXcy5saW5rLmlkLCAoZXJyLCBwYWlyKSA9PiB7CiAgICAgIGlmIChlcnIgfHwgIXBhaXIpIHsKICAgICAgICB0cnkgeyBjbGllbnRTb2NrZXQud3JpdGUoJ0hUVFAvMS4xIDQwMSBVbmF1dGhvcml6ZWRcclxuQ29ubmVjdGlvbjogY2xvc2VcclxuXHJcbicpOyBjbGllbnRTb2NrZXQuZGVzdHJveSgpIH0gY2F0Y2gge30KICAgICAgICByZXR1cm4KICAgICAgfQogICAgICBvcGVuVXBzdHJlYW0odGVtcFVwc3RyZWFtSGVhZGVycyhyZXEsIHBhaXIpKQogICAgfSkKICAgIHJldHVybgogIH0KICBpZiAoc2hvcnRXcy5lbnRyeSkgewogICAgZW5zdXJlVXBzdHJlYW1Db29raWUoJ19fc2hvcnRfXycsIChlcnIsIHBhaXIpID0+IHsKICAgICAgaWYgKGVyciB8fCAhcGFpcikgewogICAgICAgIHRyeSB7IGNsaWVudFNvY2tldC53cml0ZSgnSFRUUC8xLjEgNDAxIFVuYXV0aG9yaXplZFxyXG5Db25uZWN0aW9uOiBjbG9zZVxyXG5cclxuJyk7IGNsaWVudFNvY2tldC5kZXN0cm95KCkgfSBjYXRjaCB7fQogICAgICAgIHJldHVybgogICAgICB9CiAgICAgIG9wZW5VcHN0cmVhbSh0ZW1wVXBzdHJlYW1IZWFkZXJzKHJlcSwgcGFpcikpCiAgICB9KQogICAgcmV0dXJuCiAgfQogIG9wZW5VcHN0cmVhbShjbGVhbkhlYWRlcnMocmVxLmhlYWRlcnMpKQp9KQoKc2VydmVyLmxpc3RlbihMSVNURU5fUE9SVCwgJzEyNy4wLjAuMScsICgpID0+IHsKICBjb25zb2xlLmxvZyhgRFNIIG9yaWdpbiBwcm94eSBsaXN0ZW5pbmcgb24gaHR0cDovLzEyNy4wLjAuMToke0xJU1RFTl9QT1JUfSAtPiAke1RBUkdFVF9IT1NUfToke3RhcmdldFBvcnR9YCkKfSkK'
const EMBEDDED_LAUNCHER_SCRIPT = 'JEVycm9yQWN0aW9uUHJlZmVyZW5jZSA9ICdTaWxlbnRseUNvbnRpbnVlJwokcnVuRGlyID0gSm9pbi1QYXRoICRlbnY6VVNFUlBST0ZJTEUgJy5kc2hcY2xvdWRmbGFyZS1ydW4nCiRwcm94eVNjcmlwdCA9IEpvaW4tUGF0aCAkcnVuRGlyICdkc2gtb3JpZ2luLXByb3h5Lm1qcycKJGxhblNjcmlwdCA9IEpvaW4tUGF0aCAkcnVuRGlyICdkc2gtbGFuLXByb3h5Lm1qcycKJGxhbkZsYWcgPSBKb2luLVBhdGggJHJ1bkRpciAnbGFuLXByb3h5LmVuYWJsZWQnCiRsYW5Qb3J0RmlsZSA9IEpvaW4tUGF0aCAkcnVuRGlyICdsYW4tcHJveHktcG9ydC50eHQnCiR0b2tlbkZpbGUgPSBKb2luLVBhdGggJHJ1bkRpciAndHVubmVsLnRva2VuJwokcHJvdG9jb2xGaWxlID0gSm9pbi1QYXRoICRydW5EaXIgJ3R1bm5lbC1wcm90b2NvbC50eHQnCiRidW5kbGVkTm9kZSA9IEpvaW4tUGF0aCAkZW52OlVTRVJQUk9GSUxFICcuZHNoXGRzaC1ydW50aW1lc1xkc2gtcHJpbWFyeS1ydW50aW1lXGRlcGVuZGVuY2llc1xub2RlXGJpblxub2RlLmV4ZScKJGxpc3RlblBvcnQgPSA2MzYwMAokY2ZFeGUgPSBKb2luLVBhdGggJGVudjpVU0VSUFJPRklMRSAnLmNsb3VkZmxhcmVkXGNsb3VkZmxhcmVkLmV4ZScKaWYgKC1ub3QgKFRlc3QtUGF0aCAtTGl0ZXJhbFBhdGggJGNmRXhlKSkgeyAkY2ZFeGUgPSAnQzpcUHJvZ3JhbSBGaWxlc1xjbG91ZGZsYXJlZFxjbG91ZGZsYXJlZC5leGUnIH0KaWYgKC1ub3QgKFRlc3QtUGF0aCAtTGl0ZXJhbFBhdGggJGNmRXhlKSkgeyAkY2ZFeGUgPSAnQzpcUHJvZ3JhbSBGaWxlcyAoeDg2KVxjbG91ZGZsYXJlZFxjbG91ZGZsYXJlZC5leGUnIH0KaWYgKC1ub3QgKFRlc3QtUGF0aCAtTGl0ZXJhbFBhdGggJGNmRXhlKSkgeyAkY2ZFeGUgPSAnY2xvdWRmbGFyZWQnIH0KJGNmQ29uZmlnID0gSm9pbi1QYXRoICRlbnY6VVNFUlBST0ZJTEUgJy5jbG91ZGZsYXJlZFxjb25maWcueW1sJwpOZXctSXRlbSAtSXRlbVR5cGUgRGlyZWN0b3J5IC1QYXRoICRydW5EaXIgLUZvcmNlIHwgT3V0LU51bGwKCmZ1bmN0aW9uIEdldC1Ob2RlRXhlIHsKICAgIGlmIChUZXN0LVBhdGggLUxpdGVyYWxQYXRoICRidW5kbGVkTm9kZSkgewogICAgICAgIFJlbW92ZS1JdGVtIEVudjpFTEVDVFJPTl9SVU5fQVNfTk9ERSAtRXJyb3JBY3Rpb24gU2lsZW50bHlDb250aW51ZQogICAgICAgIHJldHVybiAkYnVuZGxlZE5vZGUKICAgIH0KICAgIHJldHVybiAnbm9kZScKfQoKJHByb3RvY29sID0gJ2h0dHAyJwppZiAoVGVzdC1QYXRoIC1MaXRlcmFsUGF0aCAkcHJvdG9jb2xGaWxlKSB7CiAgICAkc2F2ZWQgPSAoR2V0LUNvbnRlbnQgLUxpdGVyYWxQYXRoICRwcm90b2NvbEZpbGUgLVJhdykuVHJpbSgpLlRvTG93ZXJJbnZhcmlhbnQoKQogICAgaWYgKCRzYXZlZCAtaW4gQCgnaHR0cDInLCdxdWljJywnYXV0bycpKSB7ICRwcm90b2NvbCA9ICRzYXZlZCB9Cn0gZWxzZWlmIChUZXN0LVBhdGggLUxpdGVyYWxQYXRoICRjZkNvbmZpZykgewogICAgJGxpbmUgPSBHZXQtQ29udGVudCAtTGl0ZXJhbFBhdGggJGNmQ29uZmlnIHwgV2hlcmUtT2JqZWN0IHsgJF8gLW1hdGNoICdeXHMqcHJvdG9jb2xccyo6JyB9IHwgU2VsZWN0LU9iamVjdCAtRmlyc3QgMQogICAgaWYgKCRsaW5lKSB7CiAgICAgICAgJGZyb21DZmcgPSAoJGxpbmUgLXJlcGxhY2UgJ15ccypwcm90b2NvbFxzKjpccyonLCcnKS5UcmltKCkuVHJpbSgnIicpLlRyaW0oIiciKS5Ub0xvd2VySW52YXJpYW50KCkKICAgICAgICBpZiAoJGZyb21DZmcgLWluIEAoJ2h0dHAyJywncXVpYycsJ2F1dG8nKSkgeyAkcHJvdG9jb2wgPSAkZnJvbUNmZyB9CiAgICB9Cn0KJGVudjpUVU5ORUxfVFJBTlNQT1JUX1BST1RPQ09MID0gJHByb3RvY29sCgppZiAoLW5vdCAoR2V0LU5ldFRDUENvbm5lY3Rpb24gLVN0YXRlIExpc3RlbiAtTG9jYWxQb3J0ICRsaXN0ZW5Qb3J0IC1FcnJvckFjdGlvbiBTaWxlbnRseUNvbnRpbnVlIHwgV2hlcmUtT2JqZWN0IHsgJF8uTG9jYWxBZGRyZXNzIC1lcSAnMTI3LjAuMC4xJyB9KSkgewogICAgJG5vZGVFeGUgPSBHZXQtTm9kZUV4ZQogICAgU3RhcnQtUHJvY2VzcyAtRmlsZVBhdGggJG5vZGVFeGUgLUFyZ3VtZW50TGlzdCAoJyInICsgJHByb3h5U2NyaXB0ICsgJyInKSAtV2luZG93U3R5bGUgSGlkZGVuIGAKICAgICAgICAtUmVkaXJlY3RTdGFuZGFyZE91dHB1dCAoSm9pbi1QYXRoICRydW5EaXIgJ3Byb3h5LW91dC5sb2cnKSBgCiAgICAgICAgLVJlZGlyZWN0U3RhbmRhcmRFcnJvciAoSm9pbi1QYXRoICRydW5EaXIgJ3Byb3h5LWVyci5sb2cnKQogICAgZm9yICgkaSA9IDA7ICRpIC1sdCAzMDsgJGkrKykgewogICAgICAgIFN0YXJ0LVNsZWVwIC1NaWxsaXNlY29uZHMgNTAwCiAgICAgICAgaWYgKEdldC1OZXRUQ1BDb25uZWN0aW9uIC1TdGF0ZSBMaXN0ZW4gLUxvY2FsUG9ydCAkbGlzdGVuUG9ydCAtRXJyb3JBY3Rpb24gU2lsZW50bHlDb250aW51ZSB8IFdoZXJlLU9iamVjdCB7ICRfLkxvY2FsQWRkcmVzcyAtZXEgJzEyNy4wLjAuMScgfSkgeyBicmVhayB9CiAgICB9Cn0KCmlmICgoVGVzdC1QYXRoIC1MaXRlcmFsUGF0aCAkbGFuRmxhZykgLWFuZCAoVGVzdC1QYXRoIC1MaXRlcmFsUGF0aCAkbGFuU2NyaXB0KSkgewogICAgJGxhblBvcnQgPSA2MzYwMQogICAgaWYgKFRlc3QtUGF0aCAtTGl0ZXJhbFBhdGggJGxhblBvcnRGaWxlKSB7CiAgICAgICAgJHBWYWwgPSAwCiAgICAgICAgaWYgKFtpbnRdOjpUcnlQYXJzZSgoR2V0LUNvbnRlbnQgLUxpdGVyYWxQYXRoICRsYW5Qb3J0RmlsZSAtUmF3KS5UcmltKCksIFtyZWZdJHBWYWwpIC1hbmQgJHBWYWwgLWdlIDEwMjQgLWFuZCAkcFZhbCAtbGUgNjU1MzUpIHsgJGxhblBvcnQgPSAkcFZhbCB9CiAgICB9CiAgICBpZiAoLW5vdCAoR2V0LU5ldFRDUENvbm5lY3Rpb24gLVN0YXRlIExpc3RlbiAtTG9jYWxQb3J0ICRsYW5Qb3J0IC1FcnJvckFjdGlvbiBTaWxlbnRseUNvbnRpbnVlIHwgV2hlcmUtT2JqZWN0IHsgJF8uTG9jYWxBZGRyZXNzIC1lcSAnMTI3LjAuMC4xJyB9KSkgewogICAgICAgICRub2RlRXhlID0gR2V0LU5vZGVFeGUKICAgICAgICAkZW52OkRTSF9MQU5fUFJPWFlfUE9SVCA9IFtzdHJpbmddJGxhblBvcnQKICAgICAgICBTdGFydC1Qcm9jZXNzIC1GaWxlUGF0aCAkbm9kZUV4ZSAtQXJndW1lbnRMaXN0ICgnIicgKyAkbGFuU2NyaXB0ICsgJyInKSAtV2luZG93U3R5bGUgSGlkZGVuIGAKICAgICAgICAgICAgLVJlZGlyZWN0U3RhbmRhcmRPdXRwdXQgKEpvaW4tUGF0aCAkcnVuRGlyICdsYW4tcHJveHktb3V0LmxvZycpIGAKICAgICAgICAgICAgLVJlZGlyZWN0U3RhbmRhcmRFcnJvciAoSm9pbi1QYXRoICRydW5EaXIgJ2xhbi1wcm94eS1lcnIubG9nJykKICAgIH0KfQoKJGNmUnVubmluZyA9IEdldC1DaW1JbnN0YW5jZSBXaW4zMl9Qcm9jZXNzIC1GaWx0ZXIgIk5hbWU9J2Nsb3VkZmxhcmVkLmV4ZSciIHwKICAgIFdoZXJlLU9iamVjdCB7ICRfLkNvbW1hbmRMaW5lIC1saWtlICgnKicgKyAkY2ZDb25maWcgKyAnKicpIC1vciAkXy5Db21tYW5kTGluZSAtbGlrZSAnKi0tdG9rZW4qJyB9CmlmICgtbm90ICRjZlJ1bm5pbmcpIHsKICAgICR0b2tlbiA9ICcnCiAgICBpZiAoVGVzdC1QYXRoIC1MaXRlcmFsUGF0aCAkdG9rZW5GaWxlKSB7ICR0b2tlbiA9IChHZXQtQ29udGVudCAtTGl0ZXJhbFBhdGggJHRva2VuRmlsZSAtUmF3KS5UcmltKCkgfQogICAgaWYgKCR0b2tlbikgewogICAgICAgIFN0YXJ0LVByb2Nlc3MgLUZpbGVQYXRoICRjZkV4ZSAtQXJndW1lbnRMaXN0IEAoJ3R1bm5lbCcsICctLW5vLWF1dG91cGRhdGUnLCAncnVuJywgJy0tdG9rZW4nLCAkdG9rZW4pIC1XaW5kb3dTdHlsZSBIaWRkZW4KICAgIH0gZWxzZWlmIChUZXN0LVBhdGggLUxpdGVyYWxQYXRoICRjZkNvbmZpZykgewogICAgICAgIFN0YXJ0LVByb2Nlc3MgLUZpbGVQYXRoICRjZkV4ZSAtQXJndW1lbnRMaXN0IEAoJ3R1bm5lbCcsICctLWNvbmZpZycsICRjZkNvbmZpZywgJ3J1bicpIC1XaW5kb3dTdHlsZSBIaWRkZW4KICAgIH0KfQo='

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
    { name: 'dsh-lan-proxy.mjs', file: LAN_PROXY_ASSET_PATH, content: Buffer.from(EMBEDDED_LAN_PROXY_SCRIPT, 'base64').toString('utf8') },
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
  let queryError = null
  if (platform() === 'win32') {
    const probe = options.process ?? await cloudflaredProcessAsync()
    const parsed = parseProcessState(probe, 'CF')
    cfPid = parsed.pid
    cfCmd = parsed.cmd
    const probeErr = processProbeError(probe)
    if (probeErr) queryError = probeErr
  }
  const cf = readCloudflareConfig()
  return {
    running: cfPid > 0,
    pid: cfPid || null,
    queryError,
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
  if (state.queryError) return { started: false, error: 'process-query-failed', message: `进程状态探测超时（${state.queryError}），为避免重复启动已中止；请稍后重试` }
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
    handler: async (req, res, peer) => {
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
      const result = await handler(args, { peer, cookie: req.headers.cookie, host: req.headers.host, isHttp: true })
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
    const hosts = [...new Set(extraHosts.map(bareAuthority).filter(h => h && !isLanHostExcludedValue(config, h)))]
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
    // Call configuration() ONCE — each call re-reads and composes profile YAML.
    let configRows = []
    try {
      if (typeof configEditor.configuration === 'function') {
        configRows = configEditor.configuration()
      } else {
        configRows = configEditor.entries().map(entry => ({ entry }))
      }
    } catch {}
    const effectiveById = new Map()
    for (const item of configRows) {
      const row = item?.entry
      if (!row?.options?.id) continue
      effectiveById.set(row.options.id, { ...(item.inherited ?? {}), ...(item.override ?? {}) })
    }
    const candidates = configRows.map(item => item.entry).filter(Boolean)
    for (const row of candidates) {
      const id = String(row?.options?.id ?? '')
      const name = String(row?.options?.name ?? '')
      if (!id || id === 'connection' || name === '@deepseek-ai/dsh-client-connection' || row === entry) continue
      if (id === 'tunnel-console' || name === '@local/tunnel-console' || name === 'dsh-tunnel-console') continue
      const effective = effectiveById.get(id) ?? effectiveConfigOf(row)
      // Same accessor DSH uses in inspect-config.js (`entry.fiber.runtime?.Config`).
      const fiber = row?.fiber ?? null
      const resolved = fiber?.effectiveConfig ?? null
      // `entry.fiber.effectiveConfig` is the resolved config with schema defaults
      // applied; a declared `trustedHosts` field always exists there (often as a
      // Volatile ref for array fields), while plugins without it never have the key.
      const unwrapArray = v => Array.isArray(v) ? v : (v && typeof v === 'object' && Array.isArray(v.value) ? v.value : (v && typeof v === 'object' && Array.isArray(v.current) ? v.current : []))
      const declaredInSchema = Boolean(
        (resolved && typeof resolved === 'object' && Object.prototype.hasOwnProperty.call(resolved, 'trustedHosts'))
        || (Object.prototype.hasOwnProperty.call(effective, 'trustedHosts') && Array.isArray(effective.trustedHosts)),
      )
      if (!declaredInSchema) continue
      const existing = effective.trustedHosts !== undefined ? unwrapArray(effective.trustedHosts) : unwrapArray(resolved?.trustedHosts)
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
        effectiveById.set(id, { ...effective, trustedHosts: next })
        syncedPlugins.push(id)
        changed = true
      } catch (editError) {
        pluginErrors.push(`${id}: ${editError?.message ?? String(editError)}`)
      }
    }
    lastTrustedHostSync = { hosts, syncedPlugins, pluginErrors, candidateCount: candidates.length, at: Date.now() }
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
    return [...new Set([...saved, ...local, ...extra].map(bareAuthority).filter(h => h && !isLanHostExcludedValue(config, h)))]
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
      let proc = { running: false, queryError: null }
      try { proc = await cloudflaredState() } catch (probeError) {
        proc = { running: false, queryError: probeError?.message ?? String(probeError) }
      }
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
      if (!proc.running && proc.queryError) {
        // A timed-out CIM query is not proof that cloudflared exited; do not
        // raise a false "process not running" alert or trigger a duplicate spawn.
        state = 'unknown'
        failureReason = `进程探测失败（${proc.queryError}），暂不判定为断开`
      } else if (!proc.running) {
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
        stateReason: failureReason || null,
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
      if (!processProbeError(process)) cfProcessCache = { at: Date.now(), process }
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
      // v1.2.25: status() always uses a live cloudflaredState() probe below and never
      // reads cfProcessCache — a stale empty probe must never show a live tunnel as stopped.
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
      const effectiveHostnames = [...new Set([...savedHosts, ...configRead.domains, ...remoteHosts].map(bareAuthority))].filter(h => h && !isLanHostExcludedValue(config, h))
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
      const [cfProxy, cfTunnel] = await Promise.all([
        proxyState(),
        cloudflaredState(),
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
        lanProxy: {
          enabled: config.lanProxyEnabled === true,
          running: await isPortListening(lanProxyPort()),
          port: lanProxyPort(),
          hostname: config.lanDomain || '',
          customDomain: config.lanCustomDomain || '',
          subdomain: config.lanSubdomain || 'lan',
          parentDomain: config.lanParentDomain || '',
          secretReady: existsSync(LAN_SECRET_PATH),
        },
        autostart: autostartState(),
        setup: { ...setupState },
        trustedHostsSync: lastTrustedHostSync,
        tempLinks: listTempLinksForUi(),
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
        let lanDetail = ''
        if (process.env.DSH_TUNNEL_CONSOLE_NO_SERVICES !== '1') {
          try {
            const lanRes = await ensureLanAccess({ restartTunnel: true })
            lanDetail = [...(lanRes.actions || []), ...(lanRes.warnings || []).map(w => `⚠ ${w}`)].join('\n')
          } catch (lanError) {
            lanDetail = `⚠ 内网自由访问初始化未完成：${lanError?.message ?? String(lanError)}`
          }
        }
        pendingSetup = null
        setSetupState({
          pending: false, step: 'done', message: `配置完成：https://${domain}`,
          error: null, url: `https://${domain}`, detail: [result?.text ?? '', lanDetail].filter(Boolean).join('\n'),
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

  // ---- 内网自由访问（P0-补2）：固定 lan.<domain> ingress + 宿主机动态代理 + 会话绑定验签 ----
  const LAN_VERIFY_FILE = join(RUN_DIR, 'lan-verify.json')
  const LAN_RUNTIME_FILE = join(RUN_DIR, 'lan-proxy-hosts.json')
  const LAN_FLAG_FILE = join(RUN_DIR, 'lan-proxy.enabled')
  const LAN_PORT_FILE = join(RUN_DIR, 'lan-proxy-port.txt')
  const activeLanSessions = new Map() // sessionId -> { exp, cookie, authority, peerSignal, createdAt, lastAuthCheck, lastAuthOk }
  const activeLanTickets = new Map()  // ticketId -> { exp, sessionId, token }
  let lanVerifyServer = null
  let lanVerifyPort = 0
  let lanProxyChild = null
  let lanZoneCache = { zoneId: '', name: '', accountId: '', at: 0 }
  let lanLinkRouteInFlight = null

  const lanProxyPort = () => {
    const p = Number(config.lanProxyPort)
    return Number.isInteger(p) && p >= 1024 && p <= 65535 && p !== PROXY_PORT ? p : LAN_PROXY_PORT_DEFAULT
  }
  const lanPrefix = () => {
    const raw = String(config.lanSubdomain ?? 'lan').trim().toLowerCase()
    return /^[a-z0-9]([a-z0-9-]*[a-z0-9])?$/.test(raw) ? raw : 'lan'
  }
  const isLanExcludedHost = host => {
    const h = bareAuthority(host)
    const configured = bareAuthority(config.lanDomain || '')
    return Boolean((configured && h === configured) || (h && h === bareAuthority(tunnelHealth?.lanDomain || '')))
  }

  const ensureLanSecret = () => {
    try {
      if (existsSync(LAN_SECRET_PATH)) {
        const existing = readFileSync(LAN_SECRET_PATH, 'utf8').trim()
        if (/^[0-9a-f]{32,128}$/i.test(existing)) return existing
      }
      const secret = randomBytes(32).toString('hex')
      writeFileSync(LAN_SECRET_PATH, `${secret}\n`, { encoding: 'utf8', mode: 0o600 })
      try { chmodSync(LAN_SECRET_PATH, 0o600) } catch {}
      return secret
    } catch (error) {
      throw new Error(`无法读写内网代理密钥：${error?.message ?? String(error)}`)
    }
  }

  const hmacHex = (secret, data) => createHmac('sha256', secret).update(data).digest('hex')
  const safeEqualHex = (a, b) => {
    const ba = Buffer.from(String(a), 'utf8')
    const bb = Buffer.from(String(b), 'utf8')
    return ba.length === bb.length && ba.length > 0 && timingSafeEqual(ba, bb)
  }

  const syncLanFlagFiles = () => {
    try {
      mkdirSync(RUN_DIR, { recursive: true })
      const port = lanProxyPort()
      writeFileSync(LAN_PORT_FILE, `${port}\n`, 'utf8')
      if (config.lanProxyEnabled === true) writeFileSync(LAN_FLAG_FILE, '1\n', 'utf8')
      else if (existsSync(LAN_FLAG_FILE)) unlinkSync(LAN_FLAG_FILE)
      writeFileSync(LAN_RUNTIME_FILE, JSON.stringify({
        lanHost: config.lanDomain || '', mainHost: computePrimaryDomain(), mainDomain: computePrimaryDomain(), port,
      }, null, 2) + '\n', 'utf8')
    } catch {}
  }

  let lastLanVerifyReason = ''
  const verifyLanTokenRecord = async ({ exp, sessionId, hmac }) => {
    lastLanVerifyReason = 'ok'
    try {
      const secret = ensureLanSecret()
      const expNum = Number(exp)
      const sid = String(sessionId || '')
      if (!Number.isFinite(expNum) || expNum <= Date.now() || !sid || !/^[a-zA-Z0-9_-]{6,80}$/.test(sid)) { lastLanVerifyReason = 'bad-format-or-exp'; return false }
      const expected = hmacHex(secret, `${expNum}|${sid}`)
      if (!safeEqualHex(hmac, expected)) { lastLanVerifyReason = 'hmac-mismatch'; return false }
      const entry = activeLanSessions.get(sid)
      if (!entry || entry.exp !== expNum) { lastLanVerifyReason = 'not-in-session-table'; return false }
      // Note: HTTP route peer.signal is request-scoped and aborts when lan-link responds.
      // Session lifetime is enforced by activeLanSessions (memory) + DSH cookie re-auth below.
      // Re-validate the owning DSH session cookie with DSH authentication (3s cache for fast logout revocation).
      if (entry.cookie && Date.now() - (entry.lastAuthCheck || 0) > 3000) {
        entry.lastAuthCheck = Date.now()
        try {
          const authSvc = typeof ctx.get === 'function' ? ctx.get('connection.authentication') : null
          if (authSvc && typeof authSvc.authenticate === 'function') {
            const admission = await Promise.resolve(authSvc.authenticate({
              headers: { cookie: entry.cookie, host: entry.authority || '' }, method: 'GET', url: '/',
            }))
            entry.lastAuthOk = Boolean(admission && admission.peer && !admission.rejection)
            if (!entry.lastAuthOk) entry.lastAuthRejection = admission?.rejection ?? 'none'
          }
        } catch {
          entry.lastAuthOk = false
        }
        if (entry.lastAuthOk === false) { activeLanSessions.delete(sid); lastLanVerifyReason = `cookie-rejected-by-dsh-auth-${entry.lastAuthRejection}`; return false }
      }
      return true
    } catch {
      lastLanVerifyReason = 'exception';
      return false
    }
  }


  let lanDiscoveryCache = { at: 0, services: [] }
  const discoverLanServices = async (force = false) => {
    const now = Date.now()
    if (!force && lanDiscoveryCache.services.length && now - lanDiscoveryCache.at < 45 * 1000) return lanDiscoveryCache.services
    const skipPorts = new Set([22, 135, 139, 445, 3389, 5985, 5986, 47001, PROXY_PORT, lanProxyPort(), Number(readWebInfo()?.port) || 0])
    const commonFirst = [3000, 5173, 8000, 8080, 8081, 8888, 9000, 9090, 5000, 4000, 4200, 7001, 80, 443, 8443]
    let ports = []
    if (platform() === 'win32') {
      const res = await psAsync(
        "$skip = @(135,139,445,3389,5985,5986,47001); Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Where-Object { $_.OwningProcess -ne 4 -and $_.LocalPort -ge 1024 -and $skip -notcontains $_.LocalPort } | Group-Object LocalPort | ForEach-Object { $_.Name }",
        4000,
      ).catch(() => ({ stdout: '' }))
      ports = String(res?.stdout ?? '').split(/\r?\n/).map(s => Number(s.trim())).filter(n => Number.isInteger(n) && n >= 1024 && n <= 65535 && !skipPorts.has(n))
    }
    const unique = [...new Set(ports)].filter(p => !skipPorts.has(p))
    unique.sort((a, b) => {
      const ia = commonFirst.indexOf(a), ib = commonFirst.indexOf(b)
      if (ia >= 0 && ib >= 0) return ia - ib
      if (ia >= 0) return -1
      if (ib >= 0) return 1
      return a - b
    })
    const services = unique.slice(0, 24).map(port => ({
      port, host: '127.0.0.1', label: commonFirst.includes(port) ? `常用服务 · 端口 ${port}` : `本机服务 · 端口 ${port}`,
    }))
    lanDiscoveryCache = { at: now, services }
    return services
  }

  const startLanVerifyServer = () => {
    if (lanVerifyServer) return
    try {
      lanVerifyServer = http.createServer((req, res) => {
        const reply = (status, obj) => {
          const text = JSON.stringify(obj)
          res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'content-length': String(Buffer.byteLength(text)) })
          res.end(text)
        }
        if (req.method !== 'POST') { reply(405, { ok: false }); return }
        let body = ''
        req.on('data', chunk => { if (body.length < 32768) body += chunk })
        req.on('end', async () => {
          try {
            const parsed = JSON.parse(body)
            if (req.url === '/verify') {
              const ok = await verifyLanTokenRecord(parsed)
              reply(ok ? 200 : 401, ok ? { ok } : { ok, reason: lastLanVerifyReason })
              return
            }
            if (req.url === '/portal-services') {
              const services = await discoverLanServices()
              reply(200, { ok: true, services })
              return
            }
            if (req.url === '/enter') {
              const parts = String(parsed?.ticket || '').split('.')
              if (parsed?.kind !== 'ticket' || parts.length !== 3) { reply(401, { ok: false }); return }
              const [expText, tid, mac] = parts
              const expMs = Number(expText)
              const ticketKey = hmacHex(ensureLanSecret(), `ticket|${expText}|${tid}`)
              const rec = activeLanTickets.get(tid)
              // Single-use: remove immediately on first presentation.
              if (rec) activeLanTickets.delete(tid)
              if (!rec || expMs <= Date.now() || rec.exp !== expMs || !safeEqualHex(mac, ticketKey)) {
                reply(401, { ok: false }); return
              }
              const ok = await verifyLanTokenRecord({ exp: rec.expOfSession, sessionId: rec.sessionId, hmac: rec.tokenHmac })
              reply(ok ? 200 : 401, ok ? { ok: true, token: rec.token } : { ok: false })
              return
            }
            reply(404, { ok: false })
          } catch {
            reply(400, { ok: false })
          }
        })
      })
      lanVerifyServer.on('error', () => {})
      lanVerifyServer.listen(0, '127.0.0.1', () => {
        lanVerifyPort = lanVerifyServer.address().port
        try {
          mkdirSync(RUN_DIR, { recursive: true })
          writeFileSync(LAN_VERIFY_FILE, JSON.stringify({ port: lanVerifyPort, pid: process.pid }) + '\n', 'utf8')
        } catch {}
      })
      lanVerifyServer.unref?.()
    } catch {}
  }

  const pruneLanTimer = setInterval(() => {
    const now = Date.now()
    for (const [sid, entry] of activeLanSessions) {
      if (entry.exp <= now || (entry.peerSignal && entry.peerSignal.aborted)) activeLanSessions.delete(sid)
    }
    for (const [tid, rec] of activeLanTickets) if (rec.exp <= now) activeLanTickets.delete(tid)
    if (activeLanSessions.size > 500) {
      const oldest = [...activeLanSessions.entries()].sort((a, b) => a[1].createdAt - b[1].createdAt)
      for (const [sid] of oldest.slice(0, activeLanSessions.size - 500)) activeLanSessions.delete(sid)
    }
  }, 60 * 1000)
  pruneLanTimer.unref?.()
  startLanVerifyServer()
  syncLanFlagFiles()
  const lanUpgradeTimer = setTimeout(() => {
    if (config.lanProxyEnabled === true) void startLanProxy({ persist: false }).catch(() => {})
  }, 2000)
  lanUpgradeTimer.unref?.()

  ctx.effect(() => () => {
    clearTimeout(lanUpgradeTimer)
    clearInterval(pruneLanTimer)
    try { lanVerifyServer?.close() } catch {}
    lanVerifyServer = null
  }, 'tunnel-console: stop LAN verify server and token pruning')

  const lanProxyProcessAsync = () => {
    const port = lanProxyPort()
    if (platform() !== 'win32') return Promise.resolve({ pid: 0, startedMs: 0 })
    return psAsync(
      `$c=Get-NetTCPConnection -State Listen -LocalPort ${port} -ErrorAction SilentlyContinue | Where-Object {$_.LocalAddress -eq '127.0.0.1'} | Select-Object -First 1; if($c){ $st=0; try { $st=[DateTimeOffset](Get-Process -Id $c.OwningProcess).StartTime.ToUniversalTime().ToUnixTimeMilliseconds() } catch {}; "LAN_PID=$($c.OwningProcess) LAN_STARTED=$st" }`,
      4000,
    ).then(r => ({ pid: Number(/LAN_PID=(\d+)/.exec(r?.stdout ?? '')?.[1] ?? 0), startedMs: Number(/LAN_STARTED=(\d+)/.exec(r?.stdout ?? '')?.[1] ?? 0) })).catch(() => ({ pid: 0, startedMs: 0 }))
  }

  const startLanProxy = async ({ persist = true } = {}) => {
    generateProxyAssets()
    ensureLanSecret()
    if (!lanVerifyPort) startLanVerifyServer()
    syncLanFlagFiles()
    const port = lanProxyPort()
    // Auto-restart stale LAN proxy process if script on disk is newer than the process.
    if (process.env.DSH_TUNNEL_CONSOLE_NO_SERVICES !== '1' && platform() === 'win32' && (await isPortListening(port))) {
      const procInfo = await lanProxyProcessAsync()
      const scriptFile = join(RUN_DIR, 'dsh-lan-proxy.mjs')
      const scriptMtime = existsSync(scriptFile) ? statSync(scriptFile).mtimeMs : 0
      if (procInfo.pid && procInfo.startedMs > 0 && scriptMtime > procInfo.startedMs + 500) {
        await stopLanProxy({ persist: false })
      }
    }
    if (process.env.DSH_TUNNEL_CONSOLE_NO_SERVICES !== '1' && !(await isPortListening(port))) {
      mkdirSync(RUN_DIR, { recursive: true })
      const { exe, asNode } = nodeExecutable()
      const env = { ...process.env, DSH_LAN_PROXY_PORT: String(port) }
      if (asNode) env.ELECTRON_RUN_AS_NODE = '1'
      else delete env.ELECTRON_RUN_AS_NODE
      const outFd = openSync(join(RUN_DIR, 'lan-proxy-out.log'), 'a')
      const errFd = openSync(join(RUN_DIR, 'lan-proxy-err.log'), 'a')
      try {
        lanProxyChild = spawn(exe, [join(RUN_DIR, 'dsh-lan-proxy.mjs')], { detached: true, stdio: ['ignore', outFd, errFd], windowsHide: true, env })
        lanProxyChild.unref()
        lanProxyChild.on('exit', () => { lanProxyChild = null })
      } finally {
        closeSync(outFd)
        closeSync(errFd)
      }
    }
    if (persist) await savePluginConfig({ lanProxyEnabled: true, lanProxyPort: port }).catch(() => {})
    syncLanFlagFiles()
    const running = process.env.DSH_TUNNEL_CONSOLE_NO_SERVICES === '1' ? false : await isPortListening(port)
    statusCache = null
    return { started: running, running, port }
  }

  const stopLanProxy = async ({ persist = true } = {}) => {
    const port = lanProxyPort()
    const proc = await lanProxyProcessAsync()
    if (proc.pid && platform() === 'win32' && process.env.DSH_TUNNEL_CONSOLE_NO_SERVICES !== '1') {
      await psAsync(`Stop-Process -Id ${proc.pid} -Force -ErrorAction SilentlyContinue; Wait-Process -Id ${proc.pid} -Timeout 10 -ErrorAction SilentlyContinue`, 12000).catch(() => {})
    } else if (lanProxyChild) {
      try { lanProxyChild.kill() } catch {}
    }
    lanProxyChild = null
    if (persist) await savePluginConfig({ lanProxyEnabled: false }).catch(() => {})
    syncLanFlagFiles()
    statusCache = null
    return { stopped: true, running: process.env.DSH_TUNNEL_CONSOLE_NO_SERVICES === '1' ? false : await isPortListening(port) }
  }

  let lanZonesListCache = { at: 0, zones: [] }
  const resolveLanContext = async () => {
    const auth = readCertAuthorization()
    const managed = await readManagedTunnel().catch(() => null)
    const cfg = readCloudflareConfig()
    const tunnelId = managed?.tunnelId || cfg.tunnel || ''
    const authZoneId = auth?.zoneID || ''
    let authZoneName = '', authAccountId = managed?.accountId || ''
    if (auth?.apiToken && authZoneId) {
      if (lanZoneCache.zoneId === authZoneId && lanZoneCache.name && Date.now() - lanZoneCache.at < 60 * 60 * 1000) {
        authZoneName = lanZoneCache.name
        authAccountId = authAccountId || lanZoneCache.accountId
      } else {
        try {
          const zp = await cfApi(auth.apiToken, 'GET', `/zones/${encodeURIComponent(authZoneId)}`)
          authZoneName = String(zp.result?.name ?? '')
          authAccountId = authAccountId || String(zp.result?.account?.id ?? '')
          if (authZoneName) lanZoneCache = { zoneId: authZoneId, name: authZoneName, accountId: authAccountId, at: Date.now() }
        } catch {}
      }
    }
    if (!authZoneName) {
      const primary = computePrimaryDomain() || cfg.domains[0] || ''
      authZoneName = primary.split('.').slice(-2).join('.')
    }

    // Custom full domain wins; otherwise prefix + parent domain (user-set or Zone root).
    let lanHost = ''
    if (config.lanCustomDomain) {
      lanHost = bareAuthority(config.lanCustomDomain)
    } else {
      const parent = bareAuthority(config.lanParentDomain || authZoneName)
      lanHost = parent ? `${lanPrefix()}.${parent}` : ''
    }

    // Find the longest matching Zone among authorized Cloudflare zones for lanHost.
    let zoneId = authZoneId, zoneName = authZoneName, accountId = authAccountId
    if (auth?.apiToken && lanHost) {
      if (Date.now() - lanZonesListCache.at > 5 * 60 * 1000 || !lanZonesListCache.zones.length) {
        try {
          const zl = await cfApi(auth.apiToken, 'GET', '/zones?per_page=50')
          if (Array.isArray(zl.result) && zl.result.length) lanZonesListCache = { at: Date.now(), zones: zl.result }
        } catch {}
      }
      const matches = lanZonesListCache.zones
        .filter(z => z?.name && (lanHost === z.name || lanHost.endsWith('.' + String(z.name).toLowerCase())))
        .sort((a, b) => String(b.name).length - String(a.name).length)
      if (matches[0]) {
        zoneId = String(matches[0].id)
        zoneName = String(matches[0].name)
        accountId = String(matches[0].account?.id || accountId || '')
      } else if (lanHost !== zoneName && !lanHost.endsWith('.' + zoneName)) {
        // Outside default auth zone and zone list lookup failed: leave zoneId empty so
        // DNS step reports a clear warning instead of writing into the wrong zone.
        zoneId = ''
      }
    }
    return { auth, tunnelId, accountId, zoneId, zoneName, lanHost, parentName: authZoneName }
  }

  const ensureNotInTrustedHosts = async lanHost => {
    const entry = findEntry(['connection', '@deepseek-ai/dsh-client-connection'])
    if (!entry || !lanHost) return
    const existing = effectiveConfigOf(entry).trustedHosts
    if (!Array.isArray(existing) || !existing.map(bareAuthority).includes(bareAuthority(lanHost))) return
    try {
      await configEditor.edit(entry, (current, inherited) => {
        const base = { ...(inherited ?? {}), ...(current ?? {}) }
        const prior = Array.isArray(base.trustedHosts) ? base.trustedHosts : []
        return { ...base, trustedHosts: prior.filter(h => bareAuthority(h) !== bareAuthority(lanHost)) }
      })
    } catch {}
  }

  const ensureLanDns = async (lanHost, zoneId, tunnelId, apiToken) => {
    const targetCname = `${tunnelId}.cfargotunnel.com`
    if (!zoneId || !tunnelId) return { status: 'skipped', warning: '未找到 Zone ID 或 tunnel ID，无法自动创建 lan 子域名 CNAME' }
    const base = `/zones/${encodeURIComponent(zoneId)}/dns_records`
    const existingPayload = await cfApi(apiToken, 'GET', `${base}?name=${encodeURIComponent(lanHost)}`)
    const records = Array.isArray(existingPayload.result) ? existingPayload.result : []
    const cnameTarget = r => String(r?.content ?? '').replace(/\.$/, '').toLowerCase()
    const matching = records.filter(r => r.type === 'CNAME' && cnameTarget(r) === targetCname.toLowerCase())
    if (matching.length === records.length && matching.length > 0) {
      for (const rec of matching) {
        if (rec.proxied !== true) await cfApi(apiToken, 'PATCH', `${base}/${encodeURIComponent(rec.id)}`, { proxied: true })
      }
      return { status: 'ok', message: `DNS CNAME ${lanHost} → ${targetCname} 已就绪（proxied=true）` }
    }
    if (records.length === 0) {
      await cfApi(apiToken, 'POST', base, { type: 'CNAME', name: lanHost, content: targetCname, proxied: true, ttl: 1 })
      return { status: 'created', message: `已创建 DNS CNAME ${lanHost} → ${targetCname}（proxied=true）` }
    }
    return { status: 'conflict', warning: `${lanHost} 已存在其它 DNS 记录（非指向当前隧道的 CNAME），按安全策略未覆盖，请人工处理` }
  }

  const ensureLanRemoteIngress = async (accountId, tunnelId, lanHost, service) => {
    const path = `/accounts/${encodeURIComponent(accountId)}/cfd_tunnel/${encodeURIComponent(tunnelId)}/configurations`
    const payload = await cfApi(readCertAuthorization().apiToken, 'GET', path)
    const result = payload.result ?? {}
    const configObj = result.config && typeof result.config === 'object' && !Array.isArray(result.config) ? result.config : result
    if (!Array.isArray(configObj.ingress)) throw new Error('tunnel ingress is not remotely managed')
    const ingress = structuredClone(configObj.ingress)
    const existing = ingress.find(rule => rule && typeof rule === 'object' && rule.hostname === lanHost)
    if (existing) {
      if (existing.service !== service) {
        return { status: 'conflict', warning: `远端 ingress 中 ${lanHost} 已指向其它服务（${existing.service}），未覆盖` }
      }
      return { status: 'unchanged', message: `远端 ingress ${lanHost} → ${service} 已就绪` }
    }
    const updated = [...ingress]
    const catchAllIdx = updated.findIndex(rule => rule && typeof rule === 'object' && !rule.hostname)
    const nextRule = { hostname: lanHost, service }
    if (catchAllIdx >= 0) updated.splice(catchAllIdx, 0, nextRule)
    else { updated.push(nextRule, { service: 'http_status:404' }) }
    await cfApi(readCertAuthorization().apiToken, 'PUT', path, { config: { ...configObj, ingress: updated } })
    return { status: 'added', message: `远端 ingress 已追加 ${lanHost} → ${service}` }
  }

  const ensureLanAccess = async ({ restartTunnel = true } = {}) => {
    const actions = []
    const warnings = []
    if (!lanVerifyPort) startLanVerifyServer()
    const ctxLan = await resolveLanContext()
    const { auth, tunnelId, accountId, zoneId, lanHost } = ctxLan
    if (!lanHost) return { ok: false, hostname: '', port: lanProxyPort(), actions, warnings: ['无法确定 lan 子域名（缺少 Zone 域名）'] }
    const port = lanProxyPort()
    const service = `http://127.0.0.1:${port}`
    ensureLanSecret()

    const history = [...new Set([...(Array.isArray(config.lanHostnames) ? config.lanHostnames : []), config.lanDomain, lanHost].map(bareAuthority).filter(Boolean))]
    if (config.lanDomain !== lanHost || config.lanProxyEnabled !== true || JSON.stringify(config.lanHostnames) !== JSON.stringify(history)) {
      await savePluginConfig({ lanDomain: lanHost, lanHostnames: history, lanProxyEnabled: true, lanProxyPort: port }).catch(error => warnings.push(`保存 lan 配置失败：${error?.message ?? String(error)}`))
    }
    syncLanFlagFiles()
    // Hard guarantee: lan.<domain> never enters connection.trustedHosts.
    await ensureNotInTrustedHosts(lanHost)
    actions.push(`lan.<domain> = ${lanHost}（不加入 connection.trustedHosts）`)

    if (auth?.apiToken && tunnelId) {
      try {
        const dnsRes = await ensureLanDns(lanHost, zoneId, tunnelId, auth.apiToken)
        if (dnsRes.message) actions.push(dnsRes.message)
        if (dnsRes.warning) warnings.push(dnsRes.warning)
      } catch (error) {
        warnings.push(`配置 lan DNS 失败：${error?.message ?? String(error)}`)
      }
      if (accountId) {
        try {
          const ingRes = await ensureLanRemoteIngress(accountId, tunnelId, lanHost, service)
          if (ingRes.message) actions.push(ingRes.message)
          if (ingRes.warning) warnings.push(ingRes.warning)
          if (ingRes.status === 'added') {
            remoteHostCache = { at: 0, tunnelId: '', hostnames: [] }
          }
          // Local config-driven tunnels read config.yml ingress — mirror lan rule locally too.
          const localCfg = readCloudflareConfig()
          if (localCfg.tunnel) {
            const localRes = ensureLanLocalIngress(lanHost, service)
            if (localRes === 'added') actions.push(`本地 config.yml ingress 已追加 ${lanHost}`)
            else if (localRes === 'conflict') warnings.push(`本地 config.yml 中 ${lanHost} 指向其它服务，未覆盖`)
          }
        } catch (error) {
          // Remote configurations may 404 on local-config tunnels; fall back to local ingress.
          const localCfg = readCloudflareConfig()
          if (localCfg.tunnel) {
            const localRes = ensureLanLocalIngress(lanHost, service)
            if (localRes === 'added') actions.push(`已在本地 config.yml ingress 追加 ${lanHost}`)
            else if (localRes === 'conflict') warnings.push(`本地 config.yml 中 ${lanHost} 指向其它服务，未覆盖`)
          } else {
            warnings.push(`配置 lan 远端 ingress 失败：${error?.message ?? String(error)}`)
          }
        }
      } else {
        warnings.push('未能解析 accountId，跳过远端 ingress 写入（本地 tunnel 已尝试写入 config.yml）')
      }
    } else {
      warnings.push('缺少 cert.pem API 授权或 tunnelId，已生成运行配置，请完成 Cloudflare 授权后重试 lan-setup')
      const localCfg = readCloudflareConfig()
      if (localCfg.configExists && localCfg.tunnel) {
        const localRes = ensureLanLocalIngress(lanHost, service)
        if (localRes === 'added') actions.push(`已在本地 config.yml ingress 追加 ${lanHost}`)
      }
    }

    if (process.env.DSH_TUNNEL_CONSOLE_NO_SERVICES !== '1') {
      // Local config.yml tunnels pick up new ingress after a clean restart (with grace).
      const localCfg = readCloudflareConfig()
      if (restartTunnel && localCfg.tunnel) {
        try {
          const cf = await cloudflaredState()
          if (cf.running) {
            await stopCloudflared()
            setHealthState({ lastRestartAt: Date.now(), consecutiveFailures: 0 })
            await startTunnel()
            actions.push('已重启本地配置隧道以应用新 ingress（宽限期内不计异常）')
          }
        } catch (error) {
          warnings.push(`重启隧道应用 ingress 失败：${error?.message ?? String(error)}`)
        }
      }
      const startedLan = await startLanProxy({ persist: false })
      if (startedLan.running) actions.push(`内网动态代理已在 127.0.0.1:${port} 监听`)
      else warnings.push(`内网动态代理未启动，请查看 ${RUN_DIR}/lan-proxy-err.log`)
      if (!existsSync(STARTUP_VBS)) {
        try {
          setAutostart(true)
          actions.push('已启用开机自启（同时拉起主代理与内网代理）')
        } catch {}
      }
    } else {
      await savePluginConfig({ lanProxyEnabled: true }).catch(() => {})
      syncLanFlagFiles()
    }
    return { ok: true, hostname: lanHost, port, tunnelId, actions, warnings }
  }

  function linkPublicBaseUrl() {
    const webRt = findEntry(['web-runtime', '@deepseek-ai/dsh-web-app', '@deepseek-ai/dsh-web-runtime'])
    const configured = webRt ? String(effectiveConfigOf(webRt).publicUrl || '') : ''
    const fallback = computePrimaryDomain() ? `https://${computePrimaryDomain()}` : ''
    const raw = configured || fallback
    return raw ? raw.replace(/\/+$/, '') : ''
  }
  function listTempLinksForUi() {
    const base = linkPublicBaseUrl()
    const now = Date.now()
    return readTempLinkEntries()
      .slice()
      .sort((a, b) => String(b.createdAt || '').localeCompare(String(a.createdAt || '')))
      .slice(0, 50)
      .map(item => {
        const expiresMs = item.expiresAt ? Date.parse(item.expiresAt) : 0
        const active = item.active !== false
        return {
          id: item.id,
          note: String(item.note ?? ''),
          url: base ? `${base}/__temp/${item.token}` : `/tmp/${item.token}`,
          createdAt: item.createdAt,
          expiresAt: item.expiresAt,
          minutes: item.minutes,
          active,
          visits: Number(item.visits) || 0,
          lastVisitedAt: item.lastVisitedAt ?? null,
          expired: expiresMs <= now,
          secondsLeft: Math.max(0, Math.floor((expiresMs - now) / 1000)),
        }
      })
  }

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
      if (config.lanProxyEnabled === true) await ensureLanAccess({ restartTunnel: false }).catch(() => {})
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
          ? `状态待确认：${result.stateReason || result.apiError || '暂无法判定'}（不会触发自愈重启）`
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

    // 内网自由访问：仅认证 owner 会话可签发会话绑定令牌；宿主机代理解析任意内网 URL。
    'lan-link': async ([input, minutesArg, flagArg], ctxArg = {}) => {
      const peer = ctxArg?.peer
      const isOwnerPeer = Boolean(peer && (peer.principal?.kind === 'owner' || (!peer.principal?.kind && peer.id)))
      if (!ctxArg?.isLocalCommand && !isOwnerPeer) {
        return fail('lan-link 仅限已认证的 DSH owner 会话调用（未认证请求拒绝签发）')
      }
      let target
      try {
        target = parseLanLinkInput(input)
        await assertLanPrivateTarget(target.host)
      } catch (error) {
        return fail(error?.message ?? String(error))
      }
      try {
        let lanHost = config.lanDomain || ''
        if (!lanHost || !config.lanProxyEnabled) {
          const setup = await ensureLanAccess({ restartTunnel: true })
          if (setup.warnings?.length && !setup.hostname) return fail(setup.warnings.join('；'))
          lanHost = config.lanDomain || setup.hostname || lanHost
        }
        if (!lanHost) return fail('尚未配置 lan 子域名，请先执行 setup 或 lan-setup')
        const longSession = flagArg === 'long'
        const minutes = longSession ? Math.min(180, Math.max(15, Number(minutesArg) || 120)) : Math.min(15, Math.max(5, Number(minutesArg) || 10))
        const secret = ensureLanSecret()
        const expMs = Date.now() + minutes * 60 * 1000
        const sessionId = randomBytes(12).toString('hex')
        const hmac = hmacHex(secret, `${expMs}|${sessionId}`)
        const token = `${expMs}.${sessionId}.${hmac}`

        const qp = new URLSearchParams(target.pathAndQuery.split('?')[1] ?? '')
        qp.delete('__dsh_lan')
        const qstr = qp.toString()
        let pathname = target.pathAndQuery.split('?')[0] || '/'
        if (!pathname.startsWith('/')) pathname = `/${pathname}`
        const subPath = `/${target.scheme}/${target.authority}${pathname}${qstr ? `?${qstr}` : ''}`
        const url = `https://${lanHost}${subPath}${subPath.includes('?') ? '&' : '?'}__dsh_lan=${encodeURIComponent(token)}`
        const fullTargetUrl = `${target.scheme}://${target.authority}${pathname}${qstr ? `?${qstr}` : ''}`
        const goUrl = `https://${lanHost}/go?to=${encodeURIComponent(fullTargetUrl)}&__dsh_lan=${encodeURIComponent(token)}`

        activeLanSessions.set(sessionId, {
          exp: expMs,
          cookie: String(ctxArg?.cookie || ''),
          authority: String(ctxArg?.host || ''),
          peerSignal: null,
          createdAt: Date.now(),
          lastAuthCheck: 0,
          lastAuthOk: true,
        })
        if (activeLanSessions.size > 500) {
          const oldest = [...activeLanSessions.entries()].sort((a, b) => a[1].createdAt - b[1].createdAt)
          for (const [sid] of oldest.slice(0, activeLanSessions.size - 500)) activeLanSessions.delete(sid)
        }

        // One-time 30s ticket -> HttpOnly Secure cookie exchange (keeps token out of browser history).
        const tExp = Date.now() + 30 * 1000
        const tid = randomBytes(10).toString('hex')
        const tMac = hmacHex(secret, `ticket|${tExp}|${tid}`)
        const ticket = `${tExp}.${tid}.${tMac}`
        activeLanTickets.set(tid, { exp: tExp, expOfSession: expMs, tokenHmac: hmac, sessionId, token })
        const enterUrl = `https://${lanHost}/__dsh/enter?ticket=${encodeURIComponent(ticket)}&to=${encodeURIComponent(subPath)}`

        statusCache = null
        return ok({
          url, enterUrl, goUrl, hostname: lanHost, target: `${target.scheme}://${target.authority}`,
          expiresAt: expMs, expiresInMinutes: minutes, sessionBound: isOwnerPeer,
        })
      } catch (error) {
        return fail(error?.message ?? String(error))
      }
    },

    'lan-discover': async ([forceArg]) => ok(await discoverLanServices(forceArg === 'force' || forceArg === 'true')),

    'lan-portal': async ([minutesArg], ctxArg = {}) => {
      const peer = ctxArg?.peer
      const isOwnerPeer = Boolean(peer && (peer.principal?.kind === 'owner' || (!peer.principal?.kind && peer.id)))
      if (!ctxArg?.isLocalCommand && !isOwnerPeer) return fail('内网门户仅限已认证的 DSH owner 会话打开')
      try {
        let lanHost = config.lanDomain || ''
        if (!lanHost || !config.lanProxyEnabled) {
          const setup = await ensureLanAccess({ restartTunnel: true })
          lanHost = config.lanDomain || setup.hostname || lanHost
        }
        if (!lanHost) return fail('尚未配置 lan 子域名，请先执行 lan-setup')
        if (process.env.DSH_TUNNEL_CONSOLE_NO_SERVICES !== '1' && !(await isPortListening(lanProxyPort()))) {
          await startLanProxy({ persist: true })
        }
        // Portal session uses a longer secondary HMAC ceiling (2h), while live DSH
        // cookie re-auth runs every 3s — logout/restart revokes access immediately.
        const minutes = Math.min(180, Math.max(15, Number(minutesArg) || 120))
        const secret = ensureLanSecret()
        const expMs = Date.now() + minutes * 60 * 1000
        const sessionId = randomBytes(12).toString('hex')
        const hmac = hmacHex(secret, `${expMs}|${sessionId}`)
        const token = `${expMs}.${sessionId}.${hmac}`
        activeLanSessions.set(sessionId, {
          exp: expMs, cookie: String(ctxArg?.cookie || ''), authority: String(ctxArg?.host || ''),
          peerSignal: null, createdAt: Date.now(), lastAuthCheck: 0, lastAuthOk: true,
        })
        const tExp = Date.now() + 30 * 1000
        const tid = randomBytes(10).toString('hex')
        const tMac = hmacHex(secret, `ticket|${tExp}|${tid}`)
        const ticket = `${tExp}.${tid}.${tMac}`
        activeLanTickets.set(tid, { exp: tExp, expOfSession: expMs, tokenHmac: hmac, sessionId, token })
        const enterUrl = `https://${lanHost}/__dsh/enter?ticket=${encodeURIComponent(ticket)}&to=%2F`
        return ok({ url: enterUrl, enterUrl, portalUrl: `https://${lanHost}/`, hostname: lanHost, expiresInMinutes: minutes })
      } catch (error) {
        return fail(error?.message ?? String(error))
      }
    },

    'lan-verify': async ([exp, sessionId, hmac], ctxArg = {}) => {
      if (!ctxArg?.fromLoopbackChannel) return fail('lan-verify 仅允许宿主机环回验签通道调用')
      const valid = await verifyLanTokenRecord({ exp, sessionId, hmac })
      return valid ? ok({ ok: true }) : fail('lan-verify-failed')
    },

    'lan-domain-set': async ([input, parentArg]) => {
      let raw = bareAuthority(input)
      if (input === undefined || input === null || String(input).trim() === '') {
        raw = ''
      }
      try {
        const patch = { lanProxyEnabled: true }
        if (!raw) {
          // Reset to default lan.<zoneName>
          patch.lanCustomDomain = ''
          patch.lanSubdomain = 'lan'
          patch.lanParentDomain = ''
        } else if (raw.includes('.')) {
          if (!/^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/.test(raw)) {
            return fail('完整域名格式不正确（例如 inner.example.com），或填短前缀如 lan-pc')
          }
          if (raw === computePrimaryDomain()) {
            return fail('内网入口域名不能与 DSH 主域名相同')
          }
          patch.lanCustomDomain = raw
          patch.lanDomain = raw
        } else {
          if (!/^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(raw)) {
            return fail('前缀格式不正确（只允许小写字母、数字和连字符，例如 lan-pc）')
          }
          patch.lanCustomDomain = ''
          patch.lanSubdomain = raw
          if (parentArg !== undefined && String(parentArg).trim() !== '') {
            const pDomain = bareAuthority(parentArg)
            if (!/^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/.test(pDomain)) return fail('父域名格式不正确')
            patch.lanParentDomain = pDomain
          } else {
            patch.lanParentDomain = ''
          }
        }
        const prevLan = bareAuthority(config.lanDomain || '')
        await savePluginConfig(patch)
        syncLanFlagFiles()
        const res = await ensureLanAccess({ restartTunnel: true })
        const lines = [`当前内网入口域名：${res.hostname || config.lanDomain}`]
        for (const a of res.actions || []) lines.push(a)
        for (const w of res.warnings || []) lines.push(`⚠ ${w}`)
        if (prevLan && prevLan !== (res.hostname || config.lanDomain)) {
          lines.push(`提示：原入口 ${prevLan} 的 DNS/ingress 未自动删除（避免误删用户记录）；如不再使用可手工清理`)
        }
        return ok(lines.join('\n'))
      } catch (error) {
        return fail(error?.message ?? String(error))
      }
    },

    'lan-setup': async () => {
      const res = await ensureLanAccess({ restartTunnel: true })
      statusCache = null
      const text = [...(res.actions || []), ...(res.warnings || []).map(w => `⚠ ${w}`)].join('\n')
      return ok(text || `内网自由访问配置完成：${res.hostname || ''}`)
    },

    'lan-proxy-start': async () => {
      const res = await startLanProxy({ persist: true })
      statusCache = null
      return ok(res.running ? `内网动态代理已启动（127.0.0.1:${res.port}）` : '内网动态代理已启用但未检测到监听（请查看日志）')
    },
    'lan-proxy-stop': async () => {
      await stopLanProxy({ persist: true })
      statusCache = null
      return ok('内网动态代理已停止，开机自启也不会再拉起它')
    },
    'lan-proxy-restart': async () => {
      await stopLanProxy({ persist: false })
      const res = await startLanProxy({ persist: true })
      statusCache = null
      return ok(res.running ? `内网动态代理已重启（127.0.0.1:${res.port}）` : '内网动态代理重启后未检测到监听')
    },
    'lan-token-rotate': async () => {
      try {
        const secret = randomBytes(32).toString('hex')
        writeFileSync(LAN_SECRET_PATH, `${secret}\n`, { encoding: 'utf8', mode: 0o600 })
        try { chmodSync(LAN_SECRET_PATH, 0o600) } catch {}
        activeLanSessions.clear()
        activeLanTickets.clear()
        if (config.lanProxyEnabled === true && process.env.DSH_TUNNEL_CONSOLE_NO_SERVICES !== '1') {
          await stopLanProxy({ persist: false })
          await startLanProxy({ persist: false })
        }
        statusCache = null
        return ok('已轮换内网代理签名密钥，并吊销全部既有内网链接与票据')
      } catch (error) {
        return fail(`轮换密钥失败：${error?.message ?? String(error)}`)
      }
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

    'temp-link-add': async ([minutesArg, ...noteParts]) => {
      const minutes = Number(minutesArg) || 30
      if (!Number.isFinite(minutes) || minutes < 1 || minutes > 60 * 24 * 7) return fail('临时链接时长需在 1 到 10080 分钟（7 天）之间')
      const note = noteParts.join(' ').trim().slice(0, 80)
      const base = linkPublicBaseUrl()
      if (!base) return fail('尚未配置公网域名（publicUrl 或主域名），请先完成一键配置')
      const token = randomBytes(24).toString('base64url')
      const now = new Date()
      const entry = {
        id: `${now.getTime().toString(36)}-${randomBytes(4).toString('hex')}`,
        token,
        note,
        minutes,
        createdAt: now.toISOString(),
        expiresAt: new Date(now.getTime() + Math.round(minutes * 60_000)).toISOString(),
        active: true,
        visits: 0,
      }
      const items = [...readTempLinkEntries().slice(-99), entry]
      writeTempLinkEntries(items)
      statusCache = null
      return ok({ id: entry.id, token, url: `${base}/__temp/${token}`, expiresAt: entry.expiresAt, minutes: entry.minutes, note })
    },

    'temp-link-list': async () => ok({ publicBase: linkPublicBaseUrl(), items: listTempLinksForUi() }),

    'temp-link-delete': async ([id]) => {
      if (!id) return fail('用法：temp-link-delete <id>')
      const items = readTempLinkEntries()
      const next = items.filter(item => String(item.id) !== String(id))
      if (next.length === items.length) return fail('临时链接不存在')
      writeTempLinkEntries(next)
      statusCache = null
      return ok('临时链接已删除，通过它建立的会话已立即失效')
    },

    'temp-link-toggle': async ([id, stateArg]) => {
      if (!id) return fail('用法：temp-link-toggle <id> [on|off]')
      const items = readTempLinkEntries()
      const item = items.find(entry => String(entry.id) === String(id))
      if (!item) return fail('临时链接不存在')
      item.active = stateArg === undefined ? item.active === false : stateArg !== 'off'
      writeTempLinkEntries(items)
      statusCache = null
      return ok(item.active ? '临时链接已启用' : '临时链接已停用，通过它建立的会话已立即失效')
    },

    'temp-link-renew': async ([id, minutesArg]) => {
      if (!id) return fail('用法：temp-link-renew <id> [minutes]')
      const items = readTempLinkEntries()
      const item = items.find(entry => String(entry.id) === String(id))
      if (!item) return fail('临时链接不存在')
      const minutes = Number(minutesArg) || item.minutes || 30
      if (!Number.isFinite(minutes) || minutes < 1 || minutes > 60 * 24 * 7) return fail('时长需在 1 到 10080 分钟之间')
      item.minutes = minutes
      item.expiresAt = new Date(Date.now() + Math.round(minutes * 60_000)).toISOString()
      item.active = true
      writeTempLinkEntries(items)
      statusCache = null
      return ok(`临时链接已续期 ${minutes} 分钟（新过期时间 ${item.expiresAt}）`)
    },

    'web-token-add': async ([inputCode, inputMinutes]) => {
      let code = String(inputCode ?? '').trim()
      if (!code || code === 'random' || code === 'r') code = String(randomInt(10000, 100000))
      if (!/^\d{5}$/.test(code)) return fail('令牌码必须是 5 位数字（可留空随机生成）')
      const minutes = Number(inputMinutes)
      if (!Number.isFinite(minutes) || minutes < 1 || minutes > 60 * 24 * 30) return fail('有效时长必须是 1 到 43200 分钟')
      const tokens = readAllShortTokens()
      if (tokens.some(item => item.code === code && item.active !== false && (!item.expiresAt || Date.parse(item.expiresAt) > Date.now()))) return fail('该令牌码已存在')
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
      const tokens = readAllShortTokens()
      const next = tokens.filter(item => item.id !== id)
      if (next.length === tokens.length) return fail('令牌不存在')
      writeShortTokens(next)
      return ok({ deleted: id, remaining: next.length })
    },

    'web-token-toggle': async ([id, state]) => {
      if (!id) return fail('用法：web-token-toggle <id> [on|off]')
      const tokens = readAllShortTokens()
      const item = tokens.find(token => token.id === id)
      if (!item) return fail('令牌不存在')
      const nextActive = state === undefined ? item.active === false : state !== 'off'
      if (nextActive && item.expiresAt && Date.parse(item.expiresAt) <= Date.now()) return fail('该令牌已过期，请点击「续期」设置新的有效时长')
      item.active = nextActive
      writeShortTokens(tokens)
      return ok({ id, active: item.active })
    },

    'web-token-renew': async ([id, inputMinutes]) => {
      if (!id) return fail('用法：web-token-renew <id> [minutes]')
      const tokens = readAllShortTokens()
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
    input: { hint: '<setup [cf|zn] [domain]|status [force]|proxy-generate|cf-import-token [token]|proxy-start|proxy-stop|proxy-restart|tunnel-start|tunnel-stop|tunnel-restart|tunnel-up|tunnel-down|autostart-on|autostart-off|tunnel-health-check|protocol-switch [http2|quic|auto]|autoheal-on|autoheal-off|alert-clear|diagnostics-export|lan-link|lan-portal|lan-discover|lan-domain-set|lan-setup|lan-proxy-start|lan-proxy-stop|lan-proxy-restart|lan-token-rotate|update-check|plugin-update|cf-update|cf-align|cf-install [force]|zn-install [force]|cf-login|zn-login|token-add|token-list|token-delete|token-apply|domain-add|domain-list|domain-primary|domain-delete|dsh-trust-host|dsh-public-url|dsh-web-info|temp-link-add|temp-link-list|temp-link-delete|temp-link-toggle|temp-link-renew|web-token-add|web-token-list|web-token-delete|web-token-toggle|web-token-renew> [args…]' },
    handler: async ({ rawInput }) => {
      try {
        const parts = String(rawInput ?? '').trim().split(/\s+/).filter(Boolean)
        const action = parts.shift() || 'status'
        const handler = handlers[action]
        if (!handler) return fail(`未知操作：${action}`)
        return await handler(parts, { isLocalCommand: true })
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
