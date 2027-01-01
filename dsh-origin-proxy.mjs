import http from 'node:http'
import { spawnSync } from 'node:child_process'
import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto'
import { existsSync, readFileSync, statSync, watchFile, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'

const TARGET_HOST = '127.0.0.1'
const LISTEN_PORT = 63600
const FALLBACK_PORT = 63567
const WEB_INFO_PATH = join(homedir(), '.dsh', 'dsh-web-info.json')
const SHORT_TOKEN_PATH = join(homedir(), '.dsh', 'dsh-web-short-tokens.json')
const SECRET_PATH = join(homedir(), '.dsh', 'dsh-web-short-secret')
const PAIRING_IP_PATH = join(homedir(), '.dsh', 'dsh-pairing-ips.json')
const COOKIE = 'dsh_short'
const TEMP_COOKIE = 'dsh_temp'
const TEMP_LINKS_PATH = join(homedir(), '.dsh', 'dsh-web-temp-links.json')

function portFromWebInfo() {
  try {
    const info = JSON.parse(readFileSync(WEB_INFO_PATH, 'utf8'))
    const port = Number(info?.port)
    return port >= 1024 && port <= 65535 ? port : 0
  } catch {
    return 0
  }
}

// DSH picks a fresh localhost port every time the Host restarts. Discover the
// port owned by the dsh-desktop-host process instead of hardcoding it.
function discoverPort() {
  const fromFile = portFromWebInfo()
  if (fromFile) return fromFile
  if (process.platform !== 'win32') return 0
  const script = [
    "$p = Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -like '*dsh-desktop-host*' } | Select-Object -First 1 -ExpandProperty ProcessId",
    "if ($p) { Get-NetTCPConnection -State Listen -OwningProcess $p -ErrorAction SilentlyContinue | Where-Object { $_.LocalAddress -in @('127.0.0.1','0.0.0.0','::1') } | Select-Object -First 1 -ExpandProperty LocalPort }",
  ].join('; ')
  const result = spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', script], {
    encoding: 'utf8',
    timeout: 5000,
    windowsHide: true,
  })
  const port = Number((result.stdout ?? '').trim().split(/\r?\n/).map(line => line.trim()).find(line => /^\d+$/.test(line)))
  return port >= 1024 && port <= 65535 ? port : 0
}

let targetPort = Number(process.env.DSH_TARGET_PORT) || discoverPort() || FALLBACK_PORT
console.log(`DSH origin proxy target: ${TARGET_HOST}:${targetPort}`)

function setTargetPort(port, source) {
  const next = Number(port)
  if (!Number.isInteger(next) || next < 1024 || next > 65535) return false
  if (next === targetPort) return false
  targetPort = next
  console.log(`DSH origin proxy target changed to ${TARGET_HOST}:${targetPort} (${source})`)
  return true
}

// Event-driven: only re-read the port when the plugin actually rewrites
// dsh-web-info.json. No 15-second polling loop and no repeated PowerShell discovery.
watchFile(WEB_INFO_PATH, { interval: 1000 }, () => {
  setTargetPort(portFromWebInfo(), 'web-info')
})

function cleanHeaders(headers) {
  const out = { ...headers }
  // Keep origin responses uncompressed so the anonymous login page can be rewritten.
  delete out['accept-encoding']
  const incomingHost = String(headers.host ?? '')
  const authority = incomingHost.split(':')[0].toLowerCase()
  const isLocal = !authority || authority === 'localhost' || authority === '127.0.0.1' || authority === '::1'
  const isDirectOrigin = incomingHost === `${TARGET_HOST}:${targetPort}`
  if (!isLocal && !isDirectOrigin) {
    // Preserve the public authority from the tunnel Host header. DSH checks the
    // Host header against the advertised URL during QR/pairing exchange, and
    // trustedHosts admits the configured public hostname.
    out.host = incomingHost
    if (out.origin) out.origin = `https://${incomingHost}`
  } else {
    out.host = `${TARGET_HOST}:${targetPort}`
    if (out.origin) out.origin = `http://${out.host}`
  }
  return out
}

function clientIp(req) {
  const cf = String(req.headers['cf-connecting-ip'] ?? '').trim()
  if (cf) return cf
  const forwarded = String(req.headers['x-forwarded-for'] ?? '').split(',')[0].trim()
  if (forwarded) return forwarded
  return String(req.socket?.remoteAddress ?? '').replace(/^::ffff:/, '') || null
}

function patchPairingIp(body, ip, req) {
  try {
    const value = JSON.parse(body)
    if (value && typeof value === 'object' && 'sourceIp' in value) {
      if (ip && !/^(127\.|::1|localhost)/i.test(ip)) value.sourceIp = ip
      const host = String(req?.headers?.host ?? '')
      if (typeof value.authority === 'string' && value.authority.startsWith('http://') && host) {
        value.authority = `https://${host}`
      }
      return JSON.stringify(value)
    }
  } catch {}
  return body
}

function readPairingIps() {
  try {
    const data = JSON.parse(readFileSync(PAIRING_IP_PATH, 'utf8'))
    return data && typeof data === 'object' && !Array.isArray(data) ? data : {}
  } catch {
    return {}
  }
}

function savePairingIp(requestBody, responseBody, ip, req) {
  if (!ip || /^(127\.|::1|localhost)/i.test(ip)) return
  let id = ''
  let code = ''
  try {
    id = String(JSON.parse(requestBody)?.id ?? '')
    code = String(JSON.parse(responseBody)?.code ?? '')
  } catch {}
  if (!id && !code) return
  const map = readPairingIps()
  const cutoff = Date.now() - 30 * 60 * 1000
  for (const [key, entry] of Object.entries(map)) {
    if (!entry?.at || entry.at < cutoff) delete map[key]
  }
  const host = String(req?.headers?.host ?? '')
  const entry = { code, ip, authority: host ? `https://${host}` : '', at: Date.now() }
  if (id) map[id] = entry
  if (code && code !== id) map[code] = entry
  writeFileSync(PAIRING_IP_PATH, JSON.stringify(map))
}

function secret() {
  try {
    const value = readFileSync(SECRET_PATH, 'utf8').trim()
    if (value) return value
  } catch {}
  const value = randomBytes(32).toString('hex')
  try { writeFileSync(SECRET_PATH, value) } catch {}
  return value
}

const SIGNING_SECRET = secret()

function shortState() {
  let tokens = []
  try {
    const parsed = JSON.parse(readFileSync(SHORT_TOKEN_PATH, 'utf8'))
    tokens = Array.isArray(parsed?.tokens) ? parsed.tokens : []
  } catch {}
  const now = Date.now()
  return {
    all: tokens,
    tokens: tokens.filter(item => item && item.active !== false && /^\d{5}$/.test(String(item.code)) && (!item.expiresAt || Date.parse(item.expiresAt) > now)),
  }
}

function signature(code) {
  return createHmac('sha256', SIGNING_SECRET).update(String(code)).digest('hex')
}

function cookieValue(code) {
  return `${code}.${signature(code)}`
}

function tokenForRequest(req, state) {
  const raw = String(req.headers.cookie ?? '')
  const match = raw.split(';').map(part => part.trim()).find(part => part.startsWith(`${COOKIE}=`))
  if (!match) return null
  let value
  try { value = decodeURIComponent(match.slice(COOKIE.length + 1)) } catch { return null }
  const [code, sig] = value.split('.')
  if (!/^\d{5}$/.test(code ?? '') || !sig) return null
  const expected = Buffer.from(signature(code))
  const given = Buffer.from(sig)
  if (expected.length !== given.length || !timingSafeEqual(expected, given)) return null
  return state.tokens.find(item => item.code === code) || null
}

// True-expiry short-token sessions: cookie bound to a specific entry id + code,
// while expiry is re-checked from the entry file on every request.
function entryShortSignature(entry) {
  return createHmac('sha256', SIGNING_SECRET).update(`short-session|${entry.id}|${entry.code}`).digest('hex')
}

function entryShortCookieValue(entry) {
  return `${entry.id}.${entryShortSignature(entry)}`
}

function shortSessionForRequest(req, state) {
  const raw = String(req.headers.cookie ?? '')
  const part = raw.split(';').map(s => s.trim()).find(s => s.startsWith(`${COOKIE}=`))
  if (!part) return { entry: null, badCookie: false }
  let value
  try { value = decodeURIComponent(part.slice(COOKIE.length + 1)) } catch { return { entry: null, badCookie: true } }
  const dot = value.indexOf('.')
  if (dot <= 0) return { entry: null, badCookie: true }
  const id = value.slice(0, dot)
  const sig = value.slice(dot + 1)
  const entry = (state.all || []).find(item => String(item.id) === id)
  if (!entry) return { entry: null, badCookie: true }
  const expected = Buffer.from(entryShortSignature(entry), 'utf8')
  const given = Buffer.from(sig, 'utf8')
  if (expected.length !== given.length || !timingSafeEqual(expected, given)) return { entry: null, badCookie: true }
  if (entry.active === false || (entry.expiresAt && Date.parse(entry.expiresAt) <= Date.now())) {
    return { entry: null, badCookie: true }
  }
  return { entry, cookieValue: value, badCookie: false }
}

// ---- Temporary access links (/__temp/<secret>) ----
// Browsers ONLY ever receive our HttpOnly dsh_temp cookie — never the long token
// or a 30-day dsh-auth cookie. Upstream session cookies stay in proxy memory and
// are injected on each request, so expiry/disable/delete takes effect immediately.
let tempLinksCache = { mtimeMs: -1, items: [] }
function readTempLinks() {
  try {
    const st = statSync(TEMP_LINKS_PATH)
    if (st.mtimeMs !== tempLinksCache.mtimeMs) {
      const parsed = JSON.parse(readFileSync(TEMP_LINKS_PATH, 'utf8'))
      tempLinksCache = { mtimeMs: st.mtimeMs, items: Array.isArray(parsed?.items) ? parsed.items : [] }
    }
    return tempLinksCache.items
  } catch {
    return []
  }
}

function tempSignature(link) {
  return createHmac('sha256', SIGNING_SECRET).update('temp-link-session|' + String(link.token)).digest('hex')
}

function tempCookieValue(link) {
  return `${link.id}.${tempSignature(link)}`
}

function tempCookieHeader(link) {
  const maxAge = Math.max(1, Math.floor((Date.parse(link.expiresAt) - Date.now()) / 1000))
  return `${TEMP_COOKIE}=${encodeURIComponent(tempCookieValue(link))}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAge}`
}

const tempClearCookieHeader = () => `${TEMP_COOKIE}=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0`
const shortClearCookieHeader = () => `${COOKIE}=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0`

function respondShortInvalid(req, res) {
  res.writeHead(401, {
    'content-type': 'text/plain; charset=utf-8',
    'cache-control': 'no-store',
    'set-cookie': shortClearCookieHeader(),
  })
  res.end('short-token-expired-or-invalid')
}

function tempSessionForRequest(req) {
  const raw = String(req.headers.cookie ?? '')
  const part = raw.split(';').map(s => s.trim()).find(s => s.startsWith(`${TEMP_COOKIE}=`))
  if (!part) return { link: null, badCookie: false }
  let value
  try { value = decodeURIComponent(part.slice(TEMP_COOKIE.length + 1)) } catch { return { link: null, badCookie: true } }
  const dot = value.indexOf('.')
  if (dot <= 0) return { link: null, badCookie: true }
  const id = value.slice(0, dot)
  const sig = value.slice(dot + 1)
  const link = readTempLinks().find(item => String(item.id) === id)
  if (!link) return { link: null, badCookie: true }
  const expected = Buffer.from(tempSignature(link), 'utf8')
  const given = Buffer.from(sig, 'utf8')
  if (expected.length !== given.length || !timingSafeEqual(expected, given)) return { link: null, badCookie: true }
  if (link.active === false || !link.expiresAt || Date.parse(link.expiresAt) <= Date.now()) {
    return { link: null, badCookie: true }
  }
  return { link, cookieValue: value, badCookie: false }
}

function markTempVisited(linkId) {
  try {
    const parsed = JSON.parse(readFileSync(TEMP_LINKS_PATH, 'utf8'))
    const items = Array.isArray(parsed?.items) ? parsed.items : []
    const hit = items.find(item => String(item.id) === String(linkId))
    if (!hit) return
    hit.visits = (Number(hit.visits) || 0) + 1
    hit.lastVisitedAt = new Date().toISOString()
    writeFileSync(TEMP_LINKS_PATH, JSON.stringify({ ...parsed, items }, null, 2))
    tempLinksCache = { mtimeMs: -1, items: [] }
  } catch {}
}

const tempUpstreamCookies = new Map()

function mintUpstreamCookie(cb) {
  const token = launchToken()
  if (!token) { cb(new Error('launch-token-unavailable'), null); return }
  const upstreamHost = `${TARGET_HOST}:${targetPort}`
  const req = http.request({
    host: '127.0.0.1', port: targetPort, method: 'GET',
    path: '/?token=' + encodeURIComponent(token),
    headers: { host: upstreamHost, connection: 'close' },
    timeout: 8000,
  }, res => {
    const setCookies = res.headers['set-cookie'] ?? []
    const list = Array.isArray(setCookies) ? setCookies : [setCookies]
    const pair = list.map(c => String(c).split(';')[0]).find(c => c.startsWith('dsh-auth-'))
    res.resume()
    res.on('end', () => {
      if (!pair) { cb(new Error('mint-failed-status-' + (res.statusCode ?? 0)), null); return }
      cb(null, pair)
    })
  })
  req.on('timeout', () => req.destroy(new Error('mint-timeout')))
  req.on('error', err => cb(err, null))
  req.end()
}

function ensureUpstreamCookie(linkId, cb) {
  if (tempUpstreamCookies.has(linkId)) { cb(null, tempUpstreamCookies.get(linkId)); return }
  mintUpstreamCookie((err, pair) => {
    if (pair) tempUpstreamCookies.set(linkId, pair)
    cb(err, pair)
  })
}

function tempUpstreamHeaders(req, cookiePair) {
  const h = cleanHeaders(req.headers)
  // Pin Host to loopback so the upstream dsh-auth cookie's authority matches
  // every request for this temp session and loopback Host is always trusted.
  h.host = `${TARGET_HOST}:${targetPort}`
  if (h.origin) h.origin = `http://${h.host}`
  h.cookie = cookiePair
  return h
}

function stripDshAuthFromHeaders(headers) {
  const out = { ...headers }
  if (out['set-cookie']) {
    const list = (Array.isArray(out['set-cookie']) ? out['set-cookie'] : [out['set-cookie']])
      .filter(c => !String(c).trim().toLowerCase().startsWith('dsh-auth-'))
    if (list.length) out['set-cookie'] = list
    else delete out['set-cookie']
  }
  return out
}

function respondTempInvalid(req, res) {
  res.writeHead(401, {
    'content-type': 'text/plain; charset=utf-8',
    'cache-control': 'no-store',
    'set-cookie': tempClearCookieHeader(),
  })
  res.end('temp-link-expired-or-invalid')
}

function forwardWithTempSession(req, res, cacheKey, cookiePair, allowRetry) {
  const up = http.request({
    hostname: TARGET_HOST,
    port: targetPort,
    method: req.method,
    path: req.url,
    headers: tempUpstreamHeaders(req, cookiePair),
  }, upRes => {
    if (upRes.statusCode === 401 && allowRetry && (req.method === 'GET' || req.method === 'HEAD')) {
      upRes.resume()
      tempUpstreamCookies.delete(cacheKey)
      mintUpstreamCookie((err, freshPair) => {
        if (err || !freshPair) { respondTempInvalid(req, res); return }
        tempUpstreamCookies.set(cacheKey, freshPair)
        forwardWithTempSession(req, res, cacheKey, freshPair, false)
      })
      return
    }
    const headers = stripDshAuthFromHeaders(upRes.headers)
    res.writeHead(upRes.statusCode ?? 502, headers)
    upRes.pipe(res)
  })
  up.on('error', err => {
    if (!res.headersSent) {
      res.writeHead(502, { 'content-type': 'text/plain; charset=utf-8' })
      res.end(`temp proxy error: ${err.message}`)
    } else res.destroy()
  })
  req.pipe(up)
}

// DSH's own credentials are alternative access methods: a valid DSH session
// (obtained via long-token link, device pairing, or a previously accepted short
// token) is enough on its own. Generating short tokens must not force those
// visitors to enter a short token again.
function hasDshAuthCookie(req) {
  return String(req.headers.cookie ?? '').split(';').some(part => {
    const name = part.trim().split('=')[0]
    return name.startsWith('dsh-auth-') || name.startsWith('dsh-remote-')
  })
}

// The gate only protects anonymous visitors when at least one short token is
// active. Long-token links, device pairing paths, and existing DSH sessions
// always work without a short token.
function bypassShortToken(req, url) {
  if (hasDshAuthCookie(req)) return true
  if (url.pathname === '/' && isCurrentLaunchToken(url.searchParams.get('token'))) return true
  if (/^\/pairing\//.test(url.pathname)) return true
  return false
}

function launchToken() {
  try {
    return String(JSON.parse(readFileSync(WEB_INFO_PATH, 'utf8'))?.token ?? '').trim()
  } catch {
    return ''
  }
}

// Constant-time comparison against the current published launch token.
// Stale/rotated tokens must not pass even if the browser holds an old dsh-auth cookie.
function isCurrentLaunchToken(candidate) {
  const expected = launchToken()
  if (!expected || typeof candidate !== 'string' || !candidate) return false
  const a = Buffer.from(candidate, 'utf8')
  const b = Buffer.from(expected, 'utf8')
  return a.length === b.length && timingSafeEqual(a, b)
}

// Outer edge is Cloudflare HTTPS while local proxy is plain HTTP.
function isExternalHttps(req) {
  if (req.socket?.encrypted) return true
  if (/"scheme"\s*:\s*"https"/i.test(String(req.headers['cf-visitor'] ?? ''))) return true
  return String(req.headers['x-forwarded-proto'] ?? '').split(',')[0].trim().toLowerCase() === 'https'
}

function withSecureCookieValue(value) {
  const list = Array.isArray(value) ? value : [value]
  return list.map(item => {
    const text = String(item)
    return /;\s*secure(?:\s*;|\s*$)/i.test(text) ? text : `${text}; Secure`
  })
}

function secureHeaderMap(source) {
  if (!source) return source
  const out = { ...source }
  for (const key of Object.keys(out)) {
    if (key.toLowerCase() === 'set-cookie') out[key] = withSecureCookieValue(out[key])
  }
  return out
}

// Ensure all Set-Cookie headers sent to an HTTPS visitor carry Secure.
function enableSecureCookiesOnResponse(req, res) {
  if (!isExternalHttps(req)) return
  const originalWriteHead = res.writeHead.bind(res)
  const originalSetHeader = res.setHeader.bind(res)
  res.setHeader = (name, value) => String(name).toLowerCase() === 'set-cookie'
    ? originalSetHeader(name, withSecureCookieValue(value))
    : originalSetHeader(name, value)
  res.writeHead = function (statusCode, reasonOrHeaders, maybeHeaders) {
    const args = Array.from(arguments)
    if (typeof reasonOrHeaders === 'string') {
      if (Array.isArray(maybeHeaders)) {
        const out = []
        for (let i = 0; i < maybeHeaders.length; i += 2) {
          out.push(maybeHeaders[i], String(maybeHeaders[i]).toLowerCase() === 'set-cookie' ? withSecureCookieValue(maybeHeaders[i + 1]) : maybeHeaders[i + 1])
        }
        args[2] = out
      } else if (maybeHeaders && typeof maybeHeaders === 'object') {
        args[2] = secureHeaderMap(maybeHeaders)
      }
    } else if (Array.isArray(reasonOrHeaders)) {
      const out = []
      for (let i = 0; i < reasonOrHeaders.length; i += 2) {
        out.push(reasonOrHeaders[i], String(reasonOrHeaders[i]).toLowerCase() === 'set-cookie' ? withSecureCookieValue(reasonOrHeaders[i + 1]) : reasonOrHeaders[i + 1])
      }
      args[1] = out
    } else if (reasonOrHeaders && typeof reasonOrHeaders === 'object') {
      args[1] = secureHeaderMap(reasonOrHeaders)
    } else {
      const existing = res.getHeader('set-cookie')
      if (existing) args.push({ 'Set-Cookie': withSecureCookieValue(existing) })
    }
    return originalWriteHead(...args)
  }
}

function loginPage(error = '', hasTokens = true) {
  const form = hasTokens
    ? `<form class="card" method="post" action="/__short-token/login">
<h1>远程通道验证</h1><p>请输入 5 位限时短令牌。它仅在设定的有效期内可用，到期后会话自动失效；也可以改用长令牌链接或在设备上完成配对授权。</p>
<input name="code" inputmode="numeric" pattern="[0-9]{5}" maxlength="5" autocomplete="one-time-code" autofocus required>
<button type="submit">验证并进入</button>
${error ? `<div class="error">${error}</div>` : ''}
</form>`
    : `<div class="card">
<h1>暂无有效短令牌</h1><p>当前没有有效的网页短令牌。你仍可直接打开长令牌链接，或在设备上使用配对授权；如需用短令牌进入，请在本机 DSH 的「远程通道控制台 → 网页短令牌」生成一个限时令牌。</p>
</div>`
  return `<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>远程通道验证</title>
<style>
*{box-sizing:border-box}body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#0d1117;color:#e6edf3;font-family:system-ui,-apple-system,"Segoe UI",sans-serif}
.card{width:min(92vw,360px);padding:28px;border:1px solid #30363d;border-radius:16px;background:#161b22;box-shadow:0 18px 50px rgba(0,0,0,.35)}
h1{margin:0 0 8px;font-size:20px}p{margin:0 0 20px;font-size:13px;opacity:.65;line-height:1.6}
input{width:100%;padding:12px;border:1px solid #30363d;border-radius:9px;background:#0d1117;color:#e6edf3;font-size:22px;letter-spacing:8px;text-align:center;font-family:ui-monospace,Consolas,monospace}
button{width:100%;margin-top:14px;padding:11px;border:0;border-radius:9px;background:#1f6feb;color:#fff;font-size:14px;cursor:pointer}
.error{margin-top:12px;color:#f85149;font-size:12px}
</style></head><body>${form}</body></html>`
}

function shortCardHtml(lang = 'zh', error = '') {
  const zh = lang === 'zh'
  const message = error === '1'
    ? (zh ? '短令牌码错误或已过期，请重新输入。' : 'The access code is invalid or expired. Try again.')
    : ''
  return `<form id="short-token-form" action="/__short-token/login" method="post" aria-labelledby="short-token-title">` +
    `<h2 id="short-token-title">${zh ? '输入 5 位短令牌' : 'Enter a 5-digit access code'}</h2>` +
    `<p id="short-token-hint" class="hint">${zh
    ? '限时访问码：到期后已建立的会话也会自动失效；长令牌链接、设备配对授权和已登录的长令牌会话无需输入短令牌。'
    : 'Time-limited access code; sessions opened with it expire when the code expires. Long-token links, device pairing and existing DSH sessions do not need it.'}</p>` +
    `<input id="short-token" name="code" type="text" inputmode="numeric" pattern="[0-9]{5}" maxlength="5" placeholder="5 位数字" ` +
    `aria-describedby="short-token-hint short-token-error" ` +
    `required autocomplete="one-time-code" style="text-align:center;letter-spacing:6px;font-family:ui-monospace,Consolas,monospace">` +
    `<p id="short-token-error" class="error" role="alert">${message}</p>` +
    `<button id="short-token-submit" type="submit">${zh ? '验证并进入' : 'Verify and continue'}</button>` +
    `</form>`
}

function injectShortCard(html, lang, error = '') {
  const methods = '<div class="methods">'
  const start = html.indexOf(methods)
  if (start < 0) return html
  const end = html.indexOf('</div></section>', start)
  if (end < 0) return html
  if (html.slice(start, end).includes('id="short-token-form"')) return html
  return html.slice(0, end) + shortCardHtml(lang, error) + html.slice(end)
}

function readBody(req) {
  return new Promise(resolve => {
    let data = ''
    req.on('data', chunk => { data += chunk })
    req.on('end', () => resolve(data))
    req.on('error', () => resolve(data))
  })
}

function handleShortTokenRoute(req, res, state) {
  const url = new URL(req.url, 'http://localhost')
  if (url.pathname === '/__short-token/login' && req.method === 'GET') {
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' })
    res.end(loginPage('', state.tokens.length > 0))
    return true
  }
  if (url.pathname === '/__short-token/login' && req.method === 'POST') {
    void readBody(req).then(body => {
      const params = new URLSearchParams(body)
      const code = (params.get('code') ?? '').trim()
      const matched = /^\d{5}$/.test(code) ? state.tokens.find(item => item.code === code) : null
      if (!matched) {
        res.writeHead(302, { location: '/?short_error=1', 'cache-control': 'no-store' })
        res.end()
        return
      }
      const expiresAt = matched.expiresAt ? Date.parse(matched.expiresAt) : NaN
      const maxAge = Number.isFinite(expiresAt)
        ? Math.max(1, Math.floor((expiresAt - Date.now()) / 1000))
        : 86400
      // Never redirect to /?token=... (which would mint a 30-day dsh-auth cookie
      // in the browser). Give only a short-lived dsh_short cookie; the proxy
      // injects the server-held upstream cookie per request until expiry.
      ensureUpstreamCookie('__short__', (err) => {
        if (err) {
          res.writeHead(502, { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' })
          res.end('short-upstream-session-unavailable')
          return
        }
        res.writeHead(302, {
          location: '/',
          'set-cookie': `${COOKIE}=${encodeURIComponent(entryShortCookieValue(matched))}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAge}`,
          'cache-control': 'no-store',
          'referrer-policy': 'no-referrer',
        })
        res.end()
      })
    })
    return true
  }
  if (url.pathname === '/__short-token/logout') {
    res.writeHead(302, {
      location: '/',
      'set-cookie': `${COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0`,
      'cache-control': 'no-store',
    })
    res.end()
    return true
  }
  return false
}

const server = http.createServer((req, res) => {
  enableSecureCookiesOnResponse(req, res)
  const requested = new URL(req.url, 'http://localhost')
  if (requested.pathname === '/__tunnel-console/target') {
    const fromEdge = Boolean(
      req.headers['cf-connecting-ip'] || req.headers['cf-ray']
      || req.headers['cf-visitor'] || req.headers['x-forwarded-for'],
    )
    if (req.method !== 'POST' || fromEdge) {
      res.writeHead(fromEdge ? 403 : 405, { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' })
      res.end(fromEdge ? 'forbidden' : 'method not allowed')
      return
    }
    let body = ''
    req.on('data', chunk => {
      if (body.length < 4096) body += chunk
    })
    req.on('end', () => {
      let port = 0
      try { port = Number(JSON.parse(body)?.port) } catch {}
      const changed = setTargetPort(port, 'push')
      res.writeHead(200, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' })
      res.end(JSON.stringify({ ok: true, port: targetPort, changed }))
    })
    return
  }
  // Reject stale / invalid / repeated ?token= values up front with 401.
  // Without this, DSH exchanges an existing dsh-auth cookie (303 -> ./) and lets
  // an expired or rotated long-token link into the app anyway.
  const tokenUrl = new URL(req.url, 'http://localhost')
  if (tokenUrl.searchParams.has('token')) {
    const tokens = tokenUrl.searchParams.getAll('token')
    if (tokens.length !== 1 || !isCurrentLaunchToken(tokens[0])) {
      res.writeHead(401, { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' })
      res.end('token-invalid-or-expired')
      return
    }
  }
  // Temporary link entry: https://<domain>/__temp/<secret>
  if (requested.pathname.startsWith('/__temp/')) {
    const m = /^\/__temp\/([A-Za-z0-9_-]{20,128})$/.exec(requested.pathname)
    if (m && req.method === 'GET') {
      const presented = Buffer.from(m[1], 'utf8')
      const link = readTempLinks().find(item => {
        const a = Buffer.from(String(item.token ?? ''), 'utf8')
        return a.length === presented.length && a.length > 0 && timingSafeEqual(a, presented)
      })
      if (!link || link.active === false || !link.expiresAt || Date.parse(link.expiresAt) <= Date.now()) {
        respondTempInvalid(req, res)
        return
      }
      ensureUpstreamCookie(link.id, (err) => {
        if (err) {
          res.writeHead(502, { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' })
          res.end('temp-upstream-session-unavailable')
          return
        }
        markTempVisited(link.id)
        res.writeHead(302, {
          location: '/',
          'set-cookie': tempCookieHeader(link),
          'cache-control': 'no-store',
          'referrer-policy': 'no-referrer',
        })
        res.end()
      })
      return
    }
    respondTempInvalid(req, res)
    return
  }

  const state = shortState()
  if (handleShortTokenRoute(req, res, state)) return
  const url = new URL(req.url, 'http://localhost')
  const tempSession = tempSessionForRequest(req)
  const shortSession = shortSessionForRequest(req, state)
  if (tempSession.link) {
    ensureUpstreamCookie(tempSession.link.id, (err, pair) => {
      if (err || !pair) { respondTempInvalid(req, res); return }
      forwardWithTempSession(req, res, tempSession.link.id, pair, true)
    })
    return
  }
  if (shortSession.entry) {
    ensureUpstreamCookie('__short__', (err, pair) => {
      if (err || !pair) { respondShortInvalid(req, res); return }
      forwardWithTempSession(req, res, '__short__', pair, true)
    })
    return
  }
  if (!hasDshAuthCookie(req) && (tempSession.badCookie || shortSession.badCookie)) {
    const clear = []
    if (tempSession.badCookie) clear.push(tempClearCookieHeader())
    if (shortSession.badCookie) clear.push(shortClearCookieHeader())
    res.writeHead(401, { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store', 'set-cookie': clear })
    res.end(shortSession.badCookie ? 'short-token-expired-or-invalid' : 'temp-link-expired-or-invalid')
    return
  }
  // Optional short-token gate: only anonymous visitors are asked for a short
  // token when active short tokens exist. Long-token links, device pairing
  // paths and existing DSH sessions bypass it, so users may choose any one of
  // the three access methods (long token / short token / device pairing).
  if (state.tokens.length > 0 && !bypassShortToken(req, url) && !shortSession.entry) {
    // The root HTML page always goes through to DSH so anonymous visitors can
    // choose freely between DSH's built-in login token, device pairing, or the
    // optional short-token card injected below. Non-page/API/asset requests
    // without any accepted credential stay blocked.
    if (!(req.method === 'GET' && url.pathname === '/')) {
      res.writeHead(403, { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' })
      res.end('short token required')
      return
    }
  }
  if (req.method === 'GET' && url.pathname === '/__pairing-ips') {
    res.writeHead(200, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' })
    res.end(JSON.stringify(readPairingIps()))
    return
  }
  let requestBody = ''
  const captureRequest = req.method === 'POST' && /^\/pairing\/(request|status)(\?|$)/.test(req.url)
  if (captureRequest) {
    req.on('data', chunk => { requestBody += chunk })
  }
  const upstream = http.request({
    hostname: TARGET_HOST,
    port: targetPort,
    method: req.method,
    path: req.url,
    headers: cleanHeaders(req.headers),
  }, up => {
    const url = new URL(req.url, 'http://localhost')
    const lang = String(req.headers['accept-language'] ?? '').toLowerCase().startsWith('zh') ? 'zh' : 'en'
    const pairingResponse = req.method === 'POST' && /^\/pairing\/(request|status)$/.test(url.pathname)
    const injectable =
      req.method === 'GET'
      && url.pathname === '/'
      && up.statusCode === 401
      && String(up.headers['content-type'] ?? '').includes('text/html')
      && !up.headers['content-encoding']
    if (pairingResponse && up.statusCode === 200) {
      console.log(`pairing ${url.pathname} clientIp=${clientIp(req)} cf=${req.headers['cf-connecting-ip'] ?? '-'}`)
      let body = ''
      up.setEncoding('utf8')
      up.on('data', chunk => { body += chunk })
      up.on('end', () => {
        savePairingIp(requestBody, body, clientIp(req), req)
        const patched = patchPairingIp(body, clientIp(req), req)
        const headers = { ...up.headers, 'content-length': String(Buffer.byteLength(patched)) }
        delete headers['transfer-encoding']
        res.writeHead(200, headers)
        res.end(patched)
      })
      up.on('error', err => {
        if (!res.headersSent) {
          res.writeHead(502, { 'content-type': 'text/plain' })
          res.end(`proxy error: ${err.message}`)
        } else res.destroy()
      })
      return
    }
    if (!injectable) {
      res.writeHead(up.statusCode ?? 502, up.headers)
      up.pipe(res)
      return
    }
    let body = ''
    up.setEncoding('utf8')
    up.on('data', chunk => { body += chunk })
    up.on('end', () => {
      const patched = state.tokens.length > 0 ? injectShortCard(body, lang, url.searchParams.get('short_error')) : body
      const headers = { ...up.headers, 'content-length': String(Buffer.byteLength(patched)) }
      delete headers['transfer-encoding']
      res.writeHead(up.statusCode ?? 502, headers)
      res.end(patched)
    })
    up.on('error', err => {
      if (!res.headersSent) {
        res.writeHead(502, { 'content-type': 'text/plain' })
        res.end(`proxy error: ${err.message}`)
      } else {
        res.destroy()
      }
    })
  })
  upstream.on('error', err => {
    if (!res.headersSent) {
      res.writeHead(502, { 'content-type': 'text/plain' })
      res.end(`proxy error: ${err.message} (target ${TARGET_HOST}:${targetPort})`)
    } else {
      res.destroy()
    }
  })
  req.pipe(upstream)
})

server.on('upgrade', (req, clientSocket, head) => {
  const wsUrl = new URL(req.url, 'http://localhost')
  if (wsUrl.searchParams.has('token')) {
    const tokens = wsUrl.searchParams.getAll('token')
    if (tokens.length !== 1 || !isCurrentLaunchToken(tokens[0])) {
      clientSocket.write('HTTP/1.1 401 Unauthorized\r\nConnection: close\r\nContent-Length: 0\r\n\r\n')
      clientSocket.destroy()
      return
    }
  }
  const state = shortState()
  const tempWs = tempSessionForRequest(req)
  const shortWs = shortSessionForRequest(req, state)
  const upgradeIp = clientIp(req)
  const cookieNames = String(req.headers.cookie ?? '').split(';').map(part => part.trim().split('=')[0]).filter(Boolean).join(',')
  if (!hasDshAuthCookie(req) && !tempWs.link && !shortWs.entry && (tempWs.badCookie || shortWs.badCookie)) {
    clientSocket.write('HTTP/1.1 401 Unauthorized\r\nConnection: close\r\n\r\n')
    clientSocket.destroy()
    return
  }
  if (state.tokens.length > 0 && !tempWs.link && !shortWs.entry && !bypassShortToken(req, new URL(req.url, 'http://localhost'))) {
    console.log(`upgrade denied short-token ip=${upgradeIp} cookies=${cookieNames || '-'}`)
    clientSocket.write('HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n')
    clientSocket.destroy()
    return
  }
  const openUpstream = (upHeaders) => {
  let upSocket
  const upstream = http.request({
    hostname: TARGET_HOST,
    port: targetPort,
    method: req.method,
    path: req.url,
    headers: upHeaders,
  })
  upstream.on('upgrade', (upRes, upstreamSocket, upHead) => {
    console.log(`upgrade ok ${req.url} ip=${upgradeIp} cookies=${cookieNames || '-'}`)
    upSocket = upstreamSocket
    clientSocket.write('HTTP/1.1 101 Switching Protocols\r\n')
    for (const [key, value] of Object.entries(upRes.headers)) {
      if (Array.isArray(value)) clientSocket.write(`${key}: ${value.join(', ')}\r\n`)
      else if (value !== undefined) clientSocket.write(`${key}: ${value}\r\n`)
    }
    clientSocket.write('\r\n')
    if (upHead?.length) clientSocket.write(upHead)
    upSocket.on('error', () => clientSocket.destroy())
    clientSocket.on('error', () => upSocket.destroy())
    upSocket.pipe(clientSocket)
    clientSocket.pipe(upSocket)
  })
  // A non-101 reply from DSH (e.g. 401 when the browser login cookie is
  // missing/revoked) must be forwarded and the socket closed. Without this,
  // the browser WebSocket handshake hangs forever and the UI stays "connecting".
  upstream.on('response', upRes => {
    console.log(`upgrade rejected ${req.url} status=${upRes.statusCode} ip=${upgradeIp} cookies=${cookieNames || '-'}`)
    const headers = { ...upRes.headers }
    delete headers['transfer-encoding']
    if (!headers['content-length']) headers['content-length'] = '0'
    if (!clientSocket.destroyed) {
      const status = upRes.statusCode ?? 502
      clientSocket.write(`HTTP/1.1 ${status} ${http.STATUS_CODES[status] ?? 'Bad Gateway'}\r\n`)
      for (const [key, value] of Object.entries(headers)) {
        if (Array.isArray(value)) clientSocket.write(`${key}: ${value.join(', ')}\r\n`)
        else if (value !== undefined) clientSocket.write(`${key}: ${value}\r\n`)
      }
      clientSocket.write('\r\n')
      upRes.on('end', () => clientSocket.destroy())
      upRes.pipe(clientSocket, { end: false })
    } else {
      upRes.resume()
    }
    upRes.on('error', () => clientSocket.destroy())
  })
  upstream.setTimeout(15000, () => {
    console.log(`upgrade timeout ${req.url} ip=${upgradeIp}`)
    upstream.destroy()
    clientSocket.destroy()
  })
  clientSocket.on('close', () => upstream.destroy())
  upstream.on('error', err => {
    console.log(`upgrade error ${req.url} ip=${upgradeIp} ${err.message}`)
    clientSocket.destroy()
  })
  if (head?.length) upstream.write(head)
  upstream.end()
}
  if (tempWs.link) {
    ensureUpstreamCookie(tempWs.link.id, (err, pair) => {
      if (err || !pair) {
        try { clientSocket.write('HTTP/1.1 401 Unauthorized\r\nConnection: close\r\n\r\n'); clientSocket.destroy() } catch {}
        return
      }
      openUpstream(tempUpstreamHeaders(req, pair))
    })
    return
  }
  if (shortWs.entry) {
    ensureUpstreamCookie('__short__', (err, pair) => {
      if (err || !pair) {
        try { clientSocket.write('HTTP/1.1 401 Unauthorized\r\nConnection: close\r\n\r\n'); clientSocket.destroy() } catch {}
        return
      }
      openUpstream(tempUpstreamHeaders(req, pair))
    })
    return
  }
  openUpstream(cleanHeaders(req.headers))
})

server.listen(LISTEN_PORT, '127.0.0.1', () => {
  console.log(`DSH origin proxy listening on http://127.0.0.1:${LISTEN_PORT} -> ${TARGET_HOST}:${targetPort}`)
})
