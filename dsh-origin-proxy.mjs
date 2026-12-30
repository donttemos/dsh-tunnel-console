import http from 'node:http'
import { spawnSync } from 'node:child_process'
import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto'
import { existsSync, readFileSync, watchFile, writeFileSync } from 'node:fs'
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
    tokens: tokens.filter(item => item && item.active !== false && /^\d{5}$/.test(String(item.code)) && (!item.expiresAt || Date.parse(item.expiresAt) > now)),
  }
}

function signature(code) {
  return createHmac('sha256', SIGNING_SECRET).update(String(code)).digest('hex')
}

function cookieValue(code) {
  return `${code}.${signature(code)}`
}

function hasValidCookie(req, state) {
  const raw = String(req.headers.cookie ?? '')
  const match = raw.split(';').map(part => part.trim()).find(part => part.startsWith(`${COOKIE}=`))
  if (!match) return false
  const value = decodeURIComponent(match.slice(COOKIE.length + 1))
  const [code, sig] = value.split('.')
  if (!/^\d{5}$/.test(code ?? '') || !sig) return false
  const expected = Buffer.from(signature(code))
  const given = Buffer.from(sig)
  if (expected.length !== given.length || !timingSafeEqual(expected, given)) return false
  return state.tokens.some(item => item.code === code)
}

// DSH has its own authentication methods (launch-token link, browser pairing).
// Once a visitor holds a DSH session cookie, or is performing one of those
// exchanges, the short-token gate should not block them; DSH validates the
// credential itself and returns 401 if it is invalid.
function hasDshAuthCookie(req) {
  return String(req.headers.cookie ?? '').split(';').some(part => {
    const name = part.trim().split('=')[0]
    return name.startsWith('dsh-auth-') || name.startsWith('dsh-remote-')
  })
}

function bypassShortToken(req, url) {
  if (hasDshAuthCookie(req)) return true
  if (url.pathname === '/' && url.searchParams.has('token')) return true
  if (/^\/pairing\//.test(url.pathname)) return true
  return false
}

function launchToken() {
  try {
    return JSON.parse(readFileSync(WEB_INFO_PATH, 'utf8'))?.token ?? ''
  } catch {
    return ''
  }
}

function loginPage(error = '') {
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
</style></head><body><form class="card" method="post" action="/__short-token/login">
<h1>远程通道验证</h1><p>请输入 5 位短令牌码。令牌由 DSH 设置页生成，过期后自动失效。</p>
<input name="code" inputmode="numeric" pattern="[0-9]{5}" maxlength="5" autocomplete="one-time-code" autofocus required>
<button type="submit">验证并进入</button>
${error ? `<div class="error">${error}</div>` : ''}
</form></body></html>`
}

function shortCardHtml(lang = 'zh', error = '') {
  const zh = lang === 'zh'
  const message = error === '1'
    ? (zh ? '短令牌码错误或已过期，请重新输入。' : 'The access code is invalid or expired. Try again.')
    : ''
  return `<form id="short-token-form" action="/__short-token/login" method="post" aria-labelledby="short-token-title">` +
    `<h2 id="short-token-title">${zh ? '输入 5 位短令牌' : 'Enter a 5-digit access code'}</h2>` +
    `<p id="short-token-hint" class="hint">${zh
      ? '在 DSH 设置 → 远程通道 → 网页短令牌中添加；未添加时此入口不可用，过期后自动失效。'
      : 'Create one in DSH Settings → Remote channel → Web access codes. Expires automatically.'}</p>` +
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
    res.end(loginPage())
    return true
  }
  if (url.pathname === '/__short-token/login' && req.method === 'POST') {
    void readBody(req).then(body => {
      const params = new URLSearchParams(body)
      const code = (params.get('code') ?? '').trim()
      if (!/^\d{5}$/.test(code) || !state.tokens.some(item => item.code === code)) {
        res.writeHead(302, { location: '/?short_error=1', 'cache-control': 'no-store' })
        res.end()
        return
      }
      const token = launchToken()
      const target = token ? `/?token=${encodeURIComponent(token)}` : '/'
      res.writeHead(302, {
        location: target,
        'set-cookie': `${COOKIE}=${encodeURIComponent(cookieValue(code))}; Path=/; HttpOnly; SameSite=Lax; Max-Age=86400`,
        'cache-control': 'no-store',
      })
      res.end()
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
  const requested = new URL(req.url, 'http://localhost')
  if (req.method === 'POST' && requested.pathname === '/__tunnel-console/target') {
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
  const state = shortState()
  if (state.tokens.length && handleShortTokenRoute(req, res, state)) return
  // Gate anonymous page requests with the short-token form, while leaving
  // launch-token / pairing / existing DSH sessions working as before.
  if (state.tokens.length && !bypassShortToken(req, new URL(req.url, 'http://localhost')) && !hasValidCookie(req, state)) {
    const url = new URL(req.url, 'http://localhost')
    if (req.method === 'GET' && url.pathname === '/') {
      const lang = String(req.headers['accept-language'] ?? '').toLowerCase().startsWith('zh') ? 'zh' : 'en'
      res.writeHead(401, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' })
      res.end(loginPage(url.searchParams.get('short_error') === '1' ? (lang === 'zh' ? '短令牌码错误或已过期，请重新输入。' : 'The access code is invalid or expired. Try again.') : ''))
      return
    }
    res.writeHead(403, { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' })
    res.end('short token required')
    return
  }
  if (req.method === 'GET' && new URL(req.url, 'http://localhost').pathname === '/__pairing-ips') {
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
      const patched = injectShortCard(body, lang, url.searchParams.get('short_error'))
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
  const state = shortState()
  const upgradeIp = clientIp(req)
  const cookieNames = String(req.headers.cookie ?? '').split(';').map(part => part.trim().split('=')[0]).filter(Boolean).join(',')
  if (state.tokens.length && !bypassShortToken(req, new URL(req.url, 'http://localhost')) && !hasValidCookie(req, state)) {
    console.log(`upgrade denied short-token ip=${upgradeIp} cookies=${cookieNames || '-'}`)
    clientSocket.write('HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n')
    clientSocket.destroy()
    return
  }
  let upSocket
  const upstream = http.request({
    hostname: TARGET_HOST,
    port: targetPort,
    method: req.method,
    path: req.url,
    headers: cleanHeaders(req.headers),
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
})

server.listen(LISTEN_PORT, '127.0.0.1', () => {
  console.log(`DSH origin proxy listening on http://127.0.0.1:${LISTEN_PORT} -> ${TARGET_HOST}:${targetPort}`)
})
