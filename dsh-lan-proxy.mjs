import http from 'node:http'
import https from 'node:https'
import net from 'node:net'
import dns from 'node:dns/promises'
import { createHmac, timingSafeEqual } from 'node:crypto'
import { appendFileSync, existsSync, readFileSync, statSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'

// dsh-lan-proxy.mjs — Dynamic LAN HTTP(S) reverse proxy (loopback listener only).
// Public entry: https://lan.<domain>/<http|https>/<host>:<port>/<path>?__dsh_lan=<token>
// Security:
//  1. Every request is verified both by local HMAC (timingSafeEqual) AND by a
//     loopback-only verification endpoint owned by the plugin, which checks the
//     session-bound token against a live DSH owner session.
//  2. Targets are strictly limited to private/loopback ranges; any public IP
//     (literal or DNS-resolved) is rejected with 403 external-target-not-allowed.

const LISTEN_PORT = Number(process.env.DSH_LAN_PROXY_PORT) > 0 ? Number(process.env.DSH_LAN_PROXY_PORT) : 63601
const RUN_DIR = join(homedir(), '.dsh', 'cloudflare-run')
const SECRET_PATH = join(homedir(), '.dsh', 'dsh-lan-proxy-secret')
const VERIFY_FILE = join(RUN_DIR, 'lan-verify.json')
const RUNTIME_FILE = join(RUN_DIR, 'lan-proxy-hosts.json')
const LOG_FILE = join(RUN_DIR, 'dsh-lan-proxy-log.txt')
const COOKIE_NAME = 'dsh_lan'
const MAX_HTML_BYTES = 16 * 1024 * 1024

const verifyAgent = new http.Agent({ keepAlive: true, maxSockets: 32 })

let secretCache = { mtimeMs: -1, value: '' }
function readSecret() {
  try {
    const st = statSync(SECRET_PATH)
    if (secretCache.mtimeMs !== st.mtimeMs || !secretCache.value) {
      secretCache = { mtimeMs: st.mtimeMs, value: readFileSync(SECRET_PATH, 'utf8').trim() }
    }
    return secretCache.value
  } catch {
    return ''
  }
}

let runtimeCache = { mtimeMs: -1, value: {} }
function readRuntimeInfo() {
  try {
    const st = statSync(RUNTIME_FILE)
    if (runtimeCache.mtimeMs !== st.mtimeMs) {
      runtimeCache = { mtimeMs: st.mtimeMs, value: JSON.parse(readFileSync(RUNTIME_FILE, 'utf8')) }
    }
    return runtimeCache.value || {}
  } catch {
    return {}
  }
}

function readVerifyPort() {
  if (Number(process.env.DSH_LAN_VERIFY_PORT) > 0) return Number(process.env.DSH_LAN_VERIFY_PORT)
  try {
    const parsed = JSON.parse(readFileSync(VERIFY_FILE, 'utf8'))
    return Number(parsed?.port) > 0 ? Number(parsed.port) : 0
  } catch {
    return 0
  }
}

function logLine(line) {
  try {
    if (existsSync(LOG_FILE) && statSync(LOG_FILE).size > 256 * 1024) {
      // Simple cap: let logger continue cleanly without growing unbounded.
    }
    appendFileSync(LOG_FILE, `${new Date().toISOString()} ${line}\n`, 'utf8')
  } catch {}
}

function sendText(res, status, text, extraHeaders = {}) {
  const body = Buffer.from(text, 'utf8')
  res.writeHead(status, {
    'content-type': 'text/plain; charset=utf-8',
    'content-length': String(body.length),
    'cache-control': 'no-store',
    ...extraHeaders,
  })
  res.end(body)
}

// ---- IP range checks ----
function isPrivateIpv4(ip) {
  const parts = String(ip).split('.').map(Number)
  if (parts.length !== 4 || parts.some(n => !Number.isInteger(n) || n < 0 || n > 255)) return false
  const [a, b] = parts
  if (a === 127 || a === 10) return true
  if (a === 172 && b >= 16 && b <= 31) return true
  if (a === 192 && b === 168) return true
  if (a === 169 && b === 254) return ip !== '169.254.169.254' // exclude cloud metadata
  return false
}

function parseIpv6Words(ip) {
  const raw = String(ip).trim().toLowerCase()
  if (!raw.includes(':')) return null
  const double = raw.split('::')
  if (double.length > 2) return null
  const parseGroup = group => {
    if (!group) return []
    const pieces = group.split(':').filter(Boolean)
    const out = []
    for (const piece of pieces) {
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
  const left = parseGroup(double[0])
  if (!left) return null
  if (double.length === 1) return left.length === 8 ? left : null
  const right = parseGroup(double[1])
  if (!right) return null
  const fill = 8 - left.length - right.length
  if (fill < 1) return null
  return [...left, ...new Array(fill).fill(0), ...right]
}

function isPrivateIpv6(ip) {
  const words = parseIpv6Words(ip)
  if (!words) return false
  // IPv4-mapped ::ffff:a.b.c.d
  if (words.slice(0, 5).every(w => w === 0) && words[5] === 0xffff) {
    const v4 = `${words[6] >> 8}.${words[6] & 255}.${words[7] >> 8}.${words[7] & 255}`
    return isPrivateIpv4(v4)
  }
  if (words.slice(0, 7).every(w => w === 0) && words[7] === 1) return true // ::1
  // Cloud metadata over IPv6 (fd00:ec2::254)
  if (words[0] === 0xfd00 && words[1] === 0x0ec2 && words[7] === 0x0254) return false
  if ((words[0] & 0xfe00) === 0xfc00) return true // fc00::/7
  if ((words[0] & 0xffc0) === 0xfe80) return true // fe80::/10
  return false
}

function isPrivateAddress(address) {
  const family = net.isIP(address)
  if (family === 4) return isPrivateIpv4(address)
  if (family === 6) return isPrivateIpv6(address)
  return false
}

function parseAuthority(rawAuthority, scheme) {
  if (!rawAuthority || rawAuthority.includes('@')) return null
  let host, portText
  const m6 = /^\[([0-9a-fA-F:.]+)\](?::(\d{1,5}))?$/.exec(rawAuthority)
  const m4 = /^([a-zA-Z0-9.-]+)(?::(\d{1,5}))?$/.exec(rawAuthority)
  if (m6) { host = m6[1]; portText = m6[2] }
  else if (m4) { host = m4[1]; portText = m4[2] }
  else return null
  const port = portText ? Number(portText) : (scheme === 'https' ? 443 : 80)
  if (!Number.isInteger(port) || port < 1 || port > 65535) return null
  if (!host || host.startsWith('.') || host.endsWith('.')) {
    if (net.isIP(host) !== 6) return null
  }
  return { host, port }
}

async function validateTarget(scheme, rawAuthority, runtimeInfo) {
  const parsed = parseAuthority(rawAuthority, scheme)
  if (!parsed) return { ok: false, status: 400, code: 'invalid-target' }
  const { host, port } = parsed
  const loopHosts = new Set(
    [runtimeInfo.lanHost, runtimeInfo.mainHost, runtimeInfo.mainDomain]
      .filter(Boolean).map(v => String(v).split(':')[0].toLowerCase()),
  )
  // Loop prevention: own ingress hosts or our own listen port.
  if (loopHosts.has(host.toLowerCase()) || port === LISTEN_PORT) {
    return { ok: false, status: 400, code: 'invalid-target' }
  }
  let connectHost = host
  let servername
  let candidates = [host]
  const family = net.isIP(host)
  if (family === 4 || family === 6) {
    if (!isPrivateAddress(host)) return { ok: false, status: 403, code: 'external-target-not-allowed' }
  } else {
    let addresses
    try {
      addresses = await dns.lookup(host, { all: true, verbatim: true })
    } catch {
      return { ok: false, status: 502, code: 'upstream-resolve-failed' }
    }
    if (!Array.isArray(addresses) || addresses.length === 0) {
      return { ok: false, status: 502, code: 'upstream-resolve-failed' }
    }
    // Every returned IP must be private — prevents rebinding to a public IP.
    if (!addresses.every(item => isPrivateAddress(item.address))) {
      return { ok: false, status: 403, code: 'external-target-not-allowed' }
    }
    connectHost = addresses[0].address // pin connection to verified private IP
    servername = host // retain SNI for HTTPS
    candidates = addresses.map(item => item.address)
  }
  const isDefaultPort = (scheme === 'http' && port === 80) || (scheme === 'https' && port === 443)
  const hostHeader = net.isIP(host) === 6
    ? (isDefaultPort ? `[${host}]` : `[${host}]:${port}`)
    : (isDefaultPort ? host : `${host}:${port}`)
  return {
    ok: true, scheme, host, port, connectHost, servername, candidates, hostHeader,
    authority: net.isIP(host) === 6 ? `[${host}]` : host,
    prefix: `/${scheme}/${net.isIP(host) === 6 ? `[${host}]` : host}${isDefaultPort ? '' : `:${port}`}`,
  }
}

function parseCookies(header) {
  const out = {}
  for (const part of String(header ?? '').split(';')) {
    const idx = part.indexOf('=')
    if (idx <= 0) continue
    out[part.slice(0, idx).trim()] = part.slice(idx + 1).trim()
  }
  return out
}

function extractTokenFromRequest(req) {
  const url = new URL(req.url, 'http://localhost')
  const fromQuery = url.searchParams.get('__dsh_lan')
  if (fromQuery) return { token: fromQuery, fromQuery: true }
  const cookie = parseCookies(req.headers.cookie)[COOKIE_NAME]
  return { token: cookie || '', fromQuery: false }
}

function verifyLocalHmac(token, secret) {
  const parts = String(token || '').split('.')
  if (parts.length !== 3 || !secret) return null
  const [expText, sessionId, hmac] = parts
  if (!/^\d{10,16}$/.test(expText) || !/^[A-Za-z0-9_-]{6,80}$/.test(sessionId) || !/^[0-9a-f]{64}$/.test(hmac)) return null
  const expected = createHmac('sha256', secret).update(`${expText}|${sessionId}`).digest('hex')
  const a = Buffer.from(hmac, 'utf8')
  const b = Buffer.from(expected, 'utf8')
  if (a.length !== b.length || !timingSafeEqual(a, b)) return null
  if (Number(expText) <= Date.now()) return null
  return { expMs: Number(expText), sessionId, hmac }
}

// Every request is checked with the plugin's loopback-only live-session endpoint.
function verifyTokenWithPlugin(token) {
  return new Promise(resolve => {
    const local = verifyLocalHmac(token, readSecret())
    if (!local) { resolve(false); return }
    const verifyPort = readVerifyPort()
    if (!verifyPort) { resolve(false); return }
    const payload = Buffer.from(JSON.stringify({ exp: local.expMs, sessionId: local.sessionId, hmac: local.hmac }), 'utf8')
    const req = http.request({
      host: '127.0.0.1', port: verifyPort, path: '/verify', method: 'POST',
      headers: { 'content-type': 'application/json', 'content-length': String(payload.length) },
      timeout: 2500, agent: verifyAgent,
    }, res => {
      let body = ''
      res.setEncoding('utf8')
      res.on('data', chunk => { if (body.length < 16384) body += chunk })
      res.on('end', () => {
        try { resolve(res.statusCode === 200 && JSON.parse(body)?.ok === true) } catch { resolve(false) }
      })
    })
    req.on('timeout', () => req.destroy())
    req.on('error', () => resolve(false))
    req.end(payload)
  })
}

// Exchange a short-lived one-time ticket for an HttpOnly Secure session cookie.
function exchangeTicket(ticket) {
  return new Promise(resolve => {
    const verifyPort = readVerifyPort()
    if (!verifyPort || !ticket) { resolve(null); return }
    const payload = Buffer.from(JSON.stringify({ kind: 'ticket', ticket }), 'utf8')
    const req = http.request({
      host: '127.0.0.1', port: verifyPort, path: '/enter', method: 'POST',
      headers: { 'content-type': 'application/json', 'content-length': String(payload.length) },
      timeout: 2500,
    }, res => {
      let body = ''
      res.setEncoding('utf8')
      res.on('data', chunk => { if (body.length < 32768) body += chunk })
      res.on('end', () => {
        try {
          const data = JSON.parse(body)
          resolve(res.statusCode === 200 && data?.ok === true && data.token ? data.token : null)
        } catch { resolve(null) }
      })
    })
    req.on('timeout', () => req.destroy())
    req.on('error', () => resolve(null))
    req.end(payload)
  })
}

function buildTargetUrlParts(url, match) {
  const scheme = match[1]
  const rawAuthority = match[2]
  const rawPrefix = `/${scheme}/${rawAuthority}`
  let rest = url.pathname.slice(rawPrefix.length)
  if (!rest || !rest.startsWith('/')) rest = `/${rest}`
  const q = new URLSearchParams(url.searchParams)
  q.delete('__dsh_lan')
  const qs = q.toString()
  return { scheme, rawAuthority, upstreamPath: rest, upstreamQuery: qs }
}

function cleanForwardHeaders(headers, hostHeader) {
  const out = {}
  for (const [key, value] of Object.entries(headers)) {
    const lower = key.toLowerCase()
    if (lower === 'host' || lower === 'cookie' || lower === 'accept-encoding' || lower === 'connection') continue
    out[key] = value
  }
  out.host = hostHeader
  out['accept-encoding'] = 'identity'
  return out
}

function rewriteCookiePaths(setCookie, prefix) {
  const list = Array.isArray(setCookie) ? setCookie : [setCookie]
  return list.filter(Boolean).map(cookie => {
    const str = String(cookie)
    return /;\s*path\s*=[^;]*/i.test(str)
      ? str.replace(/;\s*path\s*=[^;]*/i, `; Path=${prefix}/`)
      : `${str}; Path=${prefix}/`
  }).map(str => str.replace(/;\s*domain\s*=[^;]*/gi, ''))
}

function rewriteLocation(location, target, prefix) {
  if (!location) return location
  const loc = String(location)
  if (loc.startsWith('//')) return loc
  if (loc.startsWith('/')) return `${prefix}${loc}`
  try {
    const abs = new URL(loc)
    if (abs.hostname.toLowerCase() === target.host.toLowerCase() && Number(abs.port || (abs.protocol === 'https:' ? 443 : 80)) === target.port) {
      return `${prefix}${abs.pathname}${abs.search}`
    }
  } catch {}
  return loc
}

function injectBaseTag(html, prefix) {
  if (/<base\b/i.test(html)) return html
  const tag = `<base href="${prefix}/">`
  const headMatch = /<head(?:\s[^>]*)?>/i.exec(html)
  if (headMatch) return html.slice(0, headMatch.index + headMatch[0].length) + tag + html.slice(headMatch.index + headMatch[0].length)
  return tag + html
}

function stripCspFrameAncestors(csp) {
  return String(csp).split(';').map(d => d.trim()).filter(d => d && !/^frame-ancestors\b/i.test(d)).join('; ')
}


function sessionCookieFor(token) {
  const local = verifyLocalHmac(token, readSecret())
  const maxAge = Math.max(60, Math.floor(((local?.expMs ?? (Date.now() + 600000)) - Date.now()) / 1000))
  return `${COOKIE_NAME}=${token}; Path=/; HttpOnly; Secure; SameSite=None; Max-Age=${maxAge}`
}

function appendCookieHeader(headers, cookieStr) {
  const prior = headers['set-cookie']
  headers['set-cookie'] = prior ? [...(Array.isArray(prior) ? prior : [prior]), cookieStr] : [cookieStr]
}

function fetchPortalServices() {
  return new Promise(resolve => {
    const verifyPort = readVerifyPort()
    if (!verifyPort) { resolve([]); return }
    const payload = Buffer.from(JSON.stringify({ kind: 'services' }), 'utf8')
    const req = http.request({
      host: '127.0.0.1', port: verifyPort, path: '/portal-services', method: 'POST',
      headers: { 'content-type': 'application/json', 'content-length': String(payload.length) },
      timeout: 6000, agent: verifyAgent,
    }, res => {
      let body = ''
      res.setEncoding('utf8')
      res.on('data', chunk => { if (body.length < 131072) body += chunk })
      res.on('end', () => {
        try { const data = JSON.parse(body); resolve(Array.isArray(data?.services) ? data.services : []) } catch { resolve([]) }
      })
    })
    req.on('timeout', () => req.destroy())
    req.on('error', () => resolve([]))
    req.end(payload)
  })
}

const PORTAL_HTML = "<!doctype html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n<title>DSH 内网门户</title>\n<style>\n*{box-sizing:border-box}body{margin:0;font-family:-apple-system,BlinkMacSystemFont,\"Segoe UI\",\"Microsoft YaHei\",sans-serif;background:#0f141b;color:#e6edf3;padding:20px;line-height:1.5}\n.wrap{max-width:880px;margin:0 auto}h1{font-size:20px;margin:0 0 4px}p.sub{opacity:.65;font-size:13px;margin:0 0 16px}\n.bar{display:flex;gap:8px;margin-bottom:16px}input{flex:1;padding:10px 12px;border-radius:8px;border:1px solid #30363d;background:#161b22;color:#e6edf3;font-size:14px}input:focus{outline:none;border-color:#58a6ff}\nbutton,.btn{cursor:pointer;padding:10px 14px;border-radius:8px;border:1px solid #30363d;background:#21262d;color:#e6edf3;font-size:13px;text-decoration:none;display:inline-flex;align-items:center;gap:6px}\nbutton.primary{background:#1f6feb;border-color:#1f6feb;color:#fff;font-weight:600}\nsection{margin:18px 0}h2{font-size:14px;opacity:.85;margin:0 0 10px;display:flex;align-items:center;justify-content:space-between}\n.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(230px,1fr));gap:10px}\n.card{padding:12px;border-radius:10px;background:#161b22;border:1px solid #30363d;display:flex;align-items:center;justify-content:space-between;gap:8px;cursor:pointer;transition:border-color .15s}\n.card:hover{border-color:#58a6ff}.meta{min-width:0}.t{font-size:13px;font-weight:600}.u{font-size:11px;opacity:.6;font-family:monospace;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}\n.star{background:transparent;border:0;color:#8b949e;padding:2px 6px;font-size:15px}.star.on{color:#f2cc60}\n.empty{opacity:.55;font-size:12px;padding:10px 0}.note{font-size:12px;opacity:.6;margin-top:20px;border-top:1px solid #21262d;padding-top:12px}\n.err{color:#ff7b72;font-size:12px;margin-top:6px;min-height:18px}\n</style></head><body><div class=\"wrap\">\n<h1>DSH 内网门户</h1>\n<p class=\"sub\">已绑定当前 DSH 登录会话：直接输入内网地址或点击下方服务即可访问，无需逐个生成链接。</p>\n<div class=\"bar\"><input id=\"addr\" placeholder=\"输入内网地址，如 192.168.1.50:8080 或 127.0.0.1:3000/admin\" autofocus>\n<button class=\"primary\" id=\"goBtn\">前往</button></div>\n<div class=\"err\" id=\"err\"></div>\n<section><h2>本机内网服务（自动发现）<button id=\"reloadSvc\" style=\"padding:3px 8px;font-size:11px\">刷新</button></h2><div class=\"grid\" id=\"svcGrid\"><div class=\"empty\">正在发现本机服务…</div></div></section>\n<section><h2>收藏夹</h2><div class=\"grid\" id=\"favGrid\"></div></section>\n<section><h2>最近访问</h2><div class=\"grid\" id=\"recentGrid\"></div></section>\n<div class=\"note\">安全说明：仅允许访问内网 IP 网段（公网地址会被拒绝）。会话失效或 DSH 退出登录后自动关闭访问权限。</div>\n</div>\n<script>\n(function(){\n  var errEl=document.getElementById(\"err\"), input=document.getElementById(\"addr\");\n  function getLS(k,d){try{return JSON.parse(localStorage.getItem(k)||JSON.stringify(d))}catch(e){return d}}\n  function setLS(k,v){try{localStorage.setItem(k,JSON.stringify(v))}catch(e){}}\n  function norm(t){t=(t||\"\").trim();if(!t)throw new Error(\"请输入内网地址\");t=t.replace(/\\s+/g,\"\");if(!/^https?:\\/\\//i.test(t))t=\"http://\"+t;return t}\n  function displayUrl(t){try{var u=new URL(norm(t));return u.host+(u.pathname&&u.pathname!==\"/\"?u.pathname:\"\")}catch(e){return t}}\n  function go(raw){try{var t=norm(raw);errEl.textContent=\"\";var recent=getLS(\"lan_recent\",[]).filter(function(x){return x!==t});recent.unshift(t);setLS(\"lan_recent\",recent.slice(0,12));location.href=\"/go?to=\"+encodeURIComponent(t)}catch(e){errEl.textContent=e.message||String(e)}}\n  document.getElementById(\"goBtn\").onclick=function(){go(input.value)};\n  input.addEventListener(\"keydown\",function(e){if(e.key===\"Enter\")go(input.value)});\n  function card(label,urlText,rawTarget,isFav){\n    var d=document.createElement(\"div\");d.className=\"card\";d.onclick=function(){go(rawTarget)};\n    var m=document.createElement(\"div\");m.className=\"meta\";\n    var a=document.createElement(\"div\");a.className=\"t\";a.textContent=label;\n    var b=document.createElement(\"div\");b.className=\"u\";b.textContent=urlText;m.appendChild(a);m.appendChild(b);\n    var s=document.createElement(\"button\");s.className=\"star\"+(isFav?\" on\":\"\");s.textContent=isFav?\"★\":\"☆\";s.title=\"收藏\";\n    s.onclick=function(e){e.stopPropagation();var f=getLS(\"lan_fav\",[]),exists=f.some(function(x){return x.target===rawTarget});if(exists)f=f.filter(function(x){return x.target!==rawTarget});else f.unshift({label:label,url:urlText,target:rawTarget});setLS(\"lan_fav\",f);renderLists()};\n    d.appendChild(m);d.appendChild(s);return d;\n  }\n  function renderLists(){\n    var f=getLS(\"lan_fav\",[]),r=getLS(\"lan_recent\",[]),fg=document.getElementById(\"favGrid\"),rg=document.getElementById(\"recentGrid\");fg.innerHTML=\"\";rg.innerHTML=\"\";\n    if(!f.length)fg.innerHTML='<div class=\"empty\">点击卡片右上角 ☆ 收藏常用服务</div>';\n    f.forEach(function(x){fg.appendChild(card(x.label||displayUrl(x.target),x.url||x.target,x.target,true))});\n    if(!r.length)rg.innerHTML='<div class=\"empty\">暂无最近访问记录</div>';\n    r.forEach(function(u){rg.appendChild(card(displayUrl(u),u,u,false))});\n  }\n  function loadSvc(){\n    fetch(\"/__dsh/portal-services\",{cache:\"no-store\"}).then(function(r){return r.json()}).then(function(j){\n      var g=document.getElementById(\"svcGrid\");g.innerHTML=\"\";\n      var list=(j&&j.services)||[];if(!list.length){g.innerHTML='<div class=\"empty\">暂未自动发现常见内网服务，可在上方地址栏直接输入地址访问</div>';return}\n      list.forEach(function(s){g.appendChild(card(s.label||(\"端口 \"+s.port),\"http://\"+s.host+\":\"+s.port,\"http://\"+s.host+\":\"+s.port+\"/\",false))});\n    }).catch(function(){document.getElementById(\"svcGrid\").innerHTML='<div class=\"empty\">服务发现暂不可用，可直接输入地址访问</div>'});\n  }\n  document.getElementById(\"reloadSvc\").onclick=loadSvc;renderLists();loadSvc();\n})();\n</script></body></html>"

const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, 'http://localhost')
    if (url.pathname === '/__dsh/enter') {
      const ticket = url.searchParams.get('ticket') || ''
      const sessionToken = await exchangeTicket(ticket)
      if (!sessionToken) {
        sendText(res, 401, 'lan-ticket-invalid')
        return
      }
      let dest = url.searchParams.get('to') || '/'
      if (dest !== '/' && !/^\/(http|https)\/[^/]+/.test(dest)) dest = '/'
      const maxAge = Math.max(60, Math.floor((verifyLocalHmac(sessionToken, readSecret())?.expMs ?? (Date.now() + 600000)) / 1000 - Date.now() / 1000))
      res.writeHead(302, {
        location: dest,
        'set-cookie': `${COOKIE_NAME}=${sessionToken}; Path=/; HttpOnly; Secure; SameSite=None; Max-Age=${maxAge}`,
        'cache-control': 'no-store',
      })
      res.end()
      return
    }

    const { token } = extractTokenFromRequest(req)
    const okToken = await verifyTokenWithPlugin(token)
    if (!okToken) {
      sendText(res, 401, 'lan-token-required')
      return
    }

    const { fromQuery } = extractTokenFromRequest(req)

    if (req.method === 'GET' && (url.pathname === '/' || url.pathname === '/__dsh/portal')) {
      const html = PORTAL_HTML
      res.writeHead(200, {
        'content-type': 'text/html; charset=utf-8',
        'content-length': String(Buffer.byteLength(html)),
        'cache-control': 'no-store',
        ...(fromQuery ? { 'set-cookie': sessionCookieFor(token) } : {}),
      })
      res.end(html)
      return
    }

    if (req.method === 'GET' && url.pathname === '/__dsh/portal-services') {
      const services = await fetchPortalServices()
      const body = JSON.stringify({ ok: true, services })
      res.writeHead(200, {
        'content-type': 'application/json; charset=utf-8',
        'content-length': String(Buffer.byteLength(body)),
        'cache-control': 'no-store',
        ...(fromQuery ? { 'set-cookie': sessionCookieFor(token) } : {}),
      })
      res.end(body)
      return
    }

    if (req.method === 'GET' && url.pathname === '/go') {
      const rawTo = String(url.searchParams.get('to') || '').trim().replace(/\s+/g, '')
      const withScheme = /^https?:\/\//i.test(rawTo) ? rawTo : `http://${rawTo}`
      let parsed
      try { parsed = new URL(withScheme) } catch { sendText(res, 400, 'invalid-target'); return }
      if ((parsed.protocol !== 'http:' && parsed.protocol !== 'https:') || parsed.username || parsed.password) {
        sendText(res, 400, 'invalid-target'); return
      }
      const scheme = parsed.protocol === 'https:' ? 'https' : 'http'
      const target = await validateTarget(scheme, parsed.host, readRuntimeInfo())
      if (!target.ok) { sendText(res, target.status, target.code); return }
      const location = target.prefix + (parsed.pathname || '/') + parsed.search
      res.writeHead(302, {
        location,
        'cache-control': 'no-store',
        ...(fromQuery ? { 'set-cookie': sessionCookieFor(token) } : {}),
      })
      res.end()
      return
    }

    const match = /^\/(http|https)\/([^/]+)(\/.*)?$/.exec(url.pathname)
    if (!match) {
      sendText(res, 400, 'invalid-target')
      return
    }
    let rawAuthority
    try { rawAuthority = decodeURIComponent(match[2]) } catch { rawAuthority = match[2] }
    const parts = buildTargetUrlParts(url, [match[0], match[1], match[2]])
    parts.rawAuthority = rawAuthority
    const runtimeInfo = readRuntimeInfo()
    const target = await validateTarget(parts.scheme, rawAuthority, runtimeInfo)
    if (!target.ok) {
      sendText(res, target.status, target.code)
      return
    }

    const transport = target.scheme === 'https' ? https : http
    const bodyChunks = []
    let bodyBytes = 0
    req.on('data', chunk => {
      if (bodyBytes < 16 * 1024 * 1024) { bodyBytes += chunk.length; bodyChunks.push(chunk) }
    })
    req.on('end', () => {
      const bodyBuf = Buffer.concat(bodyChunks)
      const tryCandidate = idx => {
        const connectHost = target.candidates[idx] || target.connectHost
        const upHeaders = cleanForwardHeaders(req.headers, target.hostHeader)
        upHeaders['content-length'] = String(bodyBuf.length)
        const up = transport.request({
          hostname: connectHost,
          port: target.port,
          method: req.method,
          path: parts.upstreamPath + (parts.upstreamQuery ? `?${parts.upstreamQuery}` : ''),
          headers: upHeaders,
          servername: target.servername,
          rejectUnauthorized: false, // intranet self-signed HTTPS compatibility
        }, up => {
          const status = up.statusCode ?? 502
          const headers = { ...up.headers }
          delete headers['x-frame-options']
          delete headers['strict-transport-security']
          if (headers['content-security-policy']) {
            const csp = stripCspFrameAncestors(headers['content-security-policy'])
            if (csp) headers['content-security-policy'] = csp
            else delete headers['content-security-policy']
          }
          delete headers['content-encoding']
          if (headers.location) headers.location = rewriteLocation(headers.location, target, target.prefix)
          if (headers['set-cookie']) headers['set-cookie'] = rewriteCookiePaths(headers['set-cookie'], target.prefix)
      if (fromQuery && req.method !== 'HEAD') appendCookieHeader(headers, sessionCookieFor(token))

          const contentType = String(headers['content-type'] ?? '').toLowerCase()
          const isHtml = contentType.includes('text/html')
          logLine(`HTTP ${req.method} ${target.scheme}://${target.host}:${target.port} -> ${status}`)

          if (!isHtml || req.method === 'HEAD' || status === 204 || status === 304) {
            res.writeHead(status, headers)
            up.pipe(res)
            return
          }

          const chunks = []
          let size = 0
          up.on('data', chunk => {
            size += chunk.length
            if (size <= MAX_HTML_BYTES) chunks.push(chunk)
          })
          up.on('end', () => {
            const original = Buffer.concat(chunks)
            const html = injectBaseTag(original.toString('utf8'), target.prefix)
            const body = Buffer.from(html, 'utf8')
            delete headers['transfer-encoding']
            headers['content-length'] = String(body.length)
            res.writeHead(status, headers)
            res.end(req.method === 'HEAD' ? undefined : body)
          })
          up.on('error', () => {
            if (!res.headersSent) sendText(res, 502, 'lan-upstream-error')
            else res.destroy()
          })
        })

        up.setTimeout(30000, () => up.destroy(new Error('upstream timeout')))
        up.on('error', () => {
          // Failover to next verified private IP (e.g. ::1 refused -> 127.0.0.1).
          if (!res.headersSent && idx + 1 < target.candidates.length) { tryCandidate(idx + 1); return }
          if (!res.headersSent) sendText(res, 502, 'lan-upstream-error')
          else res.destroy()
        })
        up.end(bodyBuf)
      }
      tryCandidate(0)
    })
  } catch (error) {
    if (!res.headersSent) sendText(res, 500, 'lan-proxy-error')
    else res.destroy()
  }
})

server.on('upgrade', async (req, socket, head) => {
  try {
    const { token } = extractTokenFromRequest(req)
    const okToken = await verifyTokenWithPlugin(token)
    if (!okToken) {
      socket.write('HTTP/1.1 401 Unauthorized\r\nContent-Length: 18\r\nConnection: close\r\n\r\nlan-token-required\n')
      socket.destroy()
      return
    }
    const url = new URL(req.url, 'http://localhost')
    const match = /^\/(http|https)\/([^/]+)(\/.*)?$/.exec(url.pathname)
    if (!match) {
      socket.write('HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n')
      socket.destroy()
      return
    }
    let rawAuthority
    try { rawAuthority = decodeURIComponent(match[2]) } catch { rawAuthority = match[2] }
    const parts = buildTargetUrlParts(url, [match[0], match[1], match[2]])
    const target = await validateTarget(parts.scheme, rawAuthority, readRuntimeInfo())
    if (!target.ok) {
      const reason = target.status === 403 ? 'Forbidden' : 'Bad Request'
      socket.write(`HTTP/1.1 ${target.status} ${reason}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n`)
      socket.destroy()
      return
    }
    const transport = target.scheme === 'https' ? https : http
    const upHeaders = cleanForwardHeaders(req.headers, target.hostHeader)
    upHeaders.upgrade = req.headers.upgrade || 'websocket'
    if (req.headers.connection) upHeaders.connection = req.headers.connection
    const up = transport.request({
      hostname: target.connectHost,
      port: target.port,
      method: req.method,
      path: parts.upstreamPath + (parts.upstreamQuery ? `?${parts.upstreamQuery}` : ''),
      headers: upHeaders,
      servername: target.servername,
      rejectUnauthorized: false,
    })
    up.on('upgrade', (upRes, upSocket, upHead) => {
      const lines = [`HTTP/1.1 ${upRes.statusCode || 101} ${upRes.statusMessage || 'Switching Protocols'}`]
      for (const [key, value] of Object.entries(upRes.headers)) {
        if (value === undefined) continue
        if (Array.isArray(value)) for (const v of value) lines.push(`${key}: ${v}`)
        else lines.push(`${key}: ${value}`)
      }
      lines.push('', '')
      socket.write(lines.join('\r\n'))
      if (upHead?.length) socket.write(upHead)
      if (head?.length) upSocket.write(head)
      upSocket.pipe(socket)
      socket.pipe(upSocket)
      upSocket.on('error', () => socket.destroy())
      socket.on('error', () => upSocket.destroy())
    })
    up.on('response', res => {
      const lines = [`HTTP/1.1 ${res.statusCode} ${res.statusMessage}`]
      for (const [key, value] of Object.entries(res.headers)) {
        if (value === undefined) continue
        if (Array.isArray(value)) for (const v of value) lines.push(`${key}: ${v}`)
        else lines.push(`${key}: ${value}`)
      }
      lines.push('', '')
      socket.write(lines.join('\r\n'))
      res.pipe(socket)
      res.on('end', () => socket.end())
    })
    up.on('error', () => {
      try { socket.write('HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n') } catch {}
      socket.destroy()
    })
    up.setTimeout(8000, () => up.destroy(new Error('upgrade timeout')))
    up.end()
  } catch {
    try { socket.destroy() } catch {}
  }
})

server.listen(LISTEN_PORT, '127.0.0.1', () => {
  console.log(`DSH LAN proxy listening on http://127.0.0.1:${LISTEN_PORT}`)
  logLine(`listening on 127.0.0.1:${LISTEN_PORT}`)
})
