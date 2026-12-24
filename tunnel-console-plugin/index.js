import { spawn, spawnSync } from 'node:child_process'
import { randomInt } from 'node:crypto'
import { createWriteStream, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { arch, homedir, platform } from 'node:os'
import { dirname, join } from 'node:path'
import { Readable } from 'node:stream'
import { pipeline } from 'node:stream/promises'

const SCOPE = 'tunnel-console'
const WEB_INFO_PATH = join(homedir(), '.dsh', 'dsh-web-info.json')
const SHORT_TOKEN_PATH = join(homedir(), '.dsh', 'dsh-web-short-tokens.json')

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
    cloudflaredRelease,
    `https://gh-proxy.com/${cloudflaredRelease}`,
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
  const finder = platform() === 'win32' ? 'where' : 'which'
  const found = spawnSync(finder, [command], { encoding: 'utf8', timeout: 5000, windowsHide: true })
  if (found.status === 0 && found.stdout) {
    const line = found.stdout.split(/\r?\n/).map(s => s.trim()).find(Boolean)
    if (line && existsSync(line)) return line
  }
  for (const candidate of commonPaths[command] ?? []) {
    if (existsSync(candidate)) return candidate
  }
  return null
}

function mask(value) {
  if (typeof value !== 'string' || value.length === 0) return ''
  if (value.length <= 8) return '*'.repeat(value.length)
  return `${value.slice(0, 4)}…${value.slice(-4)}`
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

function readCloudflareConfig() {
  const file = join(homedir(), '.cloudflared', 'config.yml')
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
  return { file, tunnel: scalars.tunnel ?? '', domains }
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
    code: `${String(item.code).slice(0, 2)}***`,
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

function versionOf(exe) {
  if (!exe) return ''
  const result = runSync(exe, ['--version'])
  return (result.stdout || result.stderr || '')
    .split(/\r?\n/)
    .map(line => line.trim())
    .find(Boolean) ?? ''
}

async function downloadFile(url, destination) {
  mkdirSync(dirname(destination), { recursive: true })
  const response = await fetch(url, {
    redirect: 'follow',
    headers: { 'User-Agent': 'dsh-tunnel-console/1.0' },
  })
  if (!response.ok || !response.body) throw new Error(`下载失败：HTTP ${response.status}`)
  await pipeline(Readable.fromWeb(response.body), createWriteStream(destination))
}

function addToUserPath(directory) {
  if (platform() !== 'win32') return
  const escaped = directory.replace(/'/g, "''")
  const script = `$p=[Environment]::GetEnvironmentVariable('Path','User'); if ($p -notlike '*${escaped}*') { [Environment]::SetEnvironmentVariable('Path', ($p + ';${escaped}').Trim(';'), 'User') }`
  spawnSync('powershell.exe', ['-NoProfile', '-Command', script], { windowsHide: true })
}

function ok(data) {
  return { kind: 'success', text: typeof data === 'string' ? data : JSON.stringify(data) }
}

function fail(text) {
  return { kind: 'error', text }
}

export function apply(ctx, config) {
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

  const domainsOf = () => {
    const saved = Array.isArray(config.domains) ? config.domains : []
    const cf = readCloudflareConfig()
    const discovered = cf.domains.map(domain => ({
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
    try {
      writeFileSync(WEB_INFO_PATH, JSON.stringify(info, null, 2))
    } catch {
      // A read-only .dsh folder must not break the rest of the plugin.
    }
    return info
  }

  publishWebInfo()
  const webInfoTimer = setInterval(() => { publishWebInfo() }, 60000)
  ctx.effect(() => () => clearInterval(webInfoTimer), 'tunnel-console: stop web info refresh')

  const saveDomains = async domains => {
    const entry = ctx.fiber?.entry
    if (!entry) throw new Error('Configuration cannot be saved in this profile')
    await configEditor.edit(entry, current => ({ ...current, domains }))
    config.domains = domains
  }

  const findEntry = ids => {
    const rows = configEditor.entries()
    for (const id of ids) {
      const found = rows.find(row => row.options?.id === id || row.options?.name === id)
      if (found) return found
    }
    return undefined
  }

  const ensureTrustedHosts = async extraHosts => {
    const hosts = [...new Set(extraHosts.map(host => String(host).trim()).filter(Boolean))]
    if (!hosts.length) return { changed: false, hosts: [] }
    const entry = findEntry(['connection', '@deepseek-ai/dsh-client-connection'])
    if (!entry) return { changed: false, error: 'connection entry not found' }
    const current = entry.options?.config ?? {}
    const existing = Array.isArray(current.trustedHosts) ? current.trustedHosts : []
    const next = [...new Set([...existing, ...hosts])]
    const changed = next.length !== existing.length || next.some((host, i) => host !== existing[i])
    if (changed) {
      await configEditor.edit(entry, raw => ({ ...raw, trustedHosts: next }))
    }
    return { changed, hosts }
  }

  const ensurePublicUrl = async url => {
    if (!url) return { changed: false }
    const entry = findEntry(['web-runtime', '@deepseek-ai/dsh-web-runtime'])
    if (!entry) return { changed: false, error: 'web-runtime entry not found' }
    const changed = entry.options?.config?.publicUrl !== url
    if (changed) {
      await configEditor.edit(entry, current => ({ ...current, publicUrl: url }))
    }
    return { changed }
  }

  const listTokens = async () => {
    const listed = await credentials.listRecords()
    const items = []
    for (const record of listed.filter(item => isTokenKey(item.key))) {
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
      items.push({
        key,
        provider,
        name,
        kind: record.kind,
        token: mask(detail.token),
        clientId: detail.clientId ?? '',
        updatedAt: detail.updatedAt ?? '',
      })
    }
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

  const status = async () => {
    const cfExe = findExecutable('cloudflared')
    const znExe = findExecutable('zeronews')
    const cert = join(homedir(), '.cloudflared', 'cert.pem')
    let znStatus = null
    if (znExe) {
      const probe = runSync(znExe, ['status', '--json'])
      znStatus = probe.json ?? { stdout: probe.stdout.trim(), stderr: probe.stderr.trim(), error: probe.error }
    }
    let cfTunnels = null
    if (cfExe && existsSync(cert)) {
      const probe = runSync(cfExe, ['tunnel', 'list'])
      cfTunnels = { stdout: probe.stdout.trim(), stderr: probe.stderr.trim(), error: probe.error }
    }
    return ok({
      web: readWebInfo(),
      webTokens: listShortTokens(),
      cloudflare: {
        executable: cfExe,
        certificate: existsSync(cert),
        certificatePath: cert,
        config: readCloudflareConfig(),
        tunnels: cfTunnels,
      },
      zeronews: {
        executable: znExe,
        config: readZeroNewsConfig(),
        status: znStatus,
      },
      tokens: await listTokens(),
      domains: domainsOf(),
    })
  }

  const launch = (exe, args) => {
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
    const existing = findExecutable(command)
    if (existing && !force) {
      return ok({ installed: true, executable: existing, version: versionOf(existing), note: '已安装，无需重复安装' })
    }
    const destination = installTargets[command]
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
    if (!downloaded) return fail(`下载失败：${lastError}`)
    addToUserPath(dirname(destination))
    const version = versionOf(destination)
    if (!version) return fail('安装完成，但无法验证版本；请手动运行该文件检查。')
    return ok({ installed: true, executable: destination, version, note: '安装完成' })
  }

  const handlers = {
    status: async () => status(),

    'cf-install': async ([force]) => installProvider('cf', force === 'force' || force === 'true'),

    'zn-install': async ([force]) => installProvider('zn', force === 'force' || force === 'true'),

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
        const result = runSync(exe, args)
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
          const result = runSync(exe, ['add', entry.type, '--port', String(entry.port), '--domain', domain, '--json'])
          if (result.error || result.status !== 0) {
            return ok({ saved: entry, live: `已保存映射，但 zeronews add 失败：${result.stderr || result.error || 'unknown'}` })
          }
          return ok({ saved: entry, live: result.stdout.trim() })
        }
        return ok({ saved: entry, live: '映射已保存；未找到 zeronews 客户端，未创建在线隧道。' })
      }
      return ok({ saved: entry, live: 'Cloudflare 域名映射已保存；请在 Cloudflare Zero Trust 控制台配置 DNS/路由，或使用令牌启动隧道。' })
    },

    'domain-list': async () => ok(domainsOf()),

    'domain-delete': async ([provider, domain]) => {
      const domains = domainsOf().filter(item => !(item.provider === provider && item.domain === domain))
      await saveDomains(domains)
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
      return ok({ id: entry.id, code: `${code.slice(0, 2)}***`, expiresAt: entry.expiresAt, minutes })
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
    input: { hint: '<status|cf-install|zn-install|cf-login|zn-login|token-add|token-list|token-delete|token-apply|domain-add|domain-list|domain-delete|dsh-trust-host|dsh-public-url|dsh-web-info|web-token-add|web-token-list|web-token-delete|web-token-toggle|web-token-renew> [args…]' },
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
