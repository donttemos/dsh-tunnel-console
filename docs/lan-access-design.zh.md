# DSH Tunnel Console：内网自由访问（动态 HTTP 代理）开发文档

> 基线版本：`dsh-tunnel-console 1.2.9` → 目标版本 `1.2.10`
> 目标读者：负责开发本插件的源码开发机（仓库 `donttemos/dsh-tunnel-console`，未执行过本次排障会话中的手工测试）
> 文档定位：从源码 checkout 开始的实现设计、协议、安全、接口与验收用例；不依赖任何既有测试残留
> 脱敏约定：真实域名统一写作 `dsh.example.com` / `lan.example.com`；隧道、账号、Zone、边缘 IP、令牌与进程号均为 `<...>` 占位符

---

## 0. 源码开发机起点

- 已 clone `https://github.com/donttemos/dsh-tunnel-console.git`，源码主体在 `tunnel-console-plugin/`（`index.js`、`client.js`、`locale/{en,zh}.json`、`package.json`），项目自带脚本在仓库根目录（`install.ps1`、`start-tunnel.ps1`、`dsh-origin-proxy.mjs`）。
- 开发态包名为 `@local/tunnel-console`，通过 `.\install.ps1` 以 `link:` 注册到 `~/.dsh/profiles/desktop/package.json`；发布到 npm 时需改为 `dsh-tunnel-console` 并调整 `dsh.client.inject`。
- 开发机已安装 DSH Desktop 并启用 `desktop` profile；准备一个用于开发的 Cloudflare 账号与 Zone（`dsh.example.com` 所在 Zone）的浏览器授权权限。
- 该机未执行过本次排障会话中的任何手工修复、代理启动或测试；第 8 节所有验收用例需在源码开发机上从零执行。
- 所有 DNS 记录、远端 ingress、运行脚本与启动项均由插件从零生成，本文不假设任何预置状态。

---

## 1. 背景与问题定义

### 1.1 现象

用户通过 Cloudflare Tunnel 远程访问 DSH Web GUI 后，在 DSH 右侧「浏览器」面板输入宿主机内网地址（如 `127.0.0.1:3000`、`192.168.x.x:8080`）无法打开；而在宿主机本机桌面客户端中同样的地址可以正常访问。

### 1.2 根因

DSH 右侧浏览器在 **Web profile** 下并不是宿主机代理，而是**运行在远程用户浏览器内的 iframe**。官方包 `@deepseek-ai/dsh-client-ui-sidebar-browser` 的 README 明确说明：

> Web uses an iframe with application-managed history; Desktop uses Electron `<webview>`… **The package does not proxy or probe remote pages.**  
> The address parser accepts HTTP and HTTPS, including loopback targets. It rejects … the DSH application origin.

因此有三重限制：

1. `127.0.0.1` / 内网 IP 在**远程客户端**解析，与宿主机无关；
2. DSH 主站为 HTTPS，浏览器会拦截 iframe 内的 HTTP 混合内容与公网页面访问私有网络（private-network access）；
3. 内置浏览器地址解析器拒绝 DSH 应用自身 origin，不能直接把 DSH 同源反代地址填进地址栏；
4. 不带协议的地址会被补成 HTTPS，进一步加剧失败。

Desktop 客户端能用，是因为其 `<webview>` 运行在宿主机进程中。

### 1.3 目标

- 用户在远程 DSH 内置浏览器里，**无需为每个内网服务预先登记 DNS 或 ingress**，即可访问宿主机可达的任意 `http(s)://<host>:<port>/<path>`。
- 只新增**一个**固定公网子域名与**一条**隧道 ingress 规则。
- 保持 DSH 主入口的 ingress、自愈与 HTTP/2 配置不受影响。
- **固定宿主机验签**：只有从 `dsh.<domain>` 登录的 DSH 远程会话才能使用 `lan.<domain>`，不把宿主机内网无鉴权地暴露到公网。

---

## 2. 方案选型

| 方案 | 做法 | 优点 | 缺点 |
|---|---|---|---|
| A. 每服务一条 ingress + DNS | `svc.example.com → http://<host-lan-ip>:<port>` | 简单、无需自写代理 | 只能覆盖预先登记的有限服务，无法自由访问任意地址 |
| **B. 单条固定 ingress + 宿主机动态代理（采用）** | `lan.example.com → http://127.0.0.1:<lan-proxy-port>`；目标地址写在 URL 路径里由宿主机代理解析 | 一条规则覆盖任意内网地址；复用现有隧道；不修改 DSH 核心；内置浏览器地址栏照常使用 | 需处理 HTML/重定向/Cookie/WebSocket 改写与会话绑定验签 |
| C. DSH 同源路由 + 自定义侧边栏面板 | 新增 `/__lan/...` 路由并写独立侧边栏 tab | 不需要额外子域名/CNAME，天然复用 DSH 登录 Cookie | 需自写浏览器面板 UI，与内置浏览器历史/沙箱行为不一致；内置浏览器本身拒绝同源地址 |

**结论**：采用方案 B。公网侧只有一个 `lan.<domain>`，内网侧自由度由宿主机代理的 URL 动态解析提供。

---

## 3. 总体架构

```
远程浏览器（DSH 内置浏览器 iframe / 系统浏览器）
   │
   │  GET https://lan.example.com/http/192.168.1.50:8080/admin/index.html?__dsh_lan=<token>
   ▼
Cloudflare 边缘（DNS CNAME → <tunnel-id>.cfargotunnel.com，proxied）
   │
   │  远端 ingress：lan.example.com → http://127.0.0.1:<lan-proxy-port>
   ▼
<隧道名称> 隧道（cloudflared，宿主机）
   │
   ▼
宿主机动态代理 dsh-lan-proxy.mjs（127.0.0.1:<lan-proxy-port>）
   │  令牌验签（向插件环回验签通道核对 live DSH 会话）→ 解析目标 → 清洗/重写请求 → 转发
   ▼
任意内网目标 http://192.168.1.50:8080/admin/index.html
   │
   ▼ 响应改写（<base>、Location、Set-Cookie、去 iframe 限制）→ 原路返回
```

### 3.1 组件清单

| 组件 | 位置 | 职责 |
|---|---|---|
| DNS CNAME | Cloudflare Zone | `lan.<domain> → <tunnel-id>.cfargotunnel.com`，`proxied=true` |
| 远端 ingress | Cloudflare Tunnel 配置 | `lan.<domain> → http://127.0.0.1:<lan-proxy-port>`，保留原有 `dsh.<domain>` 与 404 兜底 |
| 宿主机动态代理 | `~/.dsh/cloudflare-run/dsh-lan-proxy.mjs` | 验签、URL 解析、HTTP/HTTPS 转发、响应改写、WebSocket 升级 |
| 本地签名密钥 | `~/.dsh/dsh-lan-proxy-secret`（0600） | 签发与校验 HMAC 令牌 |
| 环回验签通道 | `127.0.0.1`（不经隧道） | 代理逐请求向插件核对令牌绑定的 DSH live 会话是否仍有效 |
| 插件集成 | `dsh-tunnel-console` | 自动生成脚本、配 DNS/ingress、签发会话令牌、验签、状态展示、开机自启 |

---

## 4. URL 协议规范

### 4.1 格式

```
https://lan.<domain>/<http|https>/<host>:<port>/<path>?<query>&__dsh_lan=<token>
```

- `<http|https>`：上游协议；省略端口时 `http` 默认 80、`https` 默认 443。
- `<host>`：IPv4、主机名或域名；允许宿主机能解析/到达的地址（含回环、RFC1918、`.local`）。
- `<path>`：上游原始路径，代理原样透传。
- `__dsh_lan`：绑定 DSH 已登录会话的 HMAC 令牌（格式 `<expMs>.<sessionId>.<hmac>`，见 5.1），转发给上游前从查询参数中删除。

示例：

```
https://lan.example.com/http/127.0.0.1:3000/api/status?verbose=1&__dsh_lan=<token>
https://lan.example.com/http/192.168.1.50:8080/admin/
```

### 4.2 校验规则

- 路径正则：`^/(http|https)/([^/]+)(\/.*)?$`，`host:port` 需满足 `^[a-zA-Z0-9.-]+(:\d{1,5})?$`，端口 1–65535。
- 禁止内嵌凭据（`@`）、非法协议、路径穿越到代理自身。
- **防环**：拒绝目标为 `lan.<domain>`、`dsh.<domain>` 以及 `<lan-proxy-port>` 自身，避免隧道回环。
- **只允许内网地址（关键约束）**：代理仅服务于宿主机内网，不代理任何公网地址；外部网站应由远程浏览器直接访问，不经本机隧道回源。
  - 允许的 IPv4 网段：`127.0.0.0/8`（回环）、`10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`、`169.254.0.0/16`（链路本地，但排除云元数据 `169.254.169.254`）。
  - 允许的 IPv6 网段：`::1/128`、`fc00::/7`（ULA）、`fe80::/10`（链路本地）。
  - 主机名目标（如 `nas.local`、`server.internal`）：在**宿主机**做 DNS 解析并要求**所有**返回 IP 均落在上述内网网段；任一公网 IP 即拒绝。解析后建议固定到该内网 IP 发起连接以规避 DNS rebinding，HTTPS 时保留原始 `servername` 用于 SNI。
  - 目标为公网字面量 IP 或解析到公网 IP 的域名 → 返回 `403 external-target-not-allowed`。
- 支持带 `/` 的相对路径；若用户只输入 `http://127.0.0.1:3000`，规范化为 `/http/127.0.0.1:3000/`。

---

## 5. 安全设计：固定宿主机验签

这是本功能最关键的部分：单个公网子域名可以代理宿主机任意内网地址，**授权必须绑定 DSH 已登录会话，而不是仅凭链接持有**。

### 5.1 授权绑定 DSH 已登录会话

1. **签发端只信任 DSH 已认证请求**
   - 令牌只能由插件的受认证动作接口 `lan-link` 签发（WebServer `auth: 'required'`，由 DSH `connection.authentication` 校验 owner `Peer`）。
   - DSH 的 `connection.trustedHosts` 只包含 `dsh.<domain>`（与本机回环），**不包含 `lan.<domain>`**，因此 `lan.<domain>` 上不存在任何 DSH API；能调用 `lan-link` 的只有从 `dsh.<domain>` 进入并已登录的 owner 会话。
2. **令牌绑定会话，而非仅绑定时间**
   - 令牌格式：`<expMs>.<sessionId>.<hmac_sha256_hex>`，`hmac = HMAC_SHA256(secret, expMs + '|' + sessionId)`。
   - 插件在签发时把 `sessionId → { peerId, authority, exp }` 记入**宿主机内存态活动表**（由 DSH 认证服务提供的 live Peer 身份建立）。
   - 有效期 5–15 分钟，并可随 DSH 会话注销立即失效。
3. **宿主机侧逐请求验签**
   - `dsh-lan-proxy.mjs` 每次收到请求，先向插件的**仅环回验签通道**（`127.0.0.1`，不经隧道）提交 `sessionId / exp / hmac`；
   - 插件核对：HMAC 正确、未过期、**该 sessionId 仍是 DSH 当前有效的 owner 会话**（查询 `ctx.connection.authentication` / live Peer 状态），全部通过才放行转发。
   - DSH 宿主重启、owner 退出登录或会话失效后，验签立即失败，旧链接全部 401。
4. **可选 Cookie 化，避免链接长期外传**
   - 通过 `https://lan.<domain>/__dsh/enter?ticket=<一次性票据>` 换取 `HttpOnly; Secure; SameSite=None` Cookie（作用域 `lan.<domain>`），后续请求凭 Cookie 验签；票据本身同样绑定会话且仅数秒有效。
5. **不依赖 Referer / Origin 头**
   - DSH 侧边栏浏览器 iframe 明确 `sends no referrer`（README L63），且 iframe GET 导航通常不带 `Origin`，因此**不能**用 `Referer`/`Origin` 判断来源是否为 `dsh.<domain>`；可靠做法是「签发端受 DSH 认证 + 宿主机侧按 live 会话验签」。

密钥：首次运行生成 32 字节随机 hex，写入 `~/.dsh/dsh-lan-proxy-secret`，权限 0600；仅插件和宿主机进程可读。校验使用 `timingSafeEqual` 防时序侧信道。**不提供公网令牌签发端点**。

### 5.2 请求侧防护

- 剥离入站 `Cookie` 头，避免 DSH 会话 Cookie 被转发给任意内网服务。
- 重写 `Host` 为上游 `host:port`；移除 `Accept-Encoding` 以便对 HTML 做确定性改写。
- 防环目标校验与**内网地址白名单校验**（见 4.2），拒绝任何公网目标，防止代理被滥用为开放外网代理。

### 5.3 部署侧建议

- 可在 Cloudflare Access 上给 `lan.<domain>` 增加邮箱/设备策略作为第二层保护。
- 审计：记录令牌签发时间、`sessionId`、目标 host、状态码到插件日志（不记录令牌与敏感路径）。
- 后续增强：令牌绑定目标（`HMAC(exp|sessionId|scheme|hostport)`），防止一个会话令牌被用于扫描其他内网主机。

---

## 6. 代理实现细节

### 6.1 目标地址判定与请求转发

- 先用 `net.isIP(host)` 判断字面量 IP：命中允许网段才放行；公网 IP 直接 `403 external-target-not-allowed`。
- 若为域名，在宿主机用 `dns.promises.lookup(host, { all: true })` 解析；**所有**返回 IP 均须落在允许网段，否则拒绝。连接时固定到解析出的内网 IP（多 IP 选首个），HTTPS 保留原始 `servername` 供 SNI。
- 按 `scheme` 选择 `node:http` 或 `node:https`；HTTPS 上游默认 `rejectUnauthorized: false` 并设 `servername` 以兼容内网自签证书（显式开关 + 警告）。
- 保留方法、路径、查询（剔除 `__dsh_lan`）、请求体与除 `host`/`cookie`/`accept-encoding` 外的头。
- 上游错误统一返回 502 文本，不暴露内部堆栈；WebSocket 升级路径复用同一套内网判定。

### 6.2 响应改写

| 场景 | 处理 |
|---|---|
| `text/html` | 注入 `<base href="/<scheme>/<hostport>/">`（若已有 `<base>` 则不重复注入），使页面相对链接/静态资源落在代理前缀下 |
| `Location` | 以 `/` 开头的相对重定向改为 `<prefix> + Location`；同 host 的绝对 URL 同样加前缀 |
| `Set-Cookie` | `Path=/...` 改为 `Path=<prefix>/`，避免 Cookie 泄漏到 `lan.<domain>` 根路径与其他目标 |
| `X-Frame-Options` / `CSP frame-ancestors` | 剥离，解决内网后台拒绝 iframe 嵌入导致空白 |
| `Content-Length` | 改写后重新计算，避免长度不匹配 |

### 6.3 WebSocket 与流式

- `server.on('upgrade')` 复用同一套验签与防环校验，向上游发起 `upgrade` 请求并双向 `pipe`。
- 上游非 101 响应需转发状态码并关闭 socket，避免前端 WebSocket 一直停在「连接中」。
- SSE（`text/event-stream`）不缓冲，直接 `pipe`。

### 6.4 已知改写边界

- 页面 JS 里硬编码的绝对 `http://<host>:<port>/...` 或 `src="//..."` 不会被 `<base>` 覆盖，需额外 HTML/JS 替换或目标站点配合。
- Service Worker、复杂 CSP、非标准端口跳转、HSTS 升级等仍可能失败；浏览器对 iframe 加载失败给出的事件信息有限（README L106）。
- HTTPS 主站下的页面无法直接发起到 HTTP 子资源的混合内容请求——本方案中上游响应经 `lan.<domain>` 的 HTTPS 承载，因此不受影响。

---

## 7. 与 dsh-tunnel-console 1.2.10 的集成设计

源码落点：`tunnel-console-plugin/index.js`（对应 1.2.9 的 `EMBEDDED_PROXY_SCRIPT` L543、`generateProxyAssets()` L587、`ensureCloudflareRuntime()` L1846、`syncDshPublic()` L1857、`runSetupTask()` L2089、`handlers` L2193、`status()` L1646）、`tunnel-console-plugin/client.js`（`SetupCard` L610、`Section` L1155、`DICT` L8）、`tunnel-console-plugin/locale/{en,zh}.json`、仓库根 `start-tunnel.ps1` / `install.ps1`。

### 7.1 脚本生成与自启

复用 1.2.1 起的「base64 内嵌脚本」机制：

- 新增 `LAN_PROXY_ASSET_PATH = join(RUN_DIR, 'dsh-lan-proxy.mjs')` 与 `EMBEDDED_LAN_PROXY_SCRIPT`。
- `generateProxyAssets()` 同时释放 `dsh-origin-proxy.mjs`、`start-dsh-tunnel.ps1`、`dsh-lan-proxy.mjs`，`proxyAssetState()` 一并校验。
- 内嵌的 `start-dsh-tunnel.ps1` 同时拉起两个代理（若未监听）；仓库根 `start-tunnel.ps1` 与 `install.ps1` 同步更新（离线/开发场景）。

### 7.2 一键配置 `setup`

在现有 `setup` 成功后追加一步（幂等）：

1. 创建/更新 DNS CNAME `lan.<domain> → <tunnel-id>.cfargotunnel.com`（proxied=true），若已有其他记录则告警不覆盖。
2. 远端 ingress 追加 `{ hostname: 'lan.<domain>', service: 'http://127.0.0.1:<lan-proxy-port>' }`，保留 `dsh.<domain>` 与 404 兜底；写入前备份。
3. 启动 `dsh-lan-proxy.mjs`；首次成功时启用开机自启（与现有逻辑一致）。
4. 确保 `lan.<domain>` **不**加入 `connection.trustedHosts`。

### 7.3 后端新增 action

| 命令 | 作用 |
|---|---|
| `lan-link <url> [minutes]` | **仅接受已认证 owner 会话调用**；规范化任意 `http(s)://<host>:<port>/<path>`，签发绑定该会话的 HMAC 令牌，返回 `https://lan.<domain>/<scheme>/<hostport>/<path>?__dsh_lan=<token>` |
| `lan-verify <exp> <sessionId> <hmac>` | **仅环回通道**：供代理核对令牌签名与 live DSH 会话状态 |
| `lan-proxy-start` / `lan-proxy-stop` / `lan-proxy-restart` | 控制宿主机动态代理 |
| `lan-token-rotate` | 轮换本地密钥并使既有链接失效 |

`status` 响应新增 `lanProxy: { enabled, running, port, hostname, secretReady }`。

### 7.4 前端卡片

在「一键配置」之后新增「内网自由访问」卡片：

- 输入框：粘贴任意内网地址（如 `http://127.0.0.1:3000`、`192.168.1.50:8080/admin`）。
- 按钮「生成并打开」：调用 `lan-link`，把返回链接交给侧边栏浏览器打开或一键复制。
- 显示开关、令牌有效期说明与「内网服务暴露风险」提示。

### 7.5 协议与域名变更兼容

- 用户修改主域名时，`lan.<domain>` 随之更新；旧子域名记录不自动删除（避免误删用户 DNS），在状态页提示可手工清理。
- 已有 `lan.<domain>` 且 ingress 指向其他服务时不覆盖，给出明确告警。

---

## 8. 验收测试用例（在全新开发机执行）

### 8.1 准备测试源站

在目标宿主机上启动一个最小 HTTP(S) 测试源站（仅用于验收，不属于插件代码），例如监听 `127.0.0.1:<test-port>`，提供：

- `GET /target`：返回 HTML，含 `<title>`、相对链接 `<a href="/target">relative</a>` 与响应头 `X-Frame-Options: SAMEORIGIN`；
- `GET /redirect`：返回 `302 Location: /target` 与 `Set-Cookie: origin=ok; Path=/`；
- `GET /ws`：WebSocket 升级后返回 `WS_OK`；
- 其余路径返回 JSON，便于校验 Host 透传。

### 8.2 安装与一键配置

1. 在全新 profile 安装 `dsh-tunnel-console 1.2.10` 并启用。
2. 执行 `setup cf <domain>`，在浏览器完成 Cloudflare 授权。
3. 检查生成结果：
   - DNS 存在 `dsh.<domain>` 与 `lan.<domain>` 两条 CNAME，均 `proxied=true`；
   - 远端 ingress 三条：`lan.<domain> → http://127.0.0.1:<lan-proxy-port>`、`dsh.<domain> → http://127.0.0.1:<origin-proxy-port>`、catch-all `http_status:404`；
   - `cloudflared` 日志出现 `Updated to new configuration` 且隧道状态 healthy；
   - `127.0.0.1:<origin-proxy-port>` 与 `127.0.0.1:<lan-proxy-port>` 均处于监听；
   - 开机自启脚本存在且同时拉起两个代理；
   - `connection.trustedHosts` 与第三方插件 `trustedHosts` 含 `dsh.<domain>`，**不含** `lan.<domain>`。

### 8.3 代理本地单元测试

| 用例 | 请求 | 期望结果 |
|---|---|---|
| 无令牌 | `GET /http/127.0.0.1:<test-port>/target` | `401 lan-token-required` |
| 未登录调用 `lan-link` | 未带 DSH 会话 Cookie 请求 action 接口 | `401` / `403`，不签发令牌 |
| 有效会话令牌 | 已登录 owner 调 `lan-link` 后请求返回链接 | `200`，注入 `<base href="/http/127.0.0.1:<test-port>/">`，无 `X-Frame-Options` |
| 重定向与 Cookie | `GET /http/127.0.0.1:<test-port>/redirect` | `302 Location` 加前缀；`Set-Cookie Path` 加前缀 |
| WebSocket | `Upgrade: websocket` 到 `/http/127.0.0.1:<test-port>/ws` | `101 Switching Protocols`，收到 `WS_OK` |
| 防环 | `GET /http/lan.<domain>:443/` 与 `/http/127.0.0.1:<lan-proxy-port>/` | `400 invalid-target` |
| 拒绝公网 IP | `GET /http/<public-ip>/` | `403 external-target-not-allowed` |
| 拒绝公网域名 | `GET /http/example.com/` | `403 external-target-not-allowed` |
| 允许内网主机名 | `GET /http/<private-host>.local:<port>/` 且解析到内网 IP | 正常转发 |
| 带公网 Host | `Host: lan.<domain>` 经本地代理访问内网目标 | 正常返回 |
| 会话失效 | 退出 DSH 登录或重启宿主后复用旧链接 | `401`（宿主机验签失败） |

### 8.4 远程浏览器验收

1. 在与 DSH 不同的联网设备上打开 `https://dsh.<domain>` 并完成 owner 登录。
2. 在「内网自由访问」卡片输入 `http://127.0.0.1:<test-port>/target`，点击生成并打开。
3. 期望远程内置浏览器显示测试源站内容与相对链接；点击相对链接仍落在代理前缀下。
4. 换用其他内网地址（如 `http://127.0.0.1:3000/...`）重复，期望同样可达而无需新增 DNS/ingress。
5. 若开发机本机到 Cloudflare 边缘 IP 路由受限，第 3–4 步由另一台联网设备执行，不以本机 curl 结果作为最终判据。

---

## 9. 已知风险与后续演进

### 9.1 风险

- **暴露面**：`lan.<domain>` 是公网入口，会话令牌泄露即等于临时获得宿主机内网访问能力；必须保证令牌签发端仅接受 DSH 认证会话、验签通道仅环回可达，并严格限制目标为内网网段（不代理公网），建议叠加 Cloudflare Access。
- **改写不完备**：硬编码绝对 URL、Service Worker、复杂 CSP 可能导致个别页面部分资源加载失败。
- **不替代 VPN**：本方案是 HTTP(S) 反向代理，不支持任意 TCP/UDP 端口或内网 DNS 泛解析；数据库端口、SSH 等仍应走 Cloudflare Tunnel / WARP 或专用通道。
- **DNS/路由冲突**：若用户已有同名 `lan.<domain>` 记录，安装需明确告警而不是覆盖。

### 9.2 后续演进

1. 令牌进一步绑定目标（`HMAC(exp|sessionId|scheme|hostport)`），降低同一会话令牌泄露后的横向扫描风险。
2. 访问审计日志与令牌吊销列表。
3. 可选 Cloudflare Access 一键接入，作为 DSH 会话验签之外的第二层保护。
4. 常用内网地址收藏与快捷入口（仍由同一套动态代理承载）。

---

## 10. 运维速查（脱敏）

```powershell
# 查看隧道与活跃连接
cloudflared tunnel list
cloudflared tunnel info <tunnel-name>

# 查看两个代理的监听与日志
Get-NetTCPConnection -State Listen | Where-Object LocalPort -in <origin-proxy-port>,<lan-proxy-port>
Get-Content ~/.dsh/cloudflare-run/proxy-out.log -Tail 20
Get-Content ~/.dsh/cloudflare-run/dsh-lan-proxy-log.txt -Tail 20

# 通过动态代理访问宿主机任意内网地址（需有效 __dsh_lan 令牌）
curl "https://lan.example.com/http/127.0.0.1:3000/?__dsh_lan=<token>"
```
