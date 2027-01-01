# DSH Tunnel Console

[English](./README.md)

> 在 DeepSeek Harness（DSH）里集中管理内网穿透、一键云隧道初始化、运行服务、更新检测、限时短令牌、远程登录、配对审批和已登录设备的插件。

![DSH Tunnel Console](./tunnel-console-plugin/icon.png)

DSH Tunnel Console 是一个 DSH bundle 插件（npm 包名 `dsh-tunnel-console`）。它把 Cloudflare Tunnel、ZeroNews 的安装、授权与隧道管理，以及 DSH Web 公网访问所需的反向代理、信任域和限时访问闸门，统一放到插件详情页和 **设置 → DSH Tunnel Console** 中。

**当前版本：1.2.28**（GitHub 仓库：<https://github.com/donttemos/dsh-tunnel-console>）

- **短令牌真过期（v1.2.28）**：修复短令牌登录后跳 `/?token=` 换取 30 天 `dsh-auth` Cookie、导致短码到期人还能继续进的问题。现在短令牌登录与临时链接采用同一套服务端会话代管：浏览器只拿到有效期等于短令牌剩余时间的 `dsh_short` Cookie（不含长期令牌、不留 30 天会话），每次 HTTP 请求与 WebSocket 握手都实时核对短令牌是否到期、停用或删除。**短码到期、停用或删除后，已打开的会话下一次请求立即返回 `401 short-token-expired-or-invalid` 并清除 Cookie**；续期会同步延长已有会话；删除后用相同码重建也不会让旧 Cookie 复活（Cookie 绑定短令牌条目 id）。通过长令牌或设备配对登录的会话不受影响。


- **临时链接（v1.2.27）**：`temp-link-add [分钟] [备注]`（默认 30 分钟，支持 1–10080 分钟）生成形如 `https://<主域名>/__temp/<随机密钥>` 的临时免密链接，可在「临时链接」卡片一键生成、复制、续期、停用或删除（默认显示在「网页短令牌」卡片下方）。
  - **真过期、可吊销**：访客打开链接后只拿到插件签发的 `HttpOnly` 会话 Cookie（`dsh_temp`），**绝不会拿到长期令牌或 30 天的 `dsh-auth` Cookie**。上游 DSH 会话 Cookie 由源站代理在服务端内存里保管，并在每次请求（含 API 与 WebSocket）时注入上游，同时拦截上游下发的 `dsh-auth` Set-Cookie。
  - 每次请求都会实时检查链接是否过期、停用或被删除：到期、点「停用」或「删除」后，访客下一次请求立即返回 `401 temp-link-expired-or-invalid` 并清除临时 Cookie，不留长期会话。
  - 相关命令：`temp-link-add`、`temp-link-list`、`temp-link-delete`、`temp-link-toggle`、`temp-link-renew`；状态接口含 `tempLinks` 列表。


## 新用户：一键配置

新机器只需要三步：**填公网域名 → 选 Cloudflare 或 ZeroNews → 点「授权并一键配置」→ 浏览器完成登录**。

1. 在 DSH 中安装并启用 `dsh-tunnel-console`（见下方安装）。
2. 打开插件详情页或 **设置 → DSH Tunnel Console**。
3. 在首页顶部的「一键配置」卡片里填写公网域名（例如 `your-domain.example.com`），选择平台，点击「授权并一键配置」。未安装对应命令行工具时会自动安装。
4. 在弹出的浏览器页面完成 Cloudflare / ZeroNews 授权。回到页面可看到实时进度；完成后会显示 `https://你的域名`。

授权完成后自动完成：

- **Cloudflare**：接管已有 Dashboard 托管隧道（或新建本机隧道 + DNS CNAME 路由）；生成 `~/.cloudflared/config.yml` 与隧道凭据；将远端 ingress 对齐到固定代理端口 `http://127.0.0.1:63600`；写回 DSH `trustedHosts` / `publicUrl`；启动本机代理与隧道；启用开机自启。
- **ZeroNews**：创建域名映射、启动本机代理、写回 DSH `trustedHosts` / `publicUrl`、启用开机自启。
- 需要短令牌登录时，在「网页短令牌」卡片生成 5 位限时令牌即可；它只是可选登录方式之一。

命令行等价入口：

```
/tunnel-console setup cf your-domain.example.com
/tunnel-console setup zn your-domain.example.com
```

`setup` 立即返回，授权等待在后台每 2 秒轮询一次、最长 5 分钟；进度与错误显示在 `status.setup` 与首页卡片中。

## 安装

在 DSH 插件管理器中按 npm 包名安装：

```
dsh-tunnel-console
```

或在 profile 目录（如 `~/.dsh/profiles/desktop`）执行：

```
pnpm add dsh-tunnel-console
```

安装/更新后重启或重载插件并启用 `dsh-tunnel-console`。

### 首次使用与更新

- **启动与开机自启**：首次 `setup` / `proxy-generate` 成功后会启动本机代理与隧道并自动启用开机自启；已有机器可在「内网穿透服务开关」中手动切换。
- **项目自带的手动脚本**（`start-tunnel.ps1`、`install.ps1`、`cloudflared.config.example.yml`）仍保留在仓库根目录，供不通过插件安装的离线/开发场景使用；正常使用请优先选择插件内的「一键配置」。
- **更新**：插件内「更新检测」会对比 npm 最新版本与 GitHub `cloudflared` 最新发布；支持一键更新插件、更新 `cloudflared`、切换运行中的二进制版本。插件升级后会自动检测并重启仍在运行旧脚本的本机代理，使新逻辑立即生效。

## 三种可选登录方式：长令牌 / 短令牌 / 设备授权

> 用户只需要在三种方式中选择任意一种即可进入 DSH，生成短令牌不会强制使用长令牌或已配对设备的用户再输入短令牌。

- **长令牌**：直接打开 owner 登录链接（`https://你的域名/?token=<长令牌>`），DSH 完成登录后，后续请求凭 DSH 会话直接通过。
- **短令牌（可选、限时）**：在「网页短令牌」卡片输入 5 位码（可留空随机生成）与有效期（1–43200 分钟）添加。存在有效短令牌时，匿名访客打开首页仍看到 DSH 原有的登录令牌与设备配对入口，短令牌表单作为并列选项注入；不输入短令牌也可自由选择另外两种方式。输入正确后通过与长令牌相同的登录流程获得完整 DSH 访问权限。
- **设备授权（配对审批）**：`/pairing/` 路径始终可用，不要求短令牌；在「配对申请」卡片批准后，设备获得自己的 DSH 登录会话。
- **互不干扰**：已经通过长令牌、设备配对或任意短令牌登录并持有 DSH 会话的浏览器，后续请求（含静态资源、API、WebSocket）直接通过，不会再被要求输入短令牌。
- **短令牌有效期**：短令牌到期、停用或删除后，不能再用于新的短令牌登录；已经建立的 DSH 会话与已配对设备不受影响，仍可像长令牌登录一样继续使用。
- **没有有效短令牌时**：短令牌验证页不会出现，匿名访客直接进入 DSH 自身的登录/配对流程；长令牌与设备配对照常可用。
- **管理**：网页短令牌卡片显示完整 5 位码，支持续时、停用/启用、删除。短令牌只是三种方式之一，不是公网唯一闸门。

## 安全加固与自助诊断（P4）

- **Cookie `Secure` 自动补齐**：外层经 Cloudflare HTTPS 访问（识别 `CF-Visitor` 或 `X-Forwarded-Proto`）时，本机代理会给短令牌 Cookie `dsh_short` 以及上游 DSH 下发的 `Set-Cookie` 自动补上 `; Secure`，防止误用 `http://` 导致 Cookie 泄露；本机纯 HTTP 回环访问不受影响。
- **脱敏诊断包导出**：在「高级 / 诊断」→「运行配置（诊断）」点击「导出诊断包（脱敏）」，或执行 `diagnostics-export`。导出 JSON 包含版本、协议设置、健康状态摘要、最近健康事件、活跃连接节点（colo）、代理日志尾部与配置摘要；**自动剔除所有 token、`token=` 参数、Cookie 与长编码串**。

> v1.2.26（安全修复）：修复**旧长令牌链接依旧可以进入网页**的问题。根因是浏览器一旦持有未过期的 `dsh-auth` 会话 Cookie，DSH 的 `authorizeIndex` 会对 `/?token=<任意值>` 直接用旧 Cookie 303 跳回 `./` 放行，且源站代理对任何 `?token=` 都无条件绕过短令牌闸门。现在源站代理在请求到达 DSH 之前先用常量时间比较校验 URL 中的 `token` 必须与当前发布的 `dsh-web-info.json` 长令牌完全一致（且恰好一个）：旧令牌、错误令牌、重复 `token` 参数一律直接返回 **401 `token-invalid-or-expired`**（HTTP 与 WebSocket 升级均拦截，短令牌开启时也不能借此绕过）。不带 `token` 参数的正常已登录浏览器会话不受影响。
> v1.2.25：`status` 改用实时进程探测，避免短暂断连后残留的空进程缓存让面板一直显示「已停止」（而实际隧道与边缘连接正常）。
> v1.2.24：修复 `cloudflared` 进程探测超时导致的「进程未运行」误报与重复启动实例：CIM 查询超时从 4s 提到 10s；探测超时的空结果不再缓存为「无进程」，健康检查将其判为 `unknown` 而非 `down`，`startCloudflared` 在探测超时时中止启动以避免重复实例。
> v1.2.23：侧边栏直接输入拦截升级为 `window` 捕获阶段双监听（`keydown` Enter + `submit`），确保带 `http://` 前缀与不带协议内网地址一样被稳定拦截，并带连接提示与防重去抖。

## 内网自由访问（动态 HTTP 代理，v1.2.18）

- **本机直连与远程分流修复（v1.2.22）**：
  - 若当前就在宿主机上访问 DSH（地址栏 hostname 为 `127.0.0.1`/`localhost`/`::1`，或桌面端原生 `<webview>`），侧边栏输入内网地址会**直接改写成 `http://127.0.0.1:端口` 直连**，不走隧道、也不会被侧边栏补成 `https://` 导致握手失败。
  - 若是远程浏览器访问 DSH，侧边栏自动隧道改用兼容性最好的 `enterUrl`（票据换 Cookie 再 302 到无 token 干净地址）——即便对端运行的是较早版本的 LAN 代理进程也支持。
  - **LAN 代理进程自动更新**：插件启动 2 秒后与 `startLanProxy` 时检查运行中的内网代理进程启动时间是否早于 `dsh-lan-proxy.mjs` 脚本更新时间；若脚本更新则自动重启内网代理加载新代码（消除旧进程不认识新路由导致 `invalid-target` 的问题）。


- **侧边栏地址栏直接输入（v1.2.21）**：在 DSH 右侧「浏览器」面板地址栏里直接输入 `127.0.0.1:3000`、`localhost:8080`、`192.168.1.50:8080/admin`（兼容中文全角冒号 `：`、`::1`、`10.x`、`172.16-31.x`、`.local` 或内网短主机名），**回车或点「前往」就会自动走内网隧道打开**，无需复制链接或先打开门户！原理是在插件前端以捕获阶段拦截侧边栏表单提交（支持 `localStorage` 或卡片开关关闭），通过已登录会话调用 `lan-link`（长会话模式）换一条 `/go` 链接写回侧边栏原生输入框再触发原生提交——代理先换 Cookie 再 302 到干净的无 token 地址，所以侧边栏的刷新、前进后退都正常。公网网址、桌面端原生 `<webview>` 均不受影响。`lan-link` 返回值新增 `goUrl`（302 换 Cookie 地址）。


- **入口域名可自定义（v1.2.20）**：不再固定为 `lan.<domain>`。可在「内网自由访问」卡片的「内网入口域名」输入框直接修改并点「设置域名」，或使用 `lan-domain-set <前缀或完整域名> [父域名]`：支持填短前缀（如 `lan-pc` → `lan-pc.<父域>`）、指定父域（`lan-domain-set vpn example.com`）或完整域名（如 `inner.example.com`，需在 `cert.pem` 授权的 Cloudflare Zone 内）。设置后自动配置该域名的 DNS CNAME 与 ingress；同名已有其他记录仍只告警不覆盖；旧入口 DNS/ingress 不自动删除并给出提示。所有历史与当前内网入口域名均保证不进入 `trustedHosts`。

### 内网门户（v1.2.19）：打开一次，免逐个输入与生成链接

- **一次认证、自由浏览**：在「内网自由访问」卡片点击 **「打开内网门户（免逐个输入）」**（或执行 `lan-portal`），通过一次性票据换取会话 Cookie（HMAC 二级上限默认 120 分钟，底层每 3 秒复验 DSH 会话 Cookie——注销或重启宿主立即失效）。
- **像普通浏览器一样输地址**：门户页面顶部地址栏直接输入 `192.168.1.50:8080` 或 `127.0.0.1:3000/admin` 回车即可（内部经 `/go?to=` 302 到 `/http/<host>:<port>/...`，**URL 不带令牌**，鉴权走会话 Cookie）。
- **自动发现与一键打开**：门户自动列出宿主机正在监听的常见服务端口（排除系统/代理端口，45 秒缓存，也可点刷新）；插件卡片下方也会直接列出前几个监听端口快捷按钮，**点一下即可打开**。门户还带浏览器本地保存的「最近访问」与「收藏夹（☆）」。
- **令牌链接自动续 Cookie**：任何带有效 `__dsh_lan` 的请求响应都会自动种下 `dsh_lan` 会话 Cookie，后续跳转无需再在 URL 里带令牌。

新增命令：`lan-portal`（签发门户 Cookie 票据链接，owner 限定）、`lan-discover [force]`（查询本机发现的服务端口列表）。

设计来源：`docs/lan-access-design.zh.md`（方案 B：单条固定 ingress + 宿主机动态代理）。因为 v1.2.10–v1.2.17 已被其它计划项占用，本功能按当前主线版本号发布为 **1.2.18**（接口与命令名称与文档一致）。

- **原理**：公网侧只新增一条 `lan.<domain>`（如 `lan.example.com`，挂在已授权 Zone 下）CNAME 与一条 ingress 指向宿主机本地动态代理 `dsh-lan-proxy.mjs`（默认 `127.0.0.1:63601`）。目标地址写在路径里：`https://lan.<domain>/http/<host>:<port>/<path>?__dsh_lan=<token>`，无需为每个内网服务建 DNS/ingress。
- **安全（绑定 DSH 登录会话）**：
  - `lan-link` 只在 `webServer` 的 `auth: "required"` 认证请求下、且 `peer` 为 `owner` 时签发（未带 Cookie 直接请求 HTTP 接口返回 401，不签发）。
  - 令牌格式 `<expMs>.<sessionId>.<hmac>`（HMAC-SHA256，`timingSafeEqual` 校验，有效期 5–15 分钟）；宿主机内存态保存会话，宿主重启、`lan-token-rotate`、宿主重启、轮换密钥或 DSH 注销后立即失效（Cookie 会话复验缓存仅 3 秒；不绑定单条 HTTP 请求的临时 `peer.signal`）。
  - 动态代理**每个请求**向插件仅监听 `127.0.0.1` 的环回验签通道核对签名与活体会话（环回端口写入 `lan-verify.json`，不经隧道暴露）。
  - 提供 `/__dsh/enter?ticket=` 一次性票据（30 秒有效、单次使用）换取 `HttpOnly; Secure; SameSite=None` Cookie，减少令牌出现在地址栏与历史中。
  - **只允许内网目标**：`127/8`、`10/8`、`172.16/12`、`192.168/16`、`169.254/16`（排除元数据 `169.254.169.254`）与 `::1`、`fc00::/7`、`fe80::/10`；域名在宿主机解析且**所有** IP 必须全为内网，公网 IP/域名一律返回 `403 external-target-not-allowed`。防环目标返回 `400 invalid-target`。
- **`lan.<domain>` 不进可信域**：自动保证 `connection.trustedHosts` 与第三方插件 `trustedHosts` 中**不含** `lan.<domain>`，因此 `lan.<domain>` 上不存在 DSH 管理 API。
- **请求/响应与 WebSocket**：剥离入站 Cookie、重写 Host 为上游 `host:port`、请求去 `accept-encoding`；HTML 注入 `<base>`、重写 `Location` 与 `Set-Cookie` Path、剥离 `X-Frame-Options` 与 CSP `frame-ancestors`；支持 WebSocket `101` 双向转发与 SSE 流式透传，上游多 IP（如 `localhost` 的 `::1`/`127.0.0.1`）自动连接回退。
- **不冲突保护**：已有 `lan.<domain>` DNS 记录（非当前隧道 CNAME）或 ingress 指向其它服务时**告警且不覆盖**；主域名 ingress、`token`、`protocol` 不受影响；主域名变更时 `lan.<domain>` 随之更新，旧 DNS 记录不自动删除。
- **自启**：`setup cf` 成功后自动追加这一步（幂等，失败仅告警不影响主入口）；开机自启脚本通过 `lan-proxy.enabled` 标记文件决定拉起主代理或同时拉起内网代理。

| 命令 | 说明 |
|---|---|
| `lan-link <url> [minutes]` | 仅认证 owner 会话签发绑定令牌的访问链接（返回 `{ url, enterUrl, expiresAt, ... }`，`url` 可直接粘贴到侧边栏浏览器，`enterUrl` 换 Cookie 后打开） |
| `lan-setup` | 幂等配置/修复 `lan.<domain>` 的 DNS CNAME、ingress（本地或远端）并启动内网代理 |
| `lan-proxy-start` / `lan-proxy-stop` / `lan-proxy-restart` | 启停/重启宿主机动态代理（停止时关闭自启拉起标记） |
| `lan-token-rotate` | 轮换本地签名密钥并吊销全部既有链接与票据 |
| `lan-verify` | 仅环回验签通道内部使用，不对公网/普通调用开放 |
## 第三方插件 `trustedHosts` 同步（P0-补）

- `setup` / `proxy-generate` / `dsh-trust-host` / `domain-primary` 会把所有公网域名同步到 DSH 的 `connection.trustedHosts`，并自动查找其它在配置 schema 中声明了 `trustedHosts` 数组字段的插件（如 `dsh-connect-workbuddy`），把域名追加进去（保留该插件原有配置字段），避免远程访问时插件数据接口报 `403 {"error":"host-not-trusted"}`。
- **不改动未声明该字段的插件**：只有插件自身配置声明了 `trustedHosts`（从运行时 `effectiveConfig` / 显式配置判断）才写入；未声明该字段的插件完全不动。
- 同步过的插件列表在 `status.trustedHostsSync.syncedPlugins` 返回，并显示在首页一键配置卡片下方；写入失败项在 `status.trustedHostsSync.pluginErrors` 给出原因。

## 多域名策略（P3）

- **主域名选择规则**（`status.primaryDomain`）：① 用户用「设为主域名」或 `domain-primary <domain>` 显式指定的 `primaryDomain` → ② 已保存的首个 Cloudflare `https` 映射 → ③ 本地 `config.yml` 首个 hostname。
- **trustedHosts 合并全部**：所有已知 Cloudflare 域名都会并入 DSH `connection.trustedHosts`（以及第三方插件的 `trustedHosts`，见 P0-补）；`publicUrl` 只绑定主域名，首页「公网入口」与 `publicUrl` 始终指向同一个主域名。
- **ingress 同时包含全部域名**：本地 `config.yml`（对存量 `token:` 配置只追加缺失的 `hostname` 规则，不改 `token`/`protocol`）与托管隧道远端 ingress 都会补齐所有 CF 域名指向 `http://127.0.0.1:63600`，保留其它规则与 `http_status:404` 兜底。
- **健康与自愈按隧道维度计算**：边缘连接属于隧道而非单个域名，因此同一隧道下所有域名共享连接健康状态、自愈与告警；「本机入口可达性」探测的是主域名。删除主域名后会自动回退到剩余域名并重设 `publicUrl`。

## ZeroNews 健康能力说明（P2）

- `zeronews status --json` 提供 `login`（登录）、`connected`（云端连接）与 `endpoint_count`（映射数），健康卡片在 ZeroNews 模式下展示这三项与最近心跳、进程状态，不展示虚构的「边缘连接数」。
- ZeroNews 不提供 `http2`/`quic` 协议切换（界面隐藏协议切换按钮）。
- ZeroNews 支持**进程级自愈**：已登录但离线时通过 `zeronews reload` 重连，进程未运行时通过 `zeronews start` 启动；未登录状态只提示去授权，**绝不触发自愈**。未安装 ZeroNews 客户端时界面明确显示「不支持自愈」，不出现虚假开关。

## 界面

默认首页只显示核心卡片：

1. **一键配置**（平台 + 域名 + 授权并一键配置）
2. **内网穿透服务开关**（本机反向代理 `127.0.0.1:63600`、Cloudflare Tunnel、开机自启；全部启动 / 全部停止）
3. **更新检测**
4. **远程登录长令牌**
5. **配对申请**
6. **网页短令牌**

其他内容折叠在 **「高级 / 诊断」**：运行配置（重新生成代理脚本与配置的 `proxy-generate`）、运行状态详情、安装客户端、CF / ZeroNews 手动授权、令牌只读列表、域名 / 端口映射、已登录设备。

## 主要功能

- **隧道健康与协议（v1.2.9）**：
  - 低频检测活跃边缘连接（读取 Cloudflare 隧道详情的 `connections`、节点 colo 与状态，并排除 `is_pending_reconnect` 的连接）。
  - **协议检测与切换**：识别当前实际传输协议（读取 cloudflared 日志的 `Registered tunnel connection` 协议字段），可一键切换 `HTTP/2`（默认优先）/ `QUIC` / `自动`；切换会写入本地 `config.yml` 的 `protocol:`（保留 `logfile`、`ingress` 等其它配置）并通过 `TUNNEL_TRANSPORT_PROTOCOL` 环境变量对 token 模式隧道同样生效，随后重启隧道。
  - `renderCloudflareConfig()` 新生成的 `config.yml` 默认带 `protocol: http2`。
  - **自愈与告警**：进程退出或持续无活跃连接会触发面板告警（可「知道了」确认）；开启自愈时，连续 2 次异常后自动重启隧道；若多次重启仍无活跃连接，自动在 `http2` / `quic` 之间回退协议（30 分钟内最多回退一次）。重启后有 **60 秒宽限期**，等待 precheck 与边缘注册完成，避免“边连边重启”的循环。
  - **性能保护**：健康状态下默认 **5 分钟**检测一次；普通界面刷新和 `status` 调用只读取缓存快照，**绝不触发健康检查 API**；只有异常确认/恢复期间才按 30 秒重试，且首次检测在插件加载 20 秒后才开始（定时器 `unref` 不阻塞退出，插件卸载自动清理）。启动脚本开机自启同样使用选定协议。
- **一键配置向导**：状态接口返回 `setup: { pending, provider, domain, step, message, error, url }`，前端自动轮询并显示进度、成功地址或可操作错误（如授权超时、域名不在授权 zone、DNS 冲突）。
- **内网穿透服务开关**：集中查看并控制本机反向代理、Cloudflare Tunnel 与开机自启；运行脚本内置于 npm 包并自动生成到 `~/.dsh/cloudflare-run`。
- **动态端口跟随**：自动把当前 DSH Web 端口和启动令牌写入 `~/.dsh/dsh-web-info.json`；代理通过事件驱动（监听文件变化 + 本机推送）即时跟随 DSH 重启后的新端口，不再定时轮询。
- **托管隧道支持**：自动识别/接管 Dashboard 托管隧道 token，token 模式进程可被正确识别、停止、重启；支持 `cf-import-token` 导入已有托管隧道 Token。
- **远端 ingress 对齐**：托管隧道远端 ingress 自动改为 `http://127.0.0.1:63600`（保留其他 hostname 规则与 `originRequest`；重复执行幂等）；完整 `config.yml` 不会被覆盖，旧配置会备份。
- **域名显示**：公网域名按「保存的域名映射 → 本机 `config.yml` ingress → Cloudflare 远端 ingress（缓存 60s）」解析，token 模式没有本地 `ingress:` 也能正确显示。
- **可信 Host / Origin 与真实 IP**：`trustedHosts` / `publicUrl` 自动写回（合并继承默认字段）；代理沿用公网 `Host` 并利用 `CF-Connecting-IP` 还原配对审批真实来源 IP。
- **客户端安装与更新**：自动下载 `cloudflared` / `zeronews` 并加入用户 PATH；`cloudflared` 在 GitHub 不可达时回退 `gh-proxy.com`；支持更新运行中版本对齐。
- **更新检测**：后台检查 npm 插件与 GitHub `cloudflared` 最新版本并缓存，可一键更新插件、更新 `cloudflared` 或切换运行版本。
- **远程登录长令牌**：读取 owner 登录链接（包含 Host 启动令牌）并一键复制；Host 重启前可重复使用。公网直接打开长令牌链接即可登录，无需短令牌。
- **配对审批**：显示待审批浏览器配对申请及真实来源 IP，核对配对码后可批准或拒绝。
- **已登录设备**：查看设备类型、在线状态、最近登录与 TLS 状态，可让其他设备退出登录。

## 命令

界面会优先调用受认证的本机 HTTP 动作接口，旧 Host 自动回退到 Host 命令 `/tunnel-console <action> [args]`；所有后端命令仍可直接调用，用于兼容和诊断。

### 一键配置与状态控制

| 命令 | 作用 |
| --- | --- |
| `setup <cf\|zn> <domain>` | 一键配置：保存域名 → 打开授权页 → 后台等待授权并自动配置代理、隧道、DNS/ingress、信任域、自启 |
| `status [force]` | 输出状态 JSON（Web 端口、代理/隧道/自启、更新、`setup`、域名、短令牌等） |
| `proxy-generate` | 诊断：重新生成运行代理脚本、`config.yml` 与隧道凭据 |
| `proxy-start` / `proxy-stop` / `proxy-restart` | 启动 / 停止 / 重启本机反向代理（`127.0.0.1:63600`） |
| `tunnel-start` / `tunnel-stop` / `tunnel-restart` | 启动 / 停止 / 重启 Cloudflare Tunnel |
| `tunnel-up` / `tunnel-down` | 同时启动 / 停止本机代理与 Cloudflare Tunnel |
| `autostart-on` / `autostart-off` | 启用 / 停用开机自启（写入启动目录 `dsh-tunnel.vbs`） |
| `tunnel-health-check` | 立即检测一次隧道活跃连接与当前协议（按需手动触发） |
| `protocol-switch <http2\|quic\|auto>` | 切换传输协议并重启隧道（更新 `config.yml` 与运行环境） |
| `autoheal-on` / `autoheal-off` | 开启 / 关闭隧道自动重启与协议回退 |
| `alert-clear` | 将当前隧道告警标记为已读 |
| `domain-primary <domain>` | 显式指定主域名（同步 trustedHosts、ingress 与 publicUrl） |
| `diagnostics-export` | 导出脱敏诊断包 JSON（不含 token、Cookie 与密钥） |

### 安装、更新与授权

| 命令 | 作用 |
| --- | --- |
| `cf-install [force]` | 安装 / 校验 cloudflared；`force` 强制重新下载 |
| `cf-update` | 强制更新 cloudflared 并自动重启运行中的隧道 |
| `cf-align` | 把运行中的隧道切换到本地已安装的 cloudflared 版本 |
| `zn-install [force]` | 安装 / 校验 ZeroNews；`force` 强制重新下载 |
| `install <cf\|zn> [force]` | 统一安装入口 |
| `update-check` | 检查插件（npm）与 cloudflared（GitHub）最新版本 |
| `plugin-update` | 通过 DSH 插件管理更新插件自身 |
| `cf-login` / `zn-login` | 手动启动 `cloudflared tunnel login` / `zeronews login` |
| `cf-import-token [token]` | 导入 Dashboard 托管隧道 Token（保存到 DSH 凭据库并自动生成配置） |

### 域名、令牌与 DSH Web（兼容/诊断）

| 命令 | 作用 |
| --- | --- |
| `domain-add <cf\|zn> <domain> <port> [type]` | 保存域名/端口映射；Cloudflare 会自动同步 `trustedHosts` 与 `publicUrl`；ZeroNews 同时创建映射 |
| `domain-list` / `domain-delete <cf\|zn> <domain>` | 列出 / 删除域名映射 |
| `dsh-trust-host <host> [host…]` | 把主机名加入 DSH 可信主机（`trustedHosts`） |
| `dsh-public-url <https://domain>` | 设置 DSH 公网地址（`publicUrl`） |
| `dsh-web-info` | 查看 / 刷新当前 DSH Web 端口和启动令牌 |
| `token-add <cf\|zn> <name> <value> [clientId]` | 保存隧道令牌到 DSH 凭据库（界面已改为只读，仅保留命令兼容） |
| `token-list` / `token-delete` / `token-apply` | 列出 / 删除 / 应用已保存隧道令牌 |
| `web-token-add [code\|random] <minutes>` | 添加/生成 5 位限时短令牌（1–43200 分钟）；界面可自定义或留空随机生成 |
| `web-token-list` | 列出短令牌（完整 5 位码）与到期时间 |
| `web-token-delete <id>` / `web-token-toggle <id> [on\|off]` / `web-token-renew <id> [minutes]` | 删除 / 启用停用 / 续期短令牌 |

## 文件与隐私

插件只在本机写入少量状态文件和运行脚本：

- `~/.dsh/dsh-web-info.json`：当前 DSH Web 端口和启动令牌，供本机代理读取。
- `~/.dsh/dsh-web-short-tokens.json`：网页短令牌及有效期；`~/.dsh/dsh-web-short-secret`：短令牌 Cookie 签名密钥。
- `~/.dsh/dsh-pairing-ips.json`：配对申请真实来源 IP 缓存（30 分钟过期）。
- `~/.dsh/cloudflare-run/`：运行代理 `dsh-origin-proxy.mjs`、启动脚本 `start-dsh-tunnel.ps1`、代理日志；托管隧道模式下另有 `tunnel.token`（0600，供开机自启读取）。
- `~/.cloudflared/config.yml`、`~/.cloudflared/<tunnel-id>.json`：Cloudflare 隧道配置与本机凭据（`setup` 自动生成或接管）；`cert.pem` 为 `cloudflared tunnel login` 授权。
- `~/.dsh/zeronews-run/config.yml`：ZeroNews 客户端配置。
- `%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup\dsh-tunnel.vbs`：开机自启脚本（启用自启时创建）。
- 隧道 Token 保存在 DSH 凭据库中，不写入插件配置或 README；短令牌属于本机访问凭据，仅在控制台展示给已登录 owner，请勿公开分享。
- 没有遥测；更新检测只读取 npm registry 与 GitHub API 的公开版本信息，配置生成与 ingress 对齐只访问你授权的 Cloudflare API。

## 要求

- Windows 10/11。
- 已安装 DeepSeek Harness，并启用了该插件所在的 profile。
- Cloudflare 或 ZeroNews 账号（按需）；Cloudflare 授权需要浏览器完成登录。
- 安装命令行工具不需要管理员权限。

## License

MIT License © 2026 donttemos。完整许可文本见 [LICENSE](./LICENSE)。
