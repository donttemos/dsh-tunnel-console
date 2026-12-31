# dsh-tunnel-console 开发计划

> 基线版本：**v1.2.9**（2026-12-30 17:20 UTC 发布，npm latest，GitHub：`https://github.com/donttemos/dsh-tunnel-console`，MIT）
> 整理时间：2026-12-31 10:01（Asia/Hong_Kong）
> 说明：数据库一键创建为误发需求，不纳入本计划。

## 一、现状基线（已实现，不再重复开发）

基于当前安装版本 `C:\Users\Administrator\.dsh\profiles\desktop\node_modules\dsh-tunnel-console` 核对：

1. **新用户一键配置**：首页「一键配置」卡片 + `setup <cf|zn> <domain>`（`index.js` L2089 `runSetupTask`、L2198 `setup`；`client.js` L610 `SetupCard`）。先存域名、自动装 CLI、打开授权、后台 2s 轮询（5 分钟超时）、自动补齐隧道/DNS/ingress/`trustedHosts`/`publicUrl`/代理/隧道/开机自启。手工 Token 输入框已删除，令牌列表只读。
2. **HTTP/2 默认与协议切换**：`renderCloudflareConfig()` 默认 `protocol: http2`（L320）；`protocol-switch <http2|quic|auto>`（L1107）、`tunnel-protocol.txt` 供启动脚本使用、`TUNNEL_TRANSPORT_PROTOCOL` 对 `--token` 模式生效。
3. **隧道健康与自愈**：`runTunnelHealthCheck`（L1417）通过 Cloudflare API 读 `connections`（排除 `is_pending_reconnect`）与 `status`，5 分钟低频 + 缓存、60 秒重启宽限、连续 2 次异常自动重启、≥3 次回退协议（30 分钟限频）、告警与恢复事件；`autoheal-on/off`、`alert-clear`、`tunnel-health-check`。
4. **登录与代理**：长令牌 / 5 位短令牌 / 设备配对三选一；升级后自动重启旧代理进程；动态端口跟随 `dsh-web-info.json`；ZeroNews 也有 `setup zn` 一键流程。
5. **界面**：默认 6 张核心卡片，其余折叠在「高级 / 诊断」。

### 当前机器的真实现状（用于验证 P0）

- `cloudflared` 运行中，`config.yml` 含 `protocol: http2` + `token:` + `ingress:`，隧道 `<tunnel-name>` 有 4 条活跃连接，开机自启已启用。
- 但 `status.health` 为 `unknown`：`apiError = 未找到隧道配置或托管 token`，`tunnel.tunnel = ""`，`tunnel.managed = false`，`health.autoHeal = false`。
- 原因：该配置是早先手工写的 token + ingress，没有 `tunnel:` 字段，token 未纳入 DSH 凭据库，而健康检查只认 `managed?.tunnelId || cfg.tunnel`（L1425）。**健康监控与自愈在这台存量机器上尚未真正接管。**

## 二、开发优先级

### P0：存量 token 配置迁移，纳入健康监控与自愈

**目标**：让从旧版本手工配置升级上来的机器，也能被 1.2.9 的 `health` / `autoheal` 正确监控，不再出现「隧道有连接但面板 unknown」。

**方案**（在 `index.js`）：
- 扩展 `readCloudflareConfig()` / `readManagedTunnel()`：当 `config.yml` 含 `token:` 且 `tunnel:` 为空时，解码该 token（`decodeTunnelToken` L222，得到 `accountId / tunnelId / secret`），生成等价的 managed 对象供 `runTunnelHealthCheck`、`status`、`startTunnel` 使用；不改动用户原有 `config.yml` 与 ingress。
- 或在 `runTunnelHealthCheck()` L1425 中增加「纯 token 模式」分支：通过 `cert.pem` 的 API token 调 Cloudflare API 查 tunnel ID 与连接数，纳入同一套 `setHealthState` / 告警 / 自愈逻辑。
- 讨论 `autoHeal` 默认值：一键配置成功后是否默认 `true`（并提供显式关闭入口）；弱网下需保留 60s 宽限与 30 分钟协议回退限频。

**验收**：
- 在这台机器上 `status.health.state = healthy`，`activeConnections > 0`，`tunnel.tunnel` 非空，`apiAvailable = true`；
- `autoheal-on` 后，手动停掉 `cloudflared`，连续检测后能自动重启并恢复 healthy；
- 原 `config.yml` 的 token、ingress、`protocol: http2` 均不被破坏。

### P1：分离「隧道健康」与「本机入口可达性」

**目标**：区分「Cloudflare 隧道在线」和「本机到边缘 IP 可达」，避免本机运营商路由异常（如本机到 `<cf-edge-ip>` 超时而隧道 4 连接正常）被误判成隧道故障、引发无意义重启。

**方案**：
- 在 `status.health` 增加 `localEntryReachable` / `localEntryError` 轻量字段：定时用短超时的本地探针检测 `https://<主域名>` 或边缘连通性，结果与 `state` 分离展示；
- 前端健康卡片区分展示「隧道侧正常 / 本机访问异常」，并提示可能是本地网络或 DNS 解析到不可达边缘 IP。

**验收**：当前这台机器显示隧道 healthy，同时给出「本机入口不可达（网络路由）」提示，且不触发自愈重启。

### P2：ZeroNews 状态与健康能力对齐

**目标**：`setup zn` 已一键化，但健康检测、状态展示、自愈主要是 Cloudflare 专属；补齐或明确标注差异。

**方案**：调研 `zeronews status --json` 可提供的连接/登录字段；若可用，接入 `status.health` 的统一状态与告警；若不可用，在界面显式标注「ZeroNews 仅支持登录/进程状态」，避免误导。

**验收**：选择 ZeroNews 时，界面展示的能力与实际支持一致，不出现虚假的「自愈」开关。

### P3：多域名策略明确化

**目标**：`domains` 支持多条、远端 ingress 对齐会保留其它 hostname，但 `status.tunnel.hostname = effectiveHostnames[0]`，`publicUrl` 只设一个。明确多域名行为。

**方案**：定义主域名选择规则（首个 cf https 映射，或用户显式指定）；`trustedHosts` 合并全部域名，`publicUrl` 绑定主域名；文档写明多域名时自愈/告警按哪个隧道计算。

**验收**：配置两个 Cloudflare 域名后，两个都在 `trustedHosts` 与 ingress 中生效，`publicUrl` 与首页公网入口指向同一个主域名。

### P4：安全加固与自助诊断

- **Cookie `Secure`**：本机代理以 HTTP 回源、外层 Cloudflare 提供 HTTPS；依据 `CF-Visitor` / `X-Forwarded-Proto` 在代理层给 `dsh_short` 与登录 Cookie 补 `Secure`，降低误用 `http://` 时的泄露面。
- **诊断包**：新增只读诊断命令/按钮，导出脱敏后的最近健康事件、当前协议、活跃连接 colo、代理日志尾部、配置摘要（不含 token），便于用户报障。

### P0-补：自动同步第三方插件级 `trustedHosts`（远程访问插件数据空白的直接原因）

**现象（2026-12-31 实测）**：通过公网 `https://dsh.example.com` 远程访问 DSH 时，主界面可用，但 `dsh-connect-workbuddy` 的额度/账户接口返回 `403 {"error":"host-not-trusted"}`（`GET /plugins/dsh-connect-workbuddy/usage?region=cn`、`/account-credits`）。本机 `127.0.0.1` 访问同一接口返回 200。

**根因**：DSH 宿主 `connection.trustedHosts` 已包含 `dsh.example.com`，但 `dsh-connect-workbuddy` 在 `lib/index.js` L19500 自己声明了独立的 `trustedHosts: asVolatile(z.array(z.string()).default([]))` 门禁（检查 Host 与 Origin），默认空数组；`dsh-tunnel-console` 的 `setup` / `domain-add` / `syncDshPublic` 只写宿主 `connection.trustedHosts`，不会写第三方插件的同名配置。已在 profile `cordis.patch.yml` 的 `dsh-connect-workbuddy.config.trustedHosts` 加入 `dsh.example.com` 后立即生效（Volatile，无需重载）。

**目标**：新用户一键配置后，不只 DSH 外壳可用，**所有已安装插件的公网数据接口都能正常读取**。

**方案**：在 `syncDshPublic()` / `ensureTrustedHosts()` 中，除 `connection` 外，遍历 `configEditor.configuration()` 中其它声明了 `trustedHosts` 且为数组/Volatile 的条目，把公网域名追加进去；对不含该字段的插件不动。同时在 `status.health` 或 setup 结果里列出「已同步 trustedHosts 的插件」，失败项给出明确提示。

**验收**：
- 新装 `dsh-tunnel-console` + `dsh-connect-workbuddy`，跑 `setup cf <domain>` 后，经公网 Host/Origin 请求 `/plugins/dsh-connect-workbuddy/usage` 返回 200（含额度数据）；
- 手工移除 WorkBuddy `trustedHosts` 后再次 `setup`，能自动补回；
- 不影响未声明 `trustedHosts` 的插件（如 `@suifei/dsh-ai-team`、`@nanmicoder/dsh-agent-teams`，经实测其 `/ai-team/api/bootstrap`、`/ai-team/api/teams`、SSE 事件流与 `/plugins/dsh-agent-teams/models` 在公网 Host/Origin 下均返回 200）。

### P0-补2：内网服务映射（远程 DSH 内置浏览器访问宿主机内网地址）

**现象**：远程 DSH 右侧「浏览器」输入宿主机内网地址（如 `http://<host-lan-ip>:<port>`）打不开。

**根因**：Web profile 的侧边栏浏览器是远程用户浏览器内的 iframe，不代理请求；README 明确写明 “The package does not proxy or probe remote pages”。因此内网地址解析在远程客户端，且 HTTPS 页面还会拦截 HTTP 混合内容与 private-network 请求。Desktop 的 `<webview>` 跑在宿主机上所以正常。

**方案（已在 2026-12-31 原型验证通过，待并入 1.2.10）**：不做「每服务一条 ingress」，改为**单条固定规则 + 宿主机动态代理**：

- 仅新增一个子域名 `<lan-sub>.<domain>` 的 DNS CNAME 与远端 ingress（`→ http://127.0.0.1:<lan-proxy-port>`），保留现有 DSH 入口规则与兜底 404。
- 内置第二个运行脚本 `dsh-lan-proxy.mjs`（与 `dsh-origin-proxy.mjs` 同机制生成/自启），监听 `127.0.0.1:<lan-proxy-port>`，按 URL 路径 `/<http|https>/<host>:<port>/<path>` 动态转发到宿主机可到达的任意内网地址。
- 代理负责：HTML `<base>` 注入、`Location` / `Set-Cookie Path` 重写、剥离 `X-Frame-Options` / CSP `frame-ancestors`、WebSocket `upgrade`、HTTPS 上游自签证书可选放行、自身与 DSH 域名防环。
- 安全：由插件读取本地密钥签发 30 分钟 HMAC 令牌附在 URL（`?__dsh_lan=<token>`），代理校验签名与有效期；**不提供公网令牌签发端点**。可选叠加 Cloudflare Access。
- 界面：输入任意 `http(s)://<host>:<port>/<path>`，一键生成带令牌的公网链接并可直接用侧边栏浏览器打开；支持填写内网 IP、域名与端口，不做固定服务登记。

**验收**：远程侧边栏浏览器打开签发链接显示目标内网页面（原型已实测 `LAN PROXY OK` 与相对链接）；相对资源、重定向、Cookie、WebSocket 均正常；不影响 DSH 主入口的 ingress 与自愈。

## 三、非目标（本轮不做）

- 数据库一键创建（误发需求）。
- 重做一键配置向导、HTTP/2 默认、短令牌/长令牌/配对三选一、代理脚本内嵌——v1.2.9 已完成。
- 跨平台（macOS / Linux）支持：当前启动器为 PowerShell/VBS，仍以 Windows 为主。

## 四、发布与验证纪律

- 每完成一个 P 项，版本号递增并同步 `README.md` / `README.zh.md` 与 GitHub Release 说明。
- 每次改动至少验证：全新 profile 跑 `setup` 主流程；存量 `config.yml` 升级不丢 token/ingress/protocol；`status` / `tunnel-health-check` / `protocol-switch` / `autoheal-on` 行为符合验收。
- 保持无遥测；任何新增 API 调用仅访问用户已授权的 Cloudflare API。
