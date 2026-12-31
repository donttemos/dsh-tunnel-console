# dsh-tunnel-console 开发计划（插件源码开发机交接版）

> 基线版本：**v1.2.9**（npm latest，GitHub：`https://github.com/donttemos/dsh-tunnel-console`，MIT）
> 目标读者：负责开发本插件的源码开发机；该机未执行过本次排障会话中的任何手工修复或测试
> 配套文档：[内网自由访问开发文档](./lan-access-design.zh.md)、[历史根因档案](./fix-engineering-log.zh.md)

## 0. 源码开发机起点与工作流

### 0.1 仓库结构

```text
dsh-tunnel-console/
├── install.ps1                     # 本地开发安装：注册 link: 到 desktop profile + 开机自启
├── start-tunnel.ps1                # 项目自带启动脚本（离线/开发场景）
├── dsh-origin-proxy.mjs            # 项目自带源站代理（npm 包内为内嵌 base64）
├── cloudflared.config.example.yml  # 配置示例
├── dsh-tunnel.vbs                  # 开机自启 VBS
├── README.md / README.zh.md        # 仓库总说明
└── tunnel-console-plugin/          # npm 包源码
    ├── package.json                # 开发态包名 @local/tunnel-console，version 1.2.9
    ├── index.js                    # Host 半：命令、状态接口、CF API、内嵌脚本、健康检查
    ├── client.js                   # Web Client 半：设置页/插件详情页卡片与 DICT
    ├── cordis.patch.yml
    ├── locale/{en,zh}.json
    └── README.md / README.zh.md
```

注意开发态与发布态的包名差异：

- 源码 `tunnel-console-plugin/package.json` 中 `"name": "@local/tunnel-console"`、`"private": true`、`dsh.client.inject: ["@local/tunnel-console"]`，供 `install.ps1` 以 `link:` 方式本地调试。
- 发布到 npm 时为 `dsh-tunnel-console`、`inject: ["dsh-tunnel-console"]`。发布前需切换包名并去掉 `private`，同时同步两份 README 的版本号。

### 0.2 本地开发调试循环

1. `git clone https://github.com/donttemos/dsh-tunnel-console.git` 并切到 `main`。
2. 在已安装 DSH Desktop 的开发机上执行 `.\install.ps1`：它把 `@local/tunnel-console` 以 `link:`<源码目录> 注册进 `~/.dsh/profiles/desktop/package.json` 的 `dependencies` 与 `dsh.profile.bundles`，并安装开机自启项。
3. 修改 `tunnel-console-plugin/index.js` / `client.js` / `locale/*` 后，重启或重载 DSH 使 profile 重新加载。
4. 通过插件详情页/设置页操作，或调用受认证接口 `/__tunnel-console/status`、`/__tunnel-console/action` 与 `/tunnel-console <action>` 验证。
5. 所有验收用例在开发机**从零执行**，不依赖本次排障会话中任何已生成的配置、进程或测试数据。

### 0.3 发布流程

- 版本号递增（建议 `1.2.10`），同步 `tunnel-console-plugin/package.json`、根 `README.zh.md` / `README.md` 与 `tunnel-console-plugin/README*.md`。
- 切换发布包名与 `inject`，`npm publish`；GitHub 打 tag `v1.2.10` 并写 Release 说明。
- 保持无遥测；新增 API 调用仅访问用户已授权的 Cloudflare API。

## 1. 基线能力（v1.2.9 已具备，无需重做）

源码落点：`tunnel-console-plugin/index.js`（`runSetupTask`、`setup`、`ensureCloudflareRuntime`、`syncDshPublic`、`runTunnelHealthCheck`、`setTunnelProtocol`、`status`）与 `client.js`（`SetupCard`、`TunnelServicesCard`、`Section`）。

1. **新用户一键配置**：首页「一键配置」/ `setup <cf|zn> <domain>`；先存域名、自动装 CLI、打开授权、后台 2 秒轮询（5 分钟超时）、串起隧道接管/创建、凭据与 `config.yml`、DNS、远端 ingress 对齐、`trustedHosts/publicUrl`、代理与隧道启动、开机自启。
2. **HTTP/2 默认与协议切换**：`renderCloudflareConfig()` 默认 `protocol: http2`；`protocol-switch <http2|quic|auto>`；`tunnel-protocol.txt` 供启动脚本使用；`TUNNEL_TRANSPORT_PROTOCOL` 对 token 模式生效。
3. **隧道健康与自愈**：`runTunnelHealthCheck` 读 Cloudflare API 的 `connections`（排除 `is_pending_reconnect`）与 `status`；5 分钟低频 + 缓存、60 秒重启宽限、连续 2 次异常重启、≥3 次回退协议（30 分钟限频）；`autoheal-on/off`、`alert-clear`、`tunnel-health-check`。
4. **登录与代理**：长令牌 / 5 位短令牌 / 设备配对三选一；升级后自动重启旧代理；动态端口跟随 `dsh-web-info.json`；`setup zn` 一键流程。
5. **界面**：默认 6 张核心卡片，其余折叠在「高级 / 诊断」。

## 2. 开发优先级、源码落点与验收用例

### P0：让「存量 token 配置」纳入健康监控与自愈

**背景**：除插件自动生成的配置外，还存在用户手工在 `~/.cloudflared/config.yml` 写 `token:` + `ingress:` 的存量机器；它无 `tunnel:` 字段、token 未进 DSH 凭据库，而 `1.2.9` 健康检查只认 `managed?.tunnelId || cfg.tunnel`（`runTunnelHealthCheck`），导致隧道有活跃连接但 `health.state = unknown`、`autoHeal` 不生效。

**源码落点**：`tunnel-console-plugin/index.js` 的 `readCloudflareConfig()`、`readManagedTunnel()`、`runTunnelHealthCheck()`、`startTunnel()`。

**实现要求**：
- 当 `config.yml` 含 `token:` 且 `tunnel:` 为空时，解码 token 得到 `accountId / tunnelId / secret`，生成等价 managed 对象供健康检查、状态与启动/停止使用；不改动用户原有 `config.yml` 与 ingress。
- 或在健康检查中增加「纯 token 模式」分支，通过 `cert.pem` 的 API token 查询 tunnel ID 与连接数，纳入同一套 `setHealthState` / 告警 / 自愈逻辑。
- 讨论 `autoHeal` 默认值：一键配置成功后是否默认 `true`（并提供显式关闭入口）；保留 60s 宽限与 30 分钟协议回退限频。

**验收用例**（开发机执行）：
1. 用 `setup` 完成首次配置；备份 `config.yml`，改写为仅含 `no-autoupdate`、`protocol: http2`、`token`、`ingress` 的形式（无 `tunnel:` 字段、无 managed token 凭据）。
2. 重载插件后查 `/__tunnel-console/status?force=1`：期望 `health.state = healthy`、`activeConnections > 0`、`apiAvailable = true`、`tunnel.tunnel` 非空。
3. 执行 `autoheal-on`，手动停止 `cloudflared`，期望连续检测后自动重启并恢复 healthy。
4. 确认原 `config.yml` 的 token、ingress、`protocol: http2` 均未被破坏。

### P0-补：自动同步第三方插件级 `trustedHosts`

**背景**：DSH 宿主 `connection.trustedHosts` 通过反向代理准入 Host/Origin，但部分第三方插件（如 `dsh-connect-workbuddy` 的 `trustedHosts` 配置，默认 `[]`）声明了**独立的**同名门禁，不继承宿主配置。一键配置后主界面可用，但这些插件的公网数据接口返回 `403 {"error":"host-not-trusted"}`（本机 `127.0.0.1` 则为 200）。

**源码落点**：`tunnel-console-plugin/index.js` 的 `syncDshPublic()`、`ensureTrustedHosts()`、`status()`；`client.js` 的 `SetupCard` 进度展示。

**实现要求**：
- 除 `connection` 外，遍历 `configEditor.configuration()` 中其它声明了 `trustedHosts` 且为数组/Volatile 的条目，把公网域名追加进去；对不含该字段的插件不动。
- 在 `status.health` 或 `setup` 结果中列出「已同步 trustedHosts 的插件」，失败项给出明确提示。

**验收用例**：
1. 开发机 profile 同时安装 `dsh-tunnel-console` 与 `dsh-connect-workbuddy`，执行 `setup cf <domain>`。
2. 经公网 Host/Origin 请求 `/plugins/dsh-connect-workbuddy/usage?region=cn`：期望 200 且返回额度数据，而非 403 `host-not-trusted`。
3. 手工移除 WorkBuddy 的 `trustedHosts` 条目后再次 `setup`：期望自动补回。
4. 未声明 `trustedHosts` 的插件不受影响。

### P0-补2：内网自由访问（单条 ingress + 宿主机动态代理）

**背景与完整设计**：见独立文档 [内网自由访问开发文档](./lan-access-design.zh.md)。要点：

- Web profile 的 DSH 内置浏览器是远程浏览器内的 iframe，不代理请求；直接输内网地址解析在远程客户端。
- 不采用「每服务一条 ingress + DNS」的有限映射，而采用**单条固定 `lan.<domain>` ingress + 宿主机动态代理**，目标地址写在 URL 路径里，自由访问宿主机可达的任意 `http(s)://<host>:<port>/<path>`。
- **安全约束**：固定宿主机验签，授权绑定 DSH 已登录 owner 会话（`dsh.<domain>`），不允许无状态 bearer 链接长期外传；`lan.<domain>` 不进入 `connection.trustedHosts`；**代理目标仅限内网网段**（`127/8`、`10/8`、`172.16/12`、`192.168/16`、`169.254/16` 排除元数据、`::1`、`fc00::/7`、`fe80::/10`，域名须解析到内网 IP），公网地址一律 `403`，防止被当作开放外网代理。

**源码落点**：`tunnel-console-plugin/index.js`（新增 `EMBEDDED_LAN_PROXY_SCRIPT`、`LAN_PROXY_ASSET_PATH`、`lan-link`/`lan-verify` 等 handler、`setup` 追加 lan 域名编排、`status.lanProxy`）、`tunnel-console-plugin/client.js`（新增「内网自由访问」卡片与 DICT）、`tunnel-console-plugin/locale/{en,zh}.json`、根 `start-tunnel.ps1`（同时拉起两个代理）。

**验收用例**：按 [内网自由访问开发文档](./lan-access-design.zh.md) 第 8 节逐项执行。

### P1：分离「隧道健康」与「本机入口可达性」

**目标**：区分「Cloudflare 隧道在线」和「本机到边缘 IP 可达」，避免本机运营商路由异常被误判成隧道故障、引发无意义重启。

**源码落点**：`tunnel-console-plugin/index.js` 的 `runTunnelHealthCheck()`、`status()`；`client.js` 的 `TunnelServicesCard` 健康卡片。

**实现要求**：在 `status.health` 增加 `localEntryReachable` / `localEntryError` 轻量字段，短超时探测主域名入口，结果与 `state` 分开展示，不参与自愈重启判定。

**验收用例**：构造隧道活跃连接正常但本机无法访问公网入口的环境，期望面板显示「隧道侧正常 / 本机入口不可达」且不触发隧道重启。

### P2：ZeroNews 状态与健康能力对齐

**目标**：`setup zn` 已一键化，但健康检测、协议切换、自愈主要是 Cloudflare 专属；补齐或明确标注平台差异。

**实现要求**：调研 `zeronews status --json` 可提供的登录/连接字段；可用则接入统一状态与告警，不可用则在界面显式标注「ZeroNews 仅支持登录/进程状态」，不展示虚假自愈开关。

### P3：多域名策略明确化

**目标**：`domains` 支持多条、远端 ingress 保留其它 hostname 规则，但 `status.tunnel.hostname = effectiveHostnames[0]`、`publicUrl` 只设一个。明确主域名规则。

**实现要求**：定义主域名选择规则（首个 cf https 映射或用户显式指定）；`trustedHosts` 合并全部域名，`publicUrl` 绑定主域名；文档写明多域名时自愈/告警按哪个隧道计算。

### P4：安全加固与自助诊断

- **Cookie `Secure`**：依据 `CF-Visitor` / `X-Forwarded-Proto` 在代理层给相关 Cookie 补 `Secure`，降低误用 `http://` 时的泄露面。
- **诊断包**：新增只读命令/按钮，导出脱敏后的最近健康事件、当前协议、活跃连接 colo、代理日志尾部、配置摘要（不含 token）。

## 3. 非目标（本轮不做）

- 数据库一键创建（不属于本插件职责）。
- 重做一键配置向导、HTTP/2 默认、短令牌/长令牌/配对三选一、代理脚本内嵌——v1.2.9 已完成。
- 跨平台（macOS / Linux）：启动器为 PowerShell/VBS，仍以 Windows 为主。
- 任意 TCP/UDP 端口穿透：内网自由访问是 HTTP(S) 反向代理，非 VPN；非 HTTP 服务仍走 Cloudflare Tunnel / WARP 或专用通道。

## 4. 发布与验证纪律

- 每完成一个 P 项，版本号递增并同步两份 README 与 GitHub Release 说明。
- 每次改动至少验证：全新 profile 跑 `setup` 主流程；存量 `config.yml` 升级不丢 token/ingress/protocol；`status` / `tunnel-health-check` / `protocol-switch` / `autoheal-on` / `lan-link` 行为符合验收用例。
- 保持无遥测；任何新增 API 调用仅访问用户已授权的 Cloudflare API。
