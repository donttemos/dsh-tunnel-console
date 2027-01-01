# dsh-tunnel-console 历史根因档案

> 时间范围：2026-12-30 ~ 2026-12-31
> 适用读者：插件源码开发机
> **定位**：本文是排障过程中沉淀的**问题根因与设计约束参考**，不是实施前置条件，也不要求在开发机复现。全新开发机的实施步骤与验收用例以 [开发计划](./development-plan.zh.md) 与 [内网自由访问开发文档](./lan-access-design.zh.md) 为准。
> 脱敏说明：真实公网域名、隧道 ID、账号 ID、Zone ID、边缘 IP、宿主机内网 IP、进程号与会话 ID 均已替换为 `<...>` 占位符；示例域名统一写作 `dsh.example.com`。

## 1. 基线环境

- Windows / AMD64；`cloudflared 2026.12.2`；DSH Desktop profile 动态分配 Web 端口（通过 `~/.dsh/dsh-web-info.json` 发布）。
- 公网入口 `https://dsh.example.com`（DNS CNAME 指向 `<tunnel-id>.cfargotunnel.com`，proxied），宿主机动态代理固定端口 `127.0.0.1:<origin-proxy-port>`。
- 隧道 `<tunnel-name>` 可为 Dashboard 托管（remote_config，远端 ingress 由 Cloudflare 管理）或本地凭据模式。

## 2. 问题根因与处理原则

### 2.1 `MODULE_NOT_FOUND: dsh-origin-proxy.mjs`（1.1.9 → 1.2.1）

- **现象**：运行目录日志报找不到 `dsh-origin-proxy.mjs`。
- **根因**：`1.1.9` 的 npm 包漏发运行时代理脚本，回退路径指向不存在的工作区。
- **处理原则**：从 `1.2.1` 起将 `dsh-origin-proxy.mjs` 与 `start-dsh-tunnel.ps1` 以 base64 内嵌于 `index.js`，加载时自动释放到 `~/.dsh/cloudflare-run`。任何新增运行脚本都应沿用同一机制。

### 2.2 授权与域名已配置但隧道仍不可用

- **现象**：`cert.pem` 已生成、`cloudflared tunnel list` 可见隧道，但公网访问不通。
- **根因（三类缺口）**：
  1. 本机缺少 `config.yml` 与隧道凭据/token；
  2. 远端 ingress 指向旧端口，与动态变化的 DSH Web 端口不匹配；
  3. DSH profile 缺少 `connection.trustedHosts` 与 `web-runtime.publicUrl`，代理以公网 Host 转发时被 403 拒绝。
- **处理原则**：以固定本机代理端口 `<origin-proxy-port>` 解耦动态 Web 端口；远端 ingress 始终对齐到该固定端口；`setup` / `syncDshPublic` 自动写回 `trustedHosts` / `publicUrl` 并保留继承默认字段。

### 2.3 面板“公网域名 / 公网入口”显示 `—`

- **现象**：服务显示运行中，但公网相关字段为空。
- **根因**：早期界面只读 `tunnel.hostname`，而它仅从本机 `config.yml` 的 `ingress:` 解析；token 模式配置只有 `token:` 没有 `ingress:`，解析为空。
- **处理原则**：`status` 按「保存的域名映射 → 本机 ingress → Cloudflare 远端 ingress（缓存）」合并解析，token 模式也能显示域名。

### 2.4 Error 1033（Cloudflare Tunnel error）

- **现象**：访客收到 `Error 1033 — Cloudflare is currently unable to resolve it`。
- **根因**：`cloudflared` 进程仍在但到 Cloudflare 边缘的 QUIC（UDP/7844）连接超时断开，隧道无活跃连接；并非 DNS/授权/域名配置问题。
- **处理原则**：默认 `protocol: http2`（写入 `config.yml`；环境变量 `TUNNEL_PROTOCOL` 不生效），配合活跃连接健康检查、协议切换、60 秒重启宽限与自愈。`1.2.9` 已内置。

### 2.5 存量 token 配置未纳入健康监控

- **现象**：纯 `token:` + `ingress:` 的存量 `config.yml` 无 `tunnel:` 字段，未被 `managed` 识别，健康检查返回 `unknown`。
- **根因**：健康检查只认 `managed?.tunnelId || cfg.tunnel`。
- **处理原则**：从 `config.yml` 的 token 解码 `accountId / tunnelId`，纳入同一套健康检查与自愈；见开发计划 P0。

### 2.6 第三方插件级 `trustedHosts` 导致数据空白

- **现象**：经公网访问 DSH 主界面正常，但 `dsh-connect-workbuddy` 的 `/usage`、`/account-credits` 返回 `403 {"error":"host-not-trusted"}`；本机 `127.0.0.1` 为 200。
- **根因**：该插件在 `lib/index.js` 独立声明 `trustedHosts`（默认 `[]`），不继承 DSH 宿主 `connection.trustedHosts`；插件的 `setup` 只写宿主配置。
- **处理原则**：`setup` / `syncDshPublic` 扫描其它声明了 `trustedHosts` 的插件并追加公网域名；见开发计划 P0-补。

### 2.7 AgentTeams 活动面板降级提示

- **现象**：`@nanmicoder/dsh-agent-teams` 活动面板显示「暂时无法连接团队服务，正在自动重试。已加载的状态可能不是最新。」（`workspace.error`）。
- **根因定位**：`GET /plugins/dsh-agent-teams/state` 在插件 handler 内抛异常，DSH WebServer 统一回 400 空响应；同一接口经公网与本机环回均如此，而同插件 `/models` 在公网 Host 下正常，故与隧道、代理、可信域无关，问题在该插件的快照组装逻辑（`collectTeamsActivity` / `assembleTeamSnapshot`）。
- **处理原则**：不属于本插件修复范围；如需定位，应获取 DSH 宿主控制台中该 warning 的完整堆栈，且不要在运行中团队上直接改动状态文件。

### 2.8 远程 DSH 内置浏览器无法访问宿主机内网地址

- **现象**：远程 DSH 右侧「浏览器」输入宿主机内网地址（如 `127.0.0.1:3000`）打不开；本机桌面客户端正常。
- **根因**：Web profile 的侧边栏浏览器是远程用户浏览器内的 iframe，不代理请求；内网地址解析在远程客户端，且 HTTPS 页面拦截混合内容与 private-network 请求；同时地址解析器拒绝 DSH 应用自身 origin。
- **处理原则**：单条固定 `lan.<domain>` ingress + 宿主机动态代理，目标地址写在 URL 路径里由宿主机解析；授权绑定 DSH 已登录 owner 会话；代理目标仅限内网网段（公网地址一律拒绝，避免开放代理）。完整设计见 [内网自由访问开发文档](./lan-access-design.zh.md)。

### 2.9 `cloudflared` 进程误判导致「反复自己关闭」与重复实例（1.2.23 → 1.2.25）

- **现象**：面板每隔一两个小时报一次 `cloudflared 进程未运行`（`healthy → down`），随后又自动恢复；用户 perception 为隧道「老是自己关闭」。实际最早的 `cloudflared` 进程连续运行数小时从未退出，但进程数逐渐累积到 2–3 个。
- **根因**：`cloudflaredProcessAsync()` 用 PowerShell `Get-CimInstance Win32_Process` 探测进程，超时仅 **4000ms**。系统繁忙时 CIM 查询超时，`runAsync` 返回 `{ error: 'timeout', stdout: '' }`，`parseProcessState()` 得到 `pid=0`：
  - `cloudflaredState()` 把「探测超时」当成「进程不存在」；
  - `refreshCfProcess()` 还把空结果缓存 30 秒；
  - `runTunnelHealthCheck()` 直接判 `down` 并告警「cloudflared 进程未运行」；
  - 后续任意 `tunnel-start` / 启动器看到 `already:false`，就再 spawn 一个 `cloudflared`，导致多个实例并存、连接数叠加。
  - 日志中的 `Error shutting down control stream: client disconnected / context canceled` 与 `Retrying connection in up to 2s` 只是单条连接重连，并非进程退出。
- **修复（v1.2.24，`tunnel-console-plugin/index.js`）**：
  1. `cloudflaredProcessAsync()` 的 `psAsync` 超时从 `4000` 提升到 `10000` ms。
  2. `cloudflaredState()` 透传 `queryError`；`refreshCfProcess()` 在探测出错时**不缓存空结果**。
  3. `runTunnelHealthCheck()` 遇到 `proc.queryError` 时判为 `unknown`（「进程探测失败，暂不判定为断开」），不再误报 `down` 或触发自愈重启。
  4. `startCloudflared()` 在 `state.queryError` 时直接返回 `process-query-failed`，避免重复拉起实例。
- **补充修复（v1.2.25）**：短暂断连期间 `refreshCfProcess()` 可能把一次成功的空结果缓存 30 秒，导致 `status()` 之后持续显示 `tunnel.running=false, pid=null`，而 `tunnel-health-check` 与 `tunnel-start`（实时探测）都能看到运行中的 `cloudflared` 与活跃连接。将 `status()` 改为实时调用 `cloudflaredState()`，不再使用可能过期的 `cfProcessCache`；面板不再出现「隧道明明在线却显示已停止」。
- **验收**：确认单实例 `cloudflared` 长时间连续运行；健康状态无「进程未运行」误报；`tunnel-start` 在进程已存在时稳定返回 `already:true`；`status` 与 `tunnel-health-check` 的进程状态一致。

## 3. 版本演进速览

| 版本 | 与排障相关的关键变化 |
| --- | --- |
| `1.1.9` | npm 包缺 `dsh-origin-proxy.mjs`，启动即 `MODULE_NOT_FOUND` |
| `1.2.1` | 内嵌并自动生成代理/启动脚本；直连状态与动作接口 |
| `1.2.4` | 新机自动初始化、托管隧道接管、远端 ingress 对齐、域名显示合并解析 |
| `1.2.5` | 一键配置向导 `setup`；界面收敛，删手工 Token 输入 |
| `1.2.6`–`1.2.8` | 短令牌闸门修正为长令牌/短令牌/设备配对三选一；升级后自动重启旧代理 |
| `1.2.9` | 隧道活跃连接检测、默认 `protocol: http2`、协议切换、自愈与告警、低频缓存轮询 |
| `1.2.24` | 修复 CIM 进程探测超时导致的「进程未运行」误报与 `cloudflared` 重复实例 |
| `1.2.25` | `status` 改用实时进程探测，消除空进程缓存导致的「已停止」误显示 |

## 4. 脱敏与隐私约定

- 公开文档与仓库中不出现：真实公网域名、Zone ID、Account ID、Tunnel ID、隧道 Token、API Token、短令牌、会话 ID、真实宿主机/客户端 IP、进程号。
- 统一占位符：`<domain>` / `dsh.example.com`、`<lan-sub>.<domain>`、`<tunnel-name>`、`<tunnel-id>`、`<zone-id>`、`<account-id>`、`<cf-edge-ip>`、`<host-lan-ip>`、`<origin-proxy-port>`、`<lan-proxy-port>`、`<pid>`。
- 隧道 Token 仅保存在本地 `~/.cloudflared/config.yml`（0600）与 DSH 凭据库；短令牌仅存本机状态文件。插件无遥测，更新检测仅读取公开版本信息。
