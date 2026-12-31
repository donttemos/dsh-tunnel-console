# dsh-tunnel-console 修复工程记录

> 时间范围：2026-12-30 ~ 2026-12-31
> 基线版本：`1.1.9` → 当前 `1.2.9`（npm latest）
> 脱敏说明：本文所有真实公网域名、隧道 ID、账号 ID、Zone ID、边缘 IP、宿主机内网 IP 与进程号均已替换为 `<...>` 占位符；示例域名统一写作 `dsh.example.com`。

## 1. 环境基线

- Windows Server / AMD64，管理员权限；`cloudflared 2026.12.2` 位于 `C:\Program Files (x86)\cloudflared\`。
- DSH Desktop profile：`~/.dsh/profiles/desktop`，Web 端口每次启动动态分配（通过 `~/.dsh/dsh-web-info.json` 发布）。
- 公网入口：`https://dsh.example.com`，DNS CNAME 指向 `<tunnel-id>.cfargotunnel.com`（proxied）。
- 隧道名称 `<tunnel-name>`（Dashboard 托管、remote_config，远端 ingress 由 Cloudflare 管理）。
- 本机反向代理 `127.0.0.1:63600` → DSH 当前端口；DSH `connection.trustedHosts` 与 `web-runtime.publicUrl` 已指向 `dsh.example.com`。

## 2. 问题与修复明细

### 2.1 升级后启动报 `MODULE_NOT_FOUND`（1.1.9 → 1.2.1）

- **现象**：`~/.dsh/cloudflare-run/proxy-err.log` 报 `Cannot find module '...\dsh-origin-proxy.mjs'`。
- **根因**：`1.1.9` 的 npm 包漏发了运行时代理脚本；`proxyScriptPath()` 回退到不存在的工作区路径。
- **处理**：升级到 `1.2.1`（后续升至 `1.2.9`）。从 `1.2.1` 起，`dsh-origin-proxy.mjs` 与 `start-dsh-tunnel.ps1` 以 base64 内嵌于 `index.js`，加载到 `~/.dsh/cloudflare-run` 自动生成。同时清理了重复安装的 `C:\Program Files\cloudflared` 副本，保留原有系统 PATH 中的安装。
- **验证**：代理监听 `127.0.0.1:63600`，`proxy-out.log` 输出 `DSH origin proxy target: 127.0.0.1:<dsh-port>`。

### 2.2 授权成功、域名已填，但隧道仍起不来

- **现象**：`cert.pem` 已生成、`cloudflared tunnel list` 可见账号下隧道，但服务面板无法真正拉起公网访问。
- **根因（三项缺口）**：
  1. 本机 `~/.cloudflared/config.yml` 只有 `cert.pem`，没有 `config.yml` 与隧道凭据/token。
  2. 远端 ingress 仍指向旧端口 `http://127.0.0.1:<old-port>`，而 DSH Web 端口已动态变更。
  3. DSH profile 的 `connection.trustedHosts` 与 `web-runtime.publicUrl` 尚未写入，代理以公网 Host 转发时返回 403。
- **处理**：用 `cert.pem` 中的授权凭据调用 Cloudflare API，复用现有托管隧道并取其 token，写入 `config.yml`（`token` + 镜像 `ingress`）；远端 ingress 对齐到固定代理端口 `http://127.0.0.1:63600`（保留 DNS CNAME 不变）；在 `cordis.patch.yml` 补全 `connection.trustedHosts` 与 `web-runtime.publicUrl`（保留 `surfaceContext / openBrowser / printUrl` 默认字段）。
- **验证**：`cloudflared tunnel info <tunnel-name>` 出现活跃连接；本机代理带公网 Host 访问由 403 变为 401（仅剩 DSH 自身登录鉴权）。

### 2.3 面板“公网域名 / 公网入口”显示 `—`

- **现象**：服务卡片显示「运行中」与 PID，但 `公网域名: —`、`公网入口: —`，尽管域名映射已保存。
- **根因**：`1.1.9` / `1.2.1` 的 `client.js` 两处都只读 `tunnel.hostname`，而 `readCloudflareConfig()` 仅从本机 `config.yml` 的 `ingress:` 段解析 `hostname`；token 模式配置只有 `token:` 没有 `ingress:`，解析结果为空。
- **处理**：在 `config.yml` 中补上与远端一致的 `ingress:` 镜像段（不动 token），随后 `1.2.4` 起 `status` 改为按「保存的域名映射 → 本机 ingress → Cloudflare 远端 ingress（缓存）」合并解析，`1.2.9` 已彻底修复。
- **验证**：状态接口返回 `tunnel.hostname = "dsh.example.com"`，`cloudflare.config.domains` 含该域名。

### 2.4 Error 1033（Cloudflare Tunnel error）

- **现象**：访客看到 `Error 1033 Ray ID: ... — Cloudflare is currently unable to resolve it`。
- **根因**：`cloudflared` 进程仍在，但到 Cloudflare 边缘的 QUIC（UDP/7844）连接全部因 `timeout: no recent network activity` 断开；`tunnel list` 显示 `<tunnel-name>` 无活跃连接。属本机到部分边缘节点的 UDP 链路问题，非 DNS/授权/域名配置问题。
- **处理**：在 `~/.cloudflared/config.yml` 增加 `protocol: http2`（实测 `TUNNEL_PROTOCOL` 环境变量不生效，必须写入配置文件），重启 `cloudflared`。启动日志变为 `Initial protocol http2`，4 条连接全部注册成功。
- **后续落地**：`1.2.9` 已把 `protocol: http2` 作为 `renderCloudflareConfig()` 默认，并加入协议切换、活跃连接健康检查、自愈与告警（见下条）。

### 2.5 1.2.9 存量 token 配置 `health = unknown`（待修，已列入开发计划 P0）

- **现象**：`1.2.9` 中隧道已有 4 条活跃 HTTP/2 连接，但 `status.health.state = unknown`，`apiError = 未找到隧道配置或托管 token`，`autoHeal = false`。
- **根因**：健康检查只认 `managed?.tunnelId || cfg.tunnel`（`index.js` L1425）；存量手工写的 `config.yml` 只有 `token:` 与 `ingress:`，无 `tunnel:` 字段，token 也未纳入 DSH 凭据库。
- **状态**：已作为 P0 写入开发计划，待修改 `readCloudflareConfig()` / `readManagedTunnel()` 从 `config.yml` 的 token 解码出 `accountId / tunnelId` 纳入健康检查。

### 2.6 远程 WorkBuddy 看不到额度：`403 host-not-trusted`（已修复）

- **现象**：经公网 `https://dsh.example.com` 访问时，`GET /plugins/dsh-connect-workbuddy/usage?region=cn` 与 `/account-credits` 返回 `403 {"error":"host-not-trusted"}`；本机 `127.0.0.1` 访问为 200，额度正常。
- **根因**：`dsh-connect-workbuddy` 在 `lib/index.js` L19500 自己声明了独立的 `trustedHosts`（默认 `[]`），不继承 DSH 宿主 `connection.trustedHosts`。`dsh-tunnel-console` 的 `setup` 只写宿主，不写第三方插件的同名字段。
- **处理**：在 `cordis.patch.yml` 的 `dsh-connect-workbuddy.config.trustedHosts` 加入 `dsh.example.com`。该字段为 Volatile，无需重载即生效。
- **验证**：经公网 Host 请求 `/usage`、`/account-credits` 均返回 200，额度数据正常。
- **后续落地**：已作为「P0-补：自动同步第三方插件级 trustedHosts」写入开发计划。

### 2.7 AgentTeams 活动面板提示「暂时无法连接团队服务」（诊断，未修复）

- **现象**：远程打开 `@nanmicoder/dsh-agent-teams` 活动面板显示 `workspace.error`：暂时无法连接团队服务，正在自动重试。已加载的状态可能不是最新。
- **根因定位**：`GET /plugins/dsh-agent-teams/state` 返回 `400 Bad Request`（空 body），**经公网与本机 127.0.0.1 均一样**；而同插件 `/plugins/dsh-agent-teams/models` 经公网 Host 返回 200。DSH WebServer 对 handler 抛异常统一回 400 空响应，说明异常发生在插件 `/state` 路由的快照组装（`collectTeamsActivity` / `assembleTeamSnapshot`），**与隧道、代理、可信域无关**。
- **状态**：当前团队任务仍在运行，未改动团队状态文件与插件源码。建议待任务结束后重启 DSH 宿主再测；若仍 400，需从宿主控制台获取该 warning 的完整堆栈。该版本 `0.1.34` 已是 npm 最新版。

### 2.8 远程 DSH 内置浏览器无法访问宿主机内网地址（架构限制，方案已定）

- **现象**：远程 DSH 右侧「浏览器」输入宿主机内网地址（如 `http://<host-lan-ip>:<port>`）打不开。
- **根因**：Web profile 的侧边栏浏览器是远程用户浏览器内的 iframe，不代理请求（官方 README 明确 “The package does not proxy or probe remote pages”）；内网地址解析在远程客户端，且 HTTPS 页面还会拦截混合内容与 private-network 请求。Desktop 的 `<webview>` 跑在宿主机上，因此本地客户端不受影响。
- **方案**：通过同一条 Cloudflare Tunnel 把宿主机内网服务映射为公网 HTTPS 子域名（`https://<sub>.<domain>` → `http://<host-lan-ip>:<port>`），必要时剥离 `X-Frame-Options` / CSP 以便 iframe 内嵌。已作为「P0-补2：内网服务映射」写入开发计划。

### 2.9 动态内网代理原型验证（成功，2026-12-31）

在 2.8 的基础上进一步验证「单条固定 ingress + 动态目标」方案，避免每服务一条 ingress 的限制：

- **架构**：`https://<lan-sub>.<domain>/<http|https>/<host>:<port>/<path>?__dsh_lan=<token>`
  → Cloudflare 边缘 → 现有隧道 → 宿主机动态代理 `127.0.0.1:<lan-proxy-port>` → 目标内网地址。
- **一次性隧道侧配置**：仅新增一个子域名 `<lan-sub>.<domain>` 的 DNS CNAME 与远端 ingress（`→ http://127.0.0.1:<lan-proxy-port>`），保留原有 DSH 入口规则；目标地址写在 URL 路径里，宿主机代理动态解析，可自由访问任意内网 `host:port`。
- **代理实现要点**：30 分钟 HMAC 令牌闸门（令牌由持有本地密钥的插件签发，不提供公网签发端点）；禁止代理自身与 DSH 域名防环；HTML 注入 `<base>`、重写 `Location` / `Set-Cookie Path`、剥离 `X-Frame-Options` / CSP `frame-ancestors`、支持 WebSocket `upgrade` 与 HTTPS 上游自签证书。
- **本地验证**：无令牌 401；带令牌返回 200 且 `<base>` 注入与 iframe 头剥离生效；302 与 Cookie 路径重写正确；WebSocket 101；指向自身返回 400；带公网 Host 经本地代理正常。
- **远程验证**：远程浏览器打开签发的公网链接，页面显示 `LAN PROXY OK` 与相对链接，整条链路打通。
- **限制**：本机到部分 Cloudflare 边缘 IP 的运营商路由异常，无法在本机完成最后一跳自测，需由远程浏览器验证；原型代理尚未加入开机自启，待并入 1.2.10 正式实现。

## 3. 版本演进速览

| 版本 | 与本次工程相关的关键变化 |
| --- | --- |
| `1.1.9` | npm 包缺 `dsh-origin-proxy.mjs`，启动即 `MODULE_NOT_FOUND` |
| `1.2.1` | 内嵌并自动生成代理/启动脚本；直连状态与动作接口 |
| `1.2.4` | 新机自动初始化、托管隧道接管、远端 ingress 对齐、域名显示合并解析 |
| `1.2.5` | 一键配置向导 `setup`；界面收敛，删手工 Token 输入 |
| `1.2.6`–`1.2.8` | 短令牌闸门修正为长令牌/短令牌/设备配对三选一；升级后自动重启旧代理 |
| `1.2.9` | 隧道活跃连接检测、默认 `protocol: http2`、协议切换、自愈与告警、低频缓存轮询 |

## 4. 脱敏与隐私约定

- 文档与公开仓库中不出现：真实公网域名、Zone ID、Account ID、Tunnel ID、隧道 Token、API Token、短令牌、会话 ID、真实宿主机/客户端 IP、进程号。
- 统一占位符：`<domain>` / `dsh.example.com`、`<tunnel-name>`、`<tunnel-id>`、`<zone-id>`、`<account-id>`、`<cf-edge-ip>`、`<host-lan-ip>`、`<dsh-port>`、`<pid>`。
- 隧道 Token 只保存在本地 `~/.cloudflared/config.yml`（0600）与 DSH 凭据库；短令牌只存本机状态文件。插件无遥测，更新检测仅读取公开版本信息。

## 5. 常用验证命令（脱敏）

```powershell
# 隧道与连接
cloudflared tunnel list
cloudflared tunnel info <tunnel-name>

# 本机代理跟随状态
Get-Content ~/.dsh/cloudflare-run/proxy-out.log -Tail 20

# 复现远程 Host 下的插件接口（以登录 Cookie 为前提）
curl -H "Host: dsh.example.com" "http://127.0.0.1:63600/plugins/dsh-connect-workbuddy/usage?region=cn"
curl -H "Host: dsh.example.com" "http://127.0.0.1:63600/plugins/dsh-agent-teams/state"
```
