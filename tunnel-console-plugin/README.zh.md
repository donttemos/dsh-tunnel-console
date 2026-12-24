# DSH Tunnel Console

> 在 DeepSeek Harness（DSH）里集中管理内网穿透、访问令牌、域名映射、网页短令牌、远程登录、配对审批和登录设备的插件。

![DSH Tunnel Console](./icon.png)

DSH Tunnel Console 是一个 DSH bundle 插件。它把 Cloudflare Tunnel、ZeroNews（腾讯）的授权与隧道管理，以及 DSH Web 访问所需的辅助能力，统一放到插件详情页和 **设置 → DSH Tunnel Console** 中。无需公网 IP，也无需每次手动记端口和令牌。

## 功能

- **一键安装**：下载并校验 `cloudflared` 与 `zeronews` 命令行工具，自动加入用户 PATH；GitHub 不可达时 `cloudflared` 会自动回退到 `gh-proxy.com`。
- **一键授权**：在面板中启动 `cloudflared tunnel login` 与 `zeronews login`，完成 Cloudflare / ZeroNews 账号授权。
- **令牌管理**：在 DSH 凭据库中保存、查看、应用和删除隧道令牌；令牌值不写入配置文件。
- **域名管理**：保存域名与端口映射，并在 ZeroNews 侧创建对应隧道。
- **状态面板**：查看可执行文件、Cloudflare 证书、ZeroNews 登录状态、已保存令牌和域名。
- **Web 访问同步**：把当前 DSH Web 端口和启动令牌写入 `~/.dsh/dsh-web-info.json`，供本地反向代理跟随 Host 重启后的端口变化。可用 `/tunnel-console dsh-web-info` 查看。
- **网页短令牌**：创建 5 位、可自定义有效期的临时访问码，支持随机生成、自定义、续时、停用和删除。公网入口配合代理脚本时，访问 DSH 前需要先输入短令牌。
- **远程登录长令牌**：读取 owner 登录链接（包含 Host 启动令牌）并可一键复制；Host 重启前可重复使用。
- **配对审批**：直接显示等待 owner 批准的浏览器配对申请，核对配对码后可批准或拒绝，无需切换到 DSH 内置远程连接面板。
- **设备管理**：查看已登录设备、类型、在线状态、最近登录和 TLS 状态，并可让其他设备退出登录。

## 快速开始

1. 将本目录作为 DSH bundle 安装到你的 profile（本地 `link:` 安装即可）。
2. 在 DSH 中启用 `@local/tunnel-console` 插件。
3. 打开插件详情页或 **设置 → DSH Tunnel Console**。
4. 依次点击安装、授权，再添加令牌和域名映射。
5. 如需从公网访问 DSH Web，请配合 Cloudflare Tunnel / 反向代理使用；插件会自动维护端口与令牌状态文件。
6. 在设置页可读取远程登录长令牌链接、处理配对申请；这些功能要求当前访问地址通过 Host 可信主机检查，且当前浏览器已登录 owner。

所有界面操作最终都调用同一个 Host 命令：

```
/tunnel-console <action> [args]
```

## 命令

| 命令 | 作用 |
| --- | --- |
| `status` | 输出可执行文件、证书、令牌和域名的 JSON 状态 |
| `cf-install [force]` | 安装 / 校验 cloudflared；`force` 强制重新下载 |
| `zn-install [force]` | 安装 / 校验 ZeroNews；`force` 强制重新下载 |
| `install <cf\|zn> [force]` | 统一安装入口 |
| `cf-login` | 启动 `cloudflared tunnel login` |
| `zn-login` | 启动 `zeronews login` |
| `token-add <cf\|zn> <name> <value> [clientId]` | 保存隧道令牌到 DSH 凭据库 |
| `token-list` | 列出已保存令牌（掩码显示） |
| `token-delete <cf\|zn> <name>` | 删除令牌 |
| `token-apply <cf\|zn> <name>` | 应用 ZeroNews token，或启动 Cloudflare token tunnel |
| `domain-add <cf\|zn> <domain> <port> [type]` | 保存域名 / 端口映射；ZeroNews 会同时创建隧道 |
| `domain-list` | 列出域名映射 |
| `domain-delete <cf\|zn> <domain>` | 删除域名映射 |
| `dsh-web-info` | 查看当前 DSH Web 端口和启动令牌 |
| `web-token-add [code] <minutes>` | 添加 5 位短令牌；省略或用 `random` 表示随机生成 |
| `web-token-list` | 列出短令牌（掩码显示）与到期时间 |
| `web-token-delete <id>` | 删除短令牌 |
| `web-token-toggle <id> [on\|off]` | 启用 / 停用短令牌 |
| `web-token-renew <id> [minutes]` | 从当前时间续期短令牌 |

## 文件与隐私

插件只在本机写入少量状态文件：

- `~/.dsh/dsh-web-info.json`：当前 DSH Web 端口和启动令牌，供本地代理读取。
- `~/.dsh/dsh-web-short-tokens.json`：网页短令牌及有效期。
- `~/.dsh/dsh-web-short-secret`：短令牌 cookie 签名密钥。
- 隧道令牌保存在 DSH 凭据库中，不写入插件配置或 README。
- 没有遥测，也不会把令牌发送到第三方服务。

## 要求

- Windows 10/11。
- 已安装 DeepSeek Harness，并启用了该插件所在的 profile。
- Cloudflare 或 ZeroNews 账号（按需）。
- 安装命令行工具不需要管理员权限。

## License

按你的发布计划填写。
