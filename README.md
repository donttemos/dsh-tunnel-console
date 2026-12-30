# DSH Tunnel Console

> 在 DeepSeek Harness（DSH）里集中管理内网穿透、运行服务、更新检测、访问令牌、域名映射、网页短令牌、远程登录、配对审批和登录设备的插件。

![DSH Tunnel Console](https://github.com/donttemos/dsh-tunnel-console/blob/main/tunnel-console-plugin/icon.png)

DSH Tunnel Console 是一个 DSH bundle 插件（npm 包名 `dsh-tunnel-console`）。它把 Cloudflare Tunnel、ZeroNews（腾讯）的安装、授权与隧道管理，以及 DSH Web 访问所需的辅助能力，统一放到插件详情页和 **设置 → DSH Tunnel Console** 中。无需公网 IP，也无需每次手动记端口和令牌。

## 安装

在 DSH 插件管理器中按 npm 包名安装：

```
dsh-tunnel-console
```

或在 profile 目录（如 `~/.dsh/profiles/desktop`）执行：

```
pnpm add dsh-tunnel-console
```

安装完成后重启 DSH，并启用 `dsh-tunnel-console` 插件。

## 功能

- **服务开关面板**：集中查看并控制本机反向代理（`127.0.0.1:63600`）、Cloudflare Tunnel 与开机自启状态，支持启动、停止、重启和一键全部启动 / 停止；运行代理脚本与启动配置内置于 npm 包，自动生成到 `~/.dsh/cloudflare-run`，也可在面板中手动重新生成。
- **动态端口跟随**：自动把当前 DSH Web 端口和启动令牌写入 `~/.dsh/dsh-web-info.json`，本机反向代理跟随 Host 重启后的新端口，公网地址无需改动。
- **一键安装 / 更新客户端**：下载并校验 `cloudflared` 与 `zeronews` 并加入用户 PATH；GitHub 不可达时 `cloudflared` 自动回退到 `gh-proxy.com`；更新 `cloudflared` 后会自动重启运行中的隧道，也可把隧道切换到本地已安装的版本。
- **更新检测**：对比 npm 与 GitHub 最新发布，提示插件与 `cloudflared` 的可用更新，并支持在面板中一键更新插件、更新 `cloudflared` 或切换运行版本。
- **一键授权**：在面板中启动 `cloudflared tunnel login` 与 `zeronews login`，完成 Cloudflare / ZeroNews 账号授权。
- **令牌管理**：在 DSH 凭据库中保存、查看、应用和删除隧道令牌，并额外展示 Web 启动令牌、cloudflared 隧道 ID、ZeroNews authtoken 等系统项的掩码信息；令牌值不写入配置文件。
- **域名管理**：保存域名与端口映射，并在 ZeroNews 侧创建对应隧道；Cloudflare 域名会自动写入 DSH 可信主机（trustedHosts），首个 https 域名会同步为 DSH 公网地址（publicUrl），无需重启 DSH。
- **运行状态面板**：查看可执行文件、Cloudflare 证书、ZeroNews 登录状态、DSH Web 端口与启动令牌、CF 隧道 ID、证书路径、短令牌数量和公网入口。
- **网页短令牌**：创建 5 位、可自定义有效期的临时访问码（1–43200 分钟），支持随机生成、自定义、续时、停用和删除。公网入口配合本机代理时，访问 DSH 前需要先输入短令牌。
- **远程登录长令牌**：读取 owner 登录链接（包含 Host 启动令牌）并可一键复制；Host 重启前可重复使用。
- **配对审批**：直接显示等待 owner 批准的浏览器配对申请及真实来源 IP，核对配对码后可批准或拒绝，无需切换到 DSH 内置远程连接面板。
- **设备管理**：查看已登录设备、类型、在线状态、最近登录和 TLS 状态，并可让其他设备退出登录。

## 快速开始

1. 在 DSH 中启用 `dsh-tunnel-console` 插件，打开插件详情页或 **设置 → DSH Tunnel Console**。
2. 点击「安装 / 更新」安装 `cloudflared` 或 `zeronews` 客户端，再点击「一键授权」完成对应账号登录。
3. 添加令牌和域名映射；Cloudflare 域名会自动同步 DSH 可信主机和公网地址。
4. 在「内网穿透服务开关」中启动本机反向代理和 Cloudflare Tunnel（或「全部启动」），需要时启用开机自启。
5. 如需从公网访问 DSH Web，请配合 Cloudflare Tunnel / 本机反向代理使用；插件会自动维护端口与令牌状态文件。
6. 在设置页可读取远程登录长令牌链接、处理配对申请、管理已登录设备和网页短令牌；远程登录与配对相关功能要求当前访问地址通过 Host 可信主机检查，且当前浏览器已登录 owner。

所有界面操作最终都调用同一个 Host 命令：

```
/tunnel-console <action> [args]
```

## 命令

### 运行状态与控制

| 命令                                                | 作用                                                       |
| ------------------------------------------------- | -------------------------------------------------------- |
| `status [force]`                                  | 输出运行状态 JSON：Web 端口与启动令牌、短令牌、代理 / 隧道 / 自启状态、更新信息、证书、令牌和域名 |
| `proxy-generate`                                  | 重新生成运行代理脚本与启动配置到 `~/.dsh/cloudflare-run`                 |
| `proxy-start` / `proxy-stop` / `proxy-restart`    | 启动 / 停止 / 重启本机反向代理（`127.0.0.1:63600`）                    |
| `tunnel-start` / `tunnel-stop` / `tunnel-restart` | 启动 / 停止 / 重启 Cloudflare Tunnel                           |
| `tunnel-up` / `tunnel-down`                       | 同时启动 / 停止本机反向代理与 Cloudflare Tunnel                       |
| `autostart-on` / `autostart-off`                  | 启用 / 停用开机自启（写入启动目录的 `dsh-tunnel.vbs`）                    |

### 安装、更新与授权

| 命令                         | 作用                                  |
| -------------------------- | ----------------------------------- |
| `cf-install [force]`       | 安装 / 校验 cloudflared；`force` 强制重新下载  |
| `cf-update`                | 强制更新 cloudflared 并自动重启运行中的隧道        |
| `cf-align`                 | 把运行中的隧道切换到本地已安装的 cloudflared 版本     |
| `zn-install [force]`       | 安装 / 校验 ZeroNews；`force` 强制重新下载     |
| `install <cf\|zn> [force]` | 统一安装入口                              |
| `update-check`             | 检查插件（npm）与 cloudflared（GitHub）的最新版本 |
| `plugin-update`            | 通过 DSH 插件管理更新插件自身                   |
| `cf-login`                 | 启动 `cloudflared tunnel login`       |
| `zn-login`                 | 启动 `zeronews login`                 |

### 令牌、域名与 DSH Web

| 命令                                             | 作用                                            |
| ---------------------------------------------- | --------------------------------------------- |
| `token-add <cf\|zn> <name> <value> [clientId]` | 保存隧道令牌到 DSH 凭据库                               |
| `token-list`                                   | 列出已保存令牌（掩码显示，含系统项）                            |
| `token-delete <cf\|zn> <name>`                 | 删除令牌                                          |
| `token-apply <cf\|zn> <name>`                  | 应用 ZeroNews token，或启动 Cloudflare token tunnel |
| `domain-add <cf\|zn> <domain> <port> [type]`   | 保存域名 / 端口映射；ZeroNews 会同时创建隧道                  |
| `domain-list`                                  | 列出域名映射                                        |
| `domain-delete <cf\|zn> <domain>`              | 删除域名映射                                        |
| `dsh-trust-host <host> [host…]`                | 把主机名加入 DSH 可信主机（trustedHosts）                 |
| `dsh-public-url <https://domain>`              | 设置 DSH 公网地址（publicUrl）                        |
| `dsh-web-info`                                 | 查看当前 DSH Web 端口和启动令牌                          |
| `web-token-add [code] <minutes>`               | 添加 5 位短令牌；省略或用 `random` 表示随机生成，时长 1–43200 分钟  |
| `web-token-list`                               | 列出短令牌（掩码显示）与到期时间                              |
| `web-token-delete <id>`                        | 删除短令牌                                         |
| `web-token-toggle <id> [on\|off]`              | 启用 / 停用短令牌                                    |
| `web-token-renew <id> [minutes]`               | 从当前时间续期短令牌                                    |

## 文件与隐私

插件只在本机写入少量状态文件和运行脚本：

- `~/.dsh/dsh-web-info.json`：当前 DSH Web 端口和启动令牌，供本机代理读取。
- `~/.dsh/dsh-web-short-tokens.json`：网页短令牌及有效期。
- `~/.dsh/dsh-web-short-secret`：短令牌 cookie 签名密钥。
- `~/.dsh/dsh-pairing-ips.json`：配对申请的真实来源 IP 缓存（30 分钟过期）。
- `~/.dsh/cloudflare-run/`：运行代理 `dsh-origin-proxy.mjs`、启动脚本 `start-dsh-tunnel.ps1` 及代理日志（`proxy-out.log`、`proxy-err.log`）。
- `%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup\dsh-tunnel.vbs`：开机自启脚本（启用自启时创建）。
- `~/.dsh/zeronews-run/config.yml`、`~/.cloudflared/config.yml`：ZeroNews / Cloudflare 客户端配置。
- 隧道令牌保存在 DSH 凭据库中，不写入插件配置或 README。
- 没有遥测，也不会把令牌发送到第三方服务；更新检测只读取 npm registry 与 GitHub Releases 的公开版本信息。

## 要求

- Windows 10/11。
- 已安装 DeepSeek Harness，并启用了该插件所在的 profile。
- Cloudflare 或 ZeroNews 账号（按需）。
- 安装命令行工具不需要管理员权限。

## License

按你的发布计划填写。
