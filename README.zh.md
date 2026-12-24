# DSH 内网穿透控制台

[English](./README.md)

为没有公网 IP 的 DeepSeek Harness (DSH) Web GUI 建立稳定的公网 HTTPS 通道（基于 Cloudflare Tunnel）。

- 动态端口发现：DSH 每次重启都会换一个本地 Web 端口；插件写入 `~/.dsh/dsh-web-info.json`（端口 + 启动令牌），`dsh-origin-proxy.mjs` 自动跟随。
- 可信 Host / Origin：代理沿用隧道请求的 `Host` 头作为公网权威地址，使 DSH 的二维码登录和配对信任检查通过；发布代码中不写死任何真实域名。
- 真实客户端 IP：使用 Cloudflare 的 `CF-Connecting-IP` 替换配对审批中的 `127.0.0.1`。
- 插件界面（DSH → 设置 → 远程通道）：Cloudflare / ZeroNews 安装与登录、域名管理、令牌管理、远程登录链接、配对审批、已登录设备、5 位数字短期访问码。

## 文件

| 路径 | 用途 |
| --- | --- |
| `tunnel-console-plugin/` | DSH 宿主 + 客户端插件（`@local/tunnel-console`，v1.1.4） |
| `dsh-origin-proxy.mjs` | 动态反向代理，监听 `127.0.0.1:63600` |
| `start-tunnel.ps1` | 幂等启动代理与 cloudflared |
| `install.ps1` | 注册插件链接与开机自启 |
| `cloudflared.config.example.yml` | Cloudflare Tunnel 配置模板 |

## 安装

1. 安装 [cloudflared](https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/downloads/) 并登录：
   ```
   cloudflared tunnel login
   cloudflared tunnel create dsh-web
   cloudflared tunnel route dns dsh-web your-domain.example.com
   ```
2. 复制 `cloudflared.config.example.yml` 到 `%USERPROFILE%\.cloudflared\config.yml`，填写隧道 UUID、凭据路径和你的域名。
3. 在 DSH Web GUI → 设置 → 远程连接 → Trusted hosts 中添加你的公网域名（例如 `your-domain.example.com`）。
4. 运行 `powershell -ExecutionPolicy Bypass -File .\install.ps1`，再运行 `powershell -ExecutionPolicy Bypass -File .\start-tunnel.ps1`。
5. 打开 `https://your-domain.example.com/`。

## 说明

- 代理从请求的 `Host` 头推导公网权威地址；真实域名只配置在你本机的 `cloudflared` 配置和 DSH 可信主机里，不要写进发布源码。
- DSH 启动令牌每次 Host 重启都会变化；`https://<你的域名>/?token=<启动令牌>` 在 Host 重启前有效。
- 短令牌保存在 `~/.dsh/dsh-web-short-tokens.json`，签名密钥在 `~/.dsh/dsh-web-short-secret`。
- 配对真实 IP 缓存在 `~/.dsh/dsh-pairing-ips.json`（30 分钟 TTL），由插件界面合并显示，因为 DSH 自身配对表读取的是代理后的 TCP 对端地址。
