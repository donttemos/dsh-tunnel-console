# DSH Tunnel Console

[中文说明](./README.zh.md)

Fix a stable public HTTPS channel for the DeepSeek Harness (DSH) Web GUI behind Cloudflare Tunnel, without a public IP.

- Dynamic port discovery: DSH picks a fresh localhost Web port on every restart. The plugin writes `~/.dsh/dsh-web-info.json` (port + launch token), and `dsh-origin-proxy.mjs` follows it automatically.
- Trusted Host / Origin: the proxy preserves the public authority from the tunnel `Host` header so DSH's QR login and pairing trust checks pass. No hostname is hardcoded in the published code.
- Real client IP: Cloudflare's `CF-Connecting-IP` is used to replace `127.0.0.1` in pairing approvals.
- Plugin UI (DSH → Settings → Remote channel): Cloudflare/ZeroNews install & login, domain management, token management, remote login link, pairing approvals, signed-in devices, expiring 5-digit web access codes.

## Files

| Path | Purpose |
| --- | --- |
| `tunnel-console-plugin/` | DSH host + client plugin (`@local/tunnel-console`, v1.1.4) |
| `dsh-origin-proxy.mjs` | Dynamic reverse proxy on `127.0.0.1:63600` |
| `start-tunnel.ps1` | Idempotent launcher for proxy + cloudflared |
| `install.ps1` | Register plugin link and logon autostart |
| `cloudflared.config.example.yml` | Cloudflare Tunnel config template |

## Install

1. Install [cloudflared](https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/downloads/) and authenticate:
   ```
   cloudflared tunnel login
   cloudflared tunnel create dsh-web
   cloudflared tunnel route dns dsh-web your-domain.example.com
   ```
2. Copy `cloudflared.config.example.yml` to `%USERPROFILE%\.cloudflared\config.yml` and fill in the tunnel UUID, credentials path, and hostname.
3. In DSH Web GUI → Settings → Remote connection → Trusted hosts, add your public hostname (e.g. `your-domain.example.com`).
4. Run `powershell -ExecutionPolicy Bypass -File .\install.ps1`, then `powershell -ExecutionPolicy Bypass -File .\start-tunnel.ps1`.
5. Open `https://your-domain.example.com/`.

## Notes

- The proxy derives the public authority from the incoming `Host` header; configure your real hostname in `cloudflared.config.example.yml` and DSH's trusted hosts, never in the published source.
- The DSH launch token changes on every Host restart; `https://<domain>/?token=<launch-token>` is valid until the Host restarts.
- Short web codes are stored in `~/.dsh/dsh-web-short-tokens.json` and their signing key in `~/.dsh/dsh-web-short-secret`.
- Pairing real IPs are cached in `~/.dsh/dsh-pairing-ips.json` (30-minute TTL) and merged by the plugin UI because DSH's own pairing table reads the TCP peer address behind the proxy.
