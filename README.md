# DSH Tunnel Console

[中文说明](./README.zh.md)

> A DeepSeek Harness (DSH) plugin for intranet tunnels, one-click cloud tunnel bootstrap, service control, update checks, time-limited web access codes, remote login, pairing approvals, and signed-in devices.

![DSH Tunnel Console](./tunnel-console-plugin/icon.png)

DSH Tunnel Console is a DSH bundle plugin (npm package `dsh-tunnel-console`). It brings Cloudflare Tunnel and ZeroNews installation, authorization and tunnel management, plus the local reverse proxy, trusted-host sync, and time-limited public access gate needed for DSH Web, into the plugin detail page and **Settings → DSH Tunnel Console**.

**Current version: 1.2.6** (GitHub: <https://github.com/donttemos/dsh-tunnel-console>)

## New users: one-click setup

On a fresh machine the whole flow is: **enter a public domain → choose Cloudflare or ZeroNews → click “Authorize & one-click configure” → finish login in the browser**.

1. Install and enable `dsh-tunnel-console` in DSH (see Installation below).
2. Open the plugin detail page or **Settings → DSH Tunnel Console**.
3. In the **One-click setup** card at the top, enter your public domain (e.g. `your-domain.example.com`), choose the provider, and click **Authorize & one-click configure**. A missing CLI is installed automatically.
4. Finish Cloudflare / ZeroNews authorization in the browser page that opens. Progress is shown live in the card; on success it displays `https://your-domain.example.com`.

After authorization, setup automatically:

- **Cloudflare**: adopts an existing Dashboard-managed tunnel that serves the domain (or creates a local tunnel plus DNS CNAME route); writes `~/.cloudflared/config.yml` and tunnel credentials; aligns remote ingress to the fixed proxy port `http://127.0.0.1:63600`; writes DSH `trustedHosts` / `publicUrl`; starts the local proxy and tunnel; enables logon autostart.
- **ZeroNews**: creates the domain mapping, starts the local proxy, writes DSH `trustedHosts` / `publicUrl`, and enables autostart.
- On first setup, if no active short token exists, the plugin generates a 5-digit web short token valid for **24 hours** by default; the complete code is shown in the **Web short tokens** card.

Command-line equivalent:

```
/tunnel-console setup cf your-domain.example.com
/tunnel-console setup zn your-domain.example.com
```

`setup` returns immediately; authorization is polled in the background every 2 seconds for up to 5 minutes. Progress and errors are exposed through `status.setup` and the home card.

## Installation

Install by npm package name from the DSH plugin manager:

```
dsh-tunnel-console
```

Or from your profile directory (e.g. `~/.dsh/profiles/desktop`):

```
pnpm add dsh-tunnel-console
```

Restart or reload the plugin and enable `dsh-tunnel-console` after installation.

### First run and updates

- **Startup and autostart**: the first successful `setup` / `proxy-generate` starts the local proxy and tunnel and enables logon autostart. Existing machines can toggle them in the **Tunnel services** card.
- **Legacy manual scripts** (`start-tunnel.ps1`, `install.ps1`, `cloudflared.config.example.yml`) remain in the repository root for offline/development use without the plugin. Normal installations should use the in-plugin one-click setup.
- **Updates**: the **Update check** card compares the latest npm plugin version and GitHub `cloudflared` release; it can update the plugin, update `cloudflared`, or switch the running binary version.

## Web short tokens: the only public access gate

> Since v1.2.6, every public request must first present a valid web short token. The short token grants the same access as the long token — only time-limited.

- **Scope**: pages, static assets, APIs, pairing paths, `/?token=` long-token links, and WebSockets all pass through the short-token gate. An existing DSH auth cookie no longer bypasses it.
- **Time-limited full access**: entering the 5-digit short token yields the same complete DSH access as the long token. The cookie lifetime equals the token's remaining lifetime, and every request re-checks that the token is still enabled and unexpired.
- **Expiry disconnects**: after expiry, disable, or deletion, even a browser holding a DSH session is blocked immediately; open WebSockets are closed at expiry.
- **No active token**: public traffic gets a “public access closed” page. If the plugin starts without an active token it auto-generates a 5-digit token valid for 24 hours by default; the full code is displayed in the **Web short tokens** card.
- **Generate and manage**: enter a lifetime (1–43200 minutes) in the card and click **Generate time-limited code** to create a random 5-digit code; renew, enable/disable, and delete remain available. Manual 5-digit entry and the separate random-generate button were removed.
- **Note**: opening the “remote login long token” link publicly also requires a valid short token first. The local DSH port is not behind the proxy gate and can always be used locally to generate or renew a code.

## UI

The default home page shows only the essentials:

1. **One-click setup** (provider + domain + authorize & configure)
2. **Tunnel services** (local reverse proxy `127.0.0.1:63600`, Cloudflare Tunnel, logon autostart; start/stop all)
3. **Update check**
4. **Remote login long token**
5. **Pairing requests**
6. **Web short tokens**

Everything else is folded under **Advanced / Diagnostics**: runtime config (`proxy-generate` regeneration), detailed status, client installation, manual CF / ZeroNews authorization, read-only token list, domain/port mappings, and signed-in devices.

## Features

- **One-click setup wizard**: status exposes `setup: { pending, provider, domain, step, message, error, url }`; the client polls progress and shows the success URL or actionable errors (authorization timeout, domain outside authorized zone, DNS conflicts, etc.).
- **Service control**: control the local reverse proxy, Cloudflare Tunnel and autostart in one place. Runtime scripts are embedded in the npm package and generated into `~/.dsh/cloudflare-run`.
- **Event-driven port tracking**: writes the current DSH Web port and launch token to `~/.dsh/dsh-web-info.json`; the proxy follows DSH restarts immediately via file watching plus a loopback push, without periodic polling.
- **Managed tunnels**: detects/adopts Dashboard-managed tunnel tokens; token-mode processes can be recognized, stopped and restarted; `cf-import-token` imports an existing managed token.
- **Remote ingress alignment**: a managed tunnel's remote ingress is changed to `http://127.0.0.1:63600` while preserving other hostname rules and `originRequest` (idempotent). Complete `config.yml` files are never overwritten; old configs are backed up.
- **Hostname display**: resolves the public hostname from saved domain mappings → local `config.yml` ingress → Cloudflare remote ingress (60s cache), so token-mode tunnels without a local `ingress:` section still show their domain.
- **Trusted Host / Origin & real client IP**: `trustedHosts` / `publicUrl` are written back automatically (inherited defaults preserved); the proxy keeps the public `Host` authority and uses `CF-Connecting-IP` for pairing-approval source IPs.
- **Client install & update**: downloads `cloudflared` / `zeronews` and adds them to user PATH; `cloudflared` falls back to `gh-proxy.com` when GitHub is unreachable; a running tunnel can switch to the installed binary.
- **Update check**: background checks of npm plugin and GitHub `cloudflared` versions with one-click plugin update, `cloudflared` update, or running-version switch.
- **Remote login long token**: reads the owner login link containing the Host launch token and copies it; reusable until the Host restarts (public use still requires a valid short token first).
- **Pairing approvals**: shows pending browser pairing requests with real source IP so you can approve or deny after checking the code.
- **Devices**: lists signed-in devices, presence, last login and TLS status, and signs out other devices.

## Commands

The UI uses an authenticated local HTTP action endpoint first and falls back to `/tunnel-console <action> [args]` on older Hosts. All backend commands remain available for compatibility and diagnostics.

### Setup, status and control

| Command | Description |
| --- | --- |
| `setup <cf\|zn> <domain>` | One-click setup: save domain → open authorization → wait in background → configure proxy, tunnel, DNS/ingress, trusted hosts, autostart |
| `status [force]` | Runtime status JSON (Web port, proxy/tunnel/autostart, updates, `setup`, domains, short tokens, etc.) |
| `proxy-generate` | Diagnostics: regenerate runtime proxy scripts, `config.yml` and tunnel credentials |
| `proxy-start` / `proxy-stop` / `proxy-restart` | Start / stop / restart the local reverse proxy (`127.0.0.1:63600`) |
| `tunnel-start` / `tunnel-stop` / `tunnel-restart` | Start / stop / restart Cloudflare Tunnel |
| `tunnel-up` / `tunnel-down` | Start / stop both local proxy and Cloudflare Tunnel |
| `autostart-on` / `autostart-off` | Enable / disable logon autostart (`dsh-tunnel.vbs` in the Startup folder) |

### Install, update and authorization

| Command | Description |
| --- | --- |
| `cf-install [force]` | Install / verify cloudflared; `force` redownloads |
| `cf-update` | Force-update cloudflared and automatically restart a running tunnel |
| `cf-align` | Switch the running tunnel to the locally installed cloudflared binary |
| `zn-install [force]` | Install / verify ZeroNews; `force` redownloads |
| `install <cf\|zn> [force]` | Unified install entry point |
| `update-check` | Check latest plugin (npm) and cloudflared (GitHub) versions |
| `plugin-update` | Update the plugin itself via the DSH plugin manager |
| `cf-login` / `zn-login` | Manually start `cloudflared tunnel login` / `zeronews login` |
| `cf-import-token [token]` | Import a Dashboard-managed tunnel token (saved to the DSH credential store; config generated automatically) |

### Domains, tokens and DSH Web (compatibility / diagnostics)

| Command | Description |
| --- | --- |
| `domain-add <cf\|zn> <domain> <port> [type]` | Save domain/port mapping; Cloudflare also syncs `trustedHosts`/`publicUrl`; ZeroNews creates the mapping |
| `domain-list` / `domain-delete <cf\|zn> <domain>` | List / delete domain mappings |
| `dsh-trust-host <host> [host…]` | Add hostnames to DSH trusted hosts (`trustedHosts`) |
| `dsh-public-url <https://domain>` | Set the DSH public URL (`publicUrl`) |
| `dsh-web-info` | Show / refresh the current DSH Web port and launch token |
| `token-add <cf\|zn> <name> <value> [clientId]` | Save a tunnel token in the DSH credential store (UI is read-only now; command kept for compatibility) |
| `token-list` / `token-delete` / `token-apply` | List / delete / apply saved tunnel tokens |
| `web-token-add [code\|random] <minutes>` | Add / generate a 5-digit time-limited short token (1–43200 minutes); the UI always uses random codes |
| `web-token-list` | List short tokens (full 5-digit codes) and expiry |
| `web-token-delete <id>` / `web-token-toggle <id> [on\|off]` / `web-token-renew <id> [minutes]` | Delete / enable-disable / renew a short token |

## Files and privacy

The plugin writes only a few local state files and runtime scripts:

- `~/.dsh/dsh-web-info.json`: current DSH Web port and launch token for the local proxy.
- `~/.dsh/dsh-web-short-tokens.json`: web short tokens and expiry; `~/.dsh/dsh-web-short-secret`: cookie signing key.
- `~/.dsh/dsh-pairing-ips.json`: cached real source IPs of pairing requests (30-minute TTL).
- `~/.dsh/cloudflare-run/`: runtime proxy `dsh-origin-proxy.mjs`, launcher `start-dsh-tunnel.ps1`, proxy logs; in managed-token mode also `tunnel.token` (0600) for logon autostart.
- `~/.cloudflared/config.yml`, `~/.cloudflared/<tunnel-id>.json`: Cloudflare tunnel config and local credentials (generated or adopted by `setup`); `cert.pem` is the `cloudflared tunnel login` authorization.
- `~/.dsh/zeronews-run/config.yml`: ZeroNews client config.
- `%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup\dsh-tunnel.vbs`: logon autostart script (created when enabled).
- Tunnel tokens are stored in the DSH credential store, not in plugin config or this README. Short tokens are local access credentials shown only to the signed-in owner in the console — do not share them publicly.
- No telemetry. Update checks read only public version info from the npm registry and GitHub API; config generation and ingress alignment only call the Cloudflare API you authorized.

## Requirements

- Windows 10/11.
- DeepSeek Harness installed with this plugin's profile enabled.
- A Cloudflare or ZeroNews account (as needed); Cloudflare authorization requires completing a browser login.
- Installing CLI tools requires no administrator privileges.

## License

MIT License © 2026 donttemos. See [LICENSE](./LICENSE) for the full license text. 中文说明见 [README.zh.md](./README.zh.md)。
