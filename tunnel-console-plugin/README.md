# DSH Tunnel Console

> Manage intranet tunnels, running services, update checks, access tokens, domain mappings, expiring web access codes, remote login links, pairing approvals, and signed-in devices from inside DeepSeek Harness (DSH).

![DSH Tunnel Console](./icon.png)

DSH Tunnel Console is a DSH bundle plugin (npm package `dsh-tunnel-console`). It brings Cloudflare Tunnel and ZeroNews authorization/tunnel management, together with the helpers needed for DSH Web access, into the plugin detail page and **Settings → DSH Tunnel Console**. No public IP is required, and you never need to manually look up the current port or launch token again.

## Installation

Install by npm package name from the DSH plugin manager:

```
dsh-tunnel-console
```

Or from your profile directory (e.g. `~/.dsh/profiles/desktop`):

```
pnpm add dsh-tunnel-console
```

Restart DSH and enable the `dsh-tunnel-console` plugin after installation.

## Features

- **Service control panel**: view and control the local reverse proxy (`127.0.0.1:63600`), Cloudflare Tunnel, and logon autostart in one place — start, stop, restart, or start/stop everything at once. The runtime proxy script and launcher config are embedded in the npm package and generated into `~/.dsh/cloudflare-run`, and can be regenerated from the panel.
- **Dynamic port tracking**: automatically writes the current DSH Web port and launch token to `~/.dsh/dsh-web-info.json`; the local reverse proxy follows the new port after every Host restart, so the public address never needs to change.
- **One-click client install / update**: downloads and verifies `cloudflared` and `zeronews` and adds them to the user PATH; `cloudflared` falls back to `gh-proxy.com` when GitHub is unreachable. Updating `cloudflared` restarts a running tunnel automatically, and a running tunnel can be switched to the locally installed binary.
- **Update checks**: compares the latest npm and GitHub releases, reports available updates for the plugin and `cloudflared`, and lets you update the plugin, update `cloudflared`, or switch the running version from the panel.
- **One-click authorization**: starts `cloudflared tunnel login` and `zeronews login` from the panel.
- **Token management**: save, view, apply, and delete tunnel tokens in the DSH credential store, plus masked system entries for the Web launch token, the cloudflared tunnel ID, and the ZeroNews authtoken; token values are never written into config files.
- **Domain management**: save domain/port mappings and create corresponding ZeroNews tunnels. Cloudflare domains are added to DSH trusted hosts (`trustedHosts`) automatically, and the first https domain becomes the DSH public URL (`publicUrl`) without restarting DSH.
- **Status panel**: inspect executables, the Cloudflare certificate, ZeroNews login state, the DSH Web port and launch token, the CF tunnel ID, certificate path, short-token count, and the public entry point.
- **Web short tokens**: create 5-digit codes with a custom lifetime (1–43200 minutes), renew, disable, or delete them. When enabled with the local proxy, public visitors must enter a short token before reaching DSH.
- **Remote login long token**: reads the owner login link containing the Host launch token and copies it in one click; reusable until the Host restarts.
- **Pairing approvals**: displays pending browser pairing requests with their real source IP so you can check the pairing code and approve or deny without switching panels.
- **Device management**: view signed-in devices, types, presence, last login, and TLS status, and sign out other devices.

## Quick start

1. Enable the `dsh-tunnel-console` plugin in DSH and open the plugin detail page or **Settings → DSH Tunnel Console**.
2. Use "Install / Update" to install the `cloudflared` or `zeronews` client, then use "One-click authorization" to sign in to the corresponding account.
3. Add tokens and domain mappings; Cloudflare domains sync DSH trusted hosts and the public URL automatically.
4. Start the local reverse proxy and Cloudflare Tunnel in the service panel (or use "Start all"), and enable logon autostart if needed.
5. For public DSH Web access, use Cloudflare Tunnel with the local reverse proxy; the plugin keeps the port and token state files up to date.
6. Read the long login token link, handle pairing requests, manage signed-in devices, and manage web short tokens from the Settings page. Remote login and pairing features require the current address to pass the Host trusted-host check and the browser to be signed in as owner.

Every UI action ultimately calls the same Host command:

```
/tunnel-console <action> [args]
```

## Commands

### Runtime status and control

| Command | Description |
| --- | --- |
| `status [force]` | Output runtime status JSON: Web port and launch token, short tokens, proxy / tunnel / autostart state, update info, certificate, tokens, and domains |
| `proxy-generate` | Regenerate the runtime proxy script and launcher config into `~/.dsh/cloudflare-run` |
| `proxy-start` / `proxy-stop` / `proxy-restart` | Start / stop / restart the local reverse proxy (`127.0.0.1:63600`) |
| `tunnel-start` / `tunnel-stop` / `tunnel-restart` | Start / stop / restart Cloudflare Tunnel |
| `tunnel-up` / `tunnel-down` | Start / stop the local reverse proxy and Cloudflare Tunnel together |
| `autostart-on` / `autostart-off` | Enable / disable logon autostart (writes `dsh-tunnel.vbs` to the Startup folder) |

### Install, update, and authorization

| Command | Description |
| --- | --- |
| `cf-install [force]` | Install / verify cloudflared; `force` redownloads |
| `cf-update` | Force-update cloudflared and restart a running tunnel automatically |
| `cf-align` | Switch the running tunnel to the locally installed cloudflared binary |
| `zn-install [force]` | Install / verify ZeroNews; `force` redownloads |
| `install <cf\|zn> [force]` | Unified install entry point |
| `update-check` | Check the latest versions of the plugin (npm) and cloudflared (GitHub) |
| `plugin-update` | Update the plugin itself through the DSH plugin manager |
| `cf-login` | Start `cloudflared tunnel login` |
| `zn-login` | Start `zeronews login` |

### Tokens, domains, and DSH Web

| Command | Description |
| --- | --- |
| `token-add <cf\|zn> <name> <value> [clientId]` | Save a tunnel token in the DSH credential store |
| `token-list` | List saved tokens (masked, including system entries) |
| `token-delete <cf\|zn> <name>` | Delete a token |
| `token-apply <cf\|zn> <name>` | Apply a ZeroNews token, or start a Cloudflare token tunnel |
| `domain-add <cf\|zn> <domain> <port> [type]` | Save a domain/port mapping; ZeroNews also creates the tunnel |
| `domain-list` | List domain mappings |
| `domain-delete <cf\|zn> <domain>` | Delete a domain mapping |
| `dsh-trust-host <host> [host…]` | Add hostnames to DSH trusted hosts (`trustedHosts`) |
| `dsh-public-url <https://domain>` | Set the DSH public URL (`publicUrl`) |
| `dsh-web-info` | Show the current DSH Web port and launch token |
| `web-token-add [code] <minutes>` | Add a 5-digit short token; omit or use `random` to generate, lifetime 1–43200 minutes |
| `web-token-list` | List short tokens (masked) and expiry |
| `web-token-delete <id>` | Delete a short token |
| `web-token-toggle <id> [on\|off]` | Enable / disable a short token |
| `web-token-renew <id> [minutes]` | Renew a short token from now |

## Files and privacy

The plugin writes only a few local state files and runtime scripts:

- `~/.dsh/dsh-web-info.json`: current DSH Web port and launch token for the local proxy.
- `~/.dsh/dsh-web-short-tokens.json`: web short tokens and expiry.
- `~/.dsh/dsh-web-short-secret`: cookie signing key for short-token auth.
- `~/.dsh/dsh-pairing-ips.json`: cached real source IPs of pairing requests (30-minute TTL).
- `~/.dsh/cloudflare-run/`: runtime proxy `dsh-origin-proxy.mjs`, launcher `start-dsh-tunnel.ps1`, and proxy logs (`proxy-out.log`, `proxy-err.log`).
- `%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup\dsh-tunnel.vbs`: logon autostart script (created when autostart is enabled).
- `~/.dsh/zeronews-run/config.yml`, `~/.cloudflared/config.yml`: ZeroNews / Cloudflare client configs.
- Tunnel tokens are stored in the DSH credential store, not in plugin config or this README.
- No telemetry; tokens are never sent to third-party services. Update checks only read public version info from the npm registry and GitHub Releases.

## Requirements

- Windows 10/11.
- DeepSeek Harness installed with this plugin's profile enabled.
- A Cloudflare or ZeroNews account (as needed).
- Installing CLI tools does not require administrator privileges.

## License

Fill in according to your release plan. 中文说明见 [README.zh.md](./README.zh.md)。
