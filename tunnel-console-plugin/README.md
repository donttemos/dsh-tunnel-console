# DSH Tunnel Console

> Manage intranet tunnels, access tokens, domain mappings, expiring web access codes, remote login links, pairing approvals, and signed-in devices from inside DeepSeek Harness (DSH).

![DSH Tunnel Console](./icon.png)

DSH Tunnel Console is a DSH bundle plugin. It brings Cloudflare Tunnel and ZeroNews authorization/tunnel management, together with the helpers needed for DSH Web access, into the plugin detail page and **Settings → DSH Tunnel Console**. No public IP is required, and you never need to manually look up the current port or launch token again.

## Features

- **One-click install**: downloads and verifies `cloudflared` and `zeronews` CLI tools and adds them to the user PATH. `cloudflared` falls back to `gh-proxy.com` when GitHub is unreachable.
- **One-click authorization**: starts `cloudflared tunnel login` and `zeronews login` from the panel.
- **Token management**: save, view, apply, and delete tunnel tokens in the DSH credential store; token values are never written into config files.
- **Domain management**: save domain/port mappings and create corresponding ZeroNews tunnels.
- **Status panel**: inspect executables, Cloudflare certificate, ZeroNews login state, saved tokens, and domains.
- **Web access sync**: writes the current DSH Web port and launch token to `~/.dsh/dsh-web-info.json` so the local reverse proxy can follow Host restarts. Also available via `/tunnel-console dsh-web-info`.
- **Web short tokens**: create 5-digit codes with a custom lifetime (random or custom), renew, disable, or delete them. When enabled with the local proxy, public visitors must enter a short token before reaching DSH.
- **Remote login long token**: reads the owner login link containing the Host launch token and copies it in one click; reusable until the Host restarts.
- **Pairing approvals**: displays pending browser pairing requests awaiting owner approval so you can check the pairing code and approve or deny without switching panels.
- **Device management**: view signed-in devices, types, presence, last login, and TLS status, and sign out other devices.

## Quick start

1. Install this directory as a DSH bundle in your profile (a local `link:` install works).
2. Enable `@local/tunnel-console` in DSH.
3. Open the plugin detail page or **Settings → DSH Tunnel Console**.
4. Install the clients, authorize, then add tokens and domain mappings.
5. For public DSH Web access, use Cloudflare Tunnel / the included reverse proxy; the plugin keeps the port and token state file up to date.
6. Read the long login token link and handle pairing requests from the Settings page. These operations require the current address to pass the Host trusted-host check and the browser to be signed in as owner.

Every UI action ultimately calls the same Host command:

```
/tunnel-console <action> [args]
```

## Commands

| Command | Description |
| --- | --- |
| `status` | Output JSON status of executables, certificate, tokens, and domains |
| `cf-install [force]` | Install / verify cloudflared; `force` redownloads |
| `zn-install [force]` | Install / verify ZeroNews; `force` redownloads |
| `install <cf\|zn> [force]` | Unified install entry point |
| `cf-login` | Start `cloudflared tunnel login` |
| `zn-login` | Start `zeronews login` |
| `token-add <cf\|zn> <name> <value> [clientId]` | Save a tunnel token in the DSH credential store |
| `token-list` | List saved tokens (masked) |
| `token-delete <cf\|zn> <name>` | Delete a token |
| `token-apply <cf\|zn> <name>` | Apply a ZeroNews token, or start a Cloudflare token tunnel |
| `domain-add <cf\|zn> <domain> <port> [type]` | Save a domain/port mapping; ZeroNews also creates the tunnel |
| `domain-list` | List domain mappings |
| `domain-delete <cf\|zn> <domain>` | Delete a domain mapping |
| `dsh-web-info` | Show the current DSH Web port and launch token |
| `web-token-add [code] <minutes>` | Add a 5-digit short token; omit or use `random` to generate |
| `web-token-list` | List short tokens (masked) and expiry |
| `web-token-delete <id>` | Delete a short token |
| `web-token-toggle <id> [on\|off]` | Enable / disable a short token |
| `web-token-renew <id> [minutes]` | Renew a short token from now |

## Files and privacy

The plugin writes only a few local state files:

- `~/.dsh/dsh-web-info.json`: current DSH Web port and launch token for the local proxy.
- `~/.dsh/dsh-web-short-tokens.json`: web short tokens and expiry.
- `~/.dsh/dsh-web-short-secret`: cookie signing key for short-token auth.
- Tunnel tokens are stored in the DSH credential store, not in plugin config or this README.
- No telemetry; tokens are never sent to third-party services.

## Requirements

- Windows 10/11.
- DeepSeek Harness installed with this plugin's profile enabled.
- A Cloudflare or ZeroNews account (as needed).
- Installing CLI tools does not require administrator privileges.

## License

Fill in according to your release plan. 中文说明见 [README.zh.md](./README.zh.md)。
