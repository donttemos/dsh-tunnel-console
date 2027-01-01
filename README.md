# DSH Tunnel Console

[中文说明](./README.zh.md)

> A DeepSeek Harness (DSH) plugin for intranet tunnels, one-click cloud tunnel bootstrap, service control, update checks, time-limited web access codes, remote login, pairing approvals, and signed-in devices.

![DSH Tunnel Console](./tunnel-console-plugin/icon.png)

DSH Tunnel Console is a DSH bundle plugin (npm package `dsh-tunnel-console`). It brings Cloudflare Tunnel and ZeroNews installation, authorization and tunnel management, plus the local reverse proxy, trusted-host sync, and time-limited public access gate needed for DSH Web, into the plugin detail page and **Settings → DSH Tunnel Console**.

**Current version: 1.2.28** (GitHub: <https://github.com/donttemos/dsh-tunnel-console>)

- **True short-token expiry (v1.2.28)**: short-token logins no longer exchange for a 30-day DSH cookie. Browsers only hold a session cookie bounded by the code's remaining lifetime, and every HTTP request and WebSocket handshake re-checks expiry/active state. Expired, disabled or deleted codes immediately reject existing sessions on the next request (`401 short-token-expired-or-invalid`). Renewing extends sessions; recreating the same code cannot revive old cookies (cookies are bound to entry id). Long-token and device-pairing sessions are unaffected.


- **Temporary links (v1.2.27)**: `temp-link-add [minutes] [note]` (default 30 min) generates shareable links `https://<primary-domain>/__temp/<secret>` via the “Temporary links” card (below Web access codes). Visitors receive only an `HttpOnly` session cookie (`dsh_temp`) and never see the long token or a 30-day `dsh-auth` cookie; upstream cookies stay in proxy memory and are injected per request (including WebSockets) with `dsh-auth` Set-Cookie stripped. Expiry, disable, or delete immediately revokes sessions (`401 temp-link-expired-or-invalid`). Commands: `temp-link-add` / `temp-link-list` / `temp-link-delete` / `temp-link-toggle` / `temp-link-renew`.


## Security fix in v1.2.26 (old long-token links)

Fixed old/rotated long-token links still letting a browser into the web app. Root cause: once a browser held an unexpired `dsh-auth` cookie, DSH's `authorizeIndex` answered `/?token=<anything>` with a 303 to `./` using the existing cookie, and the local proxy bypassed the short-token gate for any `?token=`. The proxy now verifies with constant-time comparison that a `token` query value exactly matches the current launch token published in `dsh-web-info.json` (and appears exactly once) before forwarding: stale, wrong, or repeated tokens get **401 `token-invalid-or-expired`** on both HTTP and WebSocket upgrades (and never bypass the short-token gate). Normal logged-in sessions visiting without `token` are unaffected.

## New users: one-click setup

On a fresh machine the whole flow is: **enter a public domain → choose Cloudflare or ZeroNews → click “Authorize & one-click configure” → finish login in the browser**.

1. Install and enable `dsh-tunnel-console` in DSH (see Installation below).
2. Open the plugin detail page or **Settings → DSH Tunnel Console**.
3. In the **One-click setup** card at the top, enter your public domain (e.g. `your-domain.example.com`), choose the provider, and click **Authorize & one-click configure**. A missing CLI is installed automatically.
4. Finish Cloudflare / ZeroNews authorization in the browser page that opens. Progress is shown live in the card; on success it displays `https://your-domain.example.com`.

After authorization, setup automatically:

- **Cloudflare**: adopts an existing Dashboard-managed tunnel that serves the domain (or creates a local tunnel plus DNS CNAME route); writes `~/.cloudflared/config.yml` and tunnel credentials; aligns remote ingress to the fixed proxy port `http://127.0.0.1:63600`; writes DSH `trustedHosts` / `publicUrl`; starts the local proxy and tunnel; enables logon autostart.
- **ZeroNews**: creates the domain mapping, starts the local proxy, writes DSH `trustedHosts` / `publicUrl`, and enables autostart.
- To sign in with a short token, generate a 5-digit time-limited token in the **Web short tokens** card; it is only one optional login method.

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
- **Updates**: the **Update check** card compares the latest npm plugin version and GitHub `cloudflared` release; it can update the plugin, update `cloudflared`, or switch the running binary version. After a plugin upgrade the plugin automatically detects and restarts a local proxy still running the old script so new behavior takes effect immediately.

## Three optional login methods: long token / short token / device pairing

> A user only needs any one of the three methods. Generating a short token never forces users with a long token, a paired device, or an existing DSH session to enter it.

- **Long token**: open the owner login link directly (`https://your-domain/?token=<long-token>`). Once DSH establishes its session, later requests pass via that DSH session.
- **Short token (optional, time-limited)**: in the **Web short tokens** card enter a 5-digit code (or leave blank for random) and a lifetime (1–43200 minutes). When an active short token exists, anonymous visitors opening the home page still see DSH's built-in login token and device pairing options, with the short-token form injected as a parallel choice; they can freely use either of the other two methods instead. A correct code runs the same login flow as the long token and yields full DSH access.
- **Device pairing authorization**: `/pairing/` paths are always available without a short token; after approval in the **Pairing requests** card the device receives its own DSH session.
- **Independent**: browsers already holding a DSH session (from long token, device pairing, or any short token login) pass directly for static assets, APIs, and WebSockets — they are never asked for a short token again.
- **Short-token lifetime**: after expiry, disable, or deletion, the code cannot be used for new short-token logins; existing DSH sessions and paired devices keep working like a long-token session.
- **No active short token**: the short-token form is not shown at all; anonymous visitors go straight to DSH's own login/pairing flow, and long-token links and device pairing work as usual.
- **Manage**: the Web short tokens card shows the full 5-digit code and supports renew, disable/enable, and delete. A short token is one of three methods, not the only public gate.

## Security hardening & diagnostics (P4)

- **Automatic Cookie `Secure`**: when accessed from the outside over HTTPS (`CF-Visitor` or `X-Forwarded-Proto`), the local proxy adds `; Secure` to both `dsh_short` and upstream DSH `Set-Cookie` headers, preventing cookie leaks over accidental `http://` links. Plain local loopback HTTP is unaffected.
- **Redacted diagnostics bundle**: click “Export diagnostics (redacted)” in Advanced / Runtime config, or run `diagnostics-export`. Exports a JSON containing version, protocol settings, health summary, recent health events, active-connection colos, proxy log tail and config summary with all tokens, `token=` params, cookies and long encoded strings stripped.

## LAN free access (dynamic HTTP proxy, v1.2.18)

- **Host-direct vs remote & LAN proxy self-update (v1.2.22)**: on the host machine itself (loopback hostname or Desktop `<webview>`), sidebar private addresses are rewritten to direct `http://127.0.0.1:port` without tunnel or unwanted `https://`. For remote browsers, interception uses the universal `enterUrl` ticket-to-cookie redirect compatible with older running LAN proxies. The plugin now automatically restarts a running LAN proxy process when `dsh-lan-proxy.mjs` on disk is newer than the process start time.


- **Sidebar browser direct input (v1.2.21)**: type `127.0.0.1:3000`, `localhost:8080`, `192.168.x.x:port` (fullwidth colon supported) directly into DSH's right-hand “Browser” panel and press Enter — it opens through the LAN tunnel automatically. Implemented by intercepting the sidebar form submit in capture phase in our client half, obtaining a `lan-link` (`goUrl` 302-to-cookie link), writing it into the React-controlled input and triggering native navigation. Public URLs and Desktop `<webview>` are untouched; toggle available in the card.


- **Custom LAN entry domain (v1.2.20)**: `lan.<domain>` is not fixed. Edit the “LAN entry domain” field on the card (or run `lan-domain-set <prefix|full-domain> [parent-domain]`): use a short prefix (`lan-pc` → `lan-pc.<parent>`), specify a parent domain (`lan-domain-set vpn example.com`), or a full hostname inside an authorized Cloudflare zone (`inner.example.com`). Setting it automatically configures DNS CNAME and ingress, still refusing to overwrite conflicting records, and keeping all current and historical LAN domains out of `trustedHosts`.

### LAN portal (v1.2.19): open once, browse without per-site input

- **Authenticate once**: click **“Open LAN portal (no per-site input)”** (or run `lan-portal`) to exchange a one-time ticket for a session cookie (secondary HMAC ceiling defaults to 120 min, with DSH session cookie re-verified every 3s — logout or host restart revokes immediately).
- **Browser-like address bar**: type `192.168.1.50:8080` or `127.0.0.1:3000/admin` and press Enter. It goes through `/go?to=` (302 to `/http/<host>:<port>/...` with **no token in the URL** — cookie authenticates).
- **Auto-discovery + favorites**: the portal lists common listening service ports on the host automatically (45s cache), with one-click cards, plus localStorage “Recent” and “Favorites (☆)”. The plugin card also shows one-click chips for discovered ports. Any valid `__dsh_lan` request also plants a `dsh_lan` session cookie automatically.

New commands: `lan-portal` (owner-only portal ticket URL) and `lan-discover [force]`.

Implements `docs/lan-access-design.zh.md` (Plan B: one fixed ingress + local dynamic proxy). Since v1.2.10–v1.2.17 were taken by other plan items, this ships as **1.2.18** with the exact command names from the spec.

- **Design**: a single `lan.<domain>` CNAME and ingress rule pointing to local `dsh-lan-proxy.mjs` (default `127.0.0.1:63601`). Target URLs are encoded in the path: `https://lan.<domain>/http/<host>:<port>/<path>?__dsh_lan=<token>` — no per-service DNS.
- **Session-bound security**: `lan-link` issues tokens only for authenticated `owner` peers (`auth: "required"`); HMAC-SHA256 tokens (5–15 min) are checked both locally with `timingSafeEqual` and per-request against the plugin's loopback-only verify channel (`127.0.0.1` ephemeral port in `lan-verify.json`) against live DSH session state. Host restart, token rotation or DSH logout invalidates links (3s cached live-cookie re-check via `connection.authentication`; independent of request-scoped `peer.signal`). One-time 30s tickets exchange for `HttpOnly; Secure; SameSite=None` cookies.
- **Private-network only**: RFC1918 / loopback / link-local (excluding `169.254.169.254` metadata) and ULA/link-local IPv6. Hostnames must resolve entirely to private IPs; public targets get `403 external-target-not-allowed`, loop targets `400 invalid-target`. `lan.<domain>` is never added to `trustedHosts`.
- **Rewriting & protocols**: strips inbound cookies, rewrites Host, injects `<base>` into HTML, rewrites `Location` and `Set-Cookie` Path, strips `X-Frame-Options` and CSP `frame-ancestors`; supports WebSocket upgrades and SSE streaming, with multi-IP connect failover.
- **Non-destructive**: conflicting DNS records or non-matching ingress services are warned about and never overwritten. Autostart launcher starts both proxies when LAN proxy is enabled.
## Third-party plugin `trustedHosts` sync

- `setup` / `proxy-generate` / `dsh-trust-host` / `domain-primary` sync public domains into DSH `connection.trustedHosts` and into other plugins that declare a `trustedHosts` array in their config schema (such as `dsh-connect-workbuddy`), preserving each plugin's existing settings — preventing `403 {"error":"host-not-trusted"}` on remote data endpoints.
- **Plugins without `trustedHosts` are untouched**: detection checks the runtime resolved config (`effectiveConfig`) and explicit config for the declared field; plugins that do not declare it are never written.
- Synced plugin ids are returned in `status.trustedHostsSync.syncedPlugins`, shown below the home setup card, and write errors are reported in `status.trustedHostsSync.pluginErrors`.

## Multi-domain policy (P3)

- **Primary domain selection** (`status.primaryDomain`): ① explicit `primaryDomain` chosen with “Set primary” / `domain-primary <domain>` → ② first saved Cloudflare `https` mapping → ③ first local `config.yml` hostname.
- **`trustedHosts` union, single `publicUrl`**: all known Cloudflare domains are merged into `connection.trustedHosts` (and third-party `trustedHosts`); `publicUrl` is bound to the primary domain, and the home card public URL always shows the same primary domain.
- **All domains in ingress**: local `config.yml` (for stock `token:` configs, only missing `hostname` rules are appended; `token`/`protocol` are untouched) and managed remote ingress are filled with every CF domain pointing to `http://127.0.0.1:63600`, preserving other rules and the `http_status:404` catch-all.
- **Health & self-heal are per tunnel**: edge connections belong to a tunnel, so all domains on one tunnel share connection health, self-heal and alerts; the local-entry reachability probe checks the primary domain. Deleting the primary domain falls back to the remaining one and updates `publicUrl`.

## ZeroNews health capabilities (P2)

- `zeronews status --json` exposes `login`, `connected`, and `endpoint_count`. The health card in ZeroNews mode shows login state, cloud link state, mappings, last pong, and process status — never a fabricated edge-connection count.
- ZeroNews has no `http2`/`quic` protocol switch (buttons hidden).
- **Real process-level self-heal**: `zeronews reload` when logged-in but offline, `zeronews start` when the process is down; logged-out state only prompts for login and **never self-heals**. If ZeroNews CLI is missing, the UI states self-heal is unsupported instead of showing a fake switch.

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

- **Tunnel health & protocol (v1.2.9)**:
  - Low-frequency checks of active edge connections (from Cloudflare's tunnel `connections` list, excluding `is_pending_reconnect`, plus colo codes and status).
  - **Protocol detection & switch**: detects the actual transport protocol from cloudflared's `Registered tunnel connection` log lines and switches between `HTTP/2` (preferred default), `QUIC`, and `Auto`. Switching writes `protocol:` in local `config.yml` (preserving `logfile`, `ingress`, etc.) and sets `TUNNEL_TRANSPORT_PROTOCOL` so `--token` tunnels use it too, then restarts the tunnel.
  - `renderCloudflareConfig()` writes `protocol: http2` in newly generated `config.yml`.
  - **Self-healing & alerts**: process exit or persistent loss of active connections raises a dismissible alert; with self-healing enabled, 2 consecutive failed checks restart the tunnel. If repeated restarts do not bring active connections back, the transport protocol falls back (`http2` ↔ `quic`, at most once per 30 minutes). A **60-second post-restart grace window** prevents restart loops while precheck and edge registration finish.
  - **Stock config support (P0)**: a `config.yml` with only `token:` (no `tunnel:` and no DSH credential entry) is decoded to resolve `accountId`/`tunnelId` and enrolled into health monitoring and self-healing, without changing its token, ingress, or protocol lines. `setup` enables `autoHeal` on success (can be turned off).
  - **Local-entry separation (P1)**: low-frequency short-timeout probe of `https://<primary-domain>` from this machine (`localEntryReachable` / `localEntryError`). If the tunnel is healthy but the local machine cannot reach the entry, the UI reports a local network/DNS routing issue and self-heal does **not** restart the tunnel.
  - **Performance safeguards**: healthy checks run **every 5 minutes** by default. Normal UI refreshes and `status` calls only read the cached snapshot and **never trigger health-check API calls**; failed checks retry at 30s only during an active incident. First check runs 20s after load, timers are `unref`'d and cleared on disposal. The logon launcher uses the chosen protocol as well.
- **One-click setup wizard**: status exposes `setup: { pending, provider, domain, step, message, error, url }`; the client polls progress and shows the success URL or actionable errors (authorization timeout, domain outside authorized zone, DNS conflicts, etc.).
- **Service control**: control the local reverse proxy, Cloudflare Tunnel and autostart in one place. Runtime scripts are embedded in the npm package and generated into `~/.dsh/cloudflare-run`.
- **Event-driven port tracking**: writes the current DSH Web port and launch token to `~/.dsh/dsh-web-info.json`; the proxy follows DSH restarts immediately via file watching plus a loopback push, without periodic polling.
- **Managed tunnels**: detects/adopts Dashboard-managed tunnel tokens; token-mode processes can be recognized, stopped and restarted; `cf-import-token` imports an existing managed token.
- **Remote ingress alignment**: a managed tunnel's remote ingress is changed to `http://127.0.0.1:63600` while preserving other hostname rules and `originRequest` (idempotent). Complete `config.yml` files are never overwritten; old configs are backed up.
- **Hostname display**: resolves the public hostname from saved domain mappings → local `config.yml` ingress → Cloudflare remote ingress (60s cache), so token-mode tunnels without a local `ingress:` section still show their domain.
- **Trusted Host / Origin & real client IP**: `trustedHosts` / `publicUrl` are written back automatically (inherited defaults preserved); the proxy keeps the public `Host` authority and uses `CF-Connecting-IP` for pairing-approval source IPs.
- **Client install & update**: downloads `cloudflared` / `zeronews` and adds them to user PATH; `cloudflared` falls back to `gh-proxy.com` when GitHub is unreachable; a running tunnel can switch to the installed binary.
- **Update check**: background checks of npm plugin and GitHub `cloudflared` versions with one-click plugin update, `cloudflared` update, or running-version switch.
- **Remote login long token**: reads the owner login link containing the Host launch token and copies it; reusable until the Host restarts. Opening the long-token link publicly works directly without a short token.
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
| `tunnel-health-check` | Run one on-demand tunnel health and protocol check now |
| `protocol-switch <http2\|quic\|auto>` | Switch transport protocol and restart the tunnel (updates `config.yml` and runtime env) |
| `autoheal-on` / `autoheal-off` | Enable / disable self-healing restarts and protocol fallback |
| `alert-clear` | Mark the current tunnel alert as acknowledged |
| `domain-primary <domain>` | Explicitly set the primary domain (syncs trustedHosts, ingress and publicUrl) |
| `diagnostics-export` | Export a redacted diagnostics JSON bundle (no tokens, cookies or secrets) |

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
| `web-token-add [code\|random] <minutes>` | Add / generate a 5-digit time-limited short token (1–43200 minutes); the UI accepts a custom code or generates randomly when left blank |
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
