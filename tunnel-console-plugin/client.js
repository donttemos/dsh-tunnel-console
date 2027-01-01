window.__ModuleLoader__.load({
  id: '@local/tunnel-console',
  factory(require) {
    const React = require('react')
    const { useState, useEffect, useCallback, useSyncExternalStore } = React
    const h = React.createElement

    const DICT = {
  "en": {
    "errorPrefix": "Error: ",
    "done": "Done",
    "refresh": "Refresh",
    "readFailed": "Read failed",
    "operationFailed": "Operation failed",
    "commandFailed": "Command failed",
    "noSessionCmd": "No active session found; cannot run the command",
    "unknown": "Unknown",
    "unknownDevice": "Unknown device",
    "remoteTitle": "Remote login long token",
    "remoteSub": "Reads the owner login link containing the Host launch token; reusable until the Host restarts.",
    "remoteNoService": "Remote connection service is unavailable on this page. Make sure you are signed in as owner and this address is a trusted host.",
    "remoteReading": "Reading…",
    "remoteRefreshLink": "Refresh link",
    "remoteCopyLink": "Copy long-token link",
    "remoteCopied": "Long-token link copied",
    "remoteCopyFailed": "Error: copy failed, ",
    "remoteNoLoginUrl": "Remote connection service returned no login link",
    "remoteCannotRead": "Could not read the long-token link.",
    "remoteLoading": "Reading the long-token link…",
    "remoteHint": "The link is provided only to an owner on a trusted host address.",
    "pairTitle": "Pairing requests",
    "pairSub": "Review browser pairing requests awaiting owner approval and check the pairing code before deciding.",
    "pairNoService": "Pairing service is unavailable on this page. Make sure you are signed in as owner.",
    "pairServiceUnavailable": "Error: pairing approval service is unavailable",
    "pairApprove": "Approve",
    "pairDeny": "Deny",
    "pairConfirm": "{label} pairing code {code}? Approving grants the requester full owner access.",
    "pairApproveFailed": "Approval failed",
    "pairApproveOk": "{label} succeeded{outcome}",
    "pairApprovedMsg": "{label} pairing request {code}",
    "pairProcessing": "Working…",
    "pairIp": "IP: {ip}",
    "pairRemaining": "{sec}s left",
    "pairSource": "Source: {source}",
    "pairCannotRead": "Could not read pairing requests.",
    "pairEmpty": "No pending pairing requests.",
    "pairHint": "Approving grants full owner access. Always check the pairing code shown on the requester's screen.",
    "deviceTitle": "Device management",
    "deviceSub": "View signed-in devices and sign out other devices.",
    "deviceRefresh": "Refresh devices",
    "deviceLoading": "Loading device list…",
    "deviceFailed": "Could not load the device list. Click “Refresh devices” to retry.",
    "deviceConfirmLogout": "Sign out “{name}”? That device will need to be authorized again.",
    "deviceNoService": "Error: device hub service is unavailable",
    "deviceRequestFailed": "Request failed",
    "deviceRejected": "Sign-out rejected: {reason}",
    "devicePartialFailed": "Error: some credentials could not be revoked ({issuers})",
    "deviceLoggedOut": "Device signed out",
    "deviceThDevice": "Device",
    "deviceThKind": "Type",
    "deviceThStatus": "Status",
    "deviceThLastLogin": "Last login",
    "deviceThSecure": "Security",
    "deviceThActions": "Actions",
    "deviceCurrent": "Current",
    "devicePhone": "Phone",
    "deviceBrowser": "Browser",
    "deviceDesktop": "Desktop",
    "deviceKindUnknown": "Unknown",
    "deviceStatusPending": "Pending pairing",
    "deviceStatusPreparing": "Preparing",
    "deviceStatusOnline": "Online",
    "deviceStatusOffline": "Offline",
    "deviceTls": "TLS",
    "deviceNonTls": "Non-TLS",
    "deviceLogout": "Sign out",
    "deviceEmpty": "No signed-in devices.",
    "deviceHint": "Signing out revokes that device's access credentials. Pending devices must finish authorization first.",
    "statusTitle": "Runtime status",
    "cfInstalled": "CF installed",
    "cfNotInstalled": "CF not installed",
    "cfAuthorized": "CF certificate authorized",
    "cfNotAuthorized": "CF certificate not authorized",
    "znInstalled": "ZeroNews installed",
    "znNotInstalled": "ZeroNews not installed",
    "znAuthorized": "ZeroNews authorized",
    "znNotAuthorized": "ZeroNews not signed in",
    "statusWebPort": "DSH Web port",
    "statusLaunchToken": "DSH launch token",
    "statusTunnelId": "CF tunnel ID",
    "statusCertPath": "Certificate path",
    "statusZnClient": "ZeroNews client",
    "statusZnState": "ZeroNews status",
    "installTitle": "Install clients",
    "installCf": "Install / update CF",
    "installZn": "Install / update ZeroNews",
    "installHint": "Install / update CF verifies the latest release and restarts the running tunnel if needed. Use /tunnel-console cf-install force to force a reinstall.",
    "updateTitle": "Update check",
    "updateSub": "Compare the installed plugin/cloudflared with npm and GitHub releases.",
    "updateCheck": "Check updates",
    "updatePluginNow": "Update plugin now",
    "updateCfNow": "Update CF now",
    "updateChecking": "Checking…",
    "updatePlugin": "Plugin (npm)",
    "updateRunning": "running",
    "updateUpToDate": "Up to date",
    "updateAvailable": "Update available",
    "updateFailed": "Check failed",
    "updateRunningOutdated": "Running version outdated",
    "updateSyncRunning": "Switch running CF",
    "advancedShow": "Advanced / Diagnostics",
    "advancedHide": "Hide diagnostics",
    "hlTitle": "Tunnel health & protocol",
    "hlSub": "Low-frequency active connection checks, protocol switching, self-healing and alerts.",
    "hlHealthy": "Healthy",
    "hlRecovering": "Connecting…",
    "tempTitle": "Temporary links",
    "tempSub": "Share a time-limited link that opens the app directly without exposing the long token. Expiry, disable or delete revokes active sessions immediately.",
    "tempMinutesLabel": "Valid for (min)",
    "tempP15": "15 min",
    "tempP30": "30 min",
    "tempP60": "1 hour",
    "tempP1D": "1 day",
    "tempNotePlaceholder": "Optional note (e.g. demo for colleague)",
    "tempGenerate": "Generate temporary link",
    "tempLinkCreated": "Temporary link generated — copy and share it before it expires",
    "tempLinkCopied": "Temporary link copied to clipboard",
    "tempExpiresAt": "Expires at",
    "tempCopyBtn": "Copy link",
    "tempCopiedBtn": "Copied",
    "tempOpenBtn": "Open",
    "tempThNote": "Note",
    "tempThExpires": "Expires (remaining)",
    "tempThStatus": "Status",
    "tempUsable": "Active",
    "tempExpired": "Expired",
    "tempDisabled": "Disabled",
    "tempRenewBtn": "Extend 30m",
    "tempDisableBtn": "Disable",
    "tempEnableBtn": "Enable",
    "tempDeleteBtn": "Delete",
    "tempDeleteConfirm": "Delete this temporary link? Sessions opened through it will be terminated immediately.",
    "tempEmpty": "No temporary links yet",
    "tempHint": "Visitors only get a session-scoped HttpOnly cookie and never see your long token. Once the link expires, is disabled or deleted, sessions opened through it stop working on their next request.",
    "svcProbeFailed": "Probe timeout (unknown)",
    "lanTitle": "LAN Free Access",
    "lanBarDirectLabel": "Sidebar browser direct input: type private address and press Enter",
    "lanBarDirectHint": "In the right “Browser” panel type 127.0.0.1:3000, localhost:8080 or 192.168.x.x:port (fullwidth colon also accepted) and press Enter — it opens through the tunnel automatically. Public sites are not affected.",
    "lanDomainLabel": "LAN entry domain:",
    "lanDomainSetBtn": "Set domain",
    "lanDomainHint": "Enter a prefix (e.g. lan-pc) or full hostname in an authorized zone.",
    "lanOpenPortal": "Open LAN portal (no per-site input)",
    "lanOpenPortalHint": "One click: browse any private address or click discovered services freely.",
    "lanPortalOpenedHint": "LAN portal opened ({host}) — session cookie active, enter addresses freely.",
    "lanDiscoveredLabel": "Discovered listening ports on this machine (one-click open):",
    "lanGenerateOnly": "Create link only",
    "lanSub": "One click: browse any private address or click discovered services freely.",
    "lanProxyRunning": "LAN proxy running",
    "lanNotConfigured": "LAN entry not configured",
    "lanPlaceholder": "http://127.0.0.1:3000 or 192.168.1.50:8080/admin",
    "lanGenerateOpen": "Generate & open",
    "lanCopy": "Copy link",
    "lanCopied": "LAN access link copied",
    "lanCopiedShort": "Copied",
    "lanNeedInput": "Enter a private service URL first",
    "lanGeneratedHint": "Link valid for {min} min, bound to your current DSH login session. Signing out or restarting the host revokes it.",
    "lanPasteSidebarHint": "Paste the link into the DSH sidebar browser address bar, or click Generate & open to launch in a tab.",
    "lanSetupBtn": "Configure lan entry",
    "lanRestart": "Restart proxy",
    "lanStart": "Start proxy",
    "lanStop": "Stop proxy",
    "lanRotate": "Rotate secret",
    "lanRotateConfirm": "Rotate local LAN proxy signing secret? All existing LAN links and tickets will stop working immediately.",
    "lanRisk": "Security: tokens are HMAC-signed and bound to your live DSH owner session, and targets are restricted to private IP ranges only (public targets return 403). Keep links private and consider adding Cloudflare Access.",
    "diagExport": "Export diagnostics (redacted)",
    "diagExported": "Redacted diagnostics JSON downloaded (no tokens included)",
    "domainPrimaryShort": "Primary",
    "domainSetPrimary": "Set primary",
    "hlSubZn": "ZeroNews login, cloud connection and endpoint health (edge connections / protocol switching not provided).",
    "hlHealNa": "Self-heal N/A",
    "hlZnLogin": "Login",
    "hlLoggedIn": "Logged in",
    "hlNotLoggedIn": "Not logged in",
    "hlZnConnected": "Cloud link",
    "hlConnected": "Connected",
    "hlNotConnected": "Offline",
    "hlZnEndpoints": "Mappings",
    "hlZnLastPong": "Last pong",
    "hlEnableHealZn": "Enable reconnect heal",
    "hlSelfHealUnsupported": "Self-healing unavailable (ZeroNews CLI not found) — status reporting only.",
    "hlLocalEntry": "Local entry reachability",
    "hlLocalOk": "Reachable",
    "hlLocalBad": "Unreachable (local network/DNS)",
    "hlLocalUnknown": "Not probed",
    "hlLocalHint": "Tunnel itself is healthy and will NOT be restarted by self-heal; local access failure is likely local network routing or DNS resolving to an unreachable edge IP.",
    "syncedTrustedPlugins": "Plugins with synced trustedHosts",
    "hlDown": "Disconnected",
    "hlDegraded": "Degraded",
    "hlUnconfigured": "Not configured",
    "hlUnknown": "Unknown / unchecked",
    "hlAutoHeal": "Self-heal",
    "hlOn": "on",
    "hlOff": "off",
    "hlAlert": "Tunnel alert",
    "hlAck": "Acknowledge",
    "hlConnections": "Active connections",
    "hlProtocolNow": "Running protocol",
    "hlActual": "actual",
    "hlPreferred": "Preferred",
    "hlSwitchLabel": "Protocol:",
    "hlProtoAuto": "Auto",
    "hlCheckNow": "Check now",
    "hlEnableHeal": "Enable self-heal",
    "hlDisableHeal": "Disable self-heal",
    "hlDetail": "Details",
    "hlLess": "Less",
    "hlLastCheck": "Last checked",
    "hlCadence": "Checked every {min} min when healthy; cached snapshot only during normal refresh",
    "hlApiNote": "Note",
    "hlProcess": "Process",
    "hlRestarts": "Self-heal restarts",
    "setupTitle": "One-click setup",
    "setupSub": "Choose a provider, enter your public domain, and finish authorization in the browser. The proxy, tunnel, DNS/ingress, DSH trusted host and autostart are configured automatically.",
    "setupPlatform": "Provider",
    "setupDomain": "Public domain",
    "setupButton": "Authorize & one-click configure",
    "setupBusy": "Starting…",
    "setupInProgress": "In progress",
    "setupWorking": "Waiting for authorization…",
    "setupFailed": "Setup failed",
    "setupDone": "Setup complete",
    "authTitle": "One-click authorization",
    "authCf": "CF authorization",
    "authZn": "ZeroNews authorization",
    "authHint": "Authorization opens the provider console in your browser; click Refresh when done.",
    "shortTitle": "Web short tokens",
    "shortSub": "Optional time-limited access method: a 5-digit short token works like the long token (lifetime 1–43200 minutes). Long-token links, device pairing, and existing DSH sessions do not need a short token.",
    "shortCode": "5-digit code",
    "shortPlaceholder": "Leave blank to generate",
    "shortRandom": "Generate",
    "shortMinutes": "Lifetime (minutes)",
    "shortAdd": "Add short token",
    "shortThCode": "Code",
    "shortThDuration": "Lifetime",
    "shortThExpires": "Expires",
    "shortThStatus": "Status",
    "shortMinutesText": "{n} min",
    "shortNever": "Never",
    "shortExpired": "Expired",
    "shortActive": "Active",
    "shortDisabled": "Disabled",
    "shortRenew": "Renew",
    "shortEnable": "Enable",
    "shortDisable": "Disable",
    "shortDelete": "Delete",
    "shortEmpty": "No web short token yet. It is one optional login method; long-token links and device pairing work without it. Once added, anonymous visitors opening the home page can enter the short token.",
    "shortHint": "Short tokens are optional. The gate only challenges anonymous visitors when a short token is active; browsers already signed in through a long token, device pairing, or DSH session are never asked for one. Expired, disabled, or deleted tokens cannot be used for new logins; existing DSH sessions keep working.",
    "tokenTitle": "Token management",
    "tokenSub": "Read-only list of saved tokens (masked).",
    "tokenPlatform": "Platform",
    "tokenName": "Name",
    "tokenValue": "Token",
    "tokenPlaceholder": "Paste token",
    "tokenClientId": "Client ID (optional)",
    "tokenSave": "Save token",
    "tokenSystem": "System",
    "tokenApply": "Apply",
    "tokenDelete": "Delete",
    "tokenEmpty": "No tokens. You can also paste a tunnel token after authorizing.",
    "domainTitle": "Domain / port mappings",
    "domainName": "Domain",
    "domainPort": "Local port",
    "domainType": "Type",
    "domainAdd": "Add mapping",
    "domainDelete": "Delete",
    "domainEmpty": "No domain mappings.",
    "noMainSession": "No recognizable main session on this page; open a conversation and try again."
    ,"headerDesc": "Manage Cloudflare / ZeroNews tunnels, tokens, access codes and signed-in devices from one console."
    ,"svcTitle": "Tunnel services"
    ,"svcSub": "Status and manual switches for the local proxy, Cloudflare Tunnel and logon autostart."
    ,"svcProxy": "Origin proxy (63600)"
    ,"svcCloudflared": "Cloudflare Tunnel"
    ,"svcAutostart": "Logon autostart"
    ,"svcRunning": "Running"
    ,"svcStopped": "Stopped"
    ,"svcOccupied": "Port occupied"
    ,"svcEnabled": "Enabled"
    ,"svcDisabled": "Disabled"
    ,"svcTargetPort": "DSH target port"
    ,"svcHostname": "Public hostname"
    ,"svcStartupScript": "Startup script"
    ,"svcStart": "Start"
    ,"svcStop": "Stop"
    ,"svcEnable": "Enable"
    ,"svcDisable": "Disable"
    ,"svcRestart": "Restart"
    ,"svcStartAll": "Start all"
    ,"svcStopAll": "Stop all"
    ,"svcBusy": "Working…"
    ,"svcRefresh": "Refresh"
    ,"svcHint": "Stopping the proxy or tunnel interrupts public access until started again. The proxy follows DSH's port automatically after a Host restart."
    ,"svcGenerate": "Generate runtime proxy config"
    ,"svcImportToken": "Import tunnel token"
    ,"runtimeTitle": "Runtime config (diagnostics)"
    ,"runtimeSub": "Diagnostics: regenerate the runtime proxy script, config.yml and tunnel credentials."
    ,"svcImportTokenPrompt": "Paste the Cloudflare Dashboard-managed tunnel token. It will be saved to local DSH credentials; config.yml is generated and remote ingress is aligned to 127.0.0.1:63600."
    ,"svcImportTokenPlaceholder": "粘贴 Cloudflare 托管隧道 Token（Dashboard → Networks → Tunnels → 安装连接器）"
    ,"svcManagedToken": "Dashboard-managed (token)"
    ,"svcGenerateHint": "Bootstraps the runtime: proxy script/launcher, ~/.cloudflared config.yml + credentials, adopts managed tunnels and aligns remote ingress to 127.0.0.1:63600, writes trustedHosts/publicUrl and enables autostart."
    ,"svcScriptMissing": "proxy script missing / outdated"
    ,"svcShortTokens": "Web access codes"
    ,"svcPublicUrl": "Public URL"
    ,"svcNone": "None"
  },
  "zh": {
    "errorPrefix": "错误：",
    "done": "完成",
    "refresh": "刷新",
    "readFailed": "读取失败",
    "operationFailed": "操作失败",
    "commandFailed": "命令执行失败",
    "noSessionCmd": "未找到当前会话，无法执行命令",
    "unknown": "未知",
    "unknownDevice": "未知设备",
    "headerDesc": "在一个面板中管理 Cloudflare / ZeroNews 隧道、令牌、访问验证码和已登录设备。",
    "svcTitle": "内网穿透服务开关",
    "svcSub": "查看本机反向代理、Cloudflare Tunnel 和开机自启状态，并可手动启动 / 停止。",
    "svcProxy": "本机反向代理（63600）",
    "svcCloudflared": "Cloudflare Tunnel",
    "svcAutostart": "开机自启",
    "svcRunning": "运行中",
    "svcStopped": "已停止",
    "svcOccupied": "端口被占用",
    "svcEnabled": "已启用",
    "svcDisabled": "未启用",
    "svcTargetPort": "DSH 目标端口",
    "svcHostname": "公网域名",
    "svcStartupScript": "自启脚本",
    "svcStart": "启动",
    "svcStop": "停止",
    "svcEnable": "启用",
    "svcDisable": "停用",
    "svcRestart": "重启",
    "svcStartAll": "全部启动",
    "svcStopAll": "全部停止",
    "svcBusy": "处理中…",
    "svcRefresh": "刷新",
    "svcHint": "停止代理或隧道会中断公网访问，需重新开启；Host 重启后代理会自动跟随新的 DSH 端口。",
    "svcGenerate": "生成运行代理配置",
    "svcImportToken": "导入隧道 Token",
    "runtimeTitle": "运行配置（诊断）",
    "runtimeSub": "诊断：重新生成运行代理脚本、config.yml 与隧道凭据。",
    "svcImportTokenPrompt": "粘贴 Cloudflare 托管隧道 Token。将保存到本机 DSH 凭据，生成 config.yml，并把远端 ingress 对齐到固定代理端口 127.0.0.1:63600。",
    "svcImportTokenPlaceholder": "粘贴 Cloudflare 托管隧道 Token（Dashboard → Networks → Tunnels → 安装连接器）",
    "svcManagedToken": "Dashboard 托管（token）",
    "svcGenerateHint": "补齐运行环境：生成代理脚本、cloudflared config.yml 与本机凭据，自动接管托管隧道并对齐远端 ingress 到 127.0.0.1:63600，写回 trustedHosts/publicUrl 并启用开机自启。",
    "svcScriptMissing": "代理脚本缺失或已过期",
    "svcShortTokens": "网页短令牌",
    "svcPublicUrl": "公网入口",
    "svcNone": "无",
    "remoteTitle": "远程登录长令牌",
    "remoteSub": "读取 owner 登录链接，其中包含 Host 启动令牌；Host 重启前可重复使用。",
    "remoteNoService": "当前页面无法访问远程连接服务，请确认已登录 owner 且该地址为可信主机。",
    "remoteReading": "读取中",
    "remoteRefreshLink": "刷新链接",
    "remoteCopyLink": "复制长令牌链接",
    "remoteCopied": "长令牌链接已复制",
    "remoteCopyFailed": "错误：复制失败，",
    "remoteNoLoginUrl": "远程连接服务未返回登录链接",
    "remoteCannotRead": "无法读取长令牌链接。",
    "remoteLoading": "正在读取长令牌链接…",
    "remoteHint": "只有 owner 且访问地址通过可信 Host 检查时，远程连接服务才会提供该链接。",
    "pairTitle": "配对申请",
    "pairSub": "查看等待 owner 批准的浏览器配对申请，并核对配对码后决定。",
    "pairNoService": "当前页面无法访问配对申请服务，请确认已登录 owner。",
    "pairServiceUnavailable": "错误：配对审批服务不可用",
    "pairApprove": "批准",
    "pairDeny": "拒绝",
    "pairConfirm": "{label}配对码 {code}？批准后将授予对方完整 owner 访问权限。",
    "pairApproveFailed": "审批失败",
    "pairApproveOk": "{label}成功{outcome}",
    "pairApprovedMsg": "{label}配对申请 {code}",
    "pairProcessing": "处理中",
    "pairIp": "IP：{ip}",
    "pairRemaining": "剩余 {sec} 秒",
    "pairSource": "来源：{source}",
    "pairCannotRead": "无法读取配对申请。",
    "pairEmpty": "暂无待批准的配对申请。",
    "pairHint": "批准会授予对方完整 owner 访问权限，请务必核对申请者屏幕上显示的配对码。",
    "deviceTitle": "设备管理",
    "deviceSub": "查看已登录设备，并让其他设备退出登录。",
    "deviceRefresh": "刷新设备",
    "deviceLoading": "正在读取设备列表…",
    "deviceFailed": "无法读取设备列表，请点“刷新设备”重试。",
    "deviceConfirmLogout": "确定要让「{name}」退出登录吗？该设备需要重新授权才能访问。",
    "deviceNoService": "错误：设备管理服务不可用",
    "deviceRequestFailed": "请求失败",
    "deviceRejected": "退出被拒绝：{reason}",
    "devicePartialFailed": "错误：部分凭据撤销失败（{issuers}）",
    "deviceLoggedOut": "设备已退出登录",
    "deviceThDevice": "设备",
    "deviceThKind": "类型",
    "deviceThStatus": "状态",
    "deviceThLastLogin": "最近登录",
    "deviceThSecure": "安全",
    "deviceThActions": "操作",
    "deviceCurrent": "当前",
    "devicePhone": "手机",
    "deviceBrowser": "浏览器",
    "deviceDesktop": "桌面",
    "deviceKindUnknown": "未知",
    "deviceStatusPending": "待配对",
    "deviceStatusPreparing": "准备中",
    "deviceStatusOnline": "在线",
    "deviceStatusOffline": "离线",
    "deviceTls": "TLS",
    "deviceNonTls": "非 TLS",
    "deviceLogout": "退出登录",
    "deviceEmpty": "暂无已登录设备。",
    "deviceHint": "退出登录会撤销该设备的访问凭据；正在配对的设备需先完成授权。",
    "statusTitle": "运行状态",
    "cfInstalled": "CF 已安装",
    "cfNotInstalled": "CF 未安装",
    "cfAuthorized": "CF 证书 已授权",
    "cfNotAuthorized": "CF 证书 未授权",
    "znInstalled": "ZeroNews 已安装",
    "znNotInstalled": "ZeroNews 未安装",
    "znAuthorized": "ZeroNews 已授权",
    "znNotAuthorized": "ZeroNews 未登录",
    "statusWebPort": "DSH Web 端口",
    "statusLaunchToken": "DSH 启动令牌",
    "statusTunnelId": "CF 隧道 ID",
    "statusCertPath": "证书路径",
    "statusZnClient": "ZeroNews 客户端",
    "statusZnState": "ZeroNews 状态",
    "installTitle": "安装客户端",
    "installCf": "安装 / 更新 CF",
    "installZn": "安装 / 更新 ZeroNews",
    "installHint": "安装 / 更新 CF 会校验最新版本并同步重启运行中的隧道；强制重装可用命令 /tunnel-console cf-install force。",
    "updateTitle": "更新检测",
    "updateSub": "对比 npm 与 GitHub 最新发布版本，提示插件与 cloudflared 更新。",
    "updateCheck": "检测更新",
    "updatePluginNow": "立刻更新插件",
    "updateCfNow": "立刻更新 CF",
    "updateChecking": "检测中…",
    "updatePlugin": "插件（npm）",
    "updateRunning": "运行中",
    "updateUpToDate": "已是最新",
    "updateAvailable": "有可用更新",
    "updateFailed": "检测失败",
    "updateRunningOutdated": "运行版本落后",
    "updateSyncRunning": "切换运行版本",
    "advancedShow": "高级 / 诊断",
    "advancedHide": "收起高级",
    "hlTitle": "隧道健康与协议",
    "hlSub": "低频检测活跃边缘连接，支持协议切换、自愈与异常告警。",
    "hlHealthy": "运行健康",
    "hlRecovering": "重连中",
    "tempTitle": "临时链接",
    "tempSub": "生成限时免密链接分享给别人直接打开，不暴露长期令牌；过期、停用或删除后，已打开的会话也会立即失效。",
    "tempMinutesLabel": "有效时长（分钟）",
    "tempP15": "15 分钟",
    "tempP30": "30 分钟",
    "tempP60": "1 小时",
    "tempP1D": "1 天",
    "tempNotePlaceholder": "备注（可选，如临时演示）",
    "tempGenerate": "生成临时链接",
    "tempLinkCreated": "临时链接已生成，请在有效期内分享使用",
    "tempLinkCopied": "临时链接已复制",
    "tempExpiresAt": "过期时间",
    "tempCopyBtn": "复制链接",
    "tempCopiedBtn": "已复制",
    "tempOpenBtn": "打开",
    "tempThNote": "备注",
    "tempThExpires": "过期时间（剩余）",
    "tempThStatus": "状态",
    "tempUsable": "有效",
    "tempExpired": "已过期",
    "tempDisabled": "已停用",
    "tempRenewBtn": "续期 30 分",
    "tempDisableBtn": "停用",
    "tempEnableBtn": "启用",
    "tempDeleteBtn": "删除",
    "tempDeleteConfirm": "确认删除该临时链接？通过它打开的所有会话将立即失效。",
    "tempEmpty": "暂无临时链接",
    "tempHint": "访客只拿到会话级 HttpOnly Cookie，看不到你的长令牌；链接过期、停用或被删除后，访客下一次请求即被拒绝，不留长期会话。",
    "svcProbeFailed": "探测超时·状态未知",
    "lanTitle": "内网自由访问",
    "lanBarDirectLabel": "侧边栏地址栏直接输入内网地址自动走隧道",
    "lanBarDirectHint": "在右侧「浏览器」地址栏直接输入 127.0.0.1:3000、localhost:8080、192.168.x.x:端口（支持中文全角冒号：）回车即可打开，无需复制链接；公网网址不受影响。",
    "lanDomainLabel": "内网入口域名：",
    "lanDomainSetBtn": "设置域名",
    "lanDomainHint": "可填前缀（如 lan-pc）或完整域名（需在当前 Cloudflare 授权 Zone 内）",
    "lanOpenPortal": "打开内网门户（免逐个输入）",
    "lanOpenPortalHint": "点一次即可像浏览器一样直接输入任意内网地址，或点自动发现的服务一键打开。",
    "lanPortalOpenedHint": "内网门户已打开（{host}）：会话 Cookie 已生效，可直接输入内网地址自由访问。",
    "lanDiscoveredLabel": "本机正在监听的服务端口（点击一键打开）：",
    "lanGenerateOnly": "仅生成链接",
    "lanSub": "点一次即可像浏览器一样直接输入任意内网地址，或点自动发现的服务一键打开。",
    "lanProxyRunning": "内网代理运行中",
    "lanNotConfigured": "内网入口未配置",
    "lanPlaceholder": "http://127.0.0.1:3000 或 192.168.1.50:8080/admin",
    "lanGenerateOpen": "生成并打开",
    "lanCopy": "复制链接",
    "lanCopied": "内网访问链接已复制",
    "lanCopiedShort": "已复制",
    "lanNeedInput": "请先输入内网服务地址",
    "lanGeneratedHint": "链接有效期 {min} 分钟，绑定当前 DSH 登录会话；退出登录或宿主重启后立即失效。",
    "lanPasteSidebarHint": "可将上方链接粘贴到 DSH 侧边栏「浏览器」地址栏直接打开，或点「生成并打开」在新标签页打开。",
    "lanSetupBtn": "配置/修复 lan 入口",
    "lanRestart": "重启内网代理",
    "lanStart": "启动内网代理",
    "lanStop": "停止内网代理",
    "lanRotate": "轮换密钥",
    "lanRotateConfirm": "确认轮换内网代理签名密钥？所有已生成的内网链接与票据将立即失效。",
    "lanRisk": "安全说明：令牌为 HMAC 签名并绑定当前存活的 DSH owner 会话，目标严格限制为内网 IP 网段（公网地址一律 403）。请勿外传链接，建议叠加 Cloudflare Access 保护。",
    "diagExport": "导出诊断包（脱敏）",
    "diagExported": "脱敏诊断包已下载（不含 token）",
    "domainPrimaryShort": "主域名",
    "domainSetPrimary": "设为主域名",
    "hlSubZn": "ZeroNews 登录、云端连接与映射状态（不提供边缘连接数或协议切换）。",
    "hlHealNa": "不支持自愈",
    "hlZnLogin": "登录状态",
    "hlLoggedIn": "已登录",
    "hlNotLoggedIn": "未登录",
    "hlZnConnected": "云端连接",
    "hlConnected": "已连接",
    "hlNotConnected": "未连接",
    "hlZnEndpoints": "映射数量",
    "hlZnLastPong": "最近心跳",
    "hlEnableHealZn": "开启重连自愈",
    "hlSelfHealUnsupported": "自愈不可用（未找到 ZeroNews 客户端），仅提供状态展示。",
    "hlLocalEntry": "本机入口可达性",
    "hlLocalOk": "本机可达",
    "hlLocalBad": "本机不可达（网络/DNS）",
    "hlLocalUnknown": "未探测",
    "hlLocalHint": "隧道侧连接正常，自愈不会因此重启隧道；本机访问失败通常是本地网络路由或 DNS 解析到了不可达的边缘 IP。",
    "syncedTrustedPlugins": "已同步 trustedHosts 的插件",
    "hlDown": "连接断开",
    "hlDegraded": "状态异常",
    "hlUnconfigured": "未配置隧道",
    "hlUnknown": "未知 / 待检测",
    "hlAutoHeal": "自愈",
    "hlOn": "开",
    "hlOff": "关",
    "hlAlert": "隧道告警",
    "hlAck": "知道了",
    "hlConnections": "活跃连接",
    "hlProtocolNow": "当前协议",
    "hlActual": "实测",
    "hlPreferred": "优先协议",
    "hlSwitchLabel": "协议切换：",
    "hlProtoAuto": "自动",
    "hlCheckNow": "立即检测",
    "hlEnableHeal": "开启自愈",
    "hlDisableHeal": "关闭自愈",
    "hlDetail": "详情",
    "hlLess": "收起",
    "hlLastCheck": "最近检测",
    "hlCadence": "健康时每 {min} 分钟检测一次；普通刷新只读缓存快照，不触发检测",
    "hlApiNote": "说明",
    "hlProcess": "隧道进程",
    "hlRestarts": "自愈重启次数",
    "setupTitle": "一键配置",
    "setupSub": "选择平台并填写公网域名，在浏览器完成授权后自动配置本机代理、隧道、DNS/ingress、DSH 信任域与开机自启。",
    "setupPlatform": "平台",
    "setupDomain": "公网域名",
    "setupButton": "授权并一键配置",
    "setupBusy": "正在启动…",
    "setupInProgress": "配置进行中",
    "setupWorking": "正在等待授权…",
    "setupFailed": "配置失败",
    "setupDone": "配置完成",
    "authTitle": "一键授权",
    "authCf": "CF 授权",
    "authZn": "ZeroNews 授权",
    "authHint": "授权会在浏览器打开控制台；完成后点“刷新”。",
    "shortTitle": "网页短令牌",
    "shortSub": "可选的限时访问方式：5 位短令牌与长令牌等效（有效期 1–43200 分钟）。长令牌链接、设备配对授权、已登录的 DSH 会话都能直接进入，无需输入短令牌。",
    "shortCode": "5 位令牌码",
    "shortPlaceholder": "留空随机生成",
    "shortRandom": "随机生成",
    "shortMinutes": "有效时长（分钟）",
    "shortAdd": "添加短令牌",
    "shortThCode": "令牌码",
    "shortThDuration": "时长",
    "shortThExpires": "到期",
    "shortThStatus": "状态",
    "shortMinutesText": "{n} 分钟",
    "shortNever": "长期",
    "shortExpired": "已过期",
 "shortActive": "有效",
    "shortDisabled": "停用",
    "shortRenew": "续时",
    "shortEnable": "启用",
    "shortDisable": "停用",
    "shortDelete": "删除",
    "shortEmpty": "暂无网页短令牌。它只是可选登录方式之一，长令牌链接与设备配对无需短令牌即可使用；添加后，匿名访客打开首页可输入短令牌。",
    "shortHint": "短令牌是可选方式之一，仅在存在有效短令牌时对匿名访问发起验证；已通过长令牌、设备配对或 DSH 会话登录的浏览器不会被要求输入。到期、停用或删除后不能用于新登录，已有 DSH 会话照常使用。",
    "tokenTitle": "令牌管理",
    "tokenSub": "只读展示已保存的令牌（仅显示前后四位）。",
    "tokenPlatform": "平台",
    "tokenName": "名称",
    "tokenValue": "令牌",
    "tokenPlaceholder": "粘贴令牌",
    "tokenClientId": "Client ID（可选）",
    "tokenSave": "保存令牌",
    "tokenSystem": "系统",
    "tokenApply": "应用",
    "tokenDelete": "删除",
    "tokenEmpty": "暂无令牌。授权后也可手动粘贴隧道令牌。",
    "domainTitle": "域名 / 端口映射",
    "domainName": "域名",
    "domainPort": "本地端口",
    "domainType": "类型",
    "domainAdd": "添加映射",
    "domainDelete": "删除",
    "domainEmpty": "暂无域名映射。",
    "noMainSession": "当前页面没有可识别的主会话；请打开一个对话后重试。"
  }
}
    const tr = ctx => {
      const locale = ctx?.locale
      return typeof locale?.bind === 'function' ? locale.bind('tunnelConsole') : ((key, params) => {
        const lang = typeof document !== 'undefined' && /^zh/i.test(document.documentElement?.lang || '') ? 'zh' : 'en'
        const template = DICT[lang]?.[key] ?? DICT.en[key] ?? key
        return params ? template.replace(/\{(\w+)\}/g, (m, name) => name in params ? String(params[name]) : m) : template
      })
    }

    const styles = {
      page: { display: 'flex', flexDirection: 'column', gap: 14, padding: '2px 0 16px' },
      header: { display: 'flex', alignItems: 'flex-start', justifyContent: 'space-between', gap: 12 },
      headerTitle: { margin: 0, fontSize: 16, fontWeight: 650 },
      headerDesc: { margin: '4px 0 0', fontSize: 12, opacity: .68, lineHeight: 1.5 },
      card: { border: '1px solid var(--dsw-alias-border-l1, #30363d)', borderRadius: 12, padding: 14, background: 'var(--dsw-alias-bg-layer-1, transparent)' },
      cardHead: { display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 10, marginBottom: 10 },
      title: { margin: 0, fontSize: 13, fontWeight: 600 },
      sub: { margin: '3px 0 0', fontSize: 11, opacity: .6 },
      grid: { display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(260px, 1fr))', gap: 12 },
      row: { display: 'flex', flexWrap: 'wrap', gap: 8, alignItems: 'center' },
      field: { display: 'flex', flexDirection: 'column', gap: 5, minWidth: 120, flex: '1 1 150px' },
      label: { fontSize: 11, opacity: .72 },
      input: { padding: '7px 9px', borderRadius: 7, border: '1px solid var(--dsw-alias-border-l1, #30363d)', background: 'var(--dsw-alias-bg-base, rgba(127,127,127,.04))', color: 'inherit', minWidth: 0, fontSize: 12 },
      button: { padding: '7px 12px', borderRadius: 7, border: '1px solid var(--dsw-alias-brand-primary, #1f6feb)', background: 'var(--dsw-alias-brand-primary, #1f6feb)', color: '#fff', cursor: 'pointer', fontSize: 12, whiteSpace: 'nowrap', flexShrink: 0 },
      ghost: { padding: '7px 12px', borderRadius: 7, border: '1px solid var(--dsw-alias-border-l1, #30363d)', background: 'transparent', color: 'inherit', cursor: 'pointer', fontSize: 12, whiteSpace: 'nowrap', flexShrink: 0 },
      danger: { padding: '4px 8px', borderRadius: 6, border: '1px solid var(--dsw-alias-state-error-primary, #f85149)', background: 'transparent', color: 'var(--dsw-alias-state-error-primary, #f85149)', cursor: 'pointer', fontSize: 11, whiteSpace: 'nowrap', flexShrink: 0 },
      text: { fontSize: 12, lineHeight: 1.55, wordBreak: 'break-all' },
      muted: { fontSize: 11, opacity: .66, lineHeight: 1.5 },
      error: { fontSize: 12, color: 'var(--dsw-alias-state-error-primary, #f85149)' },
      badge: { display: 'inline-flex', alignItems: 'center', gap: 5, padding: '3px 8px', borderRadius: 999, fontSize: 11, border: '1px solid var(--dsw-alias-border-l1, #30363d)', background: 'rgba(127,127,127,.08)' },
      badgeOk: { borderColor: 'var(--dsw-alias-state-success-primary, #3fb950)', color: 'var(--dsw-alias-state-success-primary, #3fb950)', background: 'rgba(35,134,54,.1)' },
      badgeOff: { borderColor: 'var(--dsw-alias-state-error-primary, #f85149)', color: 'var(--dsw-alias-state-error-primary, #f85149)', background: 'rgba(139,44,44,.1)' },
      statusGrid: { display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))', gap: 8, marginTop: 10 },
      statusRow: { padding: '8px 10px', borderRadius: 8, background: 'rgba(127,127,127,.06)', fontSize: 11 },
      statusKey: { opacity: .65, display: 'block', marginBottom: 3 },
      statusVal: { fontSize: 12, wordBreak: 'break-all' },
      tableWrap: { width: '100%', maxWidth: '100%', overflowX: 'auto', marginTop: 10 },
      table: { width: '100%', borderCollapse: 'collapse', fontSize: 11, tableLayout: 'fixed' },
      th: { textAlign: 'left', borderBottom: '1px solid var(--dsw-alias-border-l1, #30363d)', padding: '6px 8px', opacity: .7, whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis' },
      td: { borderBottom: '1px solid var(--dsw-alias-border-l1, #30363d)', padding: '6px 8px', verticalAlign: 'middle', overflowWrap: 'anywhere', wordBreak: 'break-word' },
      actionCell: { position: 'sticky', right: 0, background: 'var(--dsw-alias-bg-layer-1, rgba(127,127,127,.06))', borderLeft: '1px solid var(--dsw-alias-border-l1, transparent)', whiteSpace: 'nowrap', textAlign: 'right', zIndex: 1 },
      pairList: { display: 'flex', flexDirection: 'column', gap: 8, marginTop: 10, minWidth: 0 },
      pairItem: { border: '1px solid var(--dsh-border, #30363d)', borderRadius: 8, padding: '9px 10px', background: 'rgba(127,127,127,.05)', minWidth: 0, overflow: 'hidden' },
      pairTop: { display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8, flexWrap: 'nowrap', minWidth: 0 },
      pairMeta: { display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap', minWidth: 0 },
      pairSub: { fontSize: 11, opacity: .72, whiteSpace: 'nowrap' },
      pairAuthority: { marginTop: 6, fontSize: 11, opacity: .62, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', maxWidth: '100%' },
      pairActions: { display: 'flex', alignItems: 'center', gap: 6, flexShrink: 0, whiteSpace: 'nowrap' },
      mono: { fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Consolas, monospace', fontSize: 11 },
      empty: { marginTop: 10, padding: '10px 12px', borderRadius: 8, fontSize: 11, opacity: .65, background: 'rgba(127,127,127,.06)' },
      toast: { padding: '8px 12px', borderRadius: 8, fontSize: 12, background: 'var(--dsw-alias-bg-layer-2, rgba(31,111,235,.1))', border: '1px solid var(--dsw-alias-border-l2, rgba(31,111,235,.35))' },
      toastError: { background: 'rgba(248,81,73,.1)', borderColor: 'var(--dsw-alias-state-error-primary, #f85149)' },
      hint: { marginTop: 8, fontSize: 11, opacity: .58, lineHeight: 1.5 },
      svcRow: { display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 10, padding: '9px 10px', borderRadius: 8, background: 'rgba(127,127,127,.06)', minWidth: 0 },
      svcMeta: { display: 'flex', flexDirection: 'column', gap: 3, minWidth: 0 },
      svcName: { fontSize: 12, fontWeight: 600 },
      svcDetail: { fontSize: 11, opacity: .6, wordBreak: 'break-all' },
      svcRows: { display: 'flex', flexDirection: 'column', gap: 8, marginTop: 10 },
      svcSwitch: { padding: '5px 11px', borderRadius: 999, fontSize: 11, cursor: 'pointer', whiteSpace: 'nowrap', flexShrink: 0, border: '1px solid var(--dsw-alias-border-l1, #30363d)', background: 'transparent', color: 'inherit' },
      svcSwitchOn: { borderColor: 'var(--dsw-alias-state-success-primary, #3fb950)', color: 'var(--dsw-alias-state-success-primary, #3fb950)', background: 'rgba(35,134,54,.14)' },
      svcSwitchOff: { borderColor: 'var(--dsw-alias-state-error-primary, #f85149)', color: 'var(--dsw-alias-state-error-primary, #f85149)', background: 'rgba(139,44,44,.1)' },
    }

    function call(ctx, sessionId, action, t) {
      const parts = String(action ?? '').trim().split(/\s+/).filter(Boolean)
      const name = parts.shift() || ''
      const args = parts
      // Direct HTTP action avoids Agent command dispatch and session-log writes;
      // falls back to the command channel on an older Host.
      const direct = async () => {
        const controller = new AbortController()
        const timeoutMs = name === 'cf-update' || name === 'cf-install force' ? 120000
          : name === 'plugin-update' || name === 'proxy-generate' ? 60000
            : name === 'protocol-switch' || name === 'tunnel-health-check' || name === 'lan-link' || name === 'lan-portal' ? 30000
              : name === 'lan-setup' || name === 'lan-proxy-restart' ? 60000 : 12000
        const timer = setTimeout(() => controller.abort(), timeoutMs)
        try {
          const response = await fetch('/__tunnel-console/action', {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({ action: name, args }),
            signal: controller.signal,
          })
          if (response.status === 404 || response.status === 401) return null
          if (!response.ok) throw new Error(`HTTP ${response.status}`)
          const result = await response.json()
          if (result?.kind === 'error') throw new Error(result.text ?? t('operationFailed'))
          return result?.text ?? ''
        } finally {
          clearTimeout(timer)
        }
      }
      const candidates = [sessionId]
      try {
        const snap = ctx.sessions?.list?.getSnapshot?.()
        for (const row of Object.values(snap?.byId ?? {})) {
          if (row?.origin !== 'subagent' && row?.id && !candidates.includes(row.id)) candidates.push(row.id)
        }
      } catch {}
      return (async () => {
        let text = null
        try { text = await direct() } catch {}
        if (text !== null) return text
        if (!sessionId) return Promise.reject(new Error(t('noSessionCmd')))
        let lastError
        for (const id of candidates) {
          try {
            const result = await ctx.remote.commands.execute(id, `/tunnel-console ${action}`, [])
            if (!result || !result.ok) throw new Error(result?.error?.message ?? t('commandFailed'))
            const inner = result.value?.result
            if (inner?.kind === 'error') throw new Error(inner.text ?? t('operationFailed'))
            return inner?.text ?? ''
          } catch (error) {
            lastError = error
            if (!/subagent routing|agent-busy/.test(String(error?.message ?? ''))) break
          }
        }
        throw lastError
      })()
    }

    // Direct authenticated HTTP status avoids the Agent command/session-log
    // roundtrip on page open; falls back to the command channel on older Hosts.
    async function fetchStatus(force, timeoutMs = 8000) {
      const controller = new AbortController()
      const timer = setTimeout(() => controller.abort(), timeoutMs)
      try {
        const response = await fetch(`/__tunnel-console/status${force ? '?force=1' : ''}`, {
          cache: 'no-store',
          signal: controller.signal,
        })
        if (response.status === 404 || response.status === 401) return null
        if (!response.ok) throw new Error(`HTTP ${response.status}`)
        return await response.text()
      } finally {
        clearTimeout(timer)
      }
    }

    const STATUS_CACHE_KEY = `tunnel-console:status:${typeof location !== 'undefined' ? location.host : ''}`
    const readCachedStatus = () => {
      try { return JSON.parse(sessionStorage.getItem(STATUS_CACHE_KEY) || 'null') } catch { return null }
    }
    const writeCachedStatus = text => {
      try { sessionStorage.setItem(STATUS_CACHE_KEY, text) } catch {}
    }

    function Badge({ ok, children }) {
      return h('span', { style: { ...styles.badge, ...(ok ? styles.badgeOk : styles.badgeOff) } }, children)
    }

    function SetupCard({ status, busy, provider, domain, onProviderChange, onDomainChange, onStart, t }) {
      const setup = status?.setup ?? {}
      const pending = Boolean(setup.pending)
      const done = !pending && setup.step === 'done'
      const failed = !pending && Boolean(setup.error)
      const disabled = !!busy || pending || !String(domain ?? '').trim()
      return h('div', { style: styles.card },
        h('div', { style: styles.cardHead },
          h('div', null, h('h3', { style: styles.title }, t('setupTitle')), h('p', { style: styles.sub }, t('setupSub'))),
        ),
        h('div', { style: styles.row },
          h('label', { style: styles.field },
            h('span', { style: styles.label }, t('setupPlatform')),
            h('select', { style: styles.input, value: provider, disabled: pending, onChange: event => onProviderChange(event.target.value) },
              h('option', { value: 'cf' }, 'Cloudflare'),
              h('option', { value: 'zn' }, 'ZeroNews'),
            ),
          ),
          h('label', { style: { ...styles.field, flex: '2 1 220px' } },
            h('span', { style: styles.label }, t('setupDomain')),
            h('input', {
              style: styles.input, value: domain, placeholder: 'ssh.example.com', disabled: pending,
              onChange: event => onDomainChange(event.target.value),
              onKeyDown: event => { if (event.key === 'Enter' && !disabled) void onStart() },
            }),
          ),
          h('button', { style: { ...styles.button, alignSelf: 'flex-end' }, disabled, onClick: () => void onStart() }, pending ? t('setupBusy') : t('setupButton')),
        ),
        pending ? h('div', { style: { ...styles.empty, display: 'flex', alignItems: 'center', gap: 8 } },
          h('span', { style: { ...styles.badge, ...styles.badgeOk } }, t('setupInProgress')),
          h('span', { style: styles.statusVal }, setup.message || t('setupWorking')),
        ) : null,
        failed ? h('div', { style: { ...styles.empty, color: 'var(--dsw-alias-state-error-primary, #f85149)', border: '1px solid var(--dsw-alias-state-error-primary, #f85149)' } },
          `${t('setupFailed')}: ${setup.error}`,
        ) : null,
        done ? h('div', { style: { ...styles.empty, color: 'var(--dsw-alias-state-success-primary, #3fb950)', border: '1px solid var(--dsw-alias-state-success-primary, #3fb950)' } },
          h('div', null, setup.message || t('setupDone')),
          setup.url ? h('div', { style: { ...styles.mono, marginTop: 4 } }, setup.url) : null,
        ) : null,
        Array.isArray(status?.trustedHostsSync?.syncedPlugins) && status.trustedHostsSync.syncedPlugins.length
          ? h('div', { style: styles.hint }, `${t('syncedTrustedPlugins')}: ${status.trustedHostsSync.syncedPlugins.join(', ')}`)
          : null,
      )
    }

    // ---- 侧边栏浏览器地址栏直接输入内网地址自动走隧道 ----
    const LAN_BAR_DIRECT_KEY = 'dsh_tunnel_lan_address_bar_direct'
    const isLanBarDirectEnabled = () => {
      try { return window.localStorage.getItem(LAN_BAR_DIRECT_KEY) !== '0' } catch { return true }
    }
    const setLanBarDirectEnabled = enabled => {
      try { window.localStorage.setItem(LAN_BAR_DIRECT_KEY, enabled ? '1' : '0') } catch {}
    }
    const isHostMachineBrowser = () => {
      try {
        if (window.dshDesktop?.browser) return true
        const host = String(window.location?.hostname || '').toLowerCase()
        return host === '127.0.0.1' || host === 'localhost' || host === '::1' || host === '[::1]'
      } catch { return false }
    }

    function normalizeLanAddressInput(raw) {
      let text = String(raw ?? '').trim()
      if (!text || text.length > 2000) return ''
      text = text.replace(/：/g, ':').replace(/／/g, '/')
      if (/^(?:javascript|data|file|about|blob|chrome|edge):/i.test(text)) return ''
      const hasScheme = /^[A-Za-z][A-Za-z\d+.-]*:(?!\d+(?:[/?#]|$))/.test(text)
      if (hasScheme && !/^https?:\/\//i.test(text)) return ''
      const rest = text.replace(/^https?:\/\//i, '')
      const authority = rest.split(/[/?#]/)[0]
      if (!authority || authority.includes('@') || authority.includes('*')) return ''
      const schemePrefix = hasScheme ? text.slice(0, text.indexOf('://') + 3) : 'http://'
      const tail = rest.slice(authority.length)
      let host = ''
      const m6 = /^\[([0-9a-fA-F:.]+)\](?::(\d{1,5}))?$/.exec(authority)
      if (m6) {
        host = m6[1].toLowerCase()
        if (!(host === '::1' || host.startsWith('fc') || host.startsWith('fd') || /^fe[89ab]/.test(host))) return ''
        return `${schemePrefix}${authority}${tail}`
      }
      const m = /^([a-zA-Z0-9.-]+)(?::(\d{1,5}))?$/.exec(authority)
      if (!m) return ''
      if (m[2] && (Number(m[2]) < 1 || Number(m[2]) > 65535)) return ''
      host = m[1].toLowerCase()
      if (host === 'localhost' || host === '0.0.0.0') return `${schemePrefix}${authority}${tail}`
      const ipM = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host)
      if (ipM) {
        const [a, b] = [Number(ipM[1]), Number(ipM[2])]
        if ([a, b, Number(ipM[3]), Number(ipM[4])].some(n => n > 255)) return ''
        const priv = a === 127 || a === 10 || (a === 192 && b === 168) || (a === 172 && b >= 16 && b <= 31) || (a === 169 && b === 254)
        return priv ? `${schemePrefix}${authority}${tail}` : ''
      }
      if (host.endsWith('.local')) return `${schemePrefix}${authority}${tail}`
      if (!host.includes('.') && /^[a-z0-9-]+$/.test(host)) return `${schemePrefix}${authority}${tail}`
      return ''
    }

    function installLanSidebarInterceptor() {
      if (typeof document === 'undefined' || typeof window === 'undefined') return () => {}
      const eventRoot = window
      let toastEl = null
      let toastTimer = null
      const showToast = (text, ok = true) => {
        try {
          if (!toastEl) {
            toastEl = document.createElement('div')
            toastEl.style.cssText = 'position:fixed;bottom:18px;right:18px;z-index:99999;padding:7px 12px;border-radius:8px;font-size:12px;pointer-events:none;border:1px solid rgba(128,128,128,.35);background:var(--dsw-alias-bg-overlay,#1f2328);color:inherit;box-shadow:0 4px 16px rgba(0,0,0,.25);transition:opacity .2s'
            document.body.appendChild(toastEl)
          }
          toastEl.textContent = text
          toastEl.style.borderColor = ok ? 'rgba(35,134,54,.45)' : 'rgba(248,81,73,.45)'
          toastEl.style.opacity = '1'
          if (toastTimer) clearTimeout(toastTimer)
          toastTimer = setTimeout(() => { if (toastEl) toastEl.style.opacity = '0' }, 3200)
        } catch {}
      }

      const isSidebarAddressInput = input => {
        if (!input || input.tagName !== 'INPUT') return false
        if (!(input.spellCheck === false || input.getAttribute('spellcheck') === 'false')) return false
        const form = input.form || input.closest?.('form')
        if (!form || form.tagName !== 'FORM') return false
        if (!form.querySelector('button[type="submit"]')) return false
        return form.querySelectorAll('button').length >= 4
      }

      const stopEvent = event => {
        event.preventDefault?.()
        event.stopPropagation?.()
        event.stopImmediatePropagation?.()
      }

      const writeInputAndSubmit = (form, input, nextUrl) => {
        const setter = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value')?.set
        if (setter) setter.call(input, nextUrl)
        else input.value = nextUrl
        input.dispatchEvent(new Event('input', { bubbles: true }))
        setTimeout(() => {
          if (!form.isConnected) return
          form.dataset.lanDirectPass = '1'
          const btn = form.querySelector('button[type="submit"]')
          if (btn) btn.click()
          else form.requestSubmit?.()
        }, 0)
      }

      const handleLanInput = (form, input, event) => {
        if (form.dataset.lanDirectPass === '1') { delete form.dataset.lanDirectPass; return false }
        if (!isLanBarDirectEnabled()) return false
        const target = normalizeLanAddressInput(input.value)
        if (!target) return false

        // Deduplicate keydown + subsequent submit from a single Enter gesture.
        const now = Date.now()
        if (Number(form.dataset.lanHandledAt || 0) > now - 800) {
          stopEvent(event)
          return true
        }
        form.dataset.lanHandledAt = String(now)
        stopEvent(event)

        if (isHostMachineBrowser()) {
          writeInputAndSubmit(form, input, target)
          showToast('本机直连访问内网地址', true)
          return true
        }

        if (form.dataset.lanTunnelBusy === '1') return true
        form.dataset.lanTunnelBusy = '1'
        showToast('正在通过内网隧道连接…', true)

        fetch('/__tunnel-console/action', {
          method: 'POST',
          credentials: 'same-origin',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ action: 'lan-link', args: [target, '120', 'long'] }),
        })
          .then(r => r.json())
          .then(result => {
            delete form.dataset.lanTunnelBusy
            if (!result || result.kind !== 'success') throw new Error(result?.text || '内网隧道连接失败')
            let data = null
            try { data = JSON.parse(result.text) } catch {}
            const nextUrl = data?.enterUrl || data?.url
            if (!nextUrl) throw new Error('内网隧道地址为空')
            writeInputAndSubmit(form, input, nextUrl)
          })
          .catch(error => {
            delete form.dataset.lanTunnelBusy
            showToast(`内网连接失败：${error?.message ?? String(error)}`, false)
          })
        return true
      }

      const onKeyDownCapture = event => {
        try {
          if (event.key !== 'Enter' || event.shiftKey || event.ctrlKey || event.altKey || event.metaKey || event.isComposing) return
          const input = event.target
          if (!isSidebarAddressInput(input)) return
          const form = input.form || input.closest('form')
          handleLanInput(form, input, event)
        } catch {}
      }

      const onSubmitCapture = event => {
        try {
          const form = event.target
          if (!form || form.tagName !== 'FORM') return
          const input = form.querySelector('input')
          if (!isSidebarAddressInput(input)) return
          handleLanInput(form, input, event)
        } catch {}
      }

      eventRoot.addEventListener('keydown', onKeyDownCapture, true)
      eventRoot.addEventListener('submit', onSubmitCapture, true)
      return () => {
        eventRoot.removeEventListener('keydown', onKeyDownCapture, true)
        eventRoot.removeEventListener('submit', onSubmitCapture, true)
        if (toastTimer) clearTimeout(toastTimer)
        try { toastEl?.remove() } catch {}
      }
    }

    function TempLinksCard({ status, busy, setBusy, setMessage, t, onRefresh }) {
      const items = Array.isArray(status?.tempLinks) ? status.tempLinks : []
      const [minutes, setMinutes] = useState('30')
      const [note, setNote] = useState('')
      const [created, setCreated] = useState(null)
      const [copiedId, setCopiedId] = useState('')

      const invoke = async (name, args) => {
        const res = await fetch('/__tunnel-console/action', {
          method: 'POST',
          credentials: 'same-origin',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ action: name, args }),
        })
        if (!res.ok) throw new Error(`HTTP ${res.status}`)
        const data = await res.json()
        if (data?.kind === 'error') throw new Error(data.text || '操作失败')
        return data?.text ?? ''
      }

      const runAction = async fn => {
        try {
          setBusy('temp-links')
          const r = await fn()
          await onRefresh?.()
          return r
        } catch (error) {
          setMessage(t('errorPrefix') + (error?.message ?? String(error)))
          return null
        } finally {
          setBusy('')
        }
      }

      const addLink = () => void runAction(async () => {
        const text = await invoke('temp-link-add', [String(minutes || '30'), String(note || '').trim()])
        try {
          const data = JSON.parse(text)
          if (data?.url) setCreated(data)
        } catch {}
        setMessage(t('tempLinkCreated'))
      })

      const copyUrl = async (url, id = 'created') => {
        try {
          await navigator.clipboard.writeText(url)
          setCopiedId(id)
          setMessage(t('tempLinkCopied'))
        } catch (error) {
          setMessage(t('errorPrefix') + (error?.message ?? String(error)))
        }
      }

      const remainText = sec => {
        if (!sec || sec <= 0) return '—'
        if (sec < 3600) return `${Math.max(1, Math.ceil(sec / 60))} min`
        if (sec < 86400) return `${(sec / 3600).toFixed(1)} h`
        return `${(sec / 86400).toFixed(1)} d`
      }

      return h('div', { style: styles.card },
        h('div', { style: styles.cardHead },
          h('div', null,
            h('h3', { style: styles.title }, t('tempTitle')),
            h('p', { style: styles.sub }, t('tempSub')),
          ),
        ),
        h('div', { style: { ...styles.row, gap: 8 } },
          h('label', { style: styles.field }, h('span', { style: styles.label }, t('tempMinutesLabel')),
            h('input', {
              style: { ...styles.input, width: 84 },
              value: minutes,
              inputMode: 'numeric',
              onChange: e => setMinutes(e.target.value.replace(/\D/g, '')),
            }),
          ),
          ...[['15', t('tempP15')], ['30', t('tempP30')], ['60', t('tempP60')], ['1440', t('tempP1D')]].map(([val, label]) =>
            h('button', {
              key: val,
              style: minutes === val ? styles.button : styles.ghost,
              disabled: !!busy,
              onClick: () => setMinutes(val),
            }, label),
          ),
          h('input', {
            style: { ...styles.input, flex: 1, minWidth: 150 },
            value: note,
            placeholder: t('tempNotePlaceholder'),
            onChange: e => setNote(e.target.value),
            onKeyDown: e => { if (e.key === 'Enter' && minutes) addLink() },
          }),
          h('button', { style: styles.button, disabled: !!busy || !/^\d+$/.test(minutes) || Number(minutes) < 1, onClick: addLink }, t('tempGenerate')),
        ),
        created ? h('div', { style: { ...styles.toast, marginTop: 10 } },
          h('div', { style: { fontSize: 11, opacity: .7, marginBottom: 4 } }, `${t('tempExpiresAt')}: ${new Date(created.expiresAt).toLocaleString()}`),
          h('div', { style: { ...styles.mono, wordBreak: 'break-all', fontSize: 12 } }, created.url),
          h('div', { style: { ...styles.row, marginTop: 6 } },
            h('button', { style: styles.ghost, onClick: () => void copyUrl(created.url, 'created') }, copiedId === 'created' ? t('tempCopiedBtn') : t('tempCopyBtn')),
            h('button', { style: styles.button, onClick: () => { try { window.open(created.url, '_blank', 'noopener,noreferrer') } catch {} } }, t('tempOpenBtn')),
          ),
        ) : null,
        items.length
          ? h('div', { style: styles.tableWrap, marginTop: 10 }, h('table', { style: styles.table },
            h('thead', null, h('tr', null,
              h('th', { style: styles.th }, t('tempThNote')),
              h('th', { style: styles.th }, t('tempThExpires')),
              h('th', { style: styles.th }, t('tempThStatus')),
              h('th', { style: { ...styles.th, ...styles.actionCell } }, t('deviceThActions')),
            )),
            h('tbody', null, items.slice(0, 15).map(item => {
              const usable = item.active && !item.expired
              return h('tr', { key: item.id },
                h('td', { style: styles.td }, item.note || '—'),
                h('td', { style: { ...styles.td, ...styles.mono, fontSize: 11 } }, item.expiresAt ? `${new Date(item.expiresAt).toLocaleString()} (${remainText(item.secondsLeft)})` : '—'),
                h('td', { style: styles.td },
                  h(Badge, { ok: usable }, usable ? t('tempUsable') : (item.expired ? t('tempExpired') : t('tempDisabled'))),
                ),
                h('td', { style: { ...styles.td, ...styles.actionCell } },
                  h('button', { style: styles.ghost, disabled: !!busy, onClick: () => void copyUrl(item.url, item.id) }, t('tempCopyBtn')),
                  h('button', {
                    style: styles.ghost, disabled: !!busy,
                    onClick: () => void runAction(() => invoke('temp-link-renew', [item.id, '30'])),
                  }, t('tempRenewBtn')),
                  h('button', {
                    style: styles.ghost, disabled: !!busy,
                    onClick: () => void runAction(() => invoke('temp-link-toggle', [item.id, item.active ? 'off' : 'on'])),
                  }, item.active ? t('tempDisableBtn') : t('tempEnableBtn')),
                  h('button', {
                    style: styles.danger, disabled: !!busy,
                    onClick: () => { if (window.confirm(t('tempDeleteConfirm'))) void runAction(() => invoke('temp-link-delete', [item.id])) },
                  }, t('tempDeleteBtn')),
                ),
              )
            })),
          ))
          : h('div', { style: styles.empty }, t('tempEmpty')),
        h('div', { style: styles.hint }, t('tempHint')),
      )
    }

    function LanAccessCard({ status, busy, onCallAction, onOpenUrl, t }) {
      const lan = status?.lanProxy ?? {}
      const [lanInput, setLanInput] = useState('')
      const [minutes, setMinutes] = useState('10')
      const [generated, setGenerated] = useState(null)
      const [copied, setCopied] = useState(false)
      const [hint, setHint] = useState('')
      const [services, setServices] = useState([])
      const [lanDomainInput, setLanDomainInput] = useState('')
      const [barDirect, setBarDirect] = useState(() => isLanBarDirectEnabled())
      useEffect(() => { setLanDomainInput(lan.customDomain || lan.subdomain || 'lan') }, [lan.customDomain, lan.subdomain])

      useEffect(() => {
        let alive = true
        void onCallAction('lan-discover', { silent: true }).then(text => {
          try { const list = JSON.parse(text); if (alive && Array.isArray(list)) setServices(list.slice(0, 8)) } catch {}
        }).catch(() => {})
        return () => { alive = false }
      }, [])

      const openPortal = async () => {
        const text = await onCallAction('lan-portal', { silent: true })
        let data = null
        try { data = JSON.parse(text) } catch {}
        if (!data?.url) { setHint(String(text || t('errorPrefix'))); return }
        setHint(t('lanPortalOpenedHint', { host: data.hostname || '' }))
        onOpenUrl(data.url)
      }

      const openService = async svcUrl => {
        const text = await onCallAction(`lan-link ${svcUrl} ${minutes}`, { silent: true })
        let data = null
        try { data = JSON.parse(text) } catch {}
        if (data?.url) { setGenerated({ url: data.url }); onOpenUrl(data.enterUrl || data.url) }
        else setHint(String(text || ''))
      }

      const generateOnly = async () => {
        const raw = String(lanInput || '').trim()
        if (!raw) { setHint(t('lanNeedInput')); return }
        const cleanInput = raw.replace(/\s+/g, '')
        const text = await onCallAction(`lan-link ${cleanInput} ${minutes}`, { silent: true })
        let data = null
        try { data = JSON.parse(text) } catch {}
        const link = data?.url || (String(text).startsWith('http') ? String(text).trim() : '')
        if (!link) { setHint(String(text || t('errorPrefix'))); return }
        setGenerated({ url: link, enterUrl: data?.enterUrl || link })
        setCopied(false)
        setHint(t('lanGeneratedHint', { min: data?.expiresInMinutes || minutes }))
      }

      const copyLink = async () => {
        if (!generated?.url) return
        try {
          await navigator.clipboard.writeText(generated.url)
          setCopied(true)
          setHint(t('lanCopied'))
        } catch (error) {
          setHint(t('errorPrefix') + (error?.message ?? String(error)))
        }
      }

      return h('div', { style: styles.card },
        h('div', { style: styles.cardHead },
          h('div', null,
            h('h3', { style: styles.title }, t('lanTitle')),
            h('p', { style: styles.sub }, t('lanSub')),
          ),
          h('div', { style: styles.row },
            h(Badge, { ok: Boolean(lan.running) }, lan.running ? `${t('lanProxyRunning')} · ${lan.port || ''}` : (lan.enabled ? t('svcStopped') : t('lanNotConfigured'))),
          ),
        ),
        h('div', { style: { ...styles.row, gap: 8, marginBottom: 8 } },
          h('span', { style: styles.label }, t('lanDomainLabel')),
          h('input', {
            style: { ...styles.input, width: 190 },
            value: lanDomainInput,
            placeholder: 'lan 或 inner.example.com',
            onChange: e => setLanDomainInput(e.target.value),
            onKeyDown: e => {
              if (e.key === 'Enter' && lanDomainInput.trim()) void onCallAction(`lan-domain-set ${lanDomainInput.trim()}`)
            },
          }),
          h('button', {
            style: styles.ghost, disabled: !!busy || !lanDomainInput.trim(),
            onClick: () => void onCallAction(`lan-domain-set ${lanDomainInput.trim()}`),
          }, t('lanDomainSetBtn')),
          h('span', { style: { ...styles.hint, margin: 0 } }, t('lanDomainHint')),
        ),
        h('label', { style: { ...styles.row, gap: 8, marginBottom: 8, cursor: 'pointer', fontSize: 12 } },
          h('input', {
            type: 'checkbox', checked: barDirect,
            onChange: e => { const on = e.target.checked; setBarDirect(on); setLanBarDirectEnabled(on) },
          }),
          h('span', null, t('lanBarDirectLabel')),
        ),
        barDirect ? h('div', { style: { ...styles.hint, marginBottom: 8 } }, t('lanBarDirectHint')) : null,
        h('div', { style: { ...styles.row, marginBottom: 8 } },
          h('button', { style: styles.button, disabled: !!busy, onClick: () => void openPortal() }, t('lanOpenPortal')),
          h('span', { style: { ...styles.hint, margin: 0 } }, t('lanOpenPortalHint')),
        ),
        services.length ? h('div', { style: { marginBottom: 8 } },
          h('div', { style: { ...styles.hint, marginBottom: 4 } }, t('lanDiscoveredLabel')),
          h('div', { style: { ...styles.row, gap: 6 } },
            ...services.map(svc => h('button', {
              key: svc.port,
              style: styles.ghost,
              disabled: !!busy,
              onClick: () => void openService(`http://127.0.0.1:${svc.port}/`),
            }, `:${svc.port}`)),
          ),
        ) : null,
        h('div', { style: { ...styles.row, gap: 8 } },
          h('input', {
            style: { ...styles.input, flex: 1, minWidth: 180 },
            value: lanInput,
            placeholder: t('lanPlaceholder'),
            onChange: e => setLanInput(e.target.value),
            onKeyDown: e => { if (e.key === 'Enter') void generateOnly() },
          }),
          h('select', {
            value: minutes, onChange: e => setMinutes(e.target.value),
            style: { ...styles.input, width: 'auto' },
          },
            ...['5', '10', '15'].map(m => h('option', { key: m, value: m }, `${m} min`)),
          ),
          h('button', { style: styles.ghost, disabled: !!busy, onClick: () => void generateOnly() }, t('lanGenerateOnly')),
          h('button', { style: styles.ghost, disabled: !!busy || !generated?.url, onClick: () => void copyLink() }, copied ? t('lanCopiedShort') : t('lanCopy')),
        ),
        generated ? h('div', { style: { ...styles.text, marginTop: 8 } },
          h('div', { style: { ...styles.mono, wordBreak: 'break-all', fontSize: 11 } }, generated.url),
        ) : null,
        h('div', { style: { ...styles.row, marginTop: 8 } },
          h('button', { style: styles.ghost, disabled: !!busy, onClick: () => void onCallAction('lan-setup') }, t('lanSetupBtn')),
          lan.running
            ? h('button', { style: styles.ghost, disabled: !!busy, onClick: () => void onCallAction('lan-proxy-restart') }, t('lanRestart'))
            : h('button', { style: styles.ghost, disabled: !!busy, onClick: () => void onCallAction('lan-proxy-start') }, t('lanStart')),
          h('button', { style: styles.ghost, disabled: !!busy, onClick: () => void onCallAction('lan-proxy-stop') }, t('lanStop')),
          h('button', {
            style: styles.ghost, disabled: !!busy,
            onClick: () => { if (window.confirm(t('lanRotateConfirm'))) void onCallAction('lan-token-rotate') },
          }, t('lanRotate')),
        ),
        lan.hostname ? h('div', { style: styles.hint }, `lan 入口：${lan.hostname}（独立子域名，不占用 DSH 信任域）`) : null,
        hint ? h('div', { style: styles.hint }, hint) : null,
        h('div', { style: styles.hint }, t('lanRisk')),
      )
    }

    function TunnelServicesCard({ status, busy, onAction, t }) {
      const proxy = status?.proxy ?? {}
      const tunnel = status?.tunnel ?? {}
      const autostart = status?.autostart ?? {}
      const web = status?.web ?? {}
      const webTokens = Array.isArray(status?.webTokens) ? status.webTokens : []
      const proxyLabel = proxy.running ? t('svcRunning') : proxy.listening ? t('svcOccupied') : t('svcStopped')
      const tunnelLabel = tunnel.running ? t('svcRunning') : (tunnel.queryError ? t('svcProbeFailed') : t('svcStopped'))
      const autostartLabel = autostart.enabled ? t('svcEnabled') : t('svcDisabled')
      const rows = [
        {
          key: 'proxy',
          name: t('svcProxy'),
          state: proxyLabel,
          ok: !!proxy.running,
          detail: `${t('svcTargetPort')}: ${proxy.targetPort || web.port || '—'}${proxy.pid ? ` · PID ${proxy.pid}` : ''}${proxy.assetsReady === false ? ` · ${t('svcScriptMissing')}` : ''}`,
          action: proxy.running ? 'proxy-stop' : 'proxy-start',
          label: proxy.running ? t('svcStop') : t('svcStart'),
        },
        {
          key: 'tunnel',
          name: t('svcCloudflared'),
          state: tunnelLabel,
          ok: !!tunnel.running,
          detail: `${t('svcHostname')}: ${tunnel.hostname || '—'}${tunnel.pid ? ` · PID ${tunnel.pid}` : ''}${tunnel.managed ? ` · ${t('svcManagedToken')}` : ''}`,
          action: tunnel.running ? 'tunnel-stop' : 'tunnel-start',
          label: tunnel.running ? t('svcStop') : t('svcStart'),
        },
        {
          key: 'autostart',
          name: t('svcAutostart'),
          state: autostartLabel,
          ok: !!autostart.enabled,
          detail: autostart.script ? `${t('svcStartupScript')}: ${autostart.script}` : '—',
          action: autostart.enabled ? 'autostart-off' : 'autostart-on',
          label: autostart.enabled ? t('svcDisable') : t('svcEnable'),
        },
      ]
      return h('div', { style: styles.card },
        h('div', { style: styles.cardHead },
          h('div', null,
            h('h3', { style: styles.title }, t('svcTitle')),
            h('p', { style: styles.sub }, t('svcSub')),
          ),
          h('div', { style: styles.row },
            h('button', { style: styles.ghost, disabled: !!busy, onClick: () => void onAction('tunnel-up') }, t('svcStartAll')),
            h('button', { style: styles.ghost, disabled: !!busy, onClick: () => void onAction('tunnel-down') }, t('svcStopAll')),
          ),
        ),
        h('div', { style: styles.svcRows }, rows.map(row =>
          h('div', { key: row.key, style: styles.svcRow },
            h('div', { style: styles.svcMeta },
              h('div', { style: styles.row, gap: 6 },
                h('span', { style: styles.svcName }, row.name),
                h('span', { style: { ...styles.badge, ...(row.ok ? styles.badgeOk : styles.badgeOff) } }, row.state),
              ),
              h('div', { style: styles.svcDetail }, row.detail),
            ),
            h('button', {
              role: 'switch',
              'aria-checked': row.ok,
              style: { ...styles.svcSwitch, ...(row.ok ? styles.svcSwitchOn : styles.svcSwitchOff) },
              disabled: !!busy,
              onClick: () => void onAction(row.action),
            }, busy === row.action ? t('svcBusy') : row.label),
          ),
        )),
        h('div', { style: styles.statusGrid },
          h('div', { style: styles.statusRow },
            h('span', { style: styles.statusKey }, t('svcPublicUrl')),
            h('span', { style: styles.statusVal }, status?.publicUrl || (tunnel.hostname ? `https://${tunnel.hostname}` : '—')),
          ),
          h('div', { style: styles.statusRow },
            h('span', { style: styles.statusKey }, t('svcShortTokens')),
            h('span', { style: styles.statusVal }, webTokens.length ? `${webTokens.length}` : t('svcNone')),
          ),
        ),
      )
    }

    function TunnelHealthCard({ status, busy, onAction, onSwitchProtocol, t }) {
      const health = status?.health ?? null
      const [showDetail, setShowDetail] = useState(false)
      if (!health) return null
      const isZn = (health.provider || health.capabilities?.provider) === 'zn'
      const caps = health.capabilities ?? {}
      const selfHealSupported = caps.selfHeal !== false
      const stateKey = health.state || 'unknown'
      const stateText = stateKey === 'healthy' ? t('hlHealthy')
        : stateKey === 'down' ? t('hlDown')
          : stateKey === 'degraded' ? t('hlDegraded')
            : stateKey === 'recovering' ? t('hlRecovering')
              : stateKey === 'unconfigured' ? t('hlUnconfigured') : t('hlUnknown')
      const stateOk = stateKey === 'healthy'
      const protocol = health.protocol ?? {}
      const preferred = protocol.preferred || 'http2'
      const effective = protocol.effective || preferred
      const protocolLabel = p => p === 'http2' ? 'HTTP/2' : p === 'quic' ? 'QUIC' : t('hlProtoAuto')
      const alert = health.alert
      const fmtTime = ts => ts ? new Date(ts).toLocaleTimeString() : '—'
      const protos = [
        { id: 'http2', label: 'HTTP/2' },
        { id: 'quic', label: 'QUIC' },
        { id: 'auto', label: t('hlProtoAuto') },
      ]
      return h('div', { style: styles.card },
        h('div', { style: styles.cardHead },
          h('div', null,
            h('h3', { style: styles.title }, t('hlTitle')),
            h('p', { style: styles.sub }, isZn ? t('hlSubZn') : t('hlSub')),
          ),
          h('div', { style: styles.row },
            h(Badge, { ok: isZn ? 'ZeroNews' : true }, isZn ? 'ZeroNews' : 'Cloudflare'),
            h(Badge, { ok: stateOk }, stateText),
            selfHealSupported
              ? h(Badge, { ok: Boolean(health.autoHeal) }, `${t('hlAutoHeal')}: ${health.autoHeal ? t('hlOn') : t('hlOff')}`)
              : h(Badge, { ok: false }, t('hlHealNa')),
          ),
        ),
        alert?.active ? h('div', {
          style: {
            ...styles.toast, marginBottom: 10,
            ...(alert.level === 'critical'
              ? { borderColor: 'var(--dsw-alias-state-error-primary, #f85149)', background: 'rgba(248,81,73,.1)', color: 'var(--dsw-alias-state-error-primary, #f85149)' }
              : {}),
          },
        },
          h('div', { style: styles.row },
            h('span', { style: { flex: 1, fontSize: 12 } }, `⚠ ${alert.message || t('hlAlert')}`),
            h('button', { style: styles.ghost, disabled: !!busy, onClick: () => void onAction('alert-clear') }, t('hlAck')),
          ),
        ) : null,
        isZn
          ? h('div', { style: styles.statusGrid },
              h('div', { style: styles.statusRow },
                h('span', { style: styles.statusKey }, t('hlZnLogin')),
                h('span', { style: styles.statusVal }, health.loggedIn ? t('hlLoggedIn') : t('hlNotLoggedIn')),
              ),
              h('div', { style: styles.statusRow },
                h('span', { style: styles.statusKey }, t('hlZnConnected')),
                h('span', { style: styles.statusVal }, health.connected ? t('hlConnected') : t('hlNotConnected')),
              ),
              h('div', { style: styles.statusRow },
                h('span', { style: styles.statusKey }, t('hlZnEndpoints')),
                h('span', { style: styles.statusVal }, health.endpoints === null || health.endpoints === undefined ? '—' : String(health.endpoints)),
              ),
              h('div', { style: styles.statusRow },
                h('span', { style: styles.statusKey }, t('hlZnLastPong')),
                h('span', { style: { ...styles.statusVal, ...styles.mono } }, health.lastPongAt || '—'),
              ),
            )
          : h('div', { style: styles.statusGrid },
              h('div', { style: styles.statusRow },
                h('span', { style: styles.statusKey }, t('hlConnections')),
                h('span', { style: styles.statusVal },
                  health.activeConnections === null || health.activeConnections === undefined
                    ? '—'
                    : `${health.activeConnections}${health.colos?.length ? ` (${health.colos.join(', ')})` : ''}`),
              ),
              h('div', { style: styles.statusRow },
                h('span', { style: styles.statusKey }, t('hlProtocolNow')),
                h('span', { style: { ...styles.statusVal, ...styles.mono } },
                  `${protocolLabel(effective)}${protocol.observed && protocol.observed !== preferred ? ` (${t('hlActual')})` : ''}`),
              ),
              h('div', { style: styles.statusRow },
                h('span', { style: styles.statusKey }, t('hlPreferred')),
                h('span', { style: styles.statusVal }, protocolLabel(preferred)),
              ),
              h('div', { style: styles.statusRow },
                h('span', { style: styles.statusKey }, t('hlLocalEntry')),
                h('span', {
                  style: {
                    ...styles.statusVal,
                    ...(health.localEntryReachable === false
                      ? { color: 'var(--dsw-alias-state-warn-primary, #d29922)' }
                      : health.localEntryReachable === true ? { color: 'var(--dsw-alias-state-success-primary, #3fb950)' } : {}),
                  },
                }, health.localEntryReachable === true ? t('hlLocalOk')
                  : health.localEntryReachable === false ? t('hlLocalBad') : t('hlLocalUnknown')),
              ),
            ),
        h('div', { style: { ...styles.row, marginTop: 10 } },
          !isZn ? h(React.Fragment, null,
            h('span', { style: styles.label }, t('hlSwitchLabel')),
            ...protos.map(item => h('button', {
              key: item.id,
              style: item.id === preferred ? styles.button : styles.ghost,
              disabled: !!busy,
              onClick: () => { if (item.id !== preferred) void onSwitchProtocol(item.id) },
            }, item.label)),
          ) : null,
          h('button', { style: styles.ghost, disabled: !!busy, onClick: () => void onAction('tunnel-health-check') }, t('hlCheckNow')),
          selfHealSupported ? h('button', {
            style: styles.ghost, disabled: !!busy,
            onClick: () => void onAction(health.autoHeal ? 'autoheal-off' : 'autoheal-on'),
          }, health.autoHeal ? t('hlDisableHeal') : (isZn ? t('hlEnableHealZn') : t('hlEnableHeal'))) : null,
          h('button', { style: styles.ghost, onClick: () => setShowDetail(v => !v) }, showDetail ? t('hlLess') : t('hlDetail')),
        ),
        isZn && health.healthNote ? h('div', { style: styles.hint }, health.healthNote) : null,
        !selfHealSupported ? h('div', { style: styles.hint }, t('hlSelfHealUnsupported')) : null,
        h('div', { style: styles.hint }, `${t('hlLastCheck')}: ${fmtTime(health.checkedAt)}${!isZn && health.intervalMs ? ` · ${t('hlCadence', { min: Math.round(health.intervalMs / 60000) })}` : ''}`),
        !isZn && health.localEntryReachable === false ? h('div', { style: { ...styles.hint, color: 'var(--dsw-alias-state-warn-primary, #d29922)' } },
          `${t('hlLocalHint')} ${health.localEntryError ? `（${health.localEntryError}）` : ''}`,
        ) : null,
        showDetail ? h('div', { style: { ...styles.text, marginTop: 6, opacity: .75 } },
          health.apiError ? h('div', { style: { marginBottom: 4 } }, `${t('hlApiNote')}: ${health.apiError}`) : null,
          h('div', null, `${t('hlProcess')}: ${health.processRunning ? t('svcRunning') : t('svcStopped')}`),
          health.restarts ? h('div', null, `${t('hlRestarts')}: ${health.restarts}`) : null,
          Array.isArray(health.events) && health.events.length
            ? h('div', { style: { marginTop: 6 } },
              ...health.events.slice().reverse().map((ev, i) => h('div', { key: `${ev.time}-${i}`, style: styles.mono }, `${new Date(ev.time).toLocaleString()} · ${ev.message}`)),
            )
            : null,
        ) : null,
      )
    }

    function UpdateCard({ status, busy, onCheck, onUpdatePlugin, onUpdateCf, onSync, t }) {
      const update = status?.update
      const plugin = update?.plugin ?? {}
      const cf = update?.cloudflared ?? {}
      const checking = !update || !update.at
      const pluginBadge = checking
        ? { ok: false, text: t('updateChecking') }
        : plugin.updateAvailable
          ? { ok: false, text: `${t('updateAvailable')} ${plugin.latest}` }
          : plugin.error ? { ok: false, text: t('updateFailed') } : { ok: true, text: t('updateUpToDate') }
      const cfBadge = cf.runningOutdated
        ? { ok: false, text: t('updateRunningOutdated') }
        : cf.updateAvailable
          ? { ok: false, text: `${t('updateAvailable')} ${cf.latest}` }
          : checking ? { ok: false, text: t('updateChecking') }
            : cf.error ? { ok: false, text: t('updateFailed') } : { ok: true, text: t('updateUpToDate') }
      return h('div', { style: styles.card },
        h('div', { style: styles.cardHead },
          h('div', null, h('h3', { style: styles.title }, t('updateTitle')), h('p', { style: styles.sub }, t('updateSub'))),
          h('div', { style: styles.row },
            h(Badge, { ok: pluginBadge.ok }, pluginBadge.text),
            h(Badge, { ok: cfBadge.ok }, cfBadge.text),
          ),
        ),
        h('div', { style: styles.statusGrid },
          h('div', { style: styles.statusRow },
            h('span', { style: styles.statusKey }, t('updatePlugin')),
            h('span', { style: styles.statusVal, ...styles.mono }, `${plugin.installed ?? '—'}${plugin.latest ? ` → ${plugin.latest}` : ''}`),
            plugin.updateAvailable ? h('div', { style: { marginTop: 6 } },
              h('button', { style: styles.button, onClick: onUpdatePlugin, disabled: !!busy }, t('updatePluginNow'))) : null,
          ),
          h('div', { style: styles.statusRow },
            h('span', { style: styles.statusKey }, 'cloudflared'),
            h('span', { style: styles.statusVal, ...styles.mono },
              `${cf.installed ?? '—'}${cf.latest ? ` → ${cf.latest}` : ''}${cf.runningVersion && cf.runningVersion !== cf.installed ? ` (${t('updateRunning')}: ${cf.runningVersion})` : ''}`),
            (cf.updateAvailable || cf.runningOutdated) ? h('div', { style: { marginTop: 6, display: 'flex', gap: 6, flexWrap: 'wrap' } },
              cf.updateAvailable ? h('button', { style: styles.button, onClick: onUpdateCf, disabled: !!busy }, t('updateCfNow')) : null,
              cf.runningOutdated ? h('button', { style: styles.ghost, onClick: onSync, disabled: !!busy }, t('updateSyncRunning')) : null,
            ) : null,
          ),
        ),
        h('div', { style: styles.row },
          h('button', { style: styles.ghost, onClick: onCheck, disabled: !!busy }, t('updateCheck')),
        ),
      )
    }

    function RemoteAccessCard({ ctx, setMessage }) {
      const t = tr(ctx)
      const [url, setUrl] = useState('')
      const [error, setError] = useState('')
      const [busy, setBusy] = useState(false)

      const load = useCallback(async () => {
        const remote = ctx.remote?.remoteConnection
        if (!remote?.loginUrl) {
          setError(t('remoteNoService'))
          return
        }
        setBusy(true)
        setError('')
        try {
          const result = await remote.loginUrl()
          if (result?.ok === false) throw new Error(result?.error?.message ?? t('readFailed'))
          const value = typeof result === 'string' ? result : result?.value
          if (typeof value !== 'string' || !value) throw new Error(t('remoteNoLoginUrl'))
          setUrl(value)
        } catch (caught) {
          setError(caught?.message ?? String(caught))
        } finally {
          setBusy(false)
        }
      }, [ctx])

      useEffect(() => {
        void load()
      }, [load])

      const copy = async () => {
        if (!url) return
        try {
          await navigator.clipboard.writeText(url)
          setMessage(t('remoteCopied'))
        } catch (caught) {
          setMessage(t('errorPrefix') + t('remoteCopyFailed') + (caught?.message ?? String(caught)))
        }
      }

      return h('div', { style: styles.card },
        h('div', { style: styles.cardHead },
          h('div', null,
            h('h3', { style: styles.title }, t('remoteTitle')),
            h('p', { style: styles.sub }, t('remoteSub')),
          ),
          h('button', { style: styles.ghost, onClick: () => void load(), disabled: busy }, busy ? t('remoteReading') : t('remoteRefreshLink')),
        ),
        error ? h('div', { style: styles.error }, error) : null,
        url
          ? h('div', null,
            h('div', { style: { ...styles.text, ...styles.mono, userSelect: 'text' } }, url),
            h('div', { style: { ...styles.row, marginTop: 8 } },
              h('button', { style: styles.button, onClick: () => void copy() }, t('remoteCopyLink')),
            ),
          )
          : h('div', { style: styles.empty }, error ? t('remoteCannotRead') : t('remoteLoading')),
        h('div', { style: styles.hint }, t('remoteHint')),
      )
    }

    function PairingCard({ ctx, setMessage }) {
      const t = tr(ctx)
      const [requests, setRequests] = useState([])
      const [pollMs, setPollMs] = useState(5000)
      const [error, setError] = useState('')
      const [notice, setNotice] = useState('')
      const [busyId, setBusyId] = useState('')

      const load = useCallback(async signal => {
        const remote = ctx.remote?.remoteConnection
        if (!remote?.pairingRequests) {
          setError(t('pairNoService'))
          return
        }
        const controller = signal ?? new AbortController()
        try {
          const result = await remote.pairingRequests(controller.signal)
          if (result?.ok === false) throw new Error(result?.error?.message ?? t('readFailed'))
          const value = result?.value ?? result
          let list = Array.isArray(value?.requests) ? value.requests : []
          if (list.length > 0) {
            try {
              const ipRes = await fetch('/__pairing-ips', { signal: controller.signal, cache: 'no-store' })
              if (ipRes.ok) {
                const map = await ipRes.json()
                list = list.map(item => {
                  const hit = map?.[item.id] ?? map?.[item.code]
                  const current = String(item.sourceIp ?? '')
                  if (hit?.ip && (!current || /^(127\.|::1|localhost)/i.test(current))) {
                    return { ...item, sourceIp: hit.ip, authority: hit.authority ?? item.authority }
                  }
                  return item
                })
              }
            } catch {}
          }
          setRequests(list)
          setPollMs(Math.max(5000, Number(value?.pollIntervalMs) > 0 ? Number(value.pollIntervalMs) : 5000))
          setError('')
        } catch (caught) {
          if (!controller.signal.aborted) setError(caught?.message ?? String(caught))
        }
      }, [ctx])

      useEffect(() => {
        let active = true
        const controller = new AbortController()
        const tick = () => {
          if (!active) return
          void load(controller.signal)
        }
        tick()
        const timer = setInterval(tick, pollMs)
        return () => {
          active = false
          controller.abort()
          clearInterval(timer)
        }
      }, [load, pollMs])

      const decide = async (request, decision) => {
        const remote = ctx.remote?.remoteConnection
        const label = decision === 'allow' ? t('pairApprove') : t('pairDeny')
        if (!remote?.decidePairing) {
          setMessage(t('pairServiceUnavailable'))
          return
        }
        if (!window.confirm(t('pairConfirm', { label, code: request.code }))) return
        setBusyId(request.id)
        setNotice('')
        try {
          const result = await remote.decidePairing(request.id, decision, new AbortController().signal)
          if (result?.ok === false) throw new Error(result?.error?.message ?? t('pairApproveFailed'))
          const outcome = result?.value ?? result
          setNotice(t('pairApproveOk', { label, outcome: outcome ? ` (${outcome})` : '' }))
          setMessage(t('pairApprovedMsg', { label, code: request.code }))
          await load()
        } catch (caught) {
          setMessage(t('errorPrefix') + (caught?.message ?? String(caught)))
        } finally {
          setBusyId('')
        }
      }

      return h('div', { style: styles.card },
        h('div', { style: styles.cardHead },
          h('div', null,
            h('h3', { style: styles.title }, t('pairTitle')),
            h('p', { style: styles.sub }, t('pairSub')),
          ),
          h('button', { style: styles.ghost, onClick: () => void load() }, t('refresh')),
        ),
        error ? h('div', { style: styles.error }, error) : null,
        notice ? h('div', { style: styles.toast }, notice) : null,
        requests.length
          ? h('div', { style: styles.pairList }, requests.map(request => h('div', { key: request.id, style: styles.pairItem },
              h('div', { style: styles.pairTop },
                h('div', { style: styles.pairMeta },
                  h('span', { style: { ...styles.badge, ...styles.mono } }, request.code),
                  h('span', { style: styles.pairSub }, t('pairIp', { ip: request.sourceIp || t('unknown') })),
                  h('span', { style: styles.pairSub }, request.expiresInMs ? t('pairRemaining', { sec: Math.max(0, Math.ceil(request.expiresInMs / 1000)) }) : '—'),
                ),
                h('div', { style: styles.pairActions },
                  h('button', {
                    style: styles.button,
                    disabled: busyId === request.id,
                    onClick: () => void decide(request, 'allow'),
                  }, busyId === request.id ? t('pairProcessing') : t('pairApprove')),
                  h('button', {
                    style: styles.danger,
                    disabled: busyId === request.id,
                    onClick: () => void decide(request, 'deny'),
                  }, t('pairDeny')),
                ),
              ),
              h('div', { style: styles.pairAuthority, title: request.authority || '—' }, t('pairSource', { source: request.authority || '—' })),
            )))
          : h('div', { style: styles.empty }, error ? t('pairCannotRead') : t('pairEmpty')),
        h('div', { style: styles.hint }, t('pairHint')),
      )
    }

    function deviceName(device, t) {
      const platform = device.platform
      if (device.model) return device.model
      if (device.browser?.name && platform) return `${device.browser.name} · ${platform}`
      if (device.browser?.name) return device.browser.name
      if (platform) return platform
      return device.kind || t('unknownDevice')
    }

    function devicePresence(device, t) {
      const states = device.states ?? []
      const [admission] = states
      if (states.length === 1 && admission?.source === 'dsh/admission') {
        if (admission.status === 'pending') return t('deviceStatusPending')
        if (admission.status === 'preparing') return t('deviceStatusPreparing')
      }
      if (states.some(state => state.source === 'dsh/gateway' && state.status === 'live')) return t('deviceStatusOnline')
      if (states.length > 0 && states.every(state => state.source === 'dsh/gateway' && state.status === 'disconnected')) return t('deviceStatusOffline')
      return t('unknown')
    }

    function DeviceCard({ deviceHubRef, useResource, setMessage, ctx }) {
      const t = tr(ctx)
      const [retry, setRetry] = useState(0)
      const directory = useResource ? useResource(`dsh-resource://device-hub/devices?retry=${String(retry)}`) : null
      const list = directory?.status === 'live' ? directory.value : undefined
      const devices = list?.devices
        ? [...list.devices].sort((a, b) =>
          Number(b.id === list.currentDeviceId) - Number(a.id === list.currentDeviceId) ||
          (b.lastLoginAt ?? -Infinity) - (a.lastLoginAt ?? -Infinity))
        : []

      const logout = async device => {
        const name = deviceName(device, t)
        if (!window.confirm(t('deviceConfirmLogout', { name }))) return
        const remote = deviceHubRef?.current
        if (!remote?.requestLogout) {
          setMessage(t('deviceNoService'))
          return
        }
        try {
          const response = await remote.requestLogout(device.id)
          if (!response?.ok) throw new Error(response?.error?.message ?? response?.error?.code ?? t('deviceRequestFailed'))
          const result = response.value
          if (result?.status === 'rejected') throw new Error(t('deviceRejected', { reason: result.reason }))
          if (result?.status === 'failed') {
            const failed = (result.issuers ?? []).filter(item => item.state !== 'revoked')
            setMessage(failed.length ? t('devicePartialFailed', { issuers: failed.map(item => item.issuer).join(', ') }) : t('deviceLoggedOut'))
          } else {
            setMessage(t('deviceLoggedOut'))
          }
          setRetry(value => value + 1)
        } catch (error) {
          setMessage(t('errorPrefix') + (error?.message ?? String(error)))
        }
      }

      return h('div', { style: styles.card },
        h('div', { style: styles.cardHead },
          h('div', null, h('h3', { style: styles.title }, t('deviceTitle')), h('p', { style: styles.sub }, t('deviceSub'))),
          h('button', { style: styles.ghost, onClick: () => setRetry(value => value + 1) }, t('deviceRefresh')),
        ),
        directory?.status === 'loading'
          ? h('div', { style: styles.empty }, t('deviceLoading'))
          : null,
        directory?.status === 'failed' || directory?.status === 'none'
          ? h('div', { style: styles.error }, t('deviceFailed'))
          : null,
        directory?.status !== 'live'
          ? null
          : devices.length
            ? h('div', { style: styles.tableWrap }, h('table', { style: styles.table },
              h('thead', null, h('tr', null,
                h('th', { style: styles.th }, t('deviceThDevice')), h('th', { style: styles.th }, t('deviceThKind')),
                h('th', { style: styles.th }, t('deviceThStatus')), h('th', { style: styles.th }, t('deviceThLastLogin')),
                h('th', { style: styles.th }, t('deviceThSecure')), h('th', { style: { ...styles.th, ...styles.actionCell } }, t('deviceThActions')),
              )),
              h('tbody', null, devices.map(device => {
                const current = device.id === list.currentDeviceId
                return h('tr', { key: device.id },
                  h('td', { style: styles.td }, deviceName(device, t), current ? h('span', { style: { ...styles.badge, marginLeft: 6 } }, t('deviceCurrent')) : null),
                  h('td', { style: styles.td }, device.kind === 'phone' ? t('devicePhone') : device.kind === 'browser' ? t('deviceBrowser') : device.kind === 'desktop' ? t('deviceDesktop') : device.kind || t('deviceKindUnknown')),
                  h('td', { style: styles.td }, h(Badge, { ok: devicePresence(device, t) === t('deviceStatusOnline') }, devicePresence(device, t))),
                  h('td', { style: styles.td }, device.lastLoginAt ? new Date(device.lastLoginAt).toLocaleString() : '—'),
                  h('td', { style: styles.td }, device.secure ? t('deviceTls') : t('deviceNonTls')),
                  h('td', { style: { ...styles.td, ...styles.actionCell } }, current ? '—' :
                    h('button', {
                      style: styles.danger,
                      disabled: devicePresence(device, t) === t('deviceStatusPending'),
                      onClick: () => void logout(device),
                    }, t('deviceLogout'))),
                )
              })),
            ))
            : h('div', { style: styles.empty }, t('deviceEmpty')),
        h('div', { style: styles.hint }, t('deviceHint')),
      )
    }

    function Section(props) {
      const ctx = props.ctx
      const t = tr(ctx)
      const useSessions = props.useSessions
      const sessionId = useSessions(state => {
        const rows = Object.values(state?.byId ?? {})
        const byId = state?.byId ?? {}
        // Subagent sessions (origin: 'subagent') cannot execute slash commands;
        // only pick ordinary main sessions for /tunnel-console.
        const isMain = candidate => candidate && candidate.origin !== 'subagent'
        const ids = Array.isArray(state?.ids) ? state.ids : []
        return rows.find(candidate => isMain(candidate) && (candidate.retainedBy?.mainView ?? 0) > 0)?.id
          ?? ids.map(id => byId[id]).find(isMain)?.id
          ?? rows.find(isMain)?.id
          ?? ids[0]
      })

      const [status, setStatus] = useState(readCachedStatus)
      const [message, setMessage] = useState('')
      const [busy, setBusy] = useState('')
      const [showAdvanced, setShowAdvanced] = useState(false)
      const [setupProvider, setSetupProvider] = useState('cf')
      const [setupDomain, setSetupDomain] = useState('')
      const [domainProvider, setDomainProvider] = useState('cf')
      const [domain, setDomain] = useState('')
      const [port, setPort] = useState('')
      const [domainType, setDomainType] = useState('https')
      const [webTokenCode, setWebTokenCode] = useState('')
      const [webTokenMinutes, setWebTokenMinutes] = useState('60')

      const invoke = useCallback(async (action, label, silent = false) => {
        if (!silent) {
          setBusy(label ?? action)
          setMessage('')
        }
        try {
          const text = await call(ctx, sessionId, action, t)
          if (!silent) setMessage(text || t('done'))
          return text
        } catch (error) {
          if (!silent) setMessage(t('errorPrefix') + (error?.message ?? String(error)))
          return ''
        } finally {
          if (!silent) setBusy('')
        }
      }, [ctx, sessionId])

      const refresh = useCallback(async (silent = false) => {
        if (!silent) {
          setBusy(t('refresh'))
          setMessage('')
        }
        try {
          let text = null
          try { text = await fetchStatus(!silent) } catch {}
          if (!text) text = await call(ctx, sessionId, silent ? 'status' : 'status force', t)
          if (!text) return
          writeCachedStatus(text)
          try {
            setStatus(JSON.parse(text))
            if (!silent) setMessage('')
          } catch {
            setStatus({ raw: text })
          }
        } catch (error) {
          if (!silent) setMessage(t('errorPrefix') + (error?.message ?? String(error)))
        } finally {
          if (!silent) setBusy('')
        }
      }, [ctx, sessionId, t])

      useEffect(() => {
        void refresh(true)
      }, [refresh])

      useEffect(() => {
        if (!sessionId) return
        const timer = setInterval(() => {
          if (document.visibilityState !== 'hidden') void refresh(true)
        }, 20000)
        return () => clearInterval(timer)
      }, [sessionId, refresh])

      useEffect(() => {
        if (!setupDomain) {
          const candidate = status?.domains?.[0]?.domain || status?.tunnel?.hostname || ''
          if (candidate) setSetupDomain(candidate)
        }
      }, [status, setupDomain])

      useEffect(() => {
        if (!status?.setup?.pending) return
        const timer = setInterval(() => {
          if (document.visibilityState !== 'hidden') void refresh(true)
        }, 3500)
        return () => clearInterval(timer)
      }, [status?.setup?.pending, refresh])

      const runServiceAction = useCallback(async action => {
        setBusy(action)
        setMessage('')
        try {
          const text = await call(ctx, sessionId, action, t)
          if (text && !String(text).trim().startsWith('{')) {
            setMessage(text)
          } else if (text) {
            try {
              const parsed = JSON.parse(text)
              const errItem = Array.isArray(parsed) ? parsed.find(x => x && x.error) : (parsed?.started?.error ? parsed.started : (parsed?.error ? parsed : null))
              setMessage(errItem ? (t('errorPrefix') + (errItem.message || errItem.error || '')) : (parsed?.cloudflared?.error || t('done')))
            } catch { setMessage(t('done')) }
          } else {
            setMessage(t('done'))
          }
        } catch (error) {
          setMessage(t('errorPrefix') + (error?.message ?? String(error)))
        } finally {
          setBusy('')
          await refresh(true)
        }
      }, [ctx, sessionId, t, refresh])

      const startSetup = useCallback(async () => {
        if (!setupDomain.trim()) return
        const text = await invoke(`setup ${setupProvider} ${setupDomain.trim()}`, t('setupBusy'))
        if (text) await refresh(true)
      }, [invoke, setupProvider, setupDomain, t, refresh])

      const afterChange = async action => {
        const text = await invoke(action)
        if (text) {
          await refresh(true)
          setMessage(t('done'))
        }
      }

      const exportDiagnostics = async () => {
        try {
          setBusy('diagnostics-export')
          setMessage('')
          const raw = await call(ctx, sessionId, 'diagnostics-export', t)
          const blob = new Blob([String(raw || '{}')], { type: 'application/json;charset=utf-8' })
          const url = URL.createObjectURL(blob)
          const a = document.createElement('a')
          const stamp = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19)
          a.href = url
          a.download = `dsh-tunnel-diagnostics-${stamp}.json`
          document.body.appendChild(a)
          a.click()
          document.body.removeChild(a)
          setTimeout(() => URL.revokeObjectURL(url), 2000)
          setMessage(t('diagExported'))
        } catch (error) {
          setMessage(t('errorPrefix') + (error?.message ?? String(error)))
        } finally {
          setBusy('')
        }
      }

      const randomCode = () => {
        const bytes = new Uint32Array(1)
        window.crypto.getRandomValues(bytes)
        setWebTokenCode(String(10000 + (bytes[0] % 90000)))
      }

      const tokens = Array.isArray(status?.tokens) ? status.tokens : []
      const domains = Array.isArray(status?.domains) ? status.domains : []
      const cf = status?.cloudflare ?? {}
      const zn = status?.zeronews ?? {}
      const znLogin = zn.status?.login === true || zn.status?.loggedIn === true
      const web = status?.web ?? {}

      return h('div', { style: styles.page },
        h('div', { style: styles.header },
          h('div', null,
            h('h2', { style: styles.headerTitle }, 'DSH Tunnel Console'),
            h('p', { style: styles.headerDesc }, t('headerDesc')),
          ),
          h('button', { style: styles.ghost, onClick: () => void refresh(), disabled: !!busy }, busy || t('refresh')),
          h('button', { style: styles.ghost, onClick: () => setShowAdvanced(value => !value) }, showAdvanced ? t('advancedHide') : t('advancedShow')),
        ),

        h(SetupCard, {
          status, busy, provider: setupProvider, domain: setupDomain,
          onProviderChange: setSetupProvider, onDomainChange: setSetupDomain, onStart: startSetup, t,
        }),
        h(LanAccessCard, {
          status,
          busy,
          t,
          onOpenUrl: url => { try { window.open(url, '_blank', 'noopener,noreferrer') } catch {} },
          onCallAction: async (action, opts = {}) => {
            const text = await call(ctx, sessionId, action, t)
            if (!opts.silent && action !== 'lan-link') {
              await refresh(true)
              if (text && !String(text).trim().startsWith('{')) setMessage(text)
            }
            return text ?? ''
          },
        }),
        h(TunnelServicesCard, { status, busy, onAction: runServiceAction, t }),
        h(TunnelHealthCard, {
          status,
          busy,
          onAction: runServiceAction,
          onSwitchProtocol: p => runServiceAction(`protocol-switch ${p}`),
          t,
        }),
        h(UpdateCard, {
          status,
          busy,
          onCheck: () => void afterChange('update-check'),
          onUpdatePlugin: () => void afterChange('plugin-update'),
          onUpdateCf: () => void afterChange('cf-update'),
          onSync: () => void afterChange('cf-align'),
          t,
        }),

        h(RemoteAccessCard, { ctx, setMessage }),
        h(PairingCard, { ctx, setMessage }),

        h('div', { style: styles.card },
          h('div', { style: styles.cardHead },
            h('div', null, h('h3', { style: styles.title }, t('shortTitle')), h('p', { style: styles.sub }, t('shortSub'))),
          ),
          h('div', { style: styles.row },
            h('label', { style: styles.field }, h('span', { style: styles.label }, t('shortCode')),
              h('input', { style: styles.input, value: webTokenCode, onChange: e => setWebTokenCode(e.target.value.replace(/\D/g, '').slice(0, 5)), placeholder: t('shortPlaceholder'), inputMode: 'numeric' }),
            ),
            h('button', { style: styles.ghost, onClick: randomCode }, t('shortRandom')),
            h('label', { style: styles.field }, h('span', { style: styles.label }, t('shortMinutes')),
              h('input', { style: styles.input, value: webTokenMinutes, onChange: e => setWebTokenMinutes(e.target.value.replace(/\D/g, '')), inputMode: 'numeric' }),
            ),
            h('button', {
              style: styles.button,
              disabled: !!busy || !/^\d+$/.test(webTokenMinutes) || Number(webTokenMinutes) < 1,
              onClick: () => void afterChange(`web-token-add ${webTokenCode.trim() || 'random'} ${webTokenMinutes.trim()}`).then(() => setWebTokenCode('')),
            }, t('shortAdd')),
          ),
          (status?.webTokens ?? []).length
            ? h('div', { style: styles.tableWrap }, h('table', { style: styles.table },
              h('thead', null, h('tr', null,
                h('th', { style: styles.th }, t('shortThCode')), h('th', { style: styles.th }, t('shortThDuration')), h('th', { style: styles.th }, t('shortThExpires')), h('th', { style: styles.th }, t('shortThStatus')), h('th', { style: { ...styles.th, ...styles.actionCell } }, t('deviceThActions')),
              )),
              h('tbody', null, status.webTokens.map(item => h('tr', { key: item.id },
                h('td', { style: { ...styles.td, ...styles.mono } }, item.code),
                h('td', { style: styles.td }, t('shortMinutesText', { n: item.minutes })),
                h('td', { style: styles.td }, item.expiresAt ? new Date(item.expiresAt).toLocaleString() : t('shortNever')),
                h('td', { style: styles.td }, h(Badge, { ok: item.active && !item.expired }, item.expired ? t('shortExpired') : item.active ? t('shortActive') : t('shortDisabled'))),
                h('td', { style: { ...styles.td, ...styles.actionCell } },
                  h('button', { style: styles.ghost, onClick: () => void afterChange(`web-token-renew ${item.id}`) }, t('shortRenew')),
                  item.expired ? null : h('button', { style: styles.ghost, onClick: () => void afterChange(`web-token-toggle ${item.id} ${item.active ? 'off' : 'on'}`) }, item.active ? t('shortDisable') : t('shortEnable')),
                  h('button', { style: styles.danger, onClick: () => void afterChange(`web-token-delete ${item.id}`) }, t('shortDelete')),
                ),
              ))),
            ))
            : h('div', { style: styles.empty }, t('shortEmpty')),
          h('div', { style: styles.hint }, t('shortHint')),
        ),
        h(TempLinksCard, {
          status,
          busy,
          setBusy,
          setMessage,
          t,
          onRefresh: () => refresh(true),
        }),

        showAdvanced ? h(React.Fragment, null,
        h('div', { style: styles.card },
          h('div', { style: styles.cardHead }, h('div', null, h('h3', { style: styles.title }, t('runtimeTitle')), h('p', { style: styles.sub }, t('runtimeSub')))),
          h('div', { style: styles.row },
            h('button', { style: styles.ghost, disabled: !!busy, onClick: () => void runServiceAction('proxy-generate') }, t('svcGenerate')),
            h('button', { style: styles.ghost, disabled: !!busy, onClick: () => void exportDiagnostics() }, t('diagExport')),
          ),
          h('div', { style: styles.hint }, t('svcGenerateHint')),
          h('div', { style: styles.hint }, t('svcHint')),
        ),
        h('div', { style: styles.card },
          h('div', { style: styles.cardHead },
            h('div', null, h('h3', { style: styles.title }, t('statusTitle'))),
            h('div', { style: styles.row },
              h(Badge, { ok: !!cf.executable }, t(cf.executable ? 'cfInstalled' : 'cfNotInstalled')),
              h(Badge, { ok: !!cf.certificate }, t(cf.certificate ? 'cfAuthorized' : 'cfNotAuthorized')),
              h(Badge, { ok: !!zn.executable }, t(zn.executable ? 'znInstalled' : 'znNotInstalled')),
              h(Badge, { ok: znLogin }, t(znLogin ? 'znAuthorized' : 'znNotAuthorized')),
            ),
          ),
          status?.raw
            ? h('pre', { style: styles.text }, status.raw)
            : h('div', { style: styles.statusGrid },
              h('div', { style: styles.statusRow }, h('span', { style: styles.statusKey }, t('statusWebPort')), h('span', { style: styles.statusVal, ...styles.mono }, web.port ? String(web.port) : '—')),
              h('div', { style: styles.statusRow }, h('span', { style: styles.statusKey }, t('statusLaunchToken')), h('span', { style: styles.statusVal, ...styles.mono }, web.token ? `${String(web.token).slice(0, 4)}…${String(web.token).slice(-4)}` : '—')),
              h('div', { style: styles.statusRow }, h('span', { style: styles.statusKey }, t('statusTunnelId')), h('span', { style: styles.statusVal, ...styles.mono }, cf.config?.tunnel || '—')),
              h('div', { style: styles.statusRow }, h('span', { style: styles.statusKey }, 'cloudflared'), h('span', { style: styles.statusVal }, cf.executable || '—')),
              h('div', { style: styles.statusRow }, h('span', { style: styles.statusKey }, t('statusCertPath')), h('span', { style: styles.statusVal, ...styles.mono }, cf.certificatePath || '—')),
              h('div', { style: styles.statusRow }, h('span', { style: styles.statusKey }, t('statusZnClient')), h('span', { style: styles.statusVal }, zn.executable || '—')),
              h('div', { style: styles.statusRow }, h('span', { style: styles.statusKey }, t('statusZnState')), h('span', { style: styles.statusVal }, zn.status ? JSON.stringify(zn.status).slice(0, 200) : '—')),
            ),
        ),

          h('div', { style: styles.card },
            h('div', { style: styles.cardHead }, h('div', null, h('h3', { style: styles.title }, t('installTitle')))),
            h('div', { style: styles.row },
              h('button', { style: styles.button, onClick: () => void afterChange('cf-update'), disabled: !!busy }, t('installCf')),
              h('button', { style: styles.button, onClick: () => void afterChange('zn-install'), disabled: !!busy }, t('installZn')),
            ),
            h('div', { style: styles.hint }, t('installHint')),
          ),
          h('div', { style: styles.card },
            h('div', { style: styles.cardHead }, h('div', null, h('h3', { style: styles.title }, t('authTitle')))),
            h('div', { style: styles.row },
              h('button', { style: styles.button, onClick: () => void invoke('cf-login', t('authCf')), disabled: !!busy }, t('authCf')),
              h('button', { style: styles.button, onClick: () => void invoke('zn-login', t('authZn')), disabled: !!busy }, t('authZn')),
            ),
            h('div', { style: styles.hint }, t('authHint')),
          ),
        h('div', { style: styles.card },
          h('div', { style: styles.cardHead }, h('div', null, h('h3', { style: styles.title }, t('tokenTitle')), h('p', { style: styles.sub }, t('tokenSub')))),
          tokens.length
            ? h('div', { style: styles.tableWrap }, h('table', { style: styles.table },
              h('thead', null, h('tr', null,
                h('th', { style: styles.th }, t('tokenPlatform')), h('th', { style: styles.th }, t('tokenName')), h('th', { style: styles.th }, t('tokenValue')),
              )),
              h('tbody', null, tokens.map(token => h('tr', { key: token.key },
                h('td', { style: styles.td }, token.provider === 'cf' ? 'Cloudflare' : token.provider === 'zn' ? 'ZeroNews' : token.provider),
                h('td', { style: styles.td }, token.name, token.kind === 'system' ? h('span', { style: { ...styles.badge, marginLeft: 6 } }, t('tokenSystem')) : null),
                h('td', { style: { ...styles.td, ...styles.mono } }, token.token || '—'),
              ))),
            ))
            : h('div', { style: styles.empty }, t('tokenEmpty')),
        ),

        h('div', { style: styles.card },
          h('div', { style: styles.cardHead }, h('div', null, h('h3', { style: styles.title }, t('domainTitle')))),
          h('div', { style: styles.row },
            h('label', { style: styles.field }, h('span', { style: styles.label }, t('tokenPlatform')),
              h('select', { style: styles.input, value: domainProvider, onChange: e => setDomainProvider(e.target.value) },
                h('option', { value: 'cf' }, 'Cloudflare'), h('option', { value: 'zn' }, 'ZeroNews'),
              ),
            ),
            h('label', { style: styles.field }, h('span', { style: styles.label }, t('domainName')),
              h('input', { style: styles.input, value: domain, onChange: e => setDomain(e.target.value), placeholder: 'ssh.example.com' }),
            ),
            h('label', { style: styles.field }, h('span', { style: styles.label }, t('domainPort')),
              h('input', { style: styles.input, value: port, onChange: e => setPort(e.target.value), placeholder: '63600' }),
            ),
            h('label', { style: styles.field }, h('span', { style: styles.label }, t('domainType')),
              h('select', { style: styles.input, value: domainType, onChange: e => setDomainType(e.target.value) },
                h('option', { value: 'https' }, 'https'), h('option', { value: 'tcp' }, 'tcp'), h('option', { value: 'tls' }, 'tls'),
              ),
            ),
            h('button', {
              style: styles.button,
              disabled: !!busy || !domain.trim() || !/^\d+$/.test(port.trim()),
              onClick: () => void afterChange(`domain-add ${domainProvider} ${domain.trim()} ${port.trim()} ${domainType}`),
            }, t('domainAdd')),
          ),
          domains.length
            ? h('div', { style: styles.tableWrap }, h('table', { style: styles.table },
              h('thead', null, h('tr', null,
                h('th', { style: styles.th }, t('tokenPlatform')), h('th', { style: styles.th }, t('domainName')), h('th', { style: styles.th }, t('domainPort')), h('th', { style: styles.th }, t('domainType')), h('th', { style: { ...styles.th, ...styles.actionCell } }, t('deviceThActions')),
              )),
              h('tbody', null, domains.map((item, index) => h('tr', { key: `${item.provider}-${item.domain}-${index}` },
                h('td', { style: styles.td }, item.provider === 'cf' ? 'Cloudflare' : item.provider === 'zn' ? 'ZeroNews' : item.provider),
                h('td', { style: styles.td }, item.domain, item.domain === status?.primaryDomain ? h('span', { style: { ...styles.badge, ...styles.badgeOk, marginLeft: 6 } }, t('domainPrimaryShort')) : (item.source === 'system' ? h('span', { style: { ...styles.badge, marginLeft: 6 } }, t('tokenSystem')) : null)),
                h('td', { style: styles.td }, String(item.port)),
                h('td', { style: styles.td }, item.type || 'https'),
                h('td', { style: { ...styles.td, ...styles.actionCell } },
                  item.provider === 'cf' && item.domain !== status?.primaryDomain
                    ? h('button', { style: styles.ghost, onClick: () => void afterChange(`domain-primary ${item.domain}`) }, t('domainSetPrimary'))
                    : null,
                  item.source === 'system' ? null : h('button', { style: styles.danger, onClick: () => void afterChange(`domain-delete ${item.provider} ${item.domain}`) }, t('domainDelete'))),
              ))),
            ))
            : h('div', { style: styles.empty }, t('domainEmpty')),
        ),

        h(DeviceCard, { deviceHubRef: props.deviceHubRef, useResource: props.useResource, setMessage, ctx }),
        ) : null,
        message ? h('div', { style: { ...styles.toast, ...(message.startsWith(t('errorPrefix')) ? styles.toastError : {}) } }, message) : null,
        sessionId ? null : h('div', { style: styles.error }, t('noMainSession')),
      )
    }

    return {
      inject: ['slots', 'locale', 'remote', 'remote.deviceHub', 'remote.commands', 'remote.remoteConnection', 'sessions'],
      apply(ctx) {
        ctx.effect(() => ctx.locale?.register('tunnelConsole', DICT), 'tunnel-console: locale')
        ctx.effect(() => installLanSidebarInterceptor(), 'tunnel-console: LAN sidebar address-bar direct input')
        const sessions = ctx.sessions
        const deviceHubRef = { current: undefined }
        ctx.inject(['remote.deviceHub'], scope => {
          deviceHubRef.current = scope.remote.deviceHub
          return () => { deviceHubRef.current = undefined }
        })
        const useSessions = sessions?.list
          ? selector => useSyncExternalStore(
            callback => sessions.list.subscribe(callback),
            () => selector(sessions.list.getSnapshot()),
            () => selector(sessions.list.getSnapshot()),
          )
          : () => undefined

        const detail = ctx.slots.inject('plugins.detail.section', () => ctx.slots.register({
          name: 'plugins.detail.section',
          id: 'tunnel-console',
          order: 40,
          label: ctx.locale?.resolveText({ zh: 'DSH 内网穿透控制台', 'zh-cn': 'DSH 内网穿透控制台', en: 'DSH Tunnel Console' }) ?? 'DSH Tunnel Console',
        }, props => {
          if (props.subject?.kind !== 'bundle') return null
          if (props.subject.pkg?.name !== '@local/tunnel-console') return null
          return h(Section, { ...props, ctx, deviceHubRef, useSessions: props.useSessions ?? useSessions })
        }))
        const settings = ctx.slots.inject('settings.section', () => ctx.slots.register({
          name: 'settings.section',
          id: 'tunnel-console',
          order: 60,
          label: ctx.locale?.resolveText({ zh: 'DSH 内网穿透控制台', 'zh-cn': 'DSH 内网穿透控制台', en: 'DSH Tunnel Console' }) ?? 'DSH Tunnel Console',
        }, props => h(Section, { ...props, ctx, deviceHubRef, useSessions })))
        return () => {
          detail?.()
          settings?.()
        }
      },
    }
  },
})
