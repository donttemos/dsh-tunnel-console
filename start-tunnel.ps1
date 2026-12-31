$ErrorActionPreference = 'SilentlyContinue'
$runDir = Join-Path $env:USERPROFILE '.dsh\cloudflare-run'
$proxyScript = Join-Path $runDir 'dsh-origin-proxy.mjs'
$lanScript = Join-Path $runDir 'dsh-lan-proxy.mjs'
$lanFlag = Join-Path $runDir 'lan-proxy.enabled'
$lanPortFile = Join-Path $runDir 'lan-proxy-port.txt'
$tokenFile = Join-Path $runDir 'tunnel.token'
$protocolFile = Join-Path $runDir 'tunnel-protocol.txt'
$bundledNode = Join-Path $env:USERPROFILE '.dsh\dsh-runtimes\dsh-primary-runtime\dependencies\node\bin\node.exe'
$listenPort = 63600
$cfExe = Join-Path $env:USERPROFILE '.cloudflared\cloudflared.exe'
if (-not (Test-Path -LiteralPath $cfExe)) { $cfExe = 'C:\Program Files\cloudflared\cloudflared.exe' }
if (-not (Test-Path -LiteralPath $cfExe)) { $cfExe = 'C:\Program Files (x86)\cloudflared\cloudflared.exe' }
if (-not (Test-Path -LiteralPath $cfExe)) { $cfExe = 'cloudflared' }
$cfConfig = Join-Path $env:USERPROFILE '.cloudflared\config.yml'
New-Item -ItemType Directory -Path $runDir -Force | Out-Null

function Get-NodeExe {
    if (Test-Path -LiteralPath $bundledNode) {
        Remove-Item Env:ELECTRON_RUN_AS_NODE -ErrorAction SilentlyContinue
        return $bundledNode
    }
    return 'node'
}

$protocol = 'http2'
if (Test-Path -LiteralPath $protocolFile) {
    $saved = (Get-Content -LiteralPath $protocolFile -Raw).Trim().ToLowerInvariant()
    if ($saved -in @('http2','quic','auto')) { $protocol = $saved }
} elseif (Test-Path -LiteralPath $cfConfig) {
    $line = Get-Content -LiteralPath $cfConfig | Where-Object { $_ -match '^\s*protocol\s*:' } | Select-Object -First 1
    if ($line) {
        $fromCfg = ($line -replace '^\s*protocol\s*:\s*','').Trim().Trim('"').Trim("'").ToLowerInvariant()
        if ($fromCfg -in @('http2','quic','auto')) { $protocol = $fromCfg }
    }
}
$env:TUNNEL_TRANSPORT_PROTOCOL = $protocol

if (-not (Get-NetTCPConnection -State Listen -LocalPort $listenPort -ErrorAction SilentlyContinue | Where-Object { $_.LocalAddress -eq '127.0.0.1' })) {
    $nodeExe = Get-NodeExe
    Start-Process -FilePath $nodeExe -ArgumentList ('"' + $proxyScript + '"') -WindowStyle Hidden `
        -RedirectStandardOutput (Join-Path $runDir 'proxy-out.log') `
        -RedirectStandardError (Join-Path $runDir 'proxy-err.log')
    for ($i = 0; $i -lt 30; $i++) {
        Start-Sleep -Milliseconds 500
        if (Get-NetTCPConnection -State Listen -LocalPort $listenPort -ErrorAction SilentlyContinue | Where-Object { $_.LocalAddress -eq '127.0.0.1' }) { break }
    }
}

if ((Test-Path -LiteralPath $lanFlag) -and (Test-Path -LiteralPath $lanScript)) {
    $lanPort = 63601
    if (Test-Path -LiteralPath $lanPortFile) {
        $pVal = 0
        if ([int]::TryParse((Get-Content -LiteralPath $lanPortFile -Raw).Trim(), [ref]$pVal) -and $pVal -ge 1024 -and $pVal -le 65535) { $lanPort = $pVal }
    }
    if (-not (Get-NetTCPConnection -State Listen -LocalPort $lanPort -ErrorAction SilentlyContinue | Where-Object { $_.LocalAddress -eq '127.0.0.1' })) {
        $nodeExe = Get-NodeExe
        $env:DSH_LAN_PROXY_PORT = [string]$lanPort
        Start-Process -FilePath $nodeExe -ArgumentList ('"' + $lanScript + '"') -WindowStyle Hidden `
            -RedirectStandardOutput (Join-Path $runDir 'lan-proxy-out.log') `
            -RedirectStandardError (Join-Path $runDir 'lan-proxy-err.log')
    }
}

$cfRunning = Get-CimInstance Win32_Process -Filter "Name='cloudflared.exe'" |
    Where-Object { $_.CommandLine -like ('*' + $cfConfig + '*') -or $_.CommandLine -like '*--token*' }
if (-not $cfRunning) {
    $token = ''
    if (Test-Path -LiteralPath $tokenFile) { $token = (Get-Content -LiteralPath $tokenFile -Raw).Trim() }
    if ($token) {
        Start-Process -FilePath $cfExe -ArgumentList @('tunnel', '--no-autoupdate', 'run', '--token', $token) -WindowStyle Hidden
    } elseif (Test-Path -LiteralPath $cfConfig) {
        Start-Process -FilePath $cfExe -ArgumentList @('tunnel', '--config', $cfConfig, 'run') -WindowStyle Hidden
    }
}
