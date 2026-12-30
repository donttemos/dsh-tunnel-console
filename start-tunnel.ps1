# Start the dynamic DSH origin proxy and Cloudflare Tunnel (idempotent).
$ErrorActionPreference = 'SilentlyContinue'
$root = $PSScriptRoot
$proxyScript = Join-Path $root 'dsh-origin-proxy.mjs'
$listenPort = 63600
$runDir = Join-Path $env:USERPROFILE '.dsh\cloudflare-run'
$cfExe = Join-Path $env:USERPROFILE '.cloudflared\cloudflared.exe'
if (-not (Test-Path -LiteralPath $cfExe)) { $cfExe = 'C:\Program Files\cloudflared\cloudflared.exe' }
if (-not (Test-Path -LiteralPath $cfExe)) { $cfExe = 'C:\Program Files (x86)\cloudflared\cloudflared.exe' }
if (-not (Test-Path -LiteralPath $cfExe)) { $cfExe = 'cloudflared' }
$cfConfig = Join-Path $env:USERPROFILE '.cloudflared\config.yml'
New-Item -ItemType Directory -Path $runDir -Force | Out-Null

function Test-ProxyPort {
    return [bool](Get-NetTCPConnection -State Listen -LocalPort $listenPort -ErrorAction SilentlyContinue |
        Where-Object { $_.LocalAddress -eq '127.0.0.1' })
}

if (-not (Test-ProxyPort)) {
    $bundledNode = Join-Path $env:USERPROFILE '.dsh\dsh-runtimes\dsh-primary-runtime\dependencies\node\bin\node.exe'
    if (Test-Path -LiteralPath $bundledNode) {
        $nodeExe = $bundledNode
        Remove-Item Env:ELECTRON_RUN_AS_NODE -ErrorAction SilentlyContinue
    } else {
        $nodeExe = 'node'
    }
    Start-Process -FilePath $nodeExe -ArgumentList ('"' + $proxyScript + '"') -WindowStyle Hidden `
        -RedirectStandardOutput (Join-Path $runDir 'proxy-out.log') `
        -RedirectStandardError (Join-Path $runDir 'proxy-err.log')
    Remove-Item Env:ELECTRON_RUN_AS_NODE -ErrorAction SilentlyContinue
    for ($i = 0; $i -lt 30 -and -not (Test-ProxyPort); $i++) {
        Start-Sleep -Milliseconds 500
    }
}

$cfRunning = Get-CimInstance Win32_Process -Filter "Name='cloudflared.exe'" |
    Where-Object { $_.CommandLine -like ('*' + $cfConfig + '*') -or $_.CommandLine -like '*--token*' }
if (-not $cfRunning) {
    $tokenFile = Join-Path $runDir 'tunnel.token'
    $token = ''
    if (Test-Path -LiteralPath $tokenFile) { $token = (Get-Content -LiteralPath $tokenFile -Raw).Trim() }
    if ($token) {
        Start-Process -FilePath $cfExe -ArgumentList @('tunnel', '--no-autoupdate', 'run', '--token', $token) -WindowStyle Hidden
    } elseif (Test-Path -LiteralPath $cfConfig) {
        Start-Process -FilePath $cfExe -ArgumentList @('tunnel', '--config', $cfConfig, 'run') -WindowStyle Hidden
    }
}
