# Install DSH Tunnel Console plugin + dynamic origin proxy + logon autostart.
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$pluginDir = Join-Path $root 'tunnel-console-plugin'
$profileDir = Join-Path $env:USERPROFILE '.dsh\profiles\desktop'
$packageJson = Join-Path $profileDir 'package.json'
$startupDir = Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\Startup'
$runDir = Join-Path $env:USERPROFILE '.dsh\cloudflare-run'

if (-not (Test-Path -LiteralPath $packageJson)) {
    throw "DSH desktop profile not found: $packageJson. Start DeepSeek Harness once first."
}
New-Item -ItemType Directory -Path $runDir -Force | Out-Null

# Register the local plugin link in the desktop profile.
$pkg = Get-Content -LiteralPath $packageJson -Raw | ConvertFrom-Json
if (-not $pkg.dependencies) { $pkg | Add-Member -MemberType NoteProperty -Name dependencies -Value ([pscustomobject]@{}) }
$link = 'link:' + ($pluginDir -replace '\\', '/')
$pkg.dependencies | Add-Member -NotePropertyName '@local/tunnel-console' -NotePropertyValue $link -Force
if (-not $pkg.bundles) { $pkg | Add-Member -MemberType NoteProperty -Name bundles -Value @() }
$bundles = @($pkg.bundles | Where-Object { $_ -ne '@local/tunnel-console' }) + @('@local/tunnel-console')
$pkg.bundles = $bundles
$pkg | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath $packageJson -Encoding utf8

# Install logon autostart entry.
Copy-Item -LiteralPath (Join-Path $root 'start-tunnel.ps1') -Destination (Join-Path $runDir 'start-tunnel.ps1') -Force
Copy-Item -LiteralPath (Join-Path $root 'dsh-origin-proxy.mjs') -Destination (Join-Path $runDir 'dsh-origin-proxy.mjs') -Force
Copy-Item -LiteralPath (Join-Path $root 'dsh-lan-proxy.mjs') -Destination (Join-Path $runDir 'dsh-lan-proxy.mjs') -Force
$launcher = Join-Path $runDir 'start-tunnel.ps1'
$vbs = @(
    "' Launch the DSH dynamic origin proxy + Cloudflare Tunnel at logon."
    'On Error Resume Next'
    'Set ws = CreateObject("WScript.Shell")'
    'ws.Run "powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File """ & "' + $launcher + '" & """", 0, False'
) -join "`r`n"
Set-Content -LiteralPath (Join-Path $startupDir 'dsh-tunnel.vbs') -Value $vbs -Encoding ascii

Write-Host "Installed plugin link: $link"
Write-Host 'Autostart installed. Run start-tunnel.ps1 now or reboot to activate.'
