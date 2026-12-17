<#
  run-lab.ps1 - start RAVAGER on a Windows lab box.

  Kills a stale instance, rebuilds, starts on 443 + 18081 with the mkcert
  pair, then waits for both listeners before printing the URLs.

  Override any address on the command line:

    .\run-lab.ps1
    .\run-lab.ps1 -ProxyAddr :8443 -DashAddr :18082
    .\run-lab.ps1 -NoBuild
#>
param(
  [string]$ProxyAddr = ":443",
  [string]$DashAddr  = ":18081",
  [string]$Cert      = "dev-multi.pem",
  [string]$Key       = "dev-multi-key.pem",
  [switch]$NoBuild,
  [switch]$NoOpen,
  [switch]$ResetPass
)

$ErrorActionPreference = "Stop"
Set-Location -LiteralPath $PSScriptRoot

function Die($msg) { Write-Host "  FAIL  $msg" -ForegroundColor Red; exit 1 }

if (-not (Test-Path $Cert)) { Die "missing $Cert (mkcert -cert-file $Cert -key-file $Key test.local '*.test.local' gsuite.test.local '*.gsuite.test.local')" }
if (-not (Test-Path $Key))  { Die "missing $Key" }

# One proxy to a port. A leftover process from an earlier run keeps the socket
# and the new instance silently never binds, so it is killed first. The old
# evinproxy name is swept too so a pre-rename build cannot hold :443.
$stale = @()
$stale += Get-Process ravager -ErrorAction SilentlyContinue
$stale += Get-Process evinproxy -ErrorAction SilentlyContinue
if ($stale) {
  Write-Host "  stop  killing $($stale.Count) stale instance(s)" -ForegroundColor DarkYellow
  foreach ($s in $stale) {
    try { Stop-Process -Id $s.Id -Force -ErrorAction Stop }
    catch { Write-Host "  warn  pid $($s.Id) would not die ($($_.Exception.Message)) - continuing" -ForegroundColor DarkYellow }
  }
  Start-Sleep -Milliseconds 800
}

if (-not $NoBuild) {
  Write-Host "  build go build" -ForegroundColor DarkGray
  go build -o ravager.exe . 2>&1 | Out-Null
  if ($LASTEXITCODE -ne 0) { Die "build failed - run 'go build ./...' for the full error" }
}

New-Item -ItemType Directory -Force -Path logs | Out-Null
$out = Join-Path $PSScriptRoot "logs\ravager.out"
$err = Join-Path $PSScriptRoot "logs\ravager.err"

$runArgs = @(
  "-proxy-addr", $ProxyAddr,
  "-dash-addr",  $DashAddr,
  "-cert", $Cert,
  "-key",  $Key,
  "-dash-cert", $Cert,
  "-dash-key",  $Key,
  "-http-redirect=false",
  "-mdns=false"
)

if ($ResetPass) {
  Write-Host "  reset  minting a new dashboard password" -ForegroundColor DarkYellow
  & ".\ravager.exe" -reset-pass
}

$proc = Start-Process -FilePath ".\ravager.exe" -ArgumentList $runArgs `
  -RedirectStandardOutput $out -RedirectStandardError $err -PassThru -WindowStyle Hidden

Write-Host "  start pid $($proc.Id)" -ForegroundColor DarkGray

# Wait for the sockets, not just the process: a wedged instance looks alive to
# Get-Process while holding no listener at all.
$proxyPort = ($ProxyAddr -replace '.*:', '')
$dashPort  = ($DashAddr  -replace '.*:', '')
$ok = $false
for ($i = 0; $i -lt 20; $i++) {
  Start-Sleep -Milliseconds 500
  $p = Get-NetTCPConnection -State Listen -LocalPort $proxyPort -ErrorAction SilentlyContinue
  $d = Get-NetTCPConnection -State Listen -LocalPort $dashPort  -ErrorAction SilentlyContinue
  if ($p -and $d) { $ok = $true; break }
  if ($proc.HasExited) { break }
}

if (-not $ok) {
  Write-Host "  FAIL  listeners did not come up" -ForegroundColor Red
  if (Test-Path $err) { Get-Content $err | Select-Object -Last 15 | ForEach-Object { "        $_" } }
  if (-not $proc.HasExited) { $proc | Stop-Process -Force }
  exit 1
}

$lures = @()
try {
  $lures = Invoke-RestMethod -Uri "http://127.0.0.1:$dashPort/api/lures" -TimeoutSec 8
} catch { }

Write-Host ""
Write-Host "  ROOST UP" -ForegroundColor Green
Write-Host "  dashboard   https://test.local:$dashPort"
Write-Host "  proxy       https://localhost$ProxyAddr"
foreach ($l in $lures) { Write-Host ("  lure        " + $l.url) -ForegroundColor Cyan }
Write-Host "  log         $err"
Write-Host "  login       admin  (password is printed once at first run;"
Write-Host "              lost it? run: .\run-lab.ps1 -ResetPass)"
Write-Host ""

if (-not $NoOpen) { Start-Process "https://test.local:$dashPort" }
