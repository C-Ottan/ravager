<#
  install-windows.ps1 - run RAVAGER as a Windows service on an RDP box.

  A process started from an RDP session dies when the session logs off, which
  is the one thing that makes a Windows box look like it "stopped working by
  itself". This registers RAVAGER with the Service Control Manager so it starts
  at boot, survives logoff, and restarts on failure.

  Run from an elevated PowerShell in the repository root:

    .\install-windows.ps1

  It builds the binary, runs the four-question first-run wizard in this console,
  then registers and starts the service. Everything the wizard prints (dashboard
  login, DNS records, lures) stays on screen, so copy it before closing the
  window.

    .\install-windows.ps1 -Domain login.yourdomain.com   # pre-answer the domain
    .\install-windows.ps1 -SkipSetup                     # service only, no wizard
    .\install-windows.ps1 -Uninstall                     # remove the service
#>
param(
  [string]$InstallDir = "C:\ravager",
  [string]$ProxyAddr  = ":443",
  [string]$DashAddr   = "127.0.0.1:8081",
  [string]$Domain,
  [string]$Cert,
  [string]$Key,
  [ValidateSet("", "local", "vps")]
  [string]$Mode = "",
  [switch]$SkipSetup,
  [switch]$KeepData,
  [switch]$ResetPass,
  [switch]$Uninstall
)

$ErrorActionPreference = "Stop"
$serviceName = "RAVAGER"

# ── terminal styling ────────────────────────────────────────
# Colour and animation only when attached to a console; redirected output stays
# plain text.
$script:TTY = -not [Console]::IsOutputRedirected -and -not $env:NO_COLOR -and -not $env:RAVAGER_PLAIN
$script:TotalSteps = 6
$script:Step = 0
$script:Esc = [char]27

function Banner {
  if (-not $script:TTY) { return }
  $art = @(
    '██████╗  █████╗ ██╗   ██╗ █████╗  ██████╗ ███████╗██████╗ ',
    '██╔══██╗██╔══██╗██║   ██║██╔══██╗██╔════╝ ██╔════╝██╔══██╗',
    '██████╔╝███████║██║   ██║███████║██║  ███╗█████╗  ██████╔╝',
    '██╔══██╗██╔══██║╚██╗ ██╔╝██╔══██║██║   ██║██╔══╝  ██╔══██╗',
    '██║  ██║██║  ██║ ╚████╔╝ ██║  ██║╚██████╔╝███████╗██║  ██║',
    '╚═╝  ╚═╝╚═╝  ╚═╝  ╚═══╝  ╚═╝  ╚═╝ ╚═════╝ ╚══════╝╚═╝  ╚═╝'
  )
  Write-Host ""
  foreach ($line in $art) {
    Write-Host "  " -NoNewline
    Write-Host $line -ForegroundColor DarkRed
  }
  Write-Host "  " -NoNewline
  Write-Host '\\\  \\\  \\\' -ForegroundColor Red -NoNewline
  Write-Host "   adversary-in-the-middle framework" -ForegroundColor DarkGray
  Write-Host "  v3.2.0" -ForegroundColor DarkGray
  Write-Host ""
}

function Add-HostsEntry($hostsPath, $names) {
  # Idempotent: replaces the RAVAGER block between its markers, leaves every
  # other line in the hosts file untouched.
  $start = "# RAVAGER START"
  $end   = "# RAVAGER END"
  $lines = @()
  if (Test-Path $hostsPath) {
    $lines = [System.IO.File]::ReadAllLines($hostsPath)
  }
  $out = New-Object System.Collections.Generic.List[string]
  $skip = $false
  foreach ($l in $lines) {
    if ($l -match [regex]::Escape($start)) { $skip = $true; continue }
    if ($l -match [regex]::Escape($end))   { $skip = $false; continue }
    if (-not $skip) { $out.Add($l) }
  }
  $out.Add($start)
  foreach ($n in $names) { $out.Add("127.0.0.1  $n") }
  $out.Add($end)
  try {
    [System.IO.File]::WriteAllLines($hostsPath, $out)
    return $true
  } catch {
    return $false
  }
}

function Step($label) {
  $script:Step++
  if (-not $script:TTY) { Write-Host ""; Write-Host "==> $label"; return }
  $width = 26
  $filled = [int][math]::Round($width * $script:Step / $script:TotalSteps)
  if ($filled -gt $width) { $filled = $width }
  $bar = ([string][char]0x2588) * $filled + ([string][char]0x2591) * ($width - $filled)
  Write-Host ""
  Write-Host "  " -NoNewline
  Write-Host $bar -ForegroundColor Red -NoNewline
  Write-Host ("  {0}/{1}  " -f $script:Step, $script:TotalSteps) -ForegroundColor DarkGray -NoNewline
  Write-Host $label -ForegroundColor White
}
# Native tools (mkcert, certbot, winget) write progress to stderr. Under
# $ErrorActionPreference = "Stop" PowerShell 5.1 turns that stderr into a
# terminating error, so native calls run with the preference relaxed.
function Native($exe, [string[]]$argv) {
  $old = $ErrorActionPreference
  $ErrorActionPreference = "Continue"
  try {
    & $exe @argv 2>&1 | Out-Null
    return $LASTEXITCODE
  } finally {
    $ErrorActionPreference = $old
  }
}
function Ok($msg) {
  if ($script:TTY) { Write-Host "  " -NoNewline; Write-Host "OK" -ForegroundColor Green -NoNewline; Write-Host "  $msg" -ForegroundColor DarkGray }
  else { Write-Host "  ok  $msg" }
}
function Warn($msg) {
  if ($script:TTY) { Write-Host "  " -NoNewline; Write-Host "!" -ForegroundColor Yellow -NoNewline; Write-Host "  $msg" -ForegroundColor Yellow }
  else { Write-Host "  !  $msg" }
}
function Die($msg) {
  if ($script:TTY) { Write-Host "  " -NoNewline; Write-Host "x" -ForegroundColor Red -NoNewline; Write-Host "  $msg" -ForegroundColor Red }
  else { Write-Host "  x  $msg" }
  exit 1
}
function Quote-Arg($a) {
  if ($a -match '[\s"]') { return '"' + ($a -replace '"', '\"') + '"' }
  return $a
}
function SpinProc($label, $exe, [string[]]$argv, $workDir) {
  # Runs a real process behind an animated spinner with elapsed seconds. The
  # process output is discarded; only the exit code matters.
  if (-not $script:TTY) {
    Write-Host "  $label"
    $old = $ErrorActionPreference; $ErrorActionPreference = "Continue"
    try {
      if ($workDir) { Push-Location $workDir }
      & $exe @argv 2>&1 | Out-Null
      $code = $LASTEXITCODE
      if ($workDir) { Pop-Location }
    } finally { $ErrorActionPreference = $old }
    return $code
  }
  $outFile = [System.IO.Path]::GetTempFileName()
  $errFile = [System.IO.Path]::GetTempFileName()
  $argStr = ($argv | ForEach-Object { Quote-Arg $_ }) -join " "
  $spArgs = @{
    FilePath = $exe; ArgumentList = $argStr; PassThru = $true
    WindowStyle = "Hidden"; RedirectStandardOutput = $outFile; RedirectStandardError = $errFile
  }
  if ($workDir) { $spArgs.WorkingDirectory = $workDir }
  $psi = Start-Process @spArgs
  # PowerShell 5.1 only populates ExitCode when the process handle was cached.
  $null = $psi.Handle
  $frames = @('|', '/', '-', '\')
  $i = 0
  $sw = [System.Diagnostics.Stopwatch]::StartNew()
  while (-not $psi.HasExited) {
    $fr = $frames[$i % $frames.Count]
    $secs = [int][math]::Floor($sw.Elapsed.TotalSeconds)
    Write-Host ("`r" + (" " * 70) + "`r") -NoNewline
    Write-Host "  " -NoNewline
    Write-Host $fr -ForegroundColor Cyan -NoNewline
    Write-Host "  $label" -ForegroundColor DarkGray -NoNewline
    Write-Host ("  {0}s" -f $secs) -ForegroundColor DarkGray -NoNewline
    $i++
    Start-Sleep -Milliseconds 80
  }
  $psi.WaitForExit()
  $sw.Stop()
  Write-Host ("`r" + (" " * 70) + "`r") -NoNewline
  Remove-Item $outFile, $errFile -ErrorAction SilentlyContinue
  return $psi.ExitCode
}
function Spin($label, [scriptblock]$action) {
  # Short lead-in animation for inline work that is not a separate process.
  if ($script:TTY) {
    $frames = @('|', '/', '-', '\')
    for ($i = 0; $i -lt 6; $i++) {
      Write-Host ("`r" + (" " * 70) + "`r") -NoNewline
      Write-Host "  " -NoNewline
      Write-Host $frames[$i % $frames.Count] -ForegroundColor Cyan -NoNewline
      Write-Host "  $label" -ForegroundColor DarkGray -NoNewline
      Start-Sleep -Milliseconds 70
    }
    Write-Host ("`r" + (" " * 70) + "`r") -NoNewline
  } else {
    Write-Host "  $label"
  }
  & $action
}
function Stop-PortHolder($port) {
  # Anything already listening on the port is in the way; stop it and continue.
  $conns = Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue
  if (-not $conns) { return }
  $procIds = $conns | Select-Object -ExpandProperty OwningProcess -Unique
  foreach ($procId in $procIds) {
    if ($procId -eq 0 -or $procId -eq $PID) { continue }
    $p = Get-Process -Id $procId -ErrorAction SilentlyContinue
    $name = if ($p) { $p.ProcessName } else { "pid $procId" }
    try {
      Stop-Process -Id $procId -Force -ErrorAction Stop
      Ok "stopped $name (pid $procId) on port $port"
    } catch {
      Native "taskkill" @("/F", "/PID", "$procId") | Out-Null
      Ok "killed $name (pid $procId) on port $port"
    }
  }
  for ($i = 0; $i -lt 24; $i++) {
    Start-Sleep -Milliseconds 250
    if (-not (Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue)) { break }
  }
}
function DashUrl($scheme, $addr) {
  $hostPart = "localhost"; $port = ""
  if ($addr -match '^\[?([^\]]*)\]?:(\d+)$') {
    $h = $Matches[1]; $port = $Matches[2]
    if ($h -and $h -ne "0.0.0.0" -and $h -ne "::") { $hostPart = $h }
  } elseif ($addr -match '^:(\d+)$') {
    $port = $Matches[1]
  }
  if ($port) { return "${scheme}://${hostPart}:${port}" }
  return "${scheme}://${hostPart}"
}

$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  Die "run this from an elevated PowerShell (right-click > Run as administrator)"
}

Banner

# ── deployment mode ─────────────────────────────────────────
# Localhost/lab runs on test.local with a locally trusted mkcert certificate.
# VPS/RDP is the production path with a public domain and Let's Encrypt.
if (-not $Mode) {
  if ([Console]::IsInputRedirected) {
    $Mode = "vps"
  } else {
    Write-Host "  Where is RAVAGER running?" -ForegroundColor White
    Write-Host "    [1] localhost / lab  (test.local, locally trusted cert)" -ForegroundColor DarkGray
    Write-Host "    [2] VPS / RDP        (public domain, Let's Encrypt)" -ForegroundColor DarkGray
    $ans = Read-Host "  Choice [1/2]"
    if ($ans -match '^(1|local|localhost|lab)$') { $Mode = "local" } else { $Mode = "vps" }
    Write-Host ""
  }
}
if ($Mode -eq "local" -and -not $Domain) { $Domain = "test.local" }

if ($Uninstall) {
  if (Get-Service -Name $serviceName -ErrorAction SilentlyContinue) {
    Stop-Service -Name $serviceName -Force -ErrorAction SilentlyContinue
    sc.exe delete $serviceName | Out-Null
    Warn "removed service $serviceName"
  } else {
    Ok "service $serviceName is not installed"
  }
  exit 0
}

if ($ResetPass) {
  $exePath = Join-Path $InstallDir "ravager.exe"
  if (-not (Test-Path $exePath)) { Die "no ravager.exe in $InstallDir - run the installer first" }
  $credFile = Join-Path $InstallDir "data\.creds"
  if (Test-Path $credFile) { Remove-Item $credFile -Force -ErrorAction SilentlyContinue }
  Push-Location $InstallDir
  & $exePath -reset-pass -cred-file $credFile
  Pop-Location
  if (Test-Path $credFile) { Remove-Item $credFile -Force -ErrorAction SilentlyContinue }
  exit 0
}

if (-not $Cert) { $Cert = Join-Path $InstallDir "certs\fullchain.pem" }
if (-not $Key)  { $Key  = Join-Path $InstallDir "certs\privkey.pem" }

$exe = Join-Path $InstallDir "ravager.exe"

# A previous RAVAGER on this box is removed and replaced, so a re-run is a clean
# install: the wizard runs again and prints a fresh password. -KeepData keeps
# settings.json, data/ and certs/ instead.
$existing = (Get-Service -Name $serviceName -ErrorAction SilentlyContinue) -or (Test-Path (Join-Path $InstallDir "ravager.exe"))
Step "Removing previous install"
if ($existing) {
  if (Get-Service -Name $serviceName -ErrorAction SilentlyContinue) {
    Stop-Service -Name $serviceName -Force -ErrorAction SilentlyContinue
    sc.exe delete $serviceName | Out-Null
    Start-Sleep -Seconds 1
    Ok "service $serviceName removed"
  }
  if ($KeepData) {
    Get-ChildItem $InstallDir -ErrorAction SilentlyContinue |
      Where-Object { $_.Name -notin @("settings.json", "data", "certs") } |
      Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
    Ok "kept settings.json, data and certs"
  } else {
    Remove-Item -Recurse -Force $InstallDir -ErrorAction SilentlyContinue
    Ok "removed $InstallDir"
  }
} else {
  Ok "no previous install"
}

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $InstallDir "data") | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $InstallDir "logs") | Out-Null
New-Item -ItemType Directory -Force -Path (Split-Path $Cert -Parent) | Out-Null

Step "Building RAVAGER"
$c = SpinProc "compiling ravager.exe" "go" @("build", "-trimpath", "-ldflags", "-s -w", "-o", $exe, ".") $PSScriptRoot
if ($c -ne 0 -or -not (Test-Path $exe)) { Die "go build failed - run 'go build ./...' for the full error" }
Ok "ravager.exe built"

Step "Installing phishlets and settings"
Copy-Item -Recurse -Force (Join-Path $PSScriptRoot "phishlets") $InstallDir
Ok "phishlets installed"

# settings.json is created once. Re-running the installer must not overwrite the
# admin hash, the session key or the Telegram credentials of a live install.
$settingsPath = Join-Path $InstallDir "settings.json"
if (Test-Path $settingsPath) {
  Ok "settings.json kept (existing)"
} elseif (Test-Path (Join-Path $PSScriptRoot "settings.example.json")) {
  Copy-Item -Force (Join-Path $PSScriptRoot "settings.example.json") $settingsPath
  Ok "settings.json created"
}

# ── first run ───────────────────────────────────────────────
# The wizard needs this console, so it runs here and not under the SCM. It
# writes the campaign, the lures, the admin hash and the session key, and
# prints the only copy of the generated password.
$configured = $false
if (Test-Path $settingsPath) {
  $configured = (Get-Content $settingsPath -Raw) -match '"setup_complete"\s*:\s*true'
}

if ($SkipSetup) {
  Step "First-run setup"
  Ok "wizard skipped (-SkipSetup)"
} elseif ($configured) {
  Step "First-run setup"
  Ok "already configured - keeping settings.json"
} else {
  $phishlet = Get-ChildItem (Join-Path $InstallDir "phishlets") -Filter *.json -ErrorAction SilentlyContinue |
    Select-Object -First 1
  if (-not $phishlet) { Die "no phishlet found in $InstallDir\phishlets" }

  $credFile = Join-Path $InstallDir "data\.creds"
  if (Test-Path $credFile) { Remove-Item $credFile -Force -ErrorAction SilentlyContinue }
  $wizArgs = @("-setup", "-dash-addr", $DashAddr, "-phishlet", $phishlet.FullName, "-setup-mode", $Mode, "-cred-file", $credFile)
  if ($Domain) { $wizArgs += @("-domain", $Domain) }

  Step "First-run setup"
  Push-Location $InstallDir
  & $exe @wizArgs
  $code = $LASTEXITCODE
  Pop-Location
  if ($code -ne 0) { Die "setup wizard exited $code" }

  Write-Host ""
  Read-Host "  Copy the credentials above, then press Enter to start the service" | Out-Null
}

# A re-run keeps the existing settings.json, so the password printed at the
# original install is gone. Mint a fresh one and surface it in the summary so
# every install ends with a usable login on screen.
$credFile = Join-Path $InstallDir "data\.creds"
$adminUser = ""
$adminPass = ""
if (-not $SkipSetup) {
  if (-not (Test-Path $credFile)) {
    Push-Location $InstallDir
    & $exe -reset-pass -cred-file $credFile 2>&1 | Out-Null
    Pop-Location
  }
  if (Test-Path $credFile) {
    foreach ($line in [System.IO.File]::ReadAllLines($credFile)) {
      if ($line -match '^user=(.*)$') { $adminUser = $Matches[1] }
      if ($line -match '^pass=(.*)$') { $adminPass = $Matches[1] }
    }
    Remove-Item $credFile -Force -ErrorAction SilentlyContinue
  }
}
if (-not $adminUser -and (Test-Path $settingsPath)) {
  $m = [regex]::Match((Get-Content $settingsPath -Raw), '"admin_user"\s*:\s*"([^"]*)"')
  if ($m.Success) { $adminUser = $m.Groups[1].Value }
}
if (-not $adminUser) { $adminUser = "(see settings.json)" }

# The campaign the wizard wrote is what the service should display and serve.
if (-not $Domain) {
  $campaigns = Join-Path $InstallDir "data\campaigns.json"
  if (Test-Path $campaigns) {
    $m = [regex]::Match((Get-Content $campaigns -Raw), '"domain"\s*:\s*"([^"]+)"')
    if ($m.Success) { $Domain = $m.Groups[1].Value }
  }
}
if (-not $Domain) { $Domain = "yourdomain.com" }

# ── certificate ─────────────────────────────────────────────
# TLS is what lets the proxy capture secure auth cookies, so a fresh install
# gets a certificate without a second manual step. A public domain that points
# at this box gets a real cert from certbot; a local/lab domain gets a locally
# trusted one from mkcert. Either way the pair is written to the paths the
# service is configured with, so a restart reuses it.
$hasTLS = (Test-Path $Cert) -and (Test-Path $Key)
if ($hasTLS) {
  Step "Certificate"
  Ok "reusing $Cert"
} else {
  $isLocal = $Domain -match '\.(local|localhost|test|lan|internal)$' -or $Domain -match '^\d+\.\d+\.\d+\.\d+$'
  if ($isLocal) {
    Step "Certificate (local domain - mkcert)"
    $mkcert = Get-Command mkcert -ErrorAction SilentlyContinue
    if (-not $mkcert) {
      $winget = Get-Command winget -ErrorAction SilentlyContinue
      if ($winget) {
        SpinProc "installing mkcert via winget" "winget" @("install", "--id", "FiloSottile.mkcert", "--accept-source-agreements", "--accept-package-agreements", "--silent") $null | Out-Null
        $mkcert = Get-Command mkcert -ErrorAction SilentlyContinue
      }
    }
    if ($mkcert) {
      SpinProc "trusting the local CA" $mkcert.Source @("-install") $null | Out-Null
      SpinProc "issuing a certificate for $Domain" $mkcert.Source @("-cert-file", $Cert, "-key-file", $Key, $Domain, "*.$Domain") $null | Out-Null
      $hasTLS = (Test-Path $Cert) -and (Test-Path $Key)
      if ($hasTLS) { Ok "mkcert pair written to $Cert" }
    }
    if (-not $hasTLS) {
      Warn "mkcert unavailable - install it (winget install FiloSottile.mkcert) or pass -Cert/-Key"
    }
  } else {
    Step "Certificate (public domain - certbot)"
    $certbot = Get-Command certbot -ErrorAction SilentlyContinue
    if (-not $certbot) {
      $winget = Get-Command winget -ErrorAction SilentlyContinue
      if ($winget) {
        SpinProc "installing certbot via winget" "winget" @("install", "--id", "Certbot.Certbot", "--accept-source-agreements", "--accept-package-agreements", "--silent") $null | Out-Null
        $certbot = Get-Command certbot -ErrorAction SilentlyContinue
      }
    }
    if ($certbot) {
      # Standalone needs :80 free; the service is not running yet on a fresh install.
      SpinProc "requesting a Let's Encrypt certificate" $certbot.Source @("certonly", "--standalone", "-d", $Domain, "-d", "*.$Domain", "--non-interactive", "--agree-tos", "--register-unsafely-without-email") $null | Out-Null
      $live = Join-Path $env:ProgramData "certbot\live\$Domain"
      if ((Test-Path (Join-Path $live "fullchain.pem")) -and (Test-Path (Join-Path $live "privkey.pem"))) {
        Copy-Item -Force (Join-Path $live "fullchain.pem") $Cert
        Copy-Item -Force (Join-Path $live "privkey.pem") $Key
        $hasTLS = (Test-Path $Cert) -and (Test-Path $Key)
        if ($hasTLS) { Ok "certbot pair copied to $Cert" }
      }
    }
    if (-not $hasTLS) {
      Warn "certbot could not issue for $Domain (DNS must point here first)"
      Warn "pass -Cert/-Key or re-run once DNS resolves"
    }
  }
}
if (-not $hasTLS) {
  Warn "no certificate - proxy runs HTTP-only; secure auth cookies are not captured"
}

$argList = @(
  "-proxy-addr", $ProxyAddr,
  "-dash-addr",  $DashAddr,
  "-log-file", (Join-Path $InstallDir "logs\ravager.log")
)
if ($hasTLS) { $argList += @("-cert", $Cert, "-key", $Key) }
$svcArgs = $argList -join " "

# sc.exe is the one service host present on every Windows SKU. The binPath is
# quoted so a path with spaces survives, and the working directory is set
# through the service's own directory rather than a shell.
if (Get-Service -Name $serviceName -ErrorAction SilentlyContinue) {
  Ok "stopping existing service"
  Stop-Service -Name $serviceName -Force -ErrorAction SilentlyContinue
  sc.exe delete $serviceName | Out-Null
  Start-Sleep -Seconds 1
}

$binPath = "`"$exe`" $svcArgs"
sc.exe create $serviceName binPath= $binPath start= auto DisplayName= "RAVAGER" | Out-Null
sc.exe description $serviceName "RAVAGER adversary-in-the-middle framework" | Out-Null

# Restart on crash, and reset the failure counter daily.
sc.exe failure $serviceName reset= 86400 actions= restart/5000/restart/10000/restart/30000 | Out-Null

# The service must run in the install directory so data/ and phishlets/ resolve.
$regPath = "HKLM:\SYSTEM\CurrentControlSet\Services\$serviceName"
New-ItemProperty -Path $regPath -Name "AppDirectory" -Value $InstallDir -PropertyType String -Force | Out-Null

# 443 is inbound for the lure, 80 for the HTTP->HTTPS redirect.
foreach ($rule in @(
  @{ Name = "RAVAGER HTTPS"; Port = 443 },
  @{ Name = "RAVAGER HTTP";  Port = 80 }
)) {
  if (-not (Get-NetFirewallRule -DisplayName $rule.Name -ErrorAction SilentlyContinue)) {
    New-NetFirewallRule -DisplayName $rule.Name -Direction Inbound -Action Allow `
      -Protocol TCP -LocalPort $rule.Port | Out-Null
  }
}

Step "Starting the service"

# Anything already listening on the proxy or dashboard port is in the way (a lab
# instance, a previous run, IIS). Stop it and continue rather than making the
# operator re-run the installer.
$proxyPort = 0
if ($ProxyAddr -match ':(\d+)$') { $proxyPort = [int]$Matches[1] }
$dashPort = 0
if ($DashAddr -match ':(\d+)$') { $dashPort = [int]$Matches[1] }
foreach ($p in @($proxyPort, $dashPort)) {
  if ($p -gt 0) { Stop-PortHolder $p }
}

Start-Service -Name $serviceName
Start-Sleep -Seconds 2

$svc = Get-Service -Name $serviceName
if ($svc.Status -ne "Running") {
  Die "service is $($svc.Status) - check $InstallDir\logs and Event Viewer"
}
Ok "service $serviceName is $($svc.Status)"

$scheme = if ($hasTLS) { "https" } else { "http" }
$dashURL = DashUrl "http" $DashAddr
$proxyURL = if ($ProxyAddr -match '^:(\d+)$' -and $Matches[1] -eq '443') { "${scheme}://${Domain}" } else { "${scheme}://${Domain}$ProxyAddr" }

# Localhost mode: point the phish hosts at loopback automatically. The block is
# rewritten in place on every run, so re-installing never duplicates lines.
if ($Mode -eq "local") {
  $hostsPath = Join-Path $env:SystemRoot "System32\drivers\etc\hosts"
  $hostNames = @($Domain)
  $phishletFile = Get-ChildItem (Join-Path $InstallDir "phishlets") -Filter *.json -ErrorAction SilentlyContinue | Select-Object -First 1
  if ($phishletFile) {
    $raw = Get-Content $phishletFile.FullName -Raw
    foreach ($m in [regex]::Matches($raw, '"phish_sub"\s*:\s*"([^"]+)"')) {
      $hostNames += ($m.Groups[1].Value + "." + $Domain)
    }
  }
  $hostNames = $hostNames | Select-Object -Unique
  if (Add-HostsEntry $hostsPath $hostNames) {
    Ok "hosts file updated ($($hostNames.Count) names -> 127.0.0.1)"
  } else {
    Warn "could not edit $hostsPath - add the 127.0.0.1 lines by hand"
  }
}

if ($script:TTY) {
  Write-Host ""
  Write-Host "  ╔══════════════════════════════════════════════════════════╗" -ForegroundColor Green
  Write-Host "  ║  RAVAGER IS UP (service)                                 ║" -ForegroundColor Green
  Write-Host "  ╚══════════════════════════════════════════════════════════╝" -ForegroundColor Green
  Write-Host ""
  $kv = {
    param($k, $v)
    Write-Host "  " -NoNewline
    Write-Host ("{0,-11}" -f $k) -ForegroundColor DarkGray -NoNewline
    Write-Host " $v" -ForegroundColor White
    Start-Sleep -Milliseconds 90
  }
  & $kv "service"   "$serviceName  ($($svc.Status), starts at boot)"
  & $kv "install"   $InstallDir
  & $kv "proxy"     $proxyURL
  & $kv "dashboard" $dashURL
  & $kv "username"  $adminUser
  if ($adminPass) {
    Write-Host "  " -NoNewline
    Write-Host ("{0,-11}" -f "password") -ForegroundColor DarkGray -NoNewline
    Write-Host " $adminPass" -ForegroundColor Yellow
    Write-Host "              ^ generated now. Copy it. It is not shown again." -ForegroundColor Yellow
  } else {
    & $kv "password"  "unchanged (change it in Settings > Account)"
  }
  if (-not $hasTLS) { Warn "TLS off - no certificate at $Cert" }
  Write-Host ""
  if ($Mode -eq "local") {
    Write-Host "  hosts file updated - open $dashURL and sign in." -ForegroundColor Cyan
  } else {
    Write-Host "  Point the A record for $Domain at this box, then open the dashboard." -ForegroundColor Cyan
  }
  Write-Host ""
  Write-Host "  logs        Get-Content '$InstallDir\logs\ravager.log' -Wait" -ForegroundColor DarkGray
  Write-Host "  restart     Restart-Service $serviceName" -ForegroundColor DarkGray
  Write-Host "  password    .\install-windows.ps1 -ResetPass" -ForegroundColor DarkGray
  Write-Host "  uninstall   .\install-windows.ps1 -Uninstall" -ForegroundColor DarkGray
  Write-Host ""
} else {
  Write-Host ""
  Write-Host "  RAVAGER IS UP (service)"
  Write-Host "  service     $serviceName  ($($svc.Status), starts at boot)"
  Write-Host "  install     $InstallDir"
  Write-Host "  proxy       $proxyURL"
  Write-Host "  dashboard   $dashURL"
  Write-Host "  username    $adminUser"
  if ($adminPass) { Write-Host "  password    $adminPass" } else { Write-Host "  password    unchanged (change it in Settings > Account)" }
  if (-not $hasTLS) { Write-Host "  TLS         off - no certificate at $Cert" }
  Write-Host ""
  if ($Mode -eq "local") {
    Write-Host "  hosts file updated - open $dashURL and sign in."
  } else {
    Write-Host "  point the A record for $Domain at this box, then open the dashboard"
  }
  Write-Host ""
  Write-Host "  logs        Get-Content '$InstallDir\logs\ravager.log' -Wait"
  Write-Host "  restart     Restart-Service $serviceName"
  Write-Host "  password    .\install-windows.ps1 -ResetPass"
  Write-Host "  uninstall   .\install-windows.ps1 -Uninstall"
}
