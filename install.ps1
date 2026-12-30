$ErrorActionPreference = "Stop"

# Every query needs the daemon, which does not run on Windows yet. Remove this line
# once it does and releases hold Windows archives.
throw "nsh does not run natively on Windows yet. Install WSL (wsl --install) and use the Linux installer inside it."

$arch = if ($env:PROCESSOR_ARCHITECTURE -eq "ARM64") { "aarch64" } else { "x86_64" }
$target = "$arch-pc-windows-msvc"
$repo = "fluffypony/nsh"

$latest = (Invoke-RestMethod -Uri "https://api.github.com/repos/$repo/releases/latest").tag_name
$baseUrl = "https://github.com/$repo/releases/download/$latest"
$archiveUrl = "$baseUrl/nsh-$target.tar.gz"
$shaUrl = "$archiveUrl.sha256"

$installDir = if ($env:CARGO_HOME) { Join-Path $env:CARGO_HOME "bin" } else { Join-Path $env:LOCALAPPDATA "nsh\bin" }
New-Item -ItemType Directory -Force -Path $installDir | Out-Null

$tmpDir = Join-Path $env:TEMP "nsh-install-$PID"
New-Item -ItemType Directory -Force -Path $tmpDir | Out-Null
$archivePath = Join-Path $tmpDir "nsh.tar.gz"
$shaPath = Join-Path $tmpDir "nsh.sha256"

Invoke-WebRequest -Uri $archiveUrl -OutFile $archivePath
Invoke-WebRequest -Uri $shaUrl -OutFile $shaPath

$expected = (Get-Content $shaPath).Split(" ")[0].Trim()
$actual = (Get-FileHash $archivePath -Algorithm SHA256).Hash.ToLowerInvariant()
if ($actual -ne $expected.ToLowerInvariant()) {
    throw "Checksum verification failed. Expected $expected got $actual"
}

# Windows 10 and later ship tar. The full path avoids a GNU tar from Git or MSYS.
& "$env:SystemRoot\System32\tar.exe" -xzf $archivePath -C $tmpDir
if ($LASTEXITCODE -ne 0) { throw "Could not unpack $archivePath" }

# Place both binaries when available:
#  - Shim: install to cargo bin as 'nsh.exe' only if not already present (it's frozen)
#  - Core: always install/update to %LOCALAPPDATA%\nsh\bin\nsh-core.exe
$nshDir = Join-Path $env:LOCALAPPDATA "nsh"
New-Item -ItemType Directory -Force -Path $nshDir | Out-Null
$coreDir = Join-Path $nshDir "bin"
New-Item -ItemType Directory -Force -Path $coreDir | Out-Null

$shimPath = Join-Path $tmpDir "nsh-shim.exe"
$corePath = Join-Path $tmpDir "nsh.exe"

if (Test-Path $shimPath) {
  if (-not (Test-Path (Join-Path $installDir "nsh.exe"))) {
    Copy-Item $shimPath (Join-Path $installDir "nsh.exe") -Force
    Write-Host "Installed shim to $installDir\nsh.exe"
  } else {
    Write-Host "Shim already present at $installDir\nsh.exe (left unchanged)"
  }
} else {
  # Back-compat: only one binary; install it as the shim
  Copy-Item $corePath (Join-Path $installDir "nsh.exe") -Force
}
Copy-Item $corePath (Join-Path $coreDir "nsh-core.exe") -Force
Write-Host "Installed core to $coreDir\nsh-core.exe"

$pathUser = [Environment]::GetEnvironmentVariable("Path", "User")
if ($pathUser -notlike "*$installDir*") {
    [Environment]::SetEnvironmentVariable("Path", "$pathUser;$installDir", "User")
    Write-Host "Added $installDir to user PATH"
}

$configPath = Join-Path $nshDir "config.toml"
if (-not (Test-Path $configPath)) {
    Write-Host ""
    Write-Host "Running initial configuration..."
    try {
        & (Join-Path $installDir "nsh.exe") autoconfigure
    } catch {
        Write-Host "Auto-configuration skipped. Run 'nsh autoconfigure' to configure later."
    }
}

if (Get-Command wsl.exe -ErrorAction SilentlyContinue) {
    Write-Host "WSL detected. For full PTY functionality, consider running nsh inside WSL."
}

if (Test-Path $PROFILE) {
    $initLine = 'if (Get-Command nsh -ErrorAction SilentlyContinue) { Invoke-Expression ((nsh init powershell) | Out-String) }'
    if (-not (Select-String -Path $PROFILE -Pattern "nsh init powershell" -Quiet)) {
        Add-Content -Path $PROFILE -Value "`n$initLine"
    }
}

Write-Host "nsh installed successfully at $(Join-Path $installDir 'nsh.exe')"
