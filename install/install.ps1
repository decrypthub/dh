$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$Origin = if ($env:DECRYPTHUB_HOST) { $env:DECRYPTHUB_HOST.TrimEnd('/') } else { 'https://decrypthub.cn' }
$InstallDir = if ($env:DECRYPTHUB_INSTALL_DIR) { $env:DECRYPTHUB_INSTALL_DIR } else { Join-Path $env:USERPROFILE '.decrypthub\bin' }

function Get-TargetArch {
  $arch = $env:PROCESSOR_ARCHITECTURE
  if ($arch -eq 'ARM64') { return 'arm64' }
  try {
    $rt = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString().ToLowerInvariant()
    if ($rt -eq 'arm64') { return 'arm64' }
  } catch {}
  return 'amd64'
}

$Arch = Get-TargetArch
$PlatformKey = "windows/$Arch"

Write-Host "==> Installing DecryptHub CLI (dh) for $PlatformKey from $Origin..." -ForegroundColor Cyan

$Manifest = Invoke-RestMethod -Uri "$Origin/cli/releases/latest.json" -UseBasicParsing
$Asset = $Manifest.assets.$PlatformKey
if (-not $Asset -or -not $Asset.url -or -not $Asset.filename) {
  throw "No release asset found for $PlatformKey"
}
if ($Asset.filename -notmatch '^[A-Za-z0-9._-]+$' -or $Asset.filename.Contains('..')) {
  throw "Invalid release asset filename: $($Asset.filename)"
}
if ($Asset.url -notmatch '^https://') {
  throw "Refusing non-HTTPS release asset URL: $($Asset.url)"
}
if ($env:DH_SKIP_CHECKSUM -ne '1' -and ($Asset.sha256 -notmatch '^[0-9a-fA-F]{64}$')) {
  throw "Release manifest is missing a valid sha256 checksum for $PlatformKey"
}

$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("dh-install-" + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $TmpDir -Force | Out-Null
try {
  $ZipPath = Join-Path $TmpDir $Asset.filename
  Invoke-WebRequest -Uri $Asset.url -OutFile $ZipPath -UseBasicParsing

  if ($Asset.sha256) {
    $Hash = (Get-FileHash -Path $ZipPath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($Hash -ne $Asset.sha256.ToLowerInvariant()) {
      throw "Checksum mismatch: expected $($Asset.sha256), got $Hash"
    }
  }

  Expand-Archive -Path $ZipPath -DestinationPath $TmpDir -Force
  $BinSrc = Join-Path $TmpDir 'dh.exe'
  if (-not (Test-Path $BinSrc)) {
    throw "Archive did not contain dh.exe"
  }

  New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
  $BinDst = Join-Path $InstallDir 'dh.exe'
  $AliasDst = Join-Path $InstallDir 'decrypthub.exe'
  Copy-Item -Path $BinSrc -Destination $BinDst -Force
  Copy-Item -Path $BinSrc -Destination $AliasDst -Force

  $UserPath = [Environment]::GetEnvironmentVariable('Path', 'User')
  $PathParts = @()
  if ($UserPath) { $PathParts = $UserPath.Split(';') | Where-Object { $_ -ne '' } }
  if (-not ($PathParts | Where-Object { $_.TrimEnd('\') -ieq $InstallDir.TrimEnd('\') })) {
    $NewUserPath = if ($UserPath) { "$UserPath;$InstallDir" } else { $InstallDir }
    [Environment]::SetEnvironmentVariable('Path', $NewUserPath, 'User')
  }
  if (-not ($env:Path.Split(';') | Where-Object { $_.TrimEnd('\') -ieq $InstallDir.TrimEnd('\') })) {
    $env:Path = "$InstallDir;$env:Path"
  }

  $Version = & $BinDst version 2>$null
  Write-Host "OK: Installed $Version to $BinDst" -ForegroundColor Green

  if ($env:DH_NO_SKILL -ne '1') {
    try {
      & $BinDst skill install --official --host $Origin --quiet
      if ($LASTEXITCODE -eq 0) {
        Write-Host "OK: Installed official DecryptHub AI skill into detected local agent directories" -ForegroundColor Green
      }
    } catch {
      Write-Warning "Skipped official skill installation (you can run 'dh skill install --official' later)"
    }
  }

  Write-Host ""
  Write-Host "Next steps:" -ForegroundColor White
  Write-Host "  - Sign in to your DecryptHub account: dh auth login"
  Write-Host "  - Install community skills to your agents: dh skill install <slug-or-id>"
  Write-Host "  - Headless / SSH login: dh auth login --device"
} finally {
  Remove-Item -Path $TmpDir -Recurse -Force -ErrorAction SilentlyContinue
}
