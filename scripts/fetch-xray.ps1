$ErrorActionPreference = "Stop"

$XrayVersion = "v26.11.9"
$ExpectedSha256 = "1262522266337b824f07beb8e1375786b437683b3890105469088f8e17e0a69d"
$DownloadUrl = "https://github.com/XTLS/Xray-core/releases/download/$XrayVersion/Xray-windows-64.zip"

$RepoRoot = Split-Path -Parent $PSScriptRoot
$BinDir = Join-Path $RepoRoot "src-tauri\binaries"
$ResDir = Join-Path $RepoRoot "src-tauri\resources"
$TargetXray = Join-Path $BinDir "xray-x86_64-pc-windows-msvc.exe"
$TargetWintun = Join-Path $BinDir "wintun.dll"

New-Item -ItemType Directory -Force -Path $BinDir, $ResDir | Out-Null

$TempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("noctis-xray-" + [System.Guid]::NewGuid().ToString("N"))
$ZipPath = Join-Path $TempDir "Xray-windows-64.zip"
New-Item -ItemType Directory -Force -Path $TempDir | Out-Null

try {
    Write-Host "Downloading Xray-core $XrayVersion..."
    Invoke-WebRequest -Uri $DownloadUrl -OutFile $ZipPath -UseBasicParsing

    $ActualSha256 = (Get-FileHash -Path $ZipPath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($ActualSha256 -ne $ExpectedSha256) {
        throw "SHA-256 mismatch for Xray-windows-64.zip! Expected $ExpectedSha256, got $ActualSha256"
    }
    Write-Host "SHA-256 verified: $ActualSha256"

    Expand-Archive -Path $ZipPath -DestinationPath $TempDir -Force

    Copy-Item -Path (Join-Path $TempDir "xray.exe") -Destination $TargetXray -Force
    if (Test-Path (Join-Path $TempDir "wintun.dll")) {
        Copy-Item -Path (Join-Path $TempDir "wintun.dll") -Destination $TargetWintun -Force
    }
    foreach ($dat in @("geoip.dat", "geosite.dat")) {
        $srcDat = Join-Path $TempDir $dat
        if (Test-Path $srcDat) {
            Copy-Item -Path $srcDat -Destination (Join-Path $ResDir $dat) -Force
        }
    }

    Write-Host "Installed Xray-core $XrayVersion into src-tauri/binaries and src-tauri/resources."
} finally {
    Remove-Item -Path $TempDir -Recurse -Force -ErrorAction SilentlyContinue
}
