$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"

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

    foreach ($required in @("xray.exe", "wintun.dll", "geoip.dat", "geosite.dat")) {
        if (-not (Test-Path (Join-Path $TempDir $required))) {
            throw "Required file '$required' missing from Xray-windows-64.zip ($XrayVersion)"
        }
    }

    Copy-Item -Path (Join-Path $TempDir "xray.exe") -Destination $TargetXray -Force
    Copy-Item -Path (Join-Path $TempDir "wintun.dll") -Destination $TargetWintun -Force
    Copy-Item -Path (Join-Path $TempDir "geoip.dat") -Destination (Join-Path $ResDir "geoip.dat") -Force
    Copy-Item -Path (Join-Path $TempDir "geosite.dat") -Destination (Join-Path $ResDir "geosite.dat") -Force

    Write-Host "Installed Xray-core $XrayVersion, wintun.dll, geoip.dat, and geosite.dat."
} finally {
    Remove-Item -Path $TempDir -Recurse -Force -ErrorAction SilentlyContinue
}
