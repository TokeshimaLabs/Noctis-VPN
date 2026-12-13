#Requires -Version 5.1
<#
.SYNOPSIS
    Packages a self-contained Noctis Portable .zip archive for Windows x64.
.DESCRIPTION
    Assembles noctis.exe, xray.exe, wintun.dll, default geoip.dat/geosite.dat,
    third-party licenses, and the `portable` marker file into a clean zip
    archive ready for extraction on any Windows 10/11 PC (stores data in .\data\).
#>
[CmdletBinding()]
param(
    [string]$Version = "",
    [string]$OutDir = ""
)

$ErrorActionPreference = "Stop"

$appDir = Split-Path -Parent $PSScriptRoot
$repoRoot = Split-Path -Parent $appDir
$tauriDir = Join-Path $appDir "src-tauri"

if (-not $Version) {
    $pkg = Get-Content (Join-Path $appDir "package.json") -Raw | ConvertFrom-Json
    $Version = $pkg.version
}
if (-not $OutDir) {
    $OutDir = Join-Path $tauriDir "target\release\bundle\portable"
}

$noctisExe = Join-Path $tauriDir "target\release\noctis.exe"
$xrayBin   = Join-Path $tauriDir "binaries\xray-x86_64-pc-windows-msvc.exe"
$wintunDll = Join-Path $tauriDir "binaries\wintun.dll"
$geoip     = Join-Path $tauriDir "resources\geoip.dat"
$geosite   = Join-Path $tauriDir "resources\geosite.dat"
$notices   = Join-Path $repoRoot "docs\THIRD_PARTY_NOTICES.md"
$license   = Join-Path $repoRoot "LICENSE"
$mplLic    = Join-Path $repoRoot "docs\licenses\MPL-2.0.txt"
$wintunLic = Join-Path $repoRoot "docs\licenses\WINTUN-LICENSE.txt"

foreach ($req in @($noctisExe, $xrayBin, $wintunDll, $geoip, $geosite, $notices, $license, $mplLic, $wintunLic)) {
    if (-not (Test-Path $req)) {
        throw "Required Portable file not found: $req"
    }
}

$stageRoot = Join-Path $OutDir "stage"
$bundleDir = Join-Path $stageRoot "Noctis-v$Version-portable"
if (Test-Path $stageRoot) {
    Remove-Item -Path $stageRoot -Recurse -Force
}
New-Item -ItemType Directory -Force -Path $bundleDir | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $bundleDir "resources") | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $bundleDir "licenses") | Out-Null

Copy-Item $noctisExe (Join-Path $bundleDir "Noctis.exe") -Force
Copy-Item $xrayBin   (Join-Path $bundleDir "xray.exe") -Force
Copy-Item $wintunDll (Join-Path $bundleDir "wintun.dll") -Force
Copy-Item $geoip     (Join-Path $bundleDir "resources\geoip.dat") -Force
Copy-Item $geosite   (Join-Path $bundleDir "resources\geosite.dat") -Force
Copy-Item $license   (Join-Path $bundleDir "LICENSE") -Force
Copy-Item $notices   (Join-Path $bundleDir "THIRD_PARTY_NOTICES.md") -Force
Copy-Item $mplLic    (Join-Path $bundleDir "licenses\MPL-2.0.txt") -Force
Copy-Item $wintunLic (Join-Path $bundleDir "licenses\WINTUN-LICENSE.txt") -Force

# Marker file switches Noctis into Portable mode (stores settings & geo in .\data\).
Set-Content -Path (Join-Path $bundleDir "portable") -Value "portable" -NoNewline -Encoding Ascii

$zipPath = Join-Path $OutDir "Noctis-v$Version-windows-x64-portable.zip"
if (Test-Path $zipPath) {
    Remove-Item $zipPath -Force
}

Compress-Archive -Path $bundleDir -DestinationPath $zipPath -CompressionLevel Optimal
Remove-Item -Path $stageRoot -Recurse -Force

$hash = (Get-FileHash -Path $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
Write-Host "Portable archive created: $zipPath"
Write-Host "SHA-256: $hash"
