# install.ps1 — swap the real loader for the emulated one.
# usage:  .\deploy\install.ps1 [-Revert]
param(
    [switch]$Revert
)

$ErrorActionPreference = "Stop"

$version = Get-ChildItem "$env:LOCALAPPDATA\Roblox\Versions" -Directory |
    Sort-Object LastWriteTime -Descending |
    Where-Object { Test-Path (Join-Path $_.FullName "RobloxPlayerBeta.exe") } |
    Select-Object -First 1

if (-not $version) {
    Write-Host "no Roblox version folder found" -ForegroundColor Red
    exit 1
}

$dir     = $version.FullName
$live    = Join-Path $dir "RobloxPlayerBeta.dll"
$backup  = Join-Path $dir "RobloxPlayerBeta.dll.orig"
$fem     = Join-Path $PSScriptRoot "..\build\RobloxPlayerBeta.dll"

Write-Host "target: $dir"

if ($Revert) {
    if (-not (Test-Path $backup)) {
        Write-Host "no backup present — nothing to revert" -ForegroundColor Yellow
        exit 1
    }
    Copy-Item $backup $live -Force
    Write-Host "reverted: original loader restored" -ForegroundColor Green
    exit 0
}

# refuse to touch a live process: the file is in use and the game
# would keep running the old image anyway.
$proc = Get-Process RobloxPlayerBeta -ErrorAction SilentlyContinue
if ($proc) {
    Write-Host "RobloxPlayerBeta is running (pid $($proc.Id)). close it first:" -ForegroundColor Yellow
    Write-Host "  Stop-Process -Name RobloxPlayerBeta -Force"
    exit 1
}

if (-not (Test-Path $fem)) {
    Write-Host "built dll missing: $fem" -ForegroundColor Red
    Write-Host "build it first:  msbuild FemExec.sln /p:Configuration=Release /p:Platform=x64"
    exit 1
}

if (-not (Test-Path $backup)) {
    Copy-Item $live $backup
    Write-Host "backup:   $backup"
} else {
    Write-Host "backup already exists, keeping the oldest"
}

& "$PSScriptRoot\sign.ps1" -Dll $fem
Copy-Item $fem $live -Force
Write-Host "deployed: $live" -ForegroundColor Green
Write-Host ""
Write-Host "launch Roblox normally. revert with:  .\deploy\install.ps1 -Revert"
