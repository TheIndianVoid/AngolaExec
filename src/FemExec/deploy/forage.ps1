# forage.ps1 — find the live RobloxPlayerBeta PID and harvest a vault.
#
# run unmodded Roblox first, let it reach the main menu (so hyperion
# decrypts text pages), then run this. coverage only grows across runs,
# so re-run after playing into different places/UI states.

param(
    [string]$Exe   = "$PSScriptRoot\..\build\forage.exe",
    [string]$Out   = "$PSScriptRoot\..\FemExec\vault.fem.7z",
    [string]$Merge = ""
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path $Exe)) {
    Write-Host "forage: missing $Exe (build the 'forage' project first)" -ForegroundColor Red
    exit 1
}

$procs = Get-Process -Name RobloxPlayerBeta -ErrorAction SilentlyContinue
if (-not $procs) {
    Write-Host "forage: no RobloxPlayerBeta.exe running — launch Roblox and get to the main menu first" -ForegroundColor Yellow
    exit 1
}

# newest instance first — usually the one you just launched.
$target = $procs | Sort-Object StartTime -Descending | Select-Object -First 1
Write-Host ("forage: harvesting PID {0} ({1} MB RSS) -> {2}" -f `
    $target.Id, [int]($target.WorkingSet64 / 1MB), $Out)

$args = @('live', "$($target.Id)", "$Out")

# if a prior vault.fem.7z exists, merge new coverage into it.
if (-not $Merge -and (Test-Path $Out)) {
    $Merge = $Out
}
if ($Merge -and (Test-Path $Merge)) {
    Write-Host "forage: merging with $Merge"
    $args += @('--merge', "$Merge")
}

& $Exe @args
$rc = $LASTEXITCODE
if ($rc -ne 0) {
    Write-Host "forage: exit $rc" -ForegroundColor Red
    exit $rc
}

Write-Host "forage: wrote $Out"
Write-Host "forage: coverage report ->"
& $Exe cover "$Out"
