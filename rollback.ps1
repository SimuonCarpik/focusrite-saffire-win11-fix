#Requires -RunAsAdministrator
<#
.SYNOPSIS
    One-click rollback: restores original Focusrite Saffire drivers, original registry
    settings, and disables Windows Test Signing mode.
#>
param(
    [string]$BackupDir = "C:\SaffireBackup"
)

$ErrorActionPreference = "Stop"

Write-Host "================================================================" -ForegroundColor Yellow
Write-Host " Focusrite Saffire FireWire Fix - Full Rollback" -ForegroundColor Yellow
Write-Host "================================================================" -ForegroundColor Yellow

$origSys = Join-Path $BackupDir "Saffire.sys.orig"
if (-not (Test-Path $origSys)) {
    throw "Original backup not found at $origSys!"
}

# Restore Saffire.sys safely (rename+copy if mapped)
$dst = "C:\Windows\System32\drivers\Saffire.sys"
try {
    Copy-Item $origSys $dst -Force -ErrorAction Stop
} catch {
    $tmp = "$dst.patched_old"
    if (Test-Path $tmp) { Remove-Item $tmp -Force -ErrorAction SilentlyContinue }
    Rename-Item $dst (Split-Path -Leaf $tmp) -Force
    Copy-Item $origSys $dst -Force
}
Write-Host "[OK] Restored original Saffire.sys" -ForegroundColor Green

foreach ($extra in @("SaffireAudio.sys", "SaffireMidi.sys")) {
    $b = Join-Path $BackupDir "$extra.orig"
    if (Test-Path $b) {
        Copy-Item $b "C:\Windows\System32\drivers\$extra" -Force -ErrorAction SilentlyContinue
    }
}

$regBackup = Join-Path $BackupDir "Saffire_reg_orig.reg"
if (Test-Path $regBackup) {
    reg import $regBackup | Out-Null
    Write-Host "[OK] Restored original Saffire registry keys" -ForegroundColor Green
}

bcdedit /set "{current}" testsigning off | Out-Null
Write-Host "[OK] Disabled Windows Test Signing mode (testsigning = OFF)" -ForegroundColor Green

Write-Host "`n================================================================" -ForegroundColor Green
Write-Host " ROLLBACK COMPLETE! Reboot Windows to return to factory state." -ForegroundColor Green
Write-Host "================================================================" -ForegroundColor Green
