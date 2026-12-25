<#
.SYNOPSIS
    Optional helper for hiding the Windows 11 "Test Mode" desktop watermark
    WITHOUT modifying protected Windows system DLLs (.mui) or triggering AV false positives.
#>

Write-Host "================================================================" -ForegroundColor Cyan
Write-Host " Optional: Hide 'Test Mode' Desktop Watermark on Windows 11" -ForegroundColor Cyan
Write-Host "================================================================" -ForegroundColor Cyan
Write-Host ""
Write-Host "Because this project keeps Windows system files 100% untouched," -ForegroundColor White
Write-Host "we do NOT patch shell32.dll.mui / user32.dll.mui directly." -ForegroundColor White
Write-Host ""
Write-Host "On Windows 11 24H2 / 25H2 / 26H2, the cleanest open-source option to hide" -ForegroundColor Yellow
Write-Host "the cosmetic 'Test Mode' text (while keeping Test Signing active) is:" -ForegroundColor Yellow
Write-Host ""
Write-Host "  -> wesmar/Watermark_Remover (SignGuiPatcher)" -ForegroundColor Green
Write-Host "     https://github.com/wesmar/Watermark_Remover/releases" -ForegroundColor Cyan
Write-Host ""
Write-Host "It hooks DrawTextWithGlow safely without altering core Windows files." -ForegroundColor DarkGray
Write-Host ""

$open = Read-Host "Open the official GitHub Releases page in your browser now? [Y/n]"
if ($open -eq "" -or $open -match '^[YySs]$') {
    Start-Process "https://github.com/wesmar/Watermark_Remover/releases"
}
