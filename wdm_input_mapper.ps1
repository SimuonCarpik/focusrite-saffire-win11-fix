#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Interactive PowerShell utility to remap Focusrite Saffire WDM Recording Inputs
    (WDM In Seq 001..008) so Windows apps (Discord, OBS, Sound Recorder, Chrome)
    capture from any physical input (e.g. IP 5, IP 3, ADAT, SPDIF) without moving cables.
#>

$ErrorActionPreference = "Stop"
$RegPath = "HKLM:\SYSTEM\CurrentControlSet\Services\Saffire"

function Clean-ChannelName {
    param([string]$Raw)
    if (-not $Raw) { return "(empty)" }
    $idx = $Raw.IndexOf([char]0)
    if ($idx -ge 0) { $Raw = $Raw.Substring(0, $idx) }
    # Strip any trailing garbage bytes produced by legacy uninitialized kernel stack buffers
    $clean = ($Raw -replace '[^\x20-\x7E]', '').Trim()
    if ($clean -match '^(IP\s+\d+|ADAT\s+\d+|S/PDIF\s+\w+|SPDIF\s+\w+|Loop\s+\d+|DAW\s+\d+|Mon\s+\d+|Line\s+\d+)') {
        return $Matches[1]
    }
    return $clean
}

function Get-CurrentMap {
    $props = Get-ItemProperty $RegPath
    $map = @{}
    for ($i = 1; $i -le 8; $i++) {
        $key = "WDM In Seq {0:D3} Channel Name" -f $i
        $val = $props.$key
        $map[$i] = Clean-ChannelName $val
    }
    return $map
}

function Show-Banner {
    Clear-Host
    Write-Host "================================================================" -ForegroundColor Cyan
    Write-Host "   Focusrite Saffire - Interactive WDM Input Channel Mapper     " -ForegroundColor Cyan
    Write-Host "================================================================" -ForegroundColor Cyan
    Write-Host " Windows exposes up to 8 WDM inputs, but most apps (Discord, Sound Recorder," -ForegroundColor DarkGray
    Write-Host " browsers) only capture Slot 1 (Left/Mono) & Slot 2 (Right) by default." -ForegroundColor DarkGray
    Write-Host ""
}

function Show-Map {
    param($Map)
    Write-Host " Current WDM Input Mapping:" -ForegroundColor Yellow
    Write-Host " ---------------------------------------------" -ForegroundColor DarkGray
    for ($k = 1; $k -le 8; $k++) {
        $role = switch ($k) {
            1 { " <-- Windows WDM Input 1 (Left / Mono)" }
            2 { " <-- Windows WDM Input 2 (Right)" }
            default { "" }
        }
        $color = if ($k -le 2) { "Green" } else { "Gray" }
        Write-Host ("   Slot {0} : {1,-12}{2}" -f $k, $Map[$k], $role) -ForegroundColor $color
    }
    Write-Host " ---------------------------------------------`n" -ForegroundColor DarkGray
}

function Ensure-DriverStopped {
    while ($true) {
        $drv = Get-CimInstance Win32_SystemDriver | Where-Object { $_.Name -eq "Saffire" }
        if (-not $drv -or $drv.State -ne "Running") {
            Write-Host "[OK] Saffire driver is stopped. Safe to write registry!" -ForegroundColor Green
            return
        }
        Write-Host ""
        Write-Host "[!] IMPORTANT: Your Saffire interface is currently POWERED ON." -ForegroundColor Yellow
        Write-Host "    If we edit the registry while Saffire.sys is running, the driver" -ForegroundColor Yellow
        Write-Host "    will overwrite your changes when it shuts down." -ForegroundColor Yellow
        Write-Host ""
        Write-Host "    1. Close MixControl and any DAW." -ForegroundColor White
        Write-Host "    2. Power OFF your Saffire interface." -ForegroundColor White
        Write-Host "    3. Press ENTER here to check again (or type 'q' to cancel)." -ForegroundColor White
        $ans = Read-Host "`nPress ENTER after powering off Saffire"
        if ($ans -eq 'q') { exit 0 }
    }
}

function Select-Channel {
    param(
        [string]$PromptTitle,
        [string[]]$Choices,
        [string]$DefaultChoice
    )
    # Try graphical picker if running in desktop interactive session, else clean numbered menu
    $useGui = $false
    if ($Host.Name -eq "ConsoleHost" -and (Get-Command Out-GridView -ErrorAction SilentlyContinue)) {
        Write-Host "Tip: Press [G] for graphical picker or [ENTER] for terminal menu." -ForegroundColor DarkGray
        $mode = Read-Host "Mode [Enter=Terminal / G=GUI]"
        if ($mode -match '^[Gg]$') { $useGui = $true }
    }

    if ($useGui) {
        $picked = $Choices | Out-GridView -Title $PromptTitle -OutputMode Single
        if (-not $picked) { return $null }
        return $picked
    }

    Write-Host "`n$PromptTitle" -ForegroundColor Cyan
    for ($i = 0; $i -lt $Choices.Count; $i++) {
        $mark = if ($Choices[$i] -eq $DefaultChoice) { " (current)" } else { "" }
        Write-Host ("  [{0}] {1}{2}" -f ($i + 1), $Choices[$i], $mark)
    }
    while ($true) {
        $sel = Read-Host "Select number (1-$($Choices.Count)) or ENTER to keep [$DefaultChoice]"
        if ([string]::IsNullOrWhiteSpace($sel)) { return $DefaultChoice }
        if ($sel -match '^\d+$') {
            $idx = [int]$sel - 1
            if ($idx -ge 0 -and $idx -lt $Choices.Count) { return $Choices[$idx] }
        }
        Write-Host "Invalid choice, try again." -ForegroundColor Red
    }
}

if (-not (Test-Path $RegPath)) {
    throw "Saffire registry key not found: $RegPath"
}

$AvailableInputs = @("IP 1", "IP 2", "IP 3", "IP 4", "IP 5", "IP 6", "IP 7", "IP 8")

while ($true) {
    Show-Banner
    $curMap = Get-CurrentMap
    Show-Map $curMap

    Write-Host " Choose an action:" -ForegroundColor White
    Write-Host "   [1] Remap Windows WDM Input 1 (Left / Mono) & Input 2 (Right)"
    Write-Host "   [2] Quick Mono Mic Preset (choose 1 mic input -> Slot 1, unused input -> Slot 2)"
    Write-Host "   [3] Restore Factory Default (IP 1 .. IP 8)"
    Write-Host "   [Q] Quit`n"

    $choice = Read-Host "Option"
    if ($choice -match '^[Qq]$') { break }

    if ($choice -eq '1') {
        $ch1 = Select-Channel -PromptTitle "Choose physical input for WDM Slot 1 (Left / Mono)" -Choices $AvailableInputs -DefaultChoice $curMap[1]
        if (-not $ch1) { continue }
        $remaining = $AvailableInputs | Where-Object { $_ -ne $ch1 }
        $def2 = if ($curMap[2] -ne $ch1) { $curMap[2] } else { $remaining[0] }
        $ch2 = Select-Channel -PromptTitle "Choose physical input for WDM Slot 2 (Right - pick an UNUSED input if using a mono mic chain!)" -Choices $remaining -DefaultChoice $def2
        if (-not $ch2) { continue }

        Ensure-DriverStopped
        # Build clean permutation of all 8 inputs with ch1 at Slot 1, ch2 at Slot 2
        $newOrder = @($ch1, $ch2) + ($AvailableInputs | Where-Object { $_ -ne $ch1 -and $_ -ne $ch2 })
        for ($i = 0; $i -lt 8; $i++) {
            $key = "WDM In Seq {0:D3} Channel Name" -f ($i + 1)
            Set-ItemProperty -Path $RegPath -Name $key -Value $newOrder[$i]
        }
        Write-Host "`n[OK] Saved! Slot 1 = $ch1, Slot 2 = $ch2." -ForegroundColor Green
        Write-Host "     Now power ON your Saffire interface to apply!" -ForegroundColor Cyan
        Read-Host "`nPress ENTER to continue"
    }
    elseif ($choice -eq '2') {
        $mic = Select-Channel -PromptTitle "Which physical input is your microphone plugged into?" -Choices $AvailableInputs -DefaultChoice $curMap[1]
        if (-not $mic) { continue }
        $unusedChoices = $AvailableInputs | Where-Object { $_ -ne $mic }
        $unused = Select-Channel -PromptTitle "Which physical input is UNUSED/SILENT (assigned to Right channel to prevent bleed)?" -Choices $unusedChoices -DefaultChoice $unusedChoices[0]
        if (-not $unused) { continue }

        Ensure-DriverStopped
        $newOrder = @($mic, $unused) + ($AvailableInputs | Where-Object { $_ -ne $mic -and $_ -ne $unused })
        for ($i = 0; $i -lt 8; $i++) {
            $key = "WDM In Seq {0:D3} Channel Name" -f ($i + 1)
            Set-ItemProperty -Path $RegPath -Name $key -Value $newOrder[$i]
        }
        Write-Host "`n[OK] Mono Mic Preset applied: Slot 1 = $mic, Slot 2 = $unused (silent)." -ForegroundColor Green
        Write-Host "     Now power ON your Saffire interface!" -ForegroundColor Cyan
        Read-Host "`nPress ENTER to continue"
    }
    elseif ($choice -eq '3') {
        Ensure-DriverStopped
        for ($i = 0; $i -lt 8; $i++) {
            $key = "WDM In Seq {0:D3} Channel Name" -f ($i + 1)
            Set-ItemProperty -Path $RegPath -Name $key -Value $AvailableInputs[$i]
        }
        Write-Host "`n[OK] Factory default (IP 1 .. IP 8) restored. Power ON your Saffire interface!" -ForegroundColor Green
        Read-Host "`nPress ENTER to continue"
    }
}
