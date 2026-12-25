#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Focusrite Saffire FireWire (v4.3.0.41017 / MixControl 3.7) Windows 10/11 Native Fix.
    Patches PFN_LIST_CORRUPT (0x4E / 0x9A) BSOD in Saffire.sys, signs locally,
    enables Test Signing, and aligns WDM Render/Capture bit depth to 24-bit.

.DESCRIPTION
    Zero external dependencies (no Python required).
    Verifies exact SHA-256 of original Saffire.sys before patching, creates an
    automatic full backup in C:\SaffireBackup\, swaps the 4 buggy cleanup blocks
    in-place (MmUnmapLockedPages + IoFreeMdl BEFORE ExFreePool), updates IAT
    RIP-relative displacements and PE Checksum, signs locally, and installs.

    100% reversible via rollback.ps1.
#>
param(
    [string]$DriverPath = "C:\Windows\System32\drivers\Saffire.sys",
    [string]$BackupDir  = "C:\SaffireBackup",
    [string]$WorkDir    = "C:\SaffireFix",
    [switch]$PatchOnly,
    [string]$InputFile,
    [string]$OutputFile
)

$ErrorActionPreference = "Stop"

# Constants for Focusrite Saffire.sys v4.3.0.41017 (MixControl 3.7, Apr/Dec 2015)
$EXPECTED_ORIG_SHA256 = "46DEA0FE8739B2DF2594F0478560DDECCFA5F5D9846C94DD14FF15AF5B3FE6DB"
$IMAGE_BASE           = 0x10000
$IAT_TARGETS          = @(0x418E8, 0x41960, 0x418C0) # ExFreePool, MmUnmapLockedPages, IoFreeMdl

# 4 buggy cleanup blocks: @(Label, PoolStartVA, MdlStartVA, BlockEndVA)
$SWAP_BLOCKS = @(
    @("Site A - Block 1 (RVA 0x7223)", 0x17223, 0x17262, 0x17283),
    @("Site A - Block 2 (RVA 0x7283)", 0x17283, 0x172C9, 0x172F6),
    @("Site B - Block 1 (RVA 0x5b22)", 0x15B22, 0x15B3B, 0x15B5C),
    @("Site B - Block 2 (RVA 0x5b5c)", 0x15B5C, 0x15B75, 0x15BA2)
)

function Relocate-RipCalls {
    param(
        [byte[]]$Buf,
        [int]$OldVA,
        [int]$NewVA
    )
    $count = 0
    $i = 0
    while ($i -le ($Buf.Length - 6)) {
        if ($Buf[$i] -eq 0xFF -and $Buf[$i + 1] -eq 0x15) {
            $oldDisp = [BitConverter]::ToInt32($Buf, $i + 2)
            $target  = ($OldVA + $i + 6) + $oldDisp
            if ($IAT_TARGETS -contains $target) {
                $newDisp = $target - ($NewVA + $i + 6)
                $dispBytes = [BitConverter]::GetBytes([int]$newDisp)
                [Array]::Copy($dispBytes, 0, $Buf, $i + 2, 4)
                $count++
                $i += 6
                continue
            }
        }
        $i++
    }
    return $count
}

function Get-PeChecksum {
    param(
        [byte[]]$Data,
        [int]$ChecksumOffset
    )
    [uint64]$total = 0
    $len = $Data.Length
    $evenLen = $len - ($len % 2)
    for ($off = 0; $off -lt $evenLen; $off += 2) {
        if ($off -eq $ChecksumOffset -or $off -eq ($ChecksumOffset + 2)) { continue }
        $word = [uint32]$Data[$off] -bor ([uint32]$Data[$off + 1] -shl 8)
        $total += $word
        $total = ($total -band 0xFFFF) + ($total -shr 16)
    }
    if (($len % 2) -eq 1) {
        $total += [uint32]$Data[$len - 1]
        $total = ($total -band 0xFFFF) + ($total -shr 16)
    }
    $total = ($total -band 0xFFFF) + ($total -shr 16)
    return [uint32](($total + [uint64]$len) -band 0xFFFFFFFF)
}

function Invoke-SaffirePatch {
    param([string]$SrcPath, [string]$DstPath)

    $origHash = (Get-FileHash $SrcPath -Algorithm SHA256).Hash.ToUpper()
    if ($origHash -ne $EXPECTED_ORIG_SHA256) {
        throw "SHA-256 mismatch!`n  Found:    $origHash`n  Expected: $EXPECTED_ORIG_SHA256`nOnly Focusrite Saffire MixControl 3.7 (driver v4.3.0.41017) is supported."
    }
    Write-Host "[OK] Original Saffire.sys SHA-256 verified (v4.3.0.41017)" -ForegroundColor Green

    $orig = [System.IO.File]::ReadAllBytes($SrcPath)
    $peOff = [BitConverter]::ToInt32($orig, 0x3C)
    if ($orig[$peOff] -ne 0x50 -or $orig[$peOff + 1] -ne 0x45) {
        throw "Invalid PE header"
    }
    $optOff      = $peOff + 24
    $checksumOff = $optOff + 64
    $secDirOff   = $optOff + 144
    $secFileOff  = [BitConverter]::ToUInt32($orig, $secDirOff)
    $secSize     = [BitConverter]::ToUInt32($orig, $secDirOff + 4)

    # Strip old Authenticode signature before re-signing
    if ($secFileOff -gt 0 -and ($secFileOff + $secSize) -eq $orig.Length) {
        $data = New-Object byte[] $secFileOff
        [Array]::Copy($orig, 0, $data, 0, $secFileOff)
        $zeros = [byte[]](0,0,0,0,0,0,0,0)
        [Array]::Copy($zeros, 0, $data, $secDirOff, 8)
        Write-Host "[OK] Stripped legacy SHA-1 Authenticode signature ($secSize bytes)" -ForegroundColor Green
    } else {
        $data = [byte[]]$orig.Clone()
    }

    # Apply the 4 in-place swaps
    foreach ($blk in $SWAP_BLOCKS) {
        $label  = $blk[0]
        $poolVA = $blk[1]
        $mdlVA  = $blk[2]
        $endVA  = $blk[3]

        $poolOff = $poolVA - $IMAGE_BASE
        $mdlOff  = $mdlVA  - $IMAGE_BASE
        $poolLen = $mdlVA  - $poolVA
        $mdlLen  = $endVA  - $mdlVA

        $poolBuf = New-Object byte[] $poolLen
        $mdlBuf  = New-Object byte[] $mdlLen
        [Array]::Copy($data, $poolOff, $poolBuf, 0, $poolLen)
        [Array]::Copy($data, $mdlOff,  $mdlBuf,  0, $mdlLen)

        $cMdl  = Relocate-RipCalls -Buf $mdlBuf  -OldVA $mdlVA  -NewVA $poolVA
        $cPool = Relocate-RipCalls -Buf $poolBuf -OldVA $poolVA -NewVA ($poolVA + $mdlLen)
        if ($cMdl -ne 2 -or $cPool -ne 1) {
            throw "Relocation count mismatch in ${label}: expected 2+1, got ${cMdl}+${cPool}"
        }

        [Array]::Copy($mdlBuf,  0, $data, $poolOff,            $mdlLen)
        [Array]::Copy($poolBuf, 0, $data, $poolOff + $mdlLen,  $poolLen)
        Write-Host "  [OK] ${label}: swapped MDL(${mdlLen}B) before Pool(${poolLen}B)" -ForegroundColor Green
    }

    # Recalculate PE Checksum
    $newCs = Get-PeChecksum -Data $data -ChecksumOffset $checksumOff
    $csBytes = [BitConverter]::GetBytes($newCs)
    [Array]::Copy($csBytes, 0, $data, $checksumOff, 4)
    Write-Host ("[OK] Updated PE Checksum = 0x{0:X8}" -f $newCs) -ForegroundColor Green

    $parent = Split-Path -Parent $DstPath
    if ($parent) { New-Item -ItemType Directory -Force -Path $parent | Out-Null }
    [System.IO.File]::WriteAllBytes($DstPath, $data)
    $outHash = (Get-FileHash $DstPath -Algorithm SHA256).Hash.ToUpper()
    Write-Host "[OK] Patched binary written: $DstPath" -ForegroundColor Green
    Write-Host "     SHA-256: $outHash" -ForegroundColor DarkGray
}

# Support standalone offline patch-only test mode
if ($PatchOnly) {
    if (-not $InputFile -or -not $OutputFile) {
        throw "With -PatchOnly, provide -InputFile and -OutputFile."
    }
    Invoke-SaffirePatch -SrcPath $InputFile -DstPath $OutputFile
    exit 0
}

Write-Host "================================================================" -ForegroundColor Cyan
Write-Host " Focusrite Saffire FireWire Windows 10/11 Native Driver Fix" -ForegroundColor Cyan
Write-Host "================================================================" -ForegroundColor Cyan

# 1. Check Secure Boot
$sb = $false
try { $sb = Confirm-SecureBootUEFI } catch { $sb = $false }
if ($sb) {
    throw "Secure Boot is currently ENABLED. Disable Secure Boot in your UEFI/BIOS first, then re-run this script."
}
Write-Host "[OK] Secure Boot is disabled" -ForegroundColor Green

# 2. Backup originals
Write-Host "`n--- Step 1: Backing up original drivers & registry to $BackupDir ---" -ForegroundColor Cyan
New-Item -ItemType Directory -Force -Path $BackupDir | Out-Null
New-Item -ItemType Directory -Force -Path $WorkDir   | Out-Null

$origBackupSys = Join-Path $BackupDir "Saffire.sys.orig"
if (-not (Test-Path $origBackupSys)) {
    if (-not (Test-Path $DriverPath)) {
        throw "Saffire.sys not found at $DriverPath. Install Focusrite Saffire MixControl 3.7 first."
    }
    Copy-Item $DriverPath $origBackupSys -Force
    Copy-Item "C:\Windows\System32\drivers\SaffireAudio.sys" (Join-Path $BackupDir "SaffireAudio.sys.orig") -Force -ErrorAction SilentlyContinue
    Copy-Item "C:\Windows\System32\drivers\SaffireMidi.sys"  (Join-Path $BackupDir "SaffireMidi.sys.orig")  -Force -ErrorAction SilentlyContinue
    reg export "HKLM\SYSTEM\CurrentControlSet\Services\Saffire" (Join-Path $BackupDir "Saffire_reg_orig.reg") /y | Out-Null
    Write-Host "[OK] Original files & registry backed up in $BackupDir" -ForegroundColor Green
} else {
    Write-Host "[INFO] Original backup already exists in $BackupDir (preserved)" -ForegroundColor Yellow
}

# 3. Patch Saffire.sys
Write-Host "`n--- Step 2: Patching Saffire.sys (4 in-place cleanup swaps) ---" -ForegroundColor Cyan
$patchedSys = Join-Path $WorkDir "Saffire.sys"
Invoke-SaffirePatch -SrcPath $origBackupSys -DstPath $patchedSys

# 4. Self-sign locally
Write-Host "`n--- Step 3: Creating local Code Signing certificate & signing ---" -ForegroundColor Cyan
$certSubject = "CN=Saffire56 Local Kernel Driver Fix"
$cert = Get-ChildItem Cert:\LocalMachine\My | Where-Object { $_.Subject -eq $certSubject } | Select-Object -First 1
if (-not $cert) {
    $cert = New-SelfSignedCertificate `
        -Type CodeSigningCert `
        -Subject $certSubject `
        -KeyAlgorithm RSA `
        -KeyLength 2048 `
        -HashAlgorithm SHA256 `
        -CertStoreLocation "Cert:\LocalMachine\My" `
        -NotAfter (Get-Date).AddYears(10)
    Write-Host "[OK] Created certificate: $($cert.Thumbprint)" -ForegroundColor Green
} else {
    Write-Host "[INFO] Reusing existing certificate: $($cert.Thumbprint)" -ForegroundColor Yellow
}

$cerFile = Join-Path $BackupDir "SaffireLocalFix.cer"
Export-Certificate -Cert $cert -FilePath $cerFile -Force | Out-Null
certutil -addstore -f Root $cerFile | Out-Null
certutil -addstore -f TrustedPublisher $cerFile | Out-Null

$sig = Set-AuthenticodeSignature -FilePath $patchedSys -Certificate $cert -HashAlgorithm SHA256
if ($sig.Status -ne "Valid") {
    throw "Driver signing failed: $($sig.Status) - $($sig.StatusMessage)"
}
Write-Host "[OK] Patched Saffire.sys signed validly ($($sig.Status))" -ForegroundColor Green

# 5. Enable Test Signing
Write-Host "`n--- Step 4: Enabling Windows Test Signing mode ---" -ForegroundColor Cyan
bcdedit /set "{current}" testsigning on | Out-Null
Write-Host "[OK] bcdedit testsigning = ON" -ForegroundColor Green

# 6. Align WDM bit depth to 24-bit (fixes WDM format mismatch & clock cycling)
Write-Host "`n--- Step 5: Aligning WDM Render/Capture bit depth (24-bit) ---" -ForegroundColor Cyan
$regPath = "HKLM:\SYSTEM\CurrentControlSet\Services\Saffire"
if (Test-Path $regPath) {
    Set-ItemProperty -Path $regPath -Name "WDM0 Render Bit Depth"  -Value 24
    Set-ItemProperty -Path $regPath -Name "WDM0 Capture Bit Depth" -Value 24
    Write-Host "[OK] WDM0 Render & Capture Bit Depth set to 24-bit" -ForegroundColor Green
}

# 7. Install patched Saffire.sys safely (rename+copy if mapped in memory)
Write-Host "`n--- Step 6: Installing patched Saffire.sys ---" -ForegroundColor Cyan
try {
    Copy-Item $patchedSys $DriverPath -Force -ErrorAction Stop
    Write-Host "[OK] Installed directly to $DriverPath" -ForegroundColor Green
} catch {
    $prev = "$DriverPath.prev_orig"
    if (Test-Path $prev) { Remove-Item $prev -Force -ErrorAction SilentlyContinue }
    Rename-Item $DriverPath (Split-Path -Leaf $prev) -Force
    Copy-Item $patchedSys $DriverPath -Force
    Write-Host "[OK] Installed via safe rename + copy to $DriverPath" -ForegroundColor Green
}

$finalSig = Get-AuthenticodeSignature $DriverPath
if ($finalSig.Status -ne "Valid") {
    Write-Warning "Installed file signature status: $($finalSig.Status) ($($finalSig.StatusMessage))"
} else {
    Write-Host "[OK] Verified installed driver signature: Valid" -ForegroundColor Green
}

Write-Host "`n================================================================" -ForegroundColor Green
Write-Host " DONE! Please REBOOT Windows to load the patched Saffire.sys." -ForegroundColor Green
Write-Host " After reboot:" -ForegroundColor White
Write-Host "   1. Enable Saffire Audio in Windows Sound Panel (mmsys.cpl)." -ForegroundColor White
Write-Host "   2. Set BOTH Playback & Recording to 24-bit / 48000 Hz (same as MixControl)." -ForegroundColor White
Write-Host "   3. Disable Audio Enhancements / Spatial Sound." -ForegroundColor White
Write-Host " Rollback anytime with: .\rollback.ps1" -ForegroundColor Yellow
Write-Host "================================================================" -ForegroundColor Green
