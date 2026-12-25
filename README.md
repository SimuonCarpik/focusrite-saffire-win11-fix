# Focusrite Saffire FireWire — Windows 10/11 Native Driver Fix (`PFN_LIST_CORRUPT` BSOD + WDM)

A clean, transparent, **zero-injected-code** binary patch and toolkit that fixes the infamous **`PFN_LIST_CORRUPT (0x0000004E, Param1=0x9A)` BSOD** and **WDM audio dropouts** on legacy **Focusrite Saffire FireWire** interfaces (TCAT DICE driver `v4.3.0.41017` / Saffire MixControl `3.7`) running on modern **Windows 10 & Windows 11 (including 24H2 / 25H2 / 26H2)** — without needing third-party routing bridges like VB-Audio Matrix or Voicemeeter.

> **No proprietary Focusrite binaries are distributed in this repository.**
> The included PowerShell & Python scripts read your legally installed original `Saffire.sys` (`v4.3.0.41017`), verify its exact SHA-256 hash, reorder 4 buggy cleanup blocks in-place, recalculate the PE Checksum, and self-sign it locally on your machine.

---

## Supported Interfaces (MixControl 3.7 — Driver `4.3.0.41017`)

All Focusrite FireWire interfaces sharing `Saffire.sys` `v4.3.0.41017` (`SHA-256: 46dea0fe8739b2df2594f0478560ddeccfa5f5d9846c94dd14ff15af5b3fe6db`):
- **Liquid Saffire 56** *(tested live on Windows 11 26H2 Build 26300 + TI XIO2213B PCIe)*
- **Saffire PRO 40**
- **Saffire PRO 26**
- **Saffire PRO 24 / PRO 24 DSP**
- **Saffire PRO 14**

### Verified Working on Windows 11 26H2
- ✅ Simultaneous **ASIO** (Ableton Live playback + recording) + **WDM/WASAPI** (Spotify, YouTube, Windows apps)
- ✅ **Hot power-cycle** of the Saffire interface while Windows is running (**0 BSOD**)
- ✅ Stable `FW Active` & `Locked` LEDs (no WDM dropouts / clock cycling)
- ✅ Native **Windows WDM Recording** with interactive physical input remapping (`wdm_input_mapper.ps1`)
- ✅ Full **Saffire MixControl 3.7** compatibility

---

## Root Cause Analysis (Why Windows 10/11 Crashes)

### Bug 1 — `PFN_LIST_CORRUPT (0x4E, 0x9A, <PFN>, 0x6, 0x2)` BSOD in `Saffire.sys`
Crash dump analysis across multiple BSODs (`Saffire.sys+0x723c` and `Saffire.sys+0x72a3`, function `RVA 0x7148`, plus error-path `RVA 0x5b22`) revealed a classic inverted teardown bug in TC Applied Technologies' 2015 driver:

```c
// ORIGINAL BUGGY CODE in Saffire.sys (RVA 0x7223..0x72f6 and 0x5b22..0x5ba2):
if (buffer != NULL) {
    ExFreePool(buffer);                 // <--- BUG! Pages are still mapped by MDL -> BSOD 0x4E (0x9A)!
    buffer = NULL;
}
if (mdl != NULL) {
    MmUnmapLockedPages(userVA, mdl);    // <--- Called TOO LATE!
    IoFreeMdl(mdl);
    mdl = NULL;
}
```

Windows 7 and early Windows 10 tolerated this race, whereas modern Windows 10/11 Memory Manager strictly enforces that PFN reference counts must be `0` inside `ExFreePool`. Calling `ExFreePool` while the MDL is still mapped triggers an immediate **`PFN_LIST_CORRUPT (0x9A)`** bugcheck whenever streams close, sample rates change, or the interface is power-cycled.

#### The Fix (0 bytes of foreign code injected)
In all 4 affected blocks (RX & TX in both `RVA 0x7148` and `RVA 0x5b22`), the MDL cleanup block and Pool cleanup block are register-independent and occupy the exact same byte span. The patch simply **swaps their order in-place** and updates the RIP-relative IAT call displacements:

```c
// PATCHED CODE (all 4 blocks):
if (mdl != NULL) {
    MmUnmapLockedPages(userVA, mdl);    // 1. Unmap user VA & drop PFN refcount
    IoFreeMdl(mdl);                     // 2. Free MDL
    mdl = NULL;
}
if (buffer != NULL) {
    ExFreePool(buffer);                 // 3. Safely free NonPagedPool (PFN refcount == 0)
    buffer = NULL;
}
```

### Bug 2 — WDM Dropouts / `FW Active` & `Locked` LED Cycling
`SaffireAudio.sys` (legacy `PortCls WavePci`) frequently runs into a format mismatch on Windows 10/11 when `WDM0 Render Bit Depth` (`16-bit`) differs from `WDM0 Capture Bit Depth` (`24-bit`) or when Windows Playback/Recording sample rates differ from MixControl.
`install_fix.ps1` automatically aligns both registry keys to **24-bit**; matching **24-bit / 48000 Hz** on both Playback and Recording endpoints in `mmsys.cpl` eliminates clock cycling.

---

## Quick Start (Zero Dependencies — Pure PowerShell)

### Prerequisites
1. **Focusrite Saffire MixControl 3.7** installed (driver `4.3.0.41017`).
2. **Secure Boot disabled** in UEFI/BIOS *(if you use BitLocker, suspend BitLocker before disabling Secure Boot)*.
3. **Memory Integrity (HVCI)** disabled in *Windows Security → Device security → Core isolation*.

### 1. Apply the Patch
Open **PowerShell as Administrator** inside this folder and run:

```powershell
powershell -ExecutionPolicy Bypass -File .\install_fix.ps1
```

What `install_fix.ps1` does automatically:
1. Backs up your original `Saffire*.sys` and registry keys to `C:\SaffireBackup\` (never overwritten).
2. Verifies the exact SHA-256 of `Saffire.sys`.
3. Patches all 4 cleanup blocks in-place and updates the PE Checksum.
4. Creates a local Code Signing certificate, trusts it in `LocalMachine\Root` & `TrustedPublisher`, and signs the patched driver.
5. Enables `bcdedit /set {current} testsigning on`.
6. Aligns `WDM0 Render Bit Depth` and `WDM0 Capture Bit Depth` to `24`.
7. Installs the patched `Saffire.sys` into `C:\Windows\System32\drivers\`.

### 2. Reboot & Configure Windows Sound
1. **Reboot Windows.**
2. Press `Win + R`, run `mmsys.cpl`:
   - Enable **Saffire Audio** in both **Playback** and **Recording** tabs and set it as Default.
   - Open **Properties → Advanced** on **both** Playback and Recording and set the exact same format as MixControl (e.g., **24 bit, 48000 Hz**).
   - Disable **Audio Enhancements** and **Spatial Sound**.

---

## Bonus: Interactive WDM Input Channel Mapper (`wdm_input_mapper.ps1`)

While Windows WDM Recording can be configured for up to **8 channels** (`IP 1`–`IP 8`) in the Sound Control Panel, most standard Windows apps (Sound Recorder, Discord, Zoom, browsers, etc.) only capture from **Channel 1 (Mono)** or **Channels 1–2 (Stereo)** (`WDM In Seq 001` / `002`), ignoring inputs 3–8.

If you want to keep Windows in 2-channel mode and use a microphone or hardware compressor chain wired to another input (e.g., **Input 5**) without moving cables, run:

```powershell
powershell -ExecutionPolicy Bypass -File .\wdm_input_mapper.ps1
```

- Supports both a clean **terminal menu** and a **PowerShell GUI picker (`Out-GridView`)**.
- Automatically checks that `Saffire.sys` is stopped before writing (so the driver doesn't overwrite your changes on shutdown).
- Includes a **Quick Mono Mic Preset** so you can assign an unused silent channel to Slot 2 (Right) and avoid double-signal/bleed from preamp chains.

---

## Why Is `Test Signing` Required? (Honest FAQ)

Since Windows 10 (1607) and Windows 11, the Windows kernel requires all kernel-mode drivers (`.sys`) to be countersigned by Microsoft (WHQL / Attestation Signing). Modifying even 1 byte of Focusrite's 2015 binary invalidates its legacy signature, and Microsoft will not sign third-party patched binaries.

- **`bcdedit /set testsigning on`** is Microsoft's official mechanism for loading locally signed kernel drivers.
- **No impact** on DAWs, VST plugins, Windows Update, Defender, browsers, or system performance.
- **Not recommended** on PCs used for competitive games with kernel-level anti-cheat (e.g., Valorant/Vanguard, FACEIT, EA AntiCheat), which require Secure Boot & Test Signing off.
- **Want to hide the cosmetic "Test Mode" desktop text?** We intentionally do not patch Windows system DLLs in this repo. Run `.\hide_watermark.ps1` (or visit [wesmar/Watermark_Remover](https://github.com/wesmar/Watermark_Remover/releases)) for a clean, reversible Win11 24H2–26H2 solution.

---

## One-Click Rollback

To completely undo everything (restores original `Saffire.sys`, original registry keys, and turns `testsigning OFF`):

```powershell
powershell -ExecutionPolicy Bypass -File .\rollback.ps1
```

Reboot Windows and your system is back to 100% factory state.

---

## Offline Audit / Python Patcher

Security researchers and Linux/macOS users can inspect and run the exact same patch offline with disassembly verification:

```bash
python3 patch_saffire_sys.py /path/to/original/Saffire.sys /path/to/patched/Saffire.sys --verify
```

## License

MIT License — see [LICENSE](LICENSE). This project is not affiliated with Focusrite Audio Engineering Ltd. or TC Applied Technologies.
