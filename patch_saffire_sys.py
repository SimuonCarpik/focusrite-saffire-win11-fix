#!/usr/bin/env python3
"""
Audit & Offline Patcher for Focusrite Saffire.sys (v4.3.0.41017, MixControl 3.7).
Fixes PFN_LIST_CORRUPT (0x4E, Param1=0x9A) BSOD on Windows 10/11 by swapping
4 in-place cleanup blocks so MmUnmapLockedPages + IoFreeMdl run BEFORE ExFreePool.

Zero new code is injected: only existing instruction blocks are reordered in-place.
"""
import argparse
import hashlib
import os
import struct
import subprocess
import sys

EXPECTED_ORIG_SHA256 = "46dea0fe8739b2df2594f0478560ddeccfa5f5d9846c94dd14ff15af5b3fe6db"
IMAGE_BASE = 0x10000

IAT_EXFREEPOOL = 0x418E8
IAT_MMUNMAPLOCKEDPAGES = 0x41960
IAT_IOFREEMDL = 0x418C0
EXPECTED_IAT_TARGETS = {IAT_EXFREEPOOL, IAT_MMUNMAPLOCKEDPAGES, IAT_IOFREEMDL}

SWAP_BLOCKS = [
    ("Site A - Block 1 (RVA 0x7223)", 0x17223, 0x17262, 0x17283),
    ("Site A - Block 2 (RVA 0x7283)", 0x17283, 0x172C9, 0x172F6),
    ("Site B - Block 1 (RVA 0x5b22)", 0x15B22, 0x15B3B, 0x15B5C),
    ("Site B - Block 2 (RVA 0x5b5c)", 0x15B5C, 0x15B75, 0x15BA2),
]


def relocate_rip_calls(buf: bytearray, old_va: int, new_va: int) -> int:
    patched_calls = 0
    i = 0
    while i <= len(buf) - 6:
        if buf[i] == 0xFF and buf[i + 1] == 0x15:
            old_disp = struct.unpack_from("<i", buf, i + 2)[0]
            target = (old_va + i + 6) + old_disp
            if target in EXPECTED_IAT_TARGETS:
                new_disp = target - (new_va + i + 6)
                struct.pack_into("<i", buf, i + 2, new_disp)
                patched_calls += 1
                i += 6
                continue
        i += 1
    return patched_calls


def calc_pe_checksum(data: bytes, checksum_offset: int) -> int:
    total = 0
    length = len(data)
    for off in range(0, length - (length % 2), 2):
        if off == checksum_offset or off == checksum_offset + 2:
            continue
        word = data[off] | (data[off + 1] << 8)
        total += word
        total = (total & 0xFFFF) + (total >> 16)
    if length % 2:
        total += data[-1]
        total = (total & 0xFFFF) + (total >> 16)
    total = (total & 0xFFFF) + (total >> 16)
    return (total + length) & 0xFFFFFFFF


def main():
    parser = argparse.ArgumentParser(description="Patch Focusrite Saffire.sys v4.3.0.41017 PFN_LIST_CORRUPT BSOD")
    parser.add_argument("input", help="Path to original Saffire.sys (v4.3.0.41017)")
    parser.add_argument("output", help="Output path for patched Saffire.sys (unsigned, ready for local signing)")
    parser.add_argument("--verify", action="store_true", help="Disassemble patched sites with objdump to verify")
    args = parser.parse_args()

    with open(args.input, "rb") as f:
        orig = f.read()

    sha_orig = hashlib.sha256(orig).hexdigest()
    if sha_orig != EXPECTED_ORIG_SHA256:
        print(f"[ERROR] SHA-256 mismatch!\n  Found:    {sha_orig}\n  Expected: {EXPECTED_ORIG_SHA256}", file=sys.stderr)
        sys.exit(1)
    print(f"[OK] Original Saffire.sys verified ({len(orig)} bytes, SHA-256={sha_orig})")

    pe_off = struct.unpack_from("<I", orig, 0x3C)[0]
    assert orig[pe_off : pe_off + 4] == b"PE\x00\x00"
    opt_off = pe_off + 24
    checksum_off = opt_off + 64
    sec_dir_off = opt_off + 144
    sec_file_off, sec_size = struct.unpack_from("<II", orig, sec_dir_off)

    if sec_file_off and sec_file_off + sec_size == len(orig):
        data = bytearray(orig[:sec_file_off])
        struct.pack_into("<II", data, sec_dir_off, 0, 0)
        print(f"[OK] Stripped legacy SHA-1 Authenticode signature ({sec_size} bytes)")
    else:
        data = bytearray(orig)

    for label, pool_va, mdl_va, end_va in SWAP_BLOCKS:
        pool_off = pool_va - IMAGE_BASE
        mdl_off = mdl_va - IMAGE_BASE
        end_off = end_va - IMAGE_BASE

        pool_bytes = bytearray(data[pool_off:mdl_off])
        mdl_bytes = bytearray(data[mdl_off:end_off])
        c_mdl = relocate_rip_calls(mdl_bytes, mdl_va, pool_va)
        c_pool = relocate_rip_calls(pool_bytes, pool_va, pool_va + len(mdl_bytes))
        assert c_mdl == 2 and c_pool == 1, f"{label}: unexpected IAT relocation count {c_mdl}+{c_pool}"
        data[pool_off:end_off] = mdl_bytes + pool_bytes
        print(f"  [OK] {label}: swapped MDL({len(mdl_bytes)}B) before Pool({len(pool_bytes)}B)")

    new_cs = calc_pe_checksum(bytes(data), checksum_off)
    struct.pack_into("<I", data, checksum_off, new_cs)
    print(f"[OK] Updated PE Checksum = {new_cs:#010x}")

    out_dir = os.path.dirname(os.path.abspath(args.output))
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
    with open(args.output, "wb") as f:
        f.write(data)
    print(f"[OK] Patched driver saved: {args.output}")
    print(f"     SHA-256: {hashlib.sha256(data).hexdigest()}")

    if args.verify:
        for start, stop, name in [(0x17223, 0x17308, "Site A"), (0x15B22, 0x15BB0, "Site B")]:
            print(f"\n--- {name} ---")
            out = subprocess.check_output(
                ["objdump", "-d", "-M", "intel", f"--start-address={start:#x}", f"--stop-address={stop:#x}", args.output],
                text=True, stderr=subprocess.DEVNULL,
            )
            print(out)


if __name__ == "__main__":
    main()
