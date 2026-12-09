#!/usr/bin/env python3
"""Scan GX9 plaintext program (0x03e80000) for core SDK primitives and NOVA porting landmarks:
  - ARMv7-A CP15 cache maintenance routines (dcache_clean, icache_invalidate_all)
  - ARMv7-A IRQ lock / restore (mrs r0, cpsr / msr cpsr_c, r0)
  - ThreadX / uITRON kernel strings & version
  - File system / SD card / Photo Style / LUT / OSD strings
"""
from __future__ import annotations

import re
import struct
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DUMP = ROOT / "dumps" / "gx9_v15_program_0x03e80000.bin"
BASE = 0x03E80000


def find_arm_words(data: bytes, word: int, mask: int = 0xFFFFFFFF, limit: int = 12) -> list[int]:
    hits = []
    for off in range(0, len(data) - 3, 4):
        w = struct.unpack_from("<I", data, off)[0]
        if (w & mask) == (word & mask):
            hits.append(BASE + off)
            if len(hits) >= limit:
                break
    return hits


def main() -> None:
    data = DUMP.read_bytes()

    print("=== 1. ThreadX Version String ===")
    idx = data.find(b"ThreadX SMP")
    if idx >= 0:
        end = data.find(b"\0", idx)
        print(f"  0x{BASE + idx:08x}: {data[idx:end].decode('ascii', errors='replace')}")

    print("\n=== 2. ARMv7-A CP15 Cache Maintenance Candidates ===")
    # ICIALLU:  mcr p15, 0, r0, c7, c5, 0  -> 0xee070f15
    # ICIALLUIS: mcr p15, 0, r0, c7, c1, 0 -> 0xee070f11
    # DCCMVAC:  mcr p15, 0, r0, c7, c10, 1 -> 0xee070f3a
    # DCCIMVAC: mcr p15, 0, r0, c7, c14, 1 -> 0xee070f3e
    cp15 = [
        ("ICIALLU (mcr c7,c5,0)", 0xEE070F15, 0xFFFF0FFF),
        ("ICIALLUIS (mcr c7,c1,0)", 0xEE070F11, 0xFFFF0FFF),
        ("DCCMVAC (mcr c7,c10,1)", 0xEE070F3A, 0xFFFF0FFF),
        ("DCCIMVAC (mcr c7,c14,1)", 0xEE070F3E, 0xFFFF0FFF),
    ]
    for name, w, m in cp15:
        hits = find_arm_words(data, w, m, limit=8)
        print(f"  {name:<26}: {[hex(x) for x in hits]}")

    print("\n=== 3. ARMv7-A IRQ Lock / Restore Candidates ===")
    # mrs r0, cpsr (0xe10f0000) followed closely by msr cpsr_c, ... (0xe121f00X)
    irq_lock_hits = []
    for off in range(0, len(data) - 16, 4):
        w0 = struct.unpack_from("<I", data, off)[0]
        if w0 == 0xE10F0000:  # mrs r0, cpsr
            w1, w2, w3 = struct.unpack_from("<III", data, off + 4)
            if (w1 & 0xFFFF0000) == 0xE3800000 and (w2 & 0xFFFFFFF0) == 0xE121F000:
                irq_lock_hits.append((BASE + off, hex(w1), hex(w2), hex(w3)))
                if len(irq_lock_hits) >= 8:
                    break
    print(f"  irq_lock (mrs+orr+msr)    : {irq_lock_hits}")

    irq_rest_hits = []
    for off in range(0, len(data) - 8, 4):
        w0, w1 = struct.unpack_from("<II", data, off)
        if w0 == 0xE121F000 and w1 == 0xE12FFF1E:  # msr cpsr_c, r0; bx lr
            irq_rest_hits.append(BASE + off)
            if len(irq_rest_hits) >= 8:
                break
    print(f"  irq_restore (msr+bx lr)   : {[hex(x) for x in irq_rest_hits]}")

    print("\n=== 4. Domain-Specific Strings (FS / OSD / PhotoStyle / LUT / Video) ===")
    patterns = [
        ("FS / FAT", rb"(?i)(?:fopen|fread|fwrite|fs_open|fatfs|exfat|sd_mount|drv_sd)[A-Za-z0-9_]{0,30}"),
        ("OSD / Display", rb"(?i)(?:avio_osd|osd_draw|osd_buf|disp_osd|osdover)[A-Za-z0-9_]{0,30}"),
        ("PhotoStyle / Color", rb"(?i)(?:pstyle|photostyle|colortone|monochrome|cinelike|3dlut|lut3d|gamma_tbl|wb_gain)[A-Za-z0-9_]{0,30}"),
        ("Video / Sensor", rb"(?i)(?:opengate|bitrate|mp4_rec|rec_limit|synchro)[A-Za-z0-9_]{0,30}"),
    ]
    for label, pat in patterns:
        matches = sorted({m.group(0).decode("ascii", errors="replace") for m in re.finditer(pat, data)})
        print(f"  {label:<20} ({len(matches)}): {matches[:15]}")


if __name__ == "__main__":
    main()
