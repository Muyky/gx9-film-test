#!/usr/bin/env python3
"""Map GX9 Photo Style gamma/colour-family tables and uITRON task APIs offline."""
from __future__ import annotations

import struct
from pathlib import Path
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB

ROOT = Path(__file__).resolve().parents[1]
DUMP = ROOT / "dumps" / "gx9_v15_program_0x03e80000.bin"
BASE = 0x03E80000

LMONOD_REC = bytes([
    102, 119, 119, 119, 119, 119, 119, 136, 136, 136, 153, 153, 186, 204,
    14, 16, 26, 19, 15, 15, 15, 19, 17, 16, 17, 17, 15, 17, 33, 28, 24, 18,
    15, 12, 19, 15, 11, 7, 13, 18, 33, 31,
])


def disasm_thumb(data: bytes, va: int, length: int) -> list[str]:
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    off = va - BASE
    return [f"  0x{ins.address:08x}: {ins.mnemonic:<10} {ins.op_str}" for ins in md.disasm(data[off : off + length], va)]


def find_u32(data: bytes, val: int) -> list[int]:
    pat = struct.pack("<I", val)
    out, pos = [], 0
    while True:
        idx = data.find(pat, pos)
        if idx < 0:
            break
        if (idx & 3) == 0:
            out.append(BASE + idx)
        pos = idx + 1
    return out


def main() -> None:
    data = DUMP.read_bytes()

    print("=== 1. acre_tsk Prologue (around 0x03fc2800..0x03fc28a0) ===")
    # Scan backwards from 0x03fc288e for Thumb push {.., lr} (0xb5xx or 0xe92d)
    for va in range(0x03FC288C, 0x03FC27A0, -2):
        hw = struct.unpack_from("<H", data, va - BASE)[0]
        if (hw & 0xFF00) == 0xB500 or hw == 0xE92D:
            print(f"  Candidate prologue at 0x{va:08x}:")
            print("\n".join(disasm_thumb(data, va, 0x98)[:35]))
            break

    print("\n=== 2. Photo Style Gamma Table & L.Monochrome D Check ===")
    idx_lm = data.find(LMONOD_REC)
    print(f"  Exact LMONOD_REC match: {hex(BASE + idx_lm) if idx_lm >= 0 else 'none'}")

    # Check how many consecutive 42-byte gamma records live around 0x044cb4bc
    # All valid gamma records have 14 nibble bytes where each nibble is in 5..12 (0x55..0xcc)
    start_va = 0x044CB4BC
    while start_va - 42 >= BASE:
        rec = data[start_va - 42 - BASE : start_va - BASE]
        nibs = [x for b in rec[:14] for x in (b & 15, b >> 4)]
        if all(4 <= n <= 13 for n in nibs) and sum(1 << n for n in nibs) == 16384:
            start_va -= 42
        else:
            break
    end_va = 0x044CB4BC
    while end_va + 42 <= BASE + len(data):
        rec = data[end_va - BASE : end_va + 42 - BASE]
        nibs = [x for b in rec[:14] for x in (b & 15, b >> 4)]
        if all(4 <= n <= 13 for n in nibs) and sum(1 << n for n in nibs) == 16384:
            end_va += 42
        else:
            break
    count = (end_va - start_va) // 42
    print(f"  Contiguous 42-byte gamma table: 0x{start_va:08x} .. 0x{end_va:08x} ({count} records)")
    print(f"  XREFs to table start 0x{start_va:08x}: {[hex(x) for x in find_u32(data, start_va)]}")

    # Check for 0x13e-byte colour family table nearby: look for 4x u16 global gains (~128 = 0x0080)
    # followed by 16x(u8,u8) sector gains (~64 = 0x40) at +0x40..+0x7f
    print("\n=== 3. Scanning near 0x044cb000..0x044d4000 for 0x13e-byte Colour Family Tables ===")
    s = 0x044CB000 - BASE
    e = 0x044D4000 - BASE
    fam_hits = []
    for off in range(s, e - 0x13E, 2):
        # Check +0x40..+0x60: 32 bytes mostly around 32..96 (sector gains around 64 = 1.0)
        t1 = data[off + 0x40 : off + 0x60]
        if sum(48 <= b <= 80 for b in t1) >= 24:
            # Check +0x10..+0x18: 4 x u16 gains in 80..180
            g = struct.unpack_from("<4H", data, off + 0x10)
            if all(80 <= v <= 180 for v in g):
                fam_hits.append((BASE + off, g, t1[:8].hex()))
    print(f"  Found {len(fam_hits)} candidate colour-family records:")
    for va, g, t1h in fam_hits[:10]:
        print(f"    0x{va:08x}: gains={g} t1[:8]={t1h}")


if __name__ == "__main__":
    main()
