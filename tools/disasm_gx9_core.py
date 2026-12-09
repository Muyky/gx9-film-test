#!/usr/bin/env python3
"""Offline ARM/Thumb-2 disassembler & kernel/crypto locator for DC-GX9 (0x03e80000).

Inspects:
  1. Cache & IRQ ARM functions around 0x043267a0, 0x043268b4, 0x043269bc, 0x04327d48, 0x041b1ca0
  2. ThreadX magic 'THRD' (0x54485244) & 'uiTSK' (0x03fc2be8) -> acre_tsk, dly_tsk, sys_ticks, chg_pri
  3. AES callers around 0x0402aa00..0x0402c100 and MC282 refs (0x04077110, 0x041b6170)
"""
from __future__ import annotations

import struct
from pathlib import Path
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_THUMB

ROOT = Path(__file__).resolve().parents[1]
DUMP = ROOT / "dumps" / "gx9_v15_program_0x03e80000.bin"
BASE = 0x03E80000


def disasm(data: bytes, va: int, length: int, thumb: bool = False) -> list[str]:
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB if thumb else CS_MODE_ARM)
    off = va - BASE
    return [f"  0x{ins.address:08x}: {ins.mnemonic:<10} {ins.op_str}" for ins in md.disasm(data[off : off + length], va)]


def find_u32(data: bytes, val: int, limit: int = 20) -> list[int]:
    pat = struct.pack("<I", val)
    hits = []
    pos = 0
    while len(hits) < limit:
        idx = data.find(pat, pos)
        if idx < 0:
            break
        if (idx & 3) == 0:
            hits.append(BASE + idx)
        pos = idx + 1
    return hits


def main() -> None:
    data = DUMP.read_bytes()

    print("=== 1. ARM Cache Maintenance Functions ===")
    for name, va, ln in [
        ("DCCIMVAC region (0x04326760)", 0x04326760, 0x70),
        ("DCCMVAC / dcache_clean region (0x04326870)", 0x04326870, 0x70),
        ("ICIALLU / icache_inv region (0x04326990)", 0x04326990, 0x50),
    ]:
        print(f"\n-- {name} --")
        print("\n".join(disasm(data, va, ln, thumb=False)))

    print("\n=== 2. ARM IRQ Lock / Restore Functions ===")
    for name, va, ln in [
        ("IRQ block 1 (0x04327ce0)", 0x04327CE0, 0x90),
        ("IRQ block 2 (0x041b1c40)", 0x041B1C40, 0x80),
    ]:
        print(f"\n-- {name} --")
        print("\n".join(disasm(data, va, ln, thumb=False)))

    print("\n=== 3. ThreadX 'THRD' (0x54485244) & uITRON 'uiTSK' References ===")
    thrd_refs = find_u32(data, 0x54485244, limit=20)
    print(f"  THRD (0x54485244) literals: {[hex(x) for x in thrd_refs]}")
    uitsk_refs = find_u32(data, 0x03FC2BE8, limit=10)
    print(f"  uiTSK string (0x03fc2be8) literals: {[hex(x) for x in uitsk_refs]}")
    # Also check nearby offsets around uiTSK (0x03fc2bd0..0x03fc2c40)
    print("\n-- uiTSK function context (0x03fc2a80..0x03fc2bf0, Thumb) --")
    print("\n".join(disasm(data, 0x03FC2B20, 0xC8, thumb=True)))

    print("\n=== 4. MC282 Check Context (Thumb) ===")
    for va in (0x04077080, 0x041B60E0):
        print(f"\n-- Near MC282 @ 0x{va:08x} --")
        print("\n".join(disasm(data, va, 0x90, thumb=True)))


if __name__ == "__main__":
    main()
