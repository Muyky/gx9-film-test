#!/usr/bin/env python3
"""Offline Phase 3a mapper for DC-GX9 (0x03e80000):
  1. Disassemble program entry 0x03e80000..0x03e80140 to inspect RVDS scatter-load / RAM layout
  2. Inspect KEY_PLAY / KEY_DISPLAY table around 0x045563f0..0x04556440 and its callers
  3. Find avio_plane_vfmt_update_for_picinfo / avio_lcdtv_inlevel_update xrefs (OSD / display)
  4. Find sys_ticks (_tx_time_get) via ThreadX timer clock incrementer
"""
from __future__ import annotations

import struct
from pathlib import Path
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_THUMB

ROOT = Path(__file__).resolve().parents[1]
DUMP = ROOT / "dumps" / "gx9_v15_program_0x03e80000.bin"
BASE = 0x03E80000


def find_u32(data: bytes, val: int, limit: int = 12) -> list[int]:
    pat = struct.pack("<I", val)
    out, pos = [], 0
    while len(out) < limit:
        idx = data.find(pat, pos)
        if idx < 0:
            break
        if (idx & 3) == 0:
            out.append(BASE + idx)
        pos = idx + 1
    return out


def main() -> None:
    data = DUMP.read_bytes()

    print("=== 1. Program Entry (0x03e80000..0x03e800c0, ARM) ===")
    md_arm = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    for ins in md_arm.disasm(data[:0xA0], BASE):
        print(f"  0x{ins.address:08x}: {ins.mnemonic:<10} {ins.op_str}")

    print("\n=== 2. KEY_PLAY / KEY_DISPLAY Table around 0x045563e0..0x04556450 ===")
    off = 0x045563E0 - BASE
    for i in range(0, 0x70, 8):
        a, b = struct.unpack_from("<II", data, off + i)
        s = ""
        if BASE <= a < BASE + len(data) - 16:
            raw = data[a - BASE : a - BASE + 20].split(b"\0", 1)[0]
            s = raw.decode("ascii", errors="replace")
        print(f"  0x{0x045563E0 + i:08x}: 0x{a:08x} 0x{b:08x}  {s!r}")

    print("\n=== 3. OSD / Display String XREFs ===")
    for kw in (b"avio_plane_vfmt_update_for_picinfo()", b"avio_lcdtv_inlevel_update(type:%d)"):
        idx = data.find(kw)
        if idx >= 0:
            va = BASE + idx
            refs = find_u32(data, va)
            print(f"  {kw.decode()} @ 0x{va:08x} -> refs {[hex(r) for r in refs]}")

    print("\n=== 4. ThreadX _tx_timer_system_clock / sys_ticks check ===")
    # Check 0x0411e25a (found earlier: ldr r0, [0x0621a400]; bx lr) and surrounding code
    md_th = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    for ins in md_th.disasm(data[0x0411E248 - BASE : 0x0411E280 - BASE], 0x0411E248):
        print(f"  0x{ins.address:08x}: {ins.mnemonic:<10} {ins.op_str}")
    # Also find any function reading a global in 0x06200000..0x06250000 that is called >20 times (sys_ticks is called often!)
    # Check 0x04326000..0x04328000 for tiny ARM functions: ldr r0, [pc, #..]; ldr r0, [r0]; bx lr
    print("\n=== 5. Tiny ARM getter functions in 0x04326000..0x04328000 ===")
    for o in range(0x04326000 - BASE, 0x04328000 - BASE, 4):
        w0, w1, w2 = struct.unpack_from("<III", data, o)
        if (w0 & 0xFFFFF000) == 0xE59F0000 and w1 == 0xE5900000 and w2 == 0xE12FFF1E:
            imm = w0 & 0xFFF
            lit = BASE + o + 8 + imm
            val = struct.unpack_from("<I", data, lit - BASE)[0]
            print(f"  0x{BASE + o:08x}: ldr r0, [0x{val:08x}]; bx lr")


if __name__ == "__main__":
    main()
