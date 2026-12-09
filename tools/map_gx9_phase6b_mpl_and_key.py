#!/usr/bin/env python3
"""Phase 6b: Pinpoint ref_mpl / pget_mpl / rel_mpl and 10ms key scan loop (KEY_SCAN / KEY_SITE)."""

import struct
from pathlib import Path
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB

PROG_BASE = 0x03E80000
prog = Path(r"d:\software\gxfilm\dumps\gx9_v15_program_0x03e80000.bin").read_bytes()
md_t = Cs(CS_ARCH_ARM, CS_MODE_THUMB)


def find_fn_start(addr: int, max_back: int = 0x100) -> int:
    off = addr - PROG_BASE
    for back in range(2, max_back, 2):
        p = off - back
        if p < 0:
            break
        h0 = prog[p] | (prog[p + 1] << 8)
        if (h0 & 0xFF00) == 0xB500 or h0 == 0xE92D:
            return PROG_BASE + p
    return addr - 0x40


def find_bl_callers(target: int) -> list[int]:
    callers = []
    n = len(prog)
    for off in range(0, n - 4, 2):
        h0 = prog[off] | (prog[off + 1] << 8)
        if (h0 & 0xF800) != 0xF000:
            continue
        h1 = prog[off + 2] | (prog[off + 3] << 8)
        if (h1 & 0xD000) != 0xD000:
            continue
        s = (h0 >> 10) & 1
        imm10 = h0 & 0x3FF
        j1 = (h1 >> 13) & 1
        j2 = (h1 >> 11) & 1
        imm11 = h1 & 0x7FF
        i1 = (~(j1 ^ s)) & 1
        i2 = (~(j2 ^ s)) & 1
        imm = (s << 24) | (i1 << 23) | (i2 << 22) | (imm10 << 12) | (imm11 << 1)
        if s:
            imm -= 1 << 25
        if (PROG_BASE + off + 4 + imm) == target:
            callers.append(PROG_BASE + off)
    return callers


print("=== 1. Inspect uITRON Byte-Pool (MPL) functions via 'BYTE' magic & max_mplid (0x05ecab54 / 0x05ecab68) ===")
for label, refs in [
    ("0x05ecab54 (max_mpf or max_mpl)", [0x407eba4, 0x40da034, 0x40e5348, 0x40e67ec, 0x40e8614, 0x4268590, 0x4268760, 0x426afd4]),
    ("0x05ecab68 (max_mpl or max_mpf)", [0x40eb58c, 0x40eb768, 0x41fe92c, 0x425125c, 0x426862c, 0x42688fc, 0x4268948, 0x426b0b0]),
]:
    print(f"\n--- {label} ---")
    for r in refs:
        fn = find_fn_start(r, 0xD0)
        insns = list(md_t.disasm(prog[fn - PROG_BASE : min(r, fn + 0x78) - PROG_BASE], fn))
        ops = " | ".join(f"{i.mnemonic} {i.op_str}" for i in insns[:14])
        # Also list BL targets inside the function
        bls = [f"{i.mnemonic} {i.op_str}" for i in insns if i.mnemonic in ("bl", "blx")]
        print(f"  fn 0x{fn:08x} (ref 0x{r:08x}) BLs={bls[:6]}")
        print(f"    {ops[:140]}")

print("\n=== 2. Inspect 'BYTE' (0x42595445) ThreadX byte-pool internal routines ===")
for r in [0x03FA36E0, 0x04204FBC, 0x04268360, 0x04268424, 0x042689C8]:
    fn = find_fn_start(r, 0xE0)
    insns = list(md_t.disasm(prog[fn - PROG_BASE : fn + 0x40 - PROG_BASE], fn))
    ops = " | ".join(f"{i.mnemonic} {i.op_str}" for i in insns[:10])
    callers = find_bl_callers(fn)
    print(f"  BYTE fn 0x{fn:08x} (ref 0x{r:08x}), callers={[hex(x) for x in callers[:8]]}")
    print(f"    {ops[:140]}")

print("\n=== 3. Find 10ms dly_tsk callers (potential 100Hz key scan loop) ===")
for c in find_bl_callers(0x041B2F34):
    # Check 6 bytes before BL dly_tsk for movs r0, #0xa (0x200a) or movs r0, #10
    pre = prog[c - 8 - PROG_BASE : c - PROG_BASE]
    insns = list(md_t.disasm(pre, c - 8))
    ops = " ; ".join(f"{i.mnemonic} {i.op_str}" for i in insns)
    if "#0xa" in ops or "#10" in ops:
        print(f"  dly_tsk(10) @ 0x{c:08x}: {ops}")
