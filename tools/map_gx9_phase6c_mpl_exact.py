#!/usr/bin/env python3
"""Phase 6c: Disassemble all 6 uITRON MPL functions (refs to max_mplid @ 0x05ecab5c)
and trace key input task via 0x0414b194 / 0x05ec6eb4 writers.
"""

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


def disasm_t(addr: int, size: int = 0x70) -> list[str]:
    off = addr - PROG_BASE
    return [f"  0x{i.address:08x}: {i.mnemonic:<10s} {i.op_str}" for i in md_t.disasm(prog[off : off + size], addr)]


print("=== 1. All 6 uITRON MPL (Variable Memory Pool) functions (max_mplid = 0x05ecab5c) ===")
for r in [0x03F701A8, 0x0407F5A0, 0x04083FE0, 0x0408AEA8, 0x040B2988, 0x040DDD84]:
    fn = find_fn_start(r, 0x120)
    print(f"\n--- MPL fn @ 0x{fn:08x} (ref 0x{r:08x}) ---")
    for line in disasm_t(fn, min(0x90, max(0x40, r - fn))):
        print(line)

print("\n=== 2. Check key driver functions referencing 0x05ec6eb4 (find main key scan / bitmask handler) ===")
# Check 0x041401b0, 0x041409bc, 0x041416d4, 0x04141b1c, 0x041420b8, 0x041424ec
for r in [0x041401B0, 0x041409BC, 0x041416D4, 0x04141B1C, 0x041420B8, 0x041424EC, 0x04142918, 0x04142DE8]:
    fn = find_fn_start(r, 0x120)
    insns = list(md_t.disasm(prog[fn - PROG_BASE : fn + 0x50 - PROG_BASE], fn))
    ops = " | ".join(f"{i.mnemonic} {i.op_str}" for i in insns[:12])
    print(f"  key fn 0x{fn:08x} (ref 0x{r:08x}): {ops[:135]}")
