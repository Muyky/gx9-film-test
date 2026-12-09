#!/usr/bin/env python3
"""Phase 4c: Disassemble uITRON task cluster (get_pri/chg_pri/sys_ticks),
AVIO_PLANE_SetOsdDisplaySource (OSD0/OSD1), key scan (0x0414b1c0), and MakeYCParam (postboot1).
"""

import struct
from pathlib import Path
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_ARM

DUMP_DIR = Path(r"d:\software\gxfilm\dumps")
PROG_BASE = 0x03E80000
PB1_BASE = 0x04800000

prog = (DUMP_DIR / "gx9_v15_program_0x03e80000.bin").read_bytes()
pb1 = (DUMP_DIR / "gx9_v15_postboot1_0x04800000.bin").read_bytes()

md_t = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
md_a = Cs(CS_ARCH_ARM, CS_MODE_ARM)


def disasm_t(buf: bytes, base: int, addr: int, size: int = 0x80) -> list[str]:
    off = addr - base
    if off < 0 or off + size > len(buf):
        return []
    return [f"  0x{i.address:08x}: {i.mnemonic:<10s} {i.op_str}" for i in md_t.disasm(buf[off : off + size], addr)]


def find_bl_callers(buf: bytes, base: int, target: int) -> list[int]:
    callers = []
    n = len(buf)
    for off in range(0, n - 4, 2):
        h0 = buf[off] | (buf[off + 1] << 8)
        if (h0 & 0xF800) != 0xF000:
            continue
        h1 = buf[off + 2] | (buf[off + 3] << 8)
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
        if (base + off + 4 + imm) == target:
            callers.append(base + off)
    return callers


print("=== 1. uITRON task cluster 0x03fc28a0..0x03fc2d00 (chg_pri / get_pri / cre_tsk / sta_tsk) ===")
# Find function starts (push) near the BLX 0x0432643c callers
for approx in [0x03FC28A0, 0x03FC2980, 0x03FC2B20, 0x03FC2BA0, 0x03FC2C10]:
    print(f"\n--- Region around 0x{approx:08x} ---")
    for line in disasm_t(prog, PROG_BASE, approx, 0x70):
        print(line)

print("\n=== 2. Check get_pri / chg_pri by scanning BLX 0x0432643c callers for #0x1fe / #0x1ff ===")
# Let's scan all 0x03f6..0x0420 uITRON functions that check priority (0x1fe/0x1ff) or tskid == 0
# Specifically look for cmp.w rX, #0x1fe (f5bX 7ffe) or cmp.w rX, #0x1ff (f5bX 7fff)
for val_name, pat in [("cmp.w r?, #0x1fe", b"\x7f\xfe"), ("cmp.w r?, #0x1ff", b"\x7f\xff")]:
    pos = 0
    hits = []
    while True:
        idx = prog.find(pat, pos)
        if idx < 0:
            break
        # Check preceding halfword is 0xf5b? (cmp.w rn, #imm)
        if idx >= 2:
            h0 = prog[idx - 2] | (prog[idx - 1] << 8)
            if (h0 & 0xFFF0) == 0xF5B0:
                hits.append(PROG_BASE + idx - 2)
        pos = idx + 1
    print(f"  {val_name}: {len(hits)} hits -> {[hex(x) for x in hits[:20]]}")

print("\n=== 3. Check sys_ticks (ThreadX _tx_time_get) ===")
# Search for _tx_timer_system_clock: a RAM variable (0x047..0x05f) that is read by a tiny function AND incremented by 1 in a timer ISR
# Also check ThreadX banner area 0x0475022c or functions calling 0x041b2f34 (dly_tsk) vs timer functions near 0x04074dd8
# Let's check functions in 0x04074d00..0x04075200
print("  Functions around 0x04074d00..0x04075000:")
for off in range(0x04074D00 - PROG_BASE, 0x04075050 - PROG_BASE, 2):
    h0 = prog[off] | (prog[off + 1] << 8)
    if (h0 & 0xFF00) == 0xB500 or h0 == 0xE92D:
        addr = PROG_BASE + off
        lines = list(md_t.disasm(prog[off : off + 0x24], addr))
        ops = " | ".join(f"{i.mnemonic} {i.op_str}" for i in lines[:5])
        print(f"    0x{addr:08x}: {ops[:110]}")

print("\n=== 4. AVIO_PLANE_SetOsdDisplaySource around 0x0405f630 ===")
for line in disasm_t(prog, PROG_BASE, 0x0405F540, 0x100):
    print(line)

print("\n=== 5. Key table ref @ 0x0414b1c0 & 0x04145550 ===")
print("  Around 0x0414b100:")
for line in disasm_t(prog, PROG_BASE, 0x0414B100, 0xC0):
    print(line)
print("  Around 0x041454c0:")
for line in disasm_t(prog, PROG_BASE, 0x041454C0, 0x90):
    print(line)

print("\n=== 6. postboot1 MakeYCParam around 0x0496421c ===")
for line in disasm_t(pb1, PB1_BASE, 0x04964180, 0xA0):
    print(line)
