#!/usr/bin/env python3
"""Phase 5c: Harvest the 3 jackpots:
1. Exact _tx_timer_system_clock & sys_ticks (_tx_time_get) from 0x04074e12 literals
2. GX9 EEPROM mirror layout around 0x03eb5aa0 / 0x03ed5aa0 ('_PANA' / 'PANA')
3. GX9 OSD/VRAM allocation table around 0x0437388f..0x04376603 + postboot1 eglSwapInterval
"""

import struct
from pathlib import Path
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB

DUMP_DIR = Path(r"d:\software\gxfilm\dumps")
PROG_BASE = 0x03E80000
PB1_BASE = 0x04800000
prog = (DUMP_DIR / "gx9_v15_program_0x03e80000.bin").read_bytes()
pb1 = (DUMP_DIR / "gx9_v15_postboot1_0x04800000.bin").read_bytes()
md_t = Cs(CS_ARCH_ARM, CS_MODE_THUMB)


def find_u32(buf: bytes, base: int, val: int) -> list[int]:
    pat = struct.pack("<I", val)
    out, pos = [], 0
    while True:
        idx = buf.find(pat, pos)
        if idx < 0:
            break
        out.append(base + idx)
        pos = idx + 1
    return out


def disasm_t(buf: bytes, base: int, addr: int, size: int = 0x40) -> list[str]:
    off = addr - base
    return [f"  0x{i.address:08x}: {i.mnemonic:<10s} {i.op_str}" for i in md_t.disasm(buf[off : off + size], addr)]


print("=== 1. ThreadX Timer Globals & sys_ticks (_tx_time_get) ===")
# 0x04074e12: ldr r2, [pc, #0x3d0] -> lit @ ((0x04074e12+4)&~3)+0x3d0 = 0x040751e4
# 0x04074e1a: ldr r2, [pc, #0x3cc] -> lit @ 0x040751e8
# 0x04074e24: ldr r2, [pc, #0x3c4] -> lit @ 0x040751ec
for name, ins_addr, disp in [
    ("_tx_timer_current_ptr", 0x04074E12, 0x3D0),
    ("_tx_timer_list_end",    0x04074E1A, 0x3CC),
    ("_tx_timer_list_start",  0x04074E24, 0x3C4),
]:
    lit = ((ins_addr + 4) & ~3) + disp
    val = struct.unpack_from("<I", prog, lit - PROG_BASE)[0]
    print(f"  {name:24s} (lit @ 0x{lit:08x}) -> 0x{val:08x}")

# Scan +/- 0x40 bytes around _tx_timer_current_ptr for ALL u32 references in program!
cur_ptr = struct.unpack_from("<I", prog, 0x040751E4 - PROG_BASE)[0]
print(f"\n  Scanning program xrefs for globals in [0x{cur_ptr-0x40:08x} .. 0x{cur_ptr+0x40:08x}]:")
for g in range(cur_ptr - 0x40, cur_ptr + 0x44, 4):
    refs = find_u32(prog, PROG_BASE, g)
    if refs:
        print(f"    global 0x{g:08x} ({g - cur_ptr:+3d}): {len(refs)} refs -> {[hex(x) for x in refs[:8]]}")
        # Check if any ref is inside a tiny getter function (sys_ticks / _tx_time_get)!
        for r in refs[:4]:
            # check 16 bytes before literal ref for bx lr (0x4770) or pop
            chunk = list(md_t.disasm(prog[r - 0x20 - PROG_BASE : r - PROG_BASE], r - 0x20))
            ops = " ; ".join(f"{i.mnemonic} {i.op_str}" for i in chunk[-6:])
            if "bx lr" in ops or "adds" in ops:
                print(f"      @ 0x{r:08x}: {ops}")

print("\n=== 2. GX9 Live EEPROM / Settings Mirror (0x03eb5aa0 & 0x03ed5aa0) ===")
for a in [0x03EB5AA0, 0x03ED5AA0]:
    off = a - PROG_BASE
    raw = prog[off - 16 : off + 48]
    ascii_s = "".join(chr(b) if 32 <= b < 127 else "." for b in raw)
    print(f"  0x{a-16:08x}..+64: {raw.hex()[:64]}... | {ascii_s!r}")

# Check difference between bank A (0x03ea0000..0x03ec0000) and bank B (0x03ec0000..0x03ee0000)
bank_a = prog[0x00020000 : 0x00040000]  # 0x03ea0000..0x03ec0000
bank_b = prog[0x00040000 : 0x00060000]  # 0x03ec0000..0x03ee0000
same = sum(1 for x, y in zip(bank_a, bank_b) if x == y)
print(f"  Bank A (0x03ea0000, 128 KiB) vs Bank B (0x03ec0000, 128 KiB): {same}/{len(bank_a)} bytes identical ({100*same/len(bank_a):.2f}%)")

print("\n=== 3. OSD / VRAM Pool Table around 0x0437388f & 0x04375df0..0x04376620 ===")
for a in [0x04373880, 0x04375DF0, 0x043765C0]:
    off = a - PROG_BASE
    words = struct.unpack_from("<12I", prog, off)
    print(f"  0x{a:08x}: " + " ".join(f"{w:08x}" for w in words))

print("\n=== 4. postboot1 eglSwapInterval & OpenVG error xrefs ===")
for s_addr, label in [(0x04B4C50E, "eglSwapInterval"), (0x0495E070, "OpenVG error")]:
    refs = find_u32(pb1, PB1_BASE, s_addr)
    print(f"  {label} (0x{s_addr:08x}): refs={[hex(x) for x in refs[:6]]}")
    for r in refs[:2]:
        print(f"    Disasm before 0x{r:08x}:")
        for line in disasm_t(pb1, PB1_BASE, r - 0x48, 0x48):
            print("  " + line)
