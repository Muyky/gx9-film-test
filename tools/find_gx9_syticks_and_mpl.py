#!/usr/bin/env python3
"""Pinpoint get_tim / sys_ticks (_tx_time_get) and variable memory pool APIs (ref_mpl/pget_mpl/rel_mpl)."""

import struct
from pathlib import Path
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB

PROG_BASE = 0x03E80000
prog = Path(r"d:\software\gxfilm\dumps\gx9_v15_program_0x03e80000.bin").read_bytes()
md_t = Cs(CS_ARCH_ARM, CS_MODE_THUMB)


def find_u32(val: int) -> list[int]:
    pat = struct.pack("<I", val)
    out, pos = [], 0
    while True:
        idx = prog.find(pat, pos)
        if idx < 0:
            break
        out.append(PROG_BASE + idx)
        pos = idx + 1
    return out


def disasm_t(addr: int, size: int = 0x60) -> list[str]:
    off = addr - PROG_BASE
    return [f"  0x{i.address:08x}: {i.mnemonic:<10s} {i.op_str}" for i in md_t.disasm(prog[off : off + size], addr)]


print("=== 1. Inspect get_tim string @ 0x04188305 ===")
off = 0x04188305 - PROG_BASE
start = prog.rfind(b"\x00", max(0, off - 64), off) + 1
end = prog.find(b"\x00", off, off + 128)
s_addr = PROG_BASE + start
print(f"  str @ 0x{s_addr:08x}: {prog[start:end].decode('ascii', errors='replace')!r}")
print("  Disasm before 0x04188300:")
for line in disasm_t(0x04188240, 0xB0):
    print(line)

print("\n=== 2. Check all uITRON API strings in program (get_tim, ref_mpl, pget_mpl, rel_mpl, acre_tsk, dly_tsk) ===")
for kw in [b"get_tim", b"set_tim", b"ref_mpl", b"pget_mpl", b"rel_mpl", b"get_mpl", b"dly_tsk", b"chg_pri", b"get_pri", b"acre_tsk"]:
    pos, hits = 0, []
    while True:
        idx = prog.find(kw, pos)
        if idx < 0:
            break
        s0 = prog.rfind(b"\x00", max(0, idx - 32), idx) + 1
        s1 = prog.find(b"\x00", idx, idx + 64)
        txt = prog[s0:s1].decode("ascii", errors="ignore")
        hits.append((PROG_BASE + s0, txt))
        pos = idx + len(kw)
        if len(hits) >= 5:
            break
    if hits:
        print(f"  {kw.decode()}: {hits}")

print("\n=== 3. Inspect 0x04188240..0x04188300 BL targets (the real get_tim!) ===")
# Check what functions are called right before the get_tim string!
# Also check 0x0426145e..0x04261500 and ThreadX _tx_timer_system_clock
# In ThreadX, tx_time_get is often called by get_tim!
# Let's check what 0x04188240 calls:
for i in md_t.disasm(prog[0x04188200 - PROG_BASE : 0x04188300 - PROG_BASE], 0x04188200):
    if i.mnemonic in ("bl", "blx"):
        print(f"  0x{i.address:08x}: {i.mnemonic} {i.op_str}")
