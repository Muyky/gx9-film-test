#!/usr/bin/env python3
"""Phase 4e: Pinpoint sys_ticks (_tx_time_get), verify get_pri/chg_pri, and find OSD/Key callers."""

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


def disasm_t(addr: int, size: int = 0x70) -> list[str]:
    off = addr - PROG_BASE
    return [f"  0x{i.address:08x}: {i.mnemonic:<10s} {i.op_str}" for i in md_t.disasm(prog[off : off + size], addr)]


print("=== 1. Check writers of top 5 zero-offset global getters (finding _tx_timer_system_clock) ===")
for fn, var in [
    (0x042301B0, 0x05EC6924),
    (0x041AE352, 0x05ECBE4C),
    (0x04239688, 0x05EC75D0),
    (0x04101236, 0x05EC4B40),
    (0x04073C3C, 0x05EC31B8),
]:
    refs = find_u32(prog, PROG_BASE, var)
    print(f"  fn 0x{fn:08x} -> *(0x{var:08x}): {len(refs)} literal refs: {[hex(x) for x in refs[:10]]}")
    # Check if any ref is inside a function that increments it (+1)
    for r in refs[:5]:
        if abs(r - fn) < 0x40:
            continue
        # disassemble 0x30 bytes before literal ref
        code = list(md_t.disasm(prog[r - 0x38 - PROG_BASE : r - PROG_BASE], r - 0x38))
        ops = " ; ".join(f"{i.mnemonic} {i.op_str}" for i in code[-8:])
        print(f"    near ref 0x{r:08x}: {ops[:130]}")

print("\n=== 2. Also check ARM-mode _tx_time_get in 0x04320000..0x04340000 (where dcache/irq_lock live) ===")
# Check ARM functions near 0x0432643c / 0x04326468
for off in range(0x04320000 - PROG_BASE, 0x04330000 - PROG_BASE, 4):
    w0, w1, w2 = struct.unpack_from("<III", prog, off)
    # ldr r0, [pc, #imm] = 0xe59f0xxx; ldr r0, [r0] = 0xe5900000; bx lr = 0xe12fff1e
    if (w0 & 0xFFFFF000) == 0xE59F0000 and w1 == 0xE5900000 and w2 == 0xE12FFF1E:
        addr = PROG_BASE + off
        lit_addr = addr + 8 + (w0 & 0xFFF)
        val = struct.unpack_from("<I", prog, lit_addr - PROG_BASE)[0]
        print(f"  ARM getter @ 0x{addr:08x} -> *(0x{val:08x})")

print("\n=== 3. Search for ThreadX timer interrupt / get_tim (stores 64-bit time or reads _tx_timer_system_clock) ===")
# Check functions around dly_tsk (0x041b2f34) or ThreadX timer symbols
for kw in [b"tx_time", b"sys_tick", b"get_tim", b"OSD0", b"OSD1", b"VOU_OSD"]:
    idx = prog.find(kw)
    if idx >= 0:
        print(f"  str {kw!r} @ 0x{PROG_BASE+idx:08x}")

# Check literal pool of get_pri (0x041fa040)
print("\n=== 4. Full disassembly of get_pri (0x041fa040) ===")
for line in disasm_t(0x041FA040, 0x74):
    print(line)

print("\n=== 5. Check refs to AVIO_PLANE_SetOsdDisplaySource (0x0405f50e / 0x0405f50f) ===")
for v in [0x0405F50E, 0x0405F50F]:
    print(f"  prog refs to 0x{v:08x}: {[hex(x) for x in find_u32(prog, PROG_BASE, v)]}")
    print(f"  pb1  refs to 0x{v:08x}: {[hex(x) for x in find_u32(pb1, PB1_BASE, v)]}")

print("\n=== 6. Check all 116 key table entries (looking for Fn1/Fn2/MENU/DIAL) ===")
for i in range(20, 60):
    off = 0x045563C0 - PROG_BASE + i * 8
    code, str_ptr = struct.unpack_from("<II", prog, off)
    if PROG_BASE <= str_ptr < PROG_BASE + len(prog):
        s_off = str_ptr - PROG_BASE
        s_end = prog.find(b"\x00", s_off, s_off + 40)
        s = prog[s_off:s_end].decode("ascii", errors="replace")
    else:
        s = f"<0x{str_ptr:08x}>"
    print(f"  [{i:2d}] code=0x{code:08x} name={s!r}")
