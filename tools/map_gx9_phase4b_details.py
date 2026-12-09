#!/usr/bin/env python3
"""Phase 4b: Deep-dive into sys_ticks, get_pri/chg_pri, OSD VOU plane, key scan, and postboot1 WB/Grain."""

import struct
from pathlib import Path
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_ARM

DUMP_DIR = Path(r"d:\software\gxfilm\dumps")
PROG_BASE = 0x03E80000
PB1_BASE = 0x04800000

prog = (DUMP_DIR / "gx9_v15_program_0x03e80000.bin").read_bytes()
pb1 = (DUMP_DIR / "gx9_v15_postboot1_0x04800000.bin").read_bytes()

md_t = Cs(CS_ARCH_ARM, CS_MODE_THUMB)


def disasm_t(buf: bytes, base: int, addr: int, size: int = 0x80) -> list[str]:
    off = addr - base
    if off < 0 or off + size > len(buf):
        return []
    return [f"  0x{i.address:08x}: {i.mnemonic:<10s} {i.op_str}" for i in md_t.disasm(buf[off : off + size], addr)]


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


def count_bl_callers(buf: bytes, base: int, target: int) -> list[int]:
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


print("=== 1. Check sys_ticks candidates (caller counts + writers) ===")
for fn, var in [
    (0x0407B114, 0x05ECB9C4),
    (0x040B1A74, 0x05ECA604),
    (0x041F4F24, 0x05ECA36C),
    (0x0426145E, 0x05EC3250),
]:
    callers_p = count_bl_callers(prog, PROG_BASE, fn)
    callers_pb1 = count_bl_callers(pb1, PB1_BASE, fn)
    var_refs = find_u32(prog, PROG_BASE, var)
    print(f"  fn 0x{fn:08x} -> *(0x{var:08x}): prog_callers={len(callers_p)}, pb1_callers={len(callers_pb1)}, var_refs={[hex(x) for x in var_refs[:8]]}")

print("\n=== 2. Check uITRON timer/task wrappers (search for #0x1ff / 511 priority checks) ===")
# Search Thumb-2 cmp rX, #0x1ff or movw rX, #0x1ff or sub rX, #1; cmp rX, #0x1fe
# In acre_tsk (0x03fc2820), let's disassemble acre_tsk first to see the exact compiler pattern!
print("  acre_tsk (0x03fc2820):")
for line in disasm_t(prog, PROG_BASE, 0x03FC2820, 0x70):
    print(line)

# Find functions that call 0x0432643c (in_isr check called by dly_tsk!)
isr_chk_callers = count_bl_callers(prog, PROG_BASE, 0x0432643C)
print(f"\n  Callers of 0x0432643c (BL only): {len(isr_chk_callers)}")
# Note dly_tsk used BLX #0x432643c (ARM target)! Let's find BLX callers to 0x0432643c!
def find_blx_callers(buf: bytes, base: int, target: int) -> list[int]:
    callers = []
    n = len(buf)
    for off in range(0, n - 4, 2):
        h0 = buf[off] | (buf[off + 1] << 8)
        if (h0 & 0xF800) != 0xF000:
            continue
        h1 = buf[off + 2] | (buf[off + 3] << 8)
        # BLX imm: (h1 & 0xD001) == 0xC000
        if (h1 & 0xD001) != 0xC000:
            continue
        s = (h0 >> 10) & 1
        imm10 = h0 & 0x3FF
        j1 = (h1 >> 13) & 1
        j2 = (h1 >> 11) & 1
        imm10L = (h1 >> 1) & 0x3FF
        i1 = (~(j1 ^ s)) & 1
        i2 = (~(j2 ^ s)) & 1
        imm = (s << 24) | (i1 << 23) | (i2 << 22) | (imm10 << 12) | (imm10L << 2)
        if s:
            imm -= 1 << 25
        pc = (base + off + 4) & ~3
        if (pc + imm) == target:
            callers.append(base + off)
    return callers

blx_isr = find_blx_callers(prog, PROG_BASE, 0x0432643C)
print(f"  BLX callers of 0x0432643c (in_isr?): {len(blx_isr)} -> {[hex(x) for x in blx_isr[:30]]}")

# Also find callers of 0x04074dd8 (called by dly_tsk) and 0x03fc2a24 (called by acre_tsk)
print(f"  BL callers of 0x03fc2a24 (internal cre_tsk): {[hex(x) for x in count_bl_callers(prog, PROG_BASE, 0x03FC2A24)]}")
print(f"  BL callers of 0x04074dd8 (internal wait): {len(count_bl_callers(prog, PROG_BASE, 0x04074DD8))}")

print("\n=== 3. OSD VOU plane strings & callers ===")
for s_addr in [0x0405FA83, 0x04444B27]:
    # find exact start of null-terminated string
    off = s_addr - PROG_BASE
    start = prog.rfind(b"\x00", max(0, off - 64), off) + 1
    end = prog.find(b"\x00", off)
    full_s = prog[start:end].decode("ascii", errors="replace")
    refs = find_u32(prog, PROG_BASE, PROG_BASE + start)
    print(f"  str @ 0x{PROG_BASE+start:08x}: {full_s!r} | u32 refs={[hex(x) for x in refs]}")

# Find all strings starting with VIDEO_PLANE_ or eLdVOU_
for pat in [b"VIDEO_PLANE_", b"eLdVOU_"]:
    pos, hits = 0, []
    while True:
        idx = prog.find(pat, pos)
        if idx < 0:
            break
        end = prog.find(b"\x00", idx, idx + 96)
        if end > idx:
            s = prog[idx:end].decode("ascii", errors="ignore")
            hits.append((PROG_BASE + idx, s))
        pos = idx + len(pat)
        if len(hits) >= 15:
            break
    print(f"  Strings matching {pat.decode()}: {len(hits)}")
    for a, s in hits[:12]:
        print(f"    0x{a:08x}: {s}")

print("\n=== 4. Find references to key table region 0x045563c0..0x04556400 ===")
# Check movw/movt or u32 refs to nearby addresses
for a in range(0x04556300, 0x04556440, 4):
    refs = find_u32(prog, PROG_BASE, a)
    if refs:
        print(f"  u32 ref to 0x{a:08x}: {[hex(x) for x in refs[:6]]}")

print("\n=== 5. Check postboot1 WB / Film Grain string xrefs ===")
for kw in [b"M_FILMMODE_ADJ_GRAIN_EFFECT", b"nWBAdjust_AB"]:
    idx = pb1.find(kw)
    if idx >= 0:
        start = pb1.rfind(b"\x00", max(0, idx - 64), idx) + 1
        end = pb1.find(b"\x00", idx)
        s = pb1[start:end].decode("ascii", errors="replace")
        s_addr = PB1_BASE + start
        refs = find_u32(pb1, PB1_BASE, s_addr)
        print(f"  pb1 str @ 0x{s_addr:08x}: {s!r} | refs={[hex(x) for x in refs]}")
