#!/usr/bin/env python3
"""Phase 5 offline analysis of DC-GX9 v1.5 RAM dumps (program + postboot1).

Targets:
1. sys_ticks / get_tim (ThreadX _tx_timer_system_clock & uITRON get_tim)
2. OSD0 / OSD1 framebuffers & VOU present funnel (AVIO_PLANE_SetOsdDisplaySource & G2D/VRAM)
3. Key scan routine (KEY_SCAN / KEY_SITE) around 0x0414a000..0x0414c500
4. Memory map / calibration / EEPROM landmarks (strictly offline read-only)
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


def disasm_t(buf: bytes, base: int, addr: int, size: int = 0x70) -> list[str]:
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


def find_blx_callers(buf: bytes, base: int, target: int) -> list[int]:
    callers = []
    n = len(buf)
    for off in range(0, n - 4, 2):
        h0 = buf[off] | (buf[off + 1] << 8)
        if (h0 & 0xF800) != 0xF000:
            continue
        h1 = buf[off + 2] | (buf[off + 3] << 8)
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


print("=== 1. Find get_tim / sys_ticks via tiny irq_lock/irq_restore pairs ===")
# Functions that call irq_lock (0x04326468) and irq_restore (0x041b1c30) within <= 0x24 bytes
locks = set(find_blx_callers(prog, PROG_BASE, 0x04326468))
restores = find_blx_callers(prog, PROG_BASE, 0x041B1C30)
short_pairs = []
for r in restores:
    for d in range(8, 0x2C, 2):
        if (r - d) in locks:
            short_pairs.append((r - d, r, d))
            break
print(f"  Found {len(short_pairs)} tiny irq_lock..irq_restore pairs (delta <= 0x2a):")
for lk, rs, d in short_pairs[:25]:
    # disassemble from lk-12 to rs+12
    code = list(md_t.disasm(prog[lk - 8 - PROG_BASE : rs + 10 - PROG_BASE], lk - 8))
    ops = " ; ".join(f"{i.mnemonic} {i.op_str}" for i in code)
    print(f"    0x{lk:08x}..0x{rs:08x} (d=0x{d:x}): {ops[:140]}")

print("\n=== 2. Check OSD VOU driver & AVIO_PLANE_SetOsdDisplaySource callers ===")
# Check bytes before 0x0405f50e to see if it is a standalone function or has a wrapper
print("  Before 0x0405f50e (0x0405f4e0..0x0405f518):")
for line in disasm_t(prog, PROG_BASE, 0x0405F4E0, 0x38):
    print(line)
# Check postboot1 callers of 0x0405f50e!
pb1_osd_callers = find_bl_callers(pb1, PB1_BASE, 0x0405F50E)
print(f"  postboot1 BL callers of 0x0405f50e: {[hex(x) for x in pb1_osd_callers[:10]]}")
# Search for OSD / FrameBuffer / VRAM / G2D strings in program & postboot1
for kw in [b"OSD_BUF", b"OSD_FB", b"VRAM", b"G2D", b"VOU_OSD", b"OsdPlane", b"DisplaySource", b"AVIO_PLANE_"]:
    hits = []
    for name, buf, base in [("prog", prog, PROG_BASE), ("pb1", pb1, PB1_BASE)]:
        pos = 0
        while True:
            idx = buf.find(kw, pos)
            if idx < 0:
                break
            s0 = buf.rfind(b"\x00", max(0, idx - 24), idx) + 1
            s1 = buf.find(b"\x00", idx, idx + 72)
            if s1 > s0:
                txt = buf[s0:s1].decode("ascii", errors="ignore")
                if len(txt) >= 5 and all(32 <= ord(c) < 127 or c in "\r\n\t" for c in txt):
                    hits.append((name, hex(base + s0), txt.strip()))
            pos = idx + len(kw)
            if len(hits) >= 12:
                break
    if hits:
        print(f"  Keyword {kw.decode()}:")
        for h in hits[:8]:
            print(f"    {h}")

print("\n=== 3. Key scan module around 0x0414b194 & key state struct ===")
# Check what 0x0414b194 literal pool points to!
lit_addr = ((0x0414B194 + 4) & ~3) + 0x20
key_struct_base = struct.unpack_from("<I", prog, lit_addr - PROG_BASE)[0]
print(f"  0x0414b194 literal @ 0x{lit_addr:08x} = 0x{key_struct_base:08x} (minus 0x80 = 0x{key_struct_base-0x80:08x})")
# Find all refs to key_struct_base and key_struct_base - 0x80
for a in [key_struct_base, key_struct_base - 0x80]:
    refs = find_u32(prog, PROG_BASE, a)
    print(f"  prog refs to 0x{a:08x}: {[hex(x) for x in refs[:12]]}")
# Search for key-scan task strings in program
for kw in [b"KeyScan", b"KEY_SCAN", b"key_scan", b"KeyTask", b"KEY_TASK", b"SW_SCAN", b"BUTTON", b"DIAL"]:
    pos, hits = 0, []
    while True:
        idx = prog.find(kw, pos)
        if idx < 0:
            break
        s0 = prog.rfind(b"\x00", max(0, idx - 20), idx) + 1
        s1 = prog.find(b"\x00", idx, idx + 48)
        if s1 > s0:
            txt = prog[s0:s1].decode("ascii", errors="ignore")
            if all(32 <= ord(c) < 127 or c in "\r\n\t" for c in txt):
                hits.append((hex(PROG_BASE + s0), txt.strip()))
        pos = idx + len(kw)
        if len(hits) >= 6:
            break
    if hits:
        print(f"  Key str '{kw.decode()}': {hits[:5]}")

print("\n=== 4. Offline Calibration / EEPROM / Memory Map Landmarks ===")
for kw in [b"EEPROM", b"ROM BACKUP", b"ADJ_DATA", b"CALIB", b"SRAM", b"SDRAM"]:
    pos, hits = 0, []
    while True:
        idx = prog.find(kw, pos)
        if idx < 0:
            break
        s0 = prog.rfind(b"\x00", max(0, idx - 16), idx) + 1
        s1 = prog.find(b"\x00", idx, idx + 64)
        if s1 > s0:
            txt = prog[s0:s1].decode("ascii", errors="ignore")
            if all(32 <= ord(c) < 127 or c in "\r\n\t" for c in txt):
                hits.append((hex(PROG_BASE + s0), txt.strip()))
        pos = idx + len(kw)
        if len(hits) >= 6:
            break
    if hits:
        print(f"  Calib/Mem str '{kw.decode()}': {hits[:5]}")
