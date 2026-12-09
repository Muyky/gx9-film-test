#!/usr/bin/env python3
"""Phase 4 offline analysis of DC-GX9 v1.5 RAM dumps (program + postboot1).

Locates:
1. Remaining uITRON / ThreadX kernel APIs: sys_ticks, get_pri, chg_pri, ref_mpl, pget_mpl, rel_mpl
2. Raw FS seek / remove near 0x04178700..0x04179000 and C-wrapper near 0x03f9dc88
3. Key scan routine & KEY_SITE via xrefs to the 32-key bitmask table @ 0x045563e0
4. OSD framebuffer / display stride / present landmarks in program & postboot1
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


def find_u32(buf: bytes, base: int, val: int) -> list[int]:
    pat = struct.pack("<I", val)
    out = []
    pos = 0
    while True:
        idx = buf.find(pat, pos)
        if idx < 0:
            break
        out.append(base + idx)
        pos = idx + 1
    return out


def disasm_t(buf: bytes, base: int, addr: int, size: int = 0x60) -> list[str]:
    off = addr - base
    if off < 0 or off + size > len(buf):
        return []
    lines = []
    for ins in md_t.disasm(buf[off : off + size], addr):
        lines.append(f"  0x{ins.address:08x}: {ins.mnemonic:<10s} {ins.op_str}")
    return lines


def disasm_a(buf: bytes, base: int, addr: int, size: int = 0x40) -> list[str]:
    off = addr - base
    if off < 0 or off + size > len(buf):
        return []
    lines = []
    for ins in md_a.disasm(buf[off : off + size], addr):
        lines.append(f"  0x{ins.address:08x}: {ins.mnemonic:<10s} {ins.op_str}")
    return lines


def find_bl_callers_thumb(buf: bytes, base: int, target: int) -> list[int]:
    """Find all Thumb-2 BL instructions calling target."""
    callers = []
    # Quick scan: halfword 0 has (h0 & 0xF800) == 0xF000, halfword 1 has (h1 & 0xD000) == 0xD000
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
        pc = base + off + 4
        if (pc + imm) == target:
            callers.append(base + off)
    return callers


print("=== 1. ThreadX _tx_timer_system_clock & sys_ticks ===")
# In ThreadX Cortex-A7, _tx_time_get is typically:
#   ldr r0, [pc, #0] ; ldr r0, [r0] ; bx lr  (Thumb: 4800 6800 4770 or 4801 6800 4770)
#   or ARM: e59f0004 e5900000 e12fff1e
for label, pat in [
    ("Thumb ldr r0,[pc,#0]; ldr r0,[r0]; bx lr", bytes.fromhex("004800687047")),
    ("Thumb ldr r0,[pc,#4]; ldr r0,[r0]; bx lr", bytes.fromhex("014800687047")),
    ("ARM ldr r0,[pc,#0]; ldr r0,[r0]; bx lr", bytes.fromhex("00009fe5000090e51eff2fe1")),
    ("ARM ldr r0,[pc,#4]; ldr r0,[r0]; bx lr", bytes.fromhex("04009fe5000090e51eff2fe1")),
]:
    pos = 0
    hits = []
    while True:
        idx = prog.find(pat, pos)
        if idx < 0:
            break
        addr = PROG_BASE + idx
        # Check literal pool value
        lit_off = (idx + 4 + (0 if "0048" in pat.hex() or "00009f" in pat.hex() else 4))
        if "Thumb" in label:
            pc = (addr + 4) & ~3
            disp = 0 if pat[0] == 0 else 4
            lit_addr = pc + disp
            lit_val = struct.unpack_from("<I", prog, lit_addr - PROG_BASE)[0]
        else:
            lit_addr = addr + 8 + (0 if pat[0] == 0 else 4)
            lit_val = struct.unpack_from("<I", prog, lit_addr - PROG_BASE)[0]
        hits.append((addr, lit_val))
        pos = idx + 2
    print(f"  {label}: {len(hits)} hits")
    for a, v in hits[:15]:
        # Count callers only if lit_val looks like RAM (0x04.. or 0x05.. or 0x06.. or 0x07..)
        if 0x04000000 <= v < 0x10000000:
            print(f"    0x{a:08x} -> *(0x{v:08x})")

# Also inspect around acre_tsk (0x03fc2820) and dly_tsk (0x041b2f34) for get_pri / chg_pri / get_tim
print("\n=== 2. uITRON task API cluster around acre_tsk (0x03fc2820) ===")
# Check 0x03fc2700..0x03fc3200 for push prologues and literal constants like 0x1ff (511)
for off in range(0x03FC2700 - PROG_BASE, 0x03FC3400 - PROG_BASE, 2):
    # Thumb push {r4..} or push.w
    h0 = prog[off] | (prog[off + 1] << 8)
    if (h0 & 0xFF00) == 0xB500:
        addr = PROG_BASE + off
        # quick check if it compares with 0x1ff or 511 or checks tskid == 0
        chunk = prog[off : off + 0x50]
        lines = list(md_t.disasm(chunk, addr))
        ops = " | ".join(f"{i.mnemonic} {i.op_str}" for i in lines[:10])
        if any(k in ops for k in ("#0x1ff", "#0x200", "#0x4c", "cbz", "cmp\tr0, #0", "cmp r0, #0")):
            print(f"  fn 0x{addr:08x}: {ops[:140]}")

print("\n=== 3. Check dly_tsk (0x041b2f34) neighborhood (0x041b2d00..0x041b3500) ===")
for off in range(0x041B2D00 - PROG_BASE, 0x041B3500 - PROG_BASE, 2):
    h0 = prog[off] | (prog[off + 1] << 8)
    if (h0 & 0xFF00) == 0xB500 or (h0 == 0xE92D):
        addr = PROG_BASE + off
        lines = list(md_t.disasm(prog[off : off + 0x38], addr))
        ops = " | ".join(f"{i.mnemonic} {i.op_str}" for i in lines[:8])
        print(f"  fn 0x{addr:08x}: {ops[:130]}")

print("\n=== 4. Raw FS & C-wrapper FS neighbors (fs_seek / fs_remove) ===")
print("  C-wrappers after fw_fwrite (0x03f9dd28..0x03f9de40):")
for line in disasm_t(prog, PROG_BASE, 0x03F9DD28, 0xE0):
    print(line)

print("\n=== 5. Xrefs to 32-key bitmask table @ 0x045563e0 ===")
key_tbl_refs = find_u32(prog, PROG_BASE, 0x045563E0)
print(f"  Direct u32 refs in program: {[hex(x) for x in key_tbl_refs]}")
key_tbl_refs_pb1 = find_u32(pb1, PB1_BASE, 0x045563E0)
print(f"  Direct u32 refs in postboot1: {[hex(x) for x in key_tbl_refs_pb1]}")
# Also check +/- 0x20 around 0x045563e0
for delta in range(-0x10, 0x10, 4):
    if delta == 0:
        continue
    refs = find_u32(prog, PROG_BASE, 0x045563E0 + delta)
    if refs:
        print(f"  Ref to 0x{0x045563E0+delta:08x}: {[hex(x) for x in refs]}")

for ref in key_tbl_refs:
    print(f"\n  Disasm before literal pool ref 0x{ref:08x}:")
    for line in disasm_t(prog, PROG_BASE, ref - 0x80, 0x80):
        print(line)

print("\n=== 6. OSD Framebuffer / Stride / Display landmarks ===")
# Search for strings mentioning OSD, VRAM, FrameBuffer, FB, 720, 480
for kw in [b"OSD", b"Osd", b"VRAM", b"DISP_FB", b"FrameBuf", b"SetOsd", b"OsdDraw", b"OsdFlip"]:
    hits = []
    pos = 0
    while True:
        idx = prog.find(kw, pos)
        if idx < 0:
            break
        # check printable context
        s = prog[max(0, idx - 8) : min(len(prog), idx + 32)]
        if all(32 <= b < 127 or b == 0 for b in s[8:24]):
            txt = s.split(b"\x00")[0].decode("ascii", errors="ignore")
            if len(txt) >= 4:
                hits.append((PROG_BASE + idx, txt))
        pos = idx + 1
        if len(hits) >= 12:
            break
    if hits:
        print(f"  program '{kw.decode()}':")
        for a, t in hits[:8]:
            print(f"    0x{a:08x}: {t!r}")

for kw in [b"OSD", b"Osd", b"VRAM", b"FrameBuf", b"M_FILMMODE", b"nWBAdjust"]:
    hits = []
    pos = 0
    while True:
        idx = pb1.find(kw, pos)
        if idx < 0:
            break
        s = pb1[idx : min(len(pb1), idx + 48)].split(b"\x00")[0]
        if len(s) >= 4 and all(32 <= b < 127 for b in s):
            hits.append((PB1_BASE + idx, s.decode("ascii")))
        pos = idx + 1
        if len(hits) >= 12:
            break
    if hits:
        print(f"  postboot1 '{kw.decode()}':")
        for a, t in hits[:8]:
            print(f"    0x{a:08x}: {t!r}")
