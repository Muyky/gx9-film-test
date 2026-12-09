#!/usr/bin/env python3
"""Phase 7 offline analysis on decoded DC-GX9 v1.5 components (program + postboot1 + postboot2):
1. Disassemble GX9_LUT3D_WRITER (0x0403e87e) & GX9_LUT3D_PUSH (0x0403e990) + MMIO register literals.
2. Locate GX9 recording status (st_recording) & SD card presence (st_card_present) landmarks.
3. Inspect GX9 memory layout (program + postboot1..5 + BSS + stacks + OpenVG) to identify safe NOVA_BASE candidates.
"""

import struct
from pathlib import Path
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB

ROOT = Path(r"d:\software\gxfilm")
DEC = ROOT / "firmware" / "decoded_v15"

PROG_BASE = 0x03E80000
PB1_BASE = 0x047F0000
PB2_BASE = 0x04C30000

prog = (ROOT / "dumps" / "gx9_v15_program_0x03e80000.bin").read_bytes()
pb1 = (DEC / "postboot1.bin").read_bytes()
pb2 = (DEC / "postboot2.bin").read_bytes()
md_t = Cs(CS_ARCH_ARM, CS_MODE_THUMB)


def disasm_t(buf: bytes, base: int, addr: int, size: int = 0x90) -> list[str]:
    off = addr - base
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


print("=== 1. GX9_LUT3D_WRITER (0x0403e87e) & GX9_LUT3D_PUSH (0x0403e990) ===")
print("  GX9_LUT3D_WRITER (0x0403e87e..0x0403e960):")
for line in disasm_t(prog, PROG_BASE, 0x0403E87E, 0xE0):
    print(line)
print("\n  GX9_LUT3D_PUSH (0x0403e990..0x0403ea30):")
for line in disasm_t(prog, PROG_BASE, 0x0403E990, 0xA0):
    print(line)
print("\n  Literal pool 0x0403ea10..0x0403ea80:")
for a in range(0x0403EA10, 0x0403EA70, 4):
    v = struct.unpack_from("<I", prog, a - PROG_BASE)[0]
    if 0x03000000 <= v < 0x80000000:
        print(f"    0x{a:08x}: 0x{v:08x}")

print("\n=== 2. Search Movie Recording & SD Card Detect strings in program / postboot1 / postboot2 ===")
for kw in [b"CardDetect", b"SD_CARD", b"CARD_EXIST", b"IsCard", b"MovieRec", b"RecStart", b"REC_START", b"IsRec", b"GetRecState"]:
    hits = []
    for tag, buf, base in [("prog", prog, PROG_BASE), ("pb1", pb1, PB1_BASE), ("pb2", pb2, PB2_BASE)]:
        pos = 0
        while True:
            idx = buf.find(kw, pos)
            if idx < 0:
                break
            s0 = buf.rfind(b"\x00", max(0, idx - 24), idx) + 1
            s1 = buf.find(b"\x00", idx, idx + 64)
            if s1 > s0:
                txt = buf[s0:s1].decode("ascii", errors="ignore")
                if len(txt) >= 5 and all(32 <= ord(c) < 127 or c in "\r\n\t" for c in txt):
                    hits.append((tag, hex(base + s0), txt.strip()))
            pos = idx + len(kw)
            if len(hits) >= 8:
                break
    if hits:
        print(f"  '{kw.decode()}':")
        for h in hits[:6]:
            print(f"    {h}")

print("\n=== 3. Check GX9 RAM map boundaries (where postboot1..5 end vs BSS vs Stacks vs OSD) ===")
for name, base in [
    ("program", 0x03E80000),
    ("postboot1", 0x047F0000),
    ("postboot2", 0x04C30000),
    ("postboot3", 0x05370000),
    ("postboot4", 0x05390000),
    ("postboot5", 0x053B0000),
]:
    sz = (DEC / f"{name}.bin").stat().st_size
    print(f"  {name:<10s}: 0x{base:08x} .. 0x{base+sz:08x} ({sz:10,d} B)")
print("  Known live RAM landmarks:")
print("    ThreadX BSS / Key / MPL : 0x05ec0000 .. 0x05ee0000")
print("    Venus Image Struct 0/1  : 0x0738d028 .. 0x073b0000")
print("    Entry Stacks (4 cores)  : 0x0776ad68 .. 0x07772d68")
print("    EGL Global / DMP Disp   : 0x07e67774 .. 0x07ff0000")
print("    OpenVG SURF / OSD0/OSD1 : 0x0976f800 .. 0x0a1f4800")
print("    Candidate unused gaps   : 0x05570000..0x05ebffff (9.3 MiB!), 0x06000000..0x07380000 (19.5 MiB!)")
