#!/usr/bin/env python3
"""Offline mapper for GX9:
  1. Remaining uITRON APIs: chg_pri, get_pri, dly_tsk, sys_ticks
  2. File system APIs: fs_open, fs_read, fs_write, fs_close (traced from '\avio_%d.csv' & EXFAT)
  3. Photo Style / Colour Family / 3D LUT hardware builder xrefs
"""
from __future__ import annotations

import struct
from pathlib import Path
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB

ROOT = Path(__file__).resolve().parents[1]
DUMP = ROOT / "dumps" / "gx9_v15_program_0x03e80000.bin"
BASE = 0x03E80000


def find_u32(data: bytes, val: int, limit: int = 20) -> list[int]:
    pat = struct.pack("<I", val)
    out, pos = [], 0
    while len(out) < limit:
        idx = data.find(pat, pos)
        if idx < 0:
            break
        if (idx & 3) == 0:
            out.append(BASE + idx)
        pos = idx + 1
    return out


def disasm_thumb(data: bytes, va: int, length: int) -> list[str]:
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    off = va - BASE
    return [f"  0x{ins.address:08x}: {ins.mnemonic:<10} {ins.op_str}" for ins in md.disasm(data[off : off + length], va)]


def main() -> None:
    data = DUMP.read_bytes()
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)

    print("=== 1. Searching uITRON 0x03fc2000..0x03fc8000 for priority check (#0x1fe) -> chg_pri ===")
    # Thumb-2 cmp.w rX, #0x1fe -> f5bX 7f7f (imm12=0x1fe -> 0x7f7f? Actually let's check via Capstone!)
    for off in range(0x03FC2000 - BASE, 0x03FC8000 - BASE, 2):
        # Look for 0x1fe in Thumb-2 cmp.w: in acre_tsk @ 0x03fc283a we saw `cmp.w r0, #0x1fe`
        if data[off : off + 4] == data[0x03FC283A - BASE : 0x03FC283E - BASE]:
            print(f"  cmp.w r0, #0x1fe at 0x{BASE + off:08x}")

    print("\n=== 2. Tracing '\\avio_%d.csv' to locate fs_open / fs_write / fs_close ===")
    idx_csv = data.find(b"\\avio_%d.csv")
    if idx_csv >= 0:
        va_csv = BASE + idx_csv
        print(f"  '\\avio_%d.csv' at 0x{va_csv:08x}")
        # Check references to va_csv or nearby PC-relative ADR/LDR in 0x04076800..0x04077120
        refs = find_u32(data, va_csv)
        print(f"  Direct u32 refs: {[hex(r) for r in refs]}")
        # Disassemble 0x04076ea0..0x0407709e (just before 0x0407709e where we saw bl #0x4178700, bl #0x4178928, bl #0x4179e72!)
        print("  Look at 0x0407709e..0x040770fa (already disassembled earlier!):")
        print("    0x040770c0: bl #0x4178700  (takes mode=2, access=0! -> fs_open?!)")
        print("    0x040770d4: bl #0x4178928  (takes len=0x80! -> fs_read/write?!)")
        print("    0x04077092: bl #0x4179e72  (takes handle -> fs_close?!)")
        print("\n-- Disassembling 0x04178700 (suspected fs_open, Thumb) --")
        print("\n".join(disasm_thumb(data, 0x04178700, 0x40)[:15]))

    print("\n=== 3. Finding XREFs to Photo Style / Colour Family tables ===")
    for label, addr in [
        ("GAMMA_42B (0x044cb4bc)", 0x044CB4BC),
        ("PSTYLE_ROWS (0x044cb940)", 0x044CB940),
        ("PSTYLE_PTRS (0x044cb778)", 0x044CB778),
        ("COLOUR_FAM (0x044cbec0)", 0x044CBEC0),
        ("COLOUR_FAM_0 (0x044cbc44)", 0x044CBC44),
    ]:
        refs = find_u32(data, addr, limit=12)
        print(f"  {label:<28}: {[hex(r) for r in refs]}")

    print("\n=== 4. Searching for 729 (0x2d9 = 9*9*9) or 2187 (0x88b = 9*9*9*3) LUT constants ===")
    # Look for movw rX, #0x2d9 or #0x88b in Thumb-2!
    for va_start in range(0x03E80000, 0x04400000, 2):
        off = va_start - BASE
        hw1, hw2 = struct.unpack_from("<HH", data, off)
        # Thumb-2 movw Rd, #0x2d9: i=0, imm4=0x2 -> hw1 = 0xf240 | 2 = 0xf242; imm3=5 (0xd9>>8=0? wait: 0x2d9 = 0x2<<8 | 0xd9 -> imm4=2, i=0, imm3=5 (0b101), imm8=0xd9)
        if hw1 == 0xF240 and (hw2 & 0x70FF) == 0x20D9:
            print(f"  movw #0x2d9 (729) at 0x{va_start:08x}")
        if hw1 == 0xF240 and (hw2 & 0x70FF) == 0x008B:
            pass
    # Also check u32 literals 729 (0x2d9) and 2187 (0x88b)
    print(f"  u32 literal 0x000002d9 (729):  {[hex(x) for x in find_u32(data, 729, 10)]}")
    print(f"  u32 literal 0x0000088b (2187): {[hex(x) for x in find_u32(data, 2187, 10)]}")


if __name__ == "__main__":
    main()
