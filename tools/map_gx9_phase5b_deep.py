#!/usr/bin/env python3
"""Phase 5b: Nail OpenVG/OSD present funnel, Key Scan loop (0x05ec6eb4), sys_ticks, and EEPROM mirror."""

import struct
from pathlib import Path
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB

DUMP_DIR = Path(r"d:\software\gxfilm\dumps")
PROG_BASE = 0x03E80000
PB1_BASE = 0x04800000

prog = (DUMP_DIR / "gx9_v15_program_0x03e80000.bin").read_bytes()
pb1 = (DUMP_DIR / "gx9_v15_postboot1_0x04800000.bin").read_bytes()
low = (DUMP_DIR / "gx9_low_0x00000000_128k.bin").read_bytes()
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


def disasm_t(buf: bytes, base: int, addr: int, size: int = 0x60) -> list[str]:
    off = addr - base
    if off < 0 or off + size > len(buf):
        return []
    return [f"  0x{i.address:08x}: {i.mnemonic:<10s} {i.op_str}" for i in md_t.disasm(buf[off : off + size], addr)]


print("=== 1. OpenVG / EGL / OSD 0x384000 (1280x720x4) landmarks ===")
for kw in [b"eglSwap", b"OpenVG", b"openvg", b"vgClear", b"OVG", b"OSD_PLANE", b"SetGfxDisplaySource"]:
    for tag, buf, base in [("prog", prog, PROG_BASE), ("pb1", pb1, PB1_BASE)]:
        idx = buf.find(kw)
        if idx >= 0:
            s0 = buf.rfind(b"\x00", max(0, idx - 24), idx) + 1
            s1 = buf.find(b"\x00", idx, idx + 80)
            print(f"  [{tag}] 0x{base+s0:08x}: {buf[s0:s1].decode('ascii', errors='replace')!r}")

for val, desc in [(0x00384000, "1280*720*4 (OSD buf size)"), (0x00151800, "720*480*4"), (0x001C2000, "960*480*4")]:
    r_p = find_u32(prog, PROG_BASE, val)
    r_pb = find_u32(pb1, PB1_BASE, val)
    if r_p or r_pb:
        print(f"  u32 0x{val:08x} ({desc}): prog={[hex(x) for x in r_p[:8]]}, pb1={[hex(x) for x in r_pb[:8]]}")

print("\n=== 2. Inspect GX9 Key State Struct (0x05ec6eb4) functions ===")
# Inspect functions around key refs: 0x413fd80, 0x41401b0, 0x4144820, 0x4149050, 0x414b9bc
for ref in [0x0413FD80, 0x04144820, 0x04149050, 0x0414B9BC]:
    # disassemble 0x50 bytes before literal ref
    print(f"\n  --- Near key-struct ref 0x{ref:08x} ---")
    for line in disasm_t(prog, PROG_BASE, ref - 0x58, 0x58):
        print(line)

print("\n=== 3. ThreadX _tx_timer_system_clock / sys_ticks via 0x04074dd8 (wait_core) ===")
# Disassemble 0x04074dd8..0x04074f00 to see what timer globals / functions it calls
for line in disasm_t(prog, PROG_BASE, 0x04074DD8, 0xC0):
    print(line)

print("\n=== 4. Search for EEPROM mirror marker '_PANA' / 'PANA' / 'DCIM' ===")
for kw in [b"_PANA", b"DCIM", b"PANASONIC", b"ADJUST"]:
    for tag, buf, base in [("low", low, 0), ("prog", prog, PROG_BASE), ("pb1", pb1, PB1_BASE)]:
        pos, hits = 0, []
        while True:
            idx = buf.find(kw, pos)
            if idx < 0:
                break
            hits.append(hex(base + idx))
            pos = idx + len(kw)
            if len(hits) >= 6:
                break
        if hits:
            print(f"  [{tag}] {kw!r}: {hits}")
