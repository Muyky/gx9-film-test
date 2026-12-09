#!/usr/bin/env python3
"""Phase 5d: Extract exact sys_ticks (_tx_time_get), eglSwapBuffers from postboot1 EGL table,
and archive the 256 KiB dual-bank EEPROM/settings mirror from our live program dump.
"""

import hashlib
import struct
from pathlib import Path
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB

DUMP_DIR = Path(r"d:\software\gxfilm\dumps")
PROG_BASE = 0x03E80000
PB1_BASE = 0x04800000

prog = (DUMP_DIR / "gx9_v15_program_0x03e80000.bin").read_bytes()
pb1 = (DUMP_DIR / "gx9_v15_postboot1_0x04800000.bin").read_bytes()
md_t = Cs(CS_ARCH_ARM, CS_MODE_THUMB)


def disasm_t(buf: bytes, base: int, addr: int, size: int = 0x60) -> list[str]:
    off = addr - base
    return [f"  0x{i.address:08x}: {i.mnemonic:<10s} {i.op_str}" for i in md_t.disasm(buf[off : off + size], addr)]


print("=== 1. Disassemble ThreadX Timer / sys_ticks around 0x04268a30..0x04268aa0 ===")
for line in disasm_t(prog, PROG_BASE, 0x04268A30, 0x70):
    print(line)

print("\n=== 2. Disassemble ThreadX _tx_timer_interrupt around 0x04319840..0x043198c0 ===")
for line in disasm_t(prog, PROG_BASE, 0x04319840, 0x78):
    print(line)

print("\n=== 3. Check 0x042684c0..0x04268510 (also refs 0x05ed1c10/14) ===")
for line in disasm_t(prog, PROG_BASE, 0x042684B0, 0x50):
    print(line)

print("\n=== 4. Dump postboot1 EGL symbol table around 0x04bc43ac ===")
for a in range(0x04BC4320, 0x04BC4420, 8):
    off = a - PB1_BASE
    p0, p1 = struct.unpack_from("<II", pb1, off)
    # Check which one is a string pointer
    s = ""
    for p in (p0, p1):
        if PB1_BASE <= p < PB1_BASE + len(pb1) - 4:
            so = p - PB1_BASE
            se = pb1.find(b"\x00", so, so + 48)
            if se > so and all(32 <= b < 127 for b in pb1[so:se]):
                s = pb1[so:se].decode("ascii")
    if s:
        print(f"  0x{a:08x}: p0=0x{p0:08x} p1=0x{p1:08x}  name={s!r}")

print("\n=== 5. Archive read-only 256 KiB Dual-Bank EEPROM / Settings Mirror ===")
eeprom_mirror = prog[0x00020000 : 0x00060000]  # 0x03ea0000..0x03ee0000
out_path = DUMP_DIR / "gx9_eeprom_mirror_0x03ea0000_256k.bin"
out_path.write_bytes(eeprom_mirror)
sha = hashlib.sha256(eeprom_mirror).hexdigest()
print(f"  Saved {out_path} ({len(eeprom_mirror)} bytes, SHA-256: {sha})")
