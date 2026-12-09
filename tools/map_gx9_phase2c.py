#!/usr/bin/env python3
"""Phase 2c offline mapper for DC-GX9 (0x03e80000):
  1. Callers of TCB lookup (0x041ba116) -> get_pri / chg_pri / task APIs
  2. Callers of 3D LUT writer (0x0403e87e) & get_sec (0x0403e870) -> image engine push hook!
  3. File system API cluster around 0x04178700..0x0417a000 + EXFAT/SD mount strings
  4. Timer / sleep (dly_tsk, sys_ticks) via ThreadX system clock & sleep calls
"""
from __future__ import annotations

import struct
from pathlib import Path
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB

ROOT = Path(__file__).resolve().parents[1]
DUMP = ROOT / "dumps" / "gx9_v15_program_0x03e80000.bin"
BASE = 0x03E80000


def decode_thumb_bl(hw1: int, hw2: int, pc: int) -> int | None:
    if (hw1 & 0xF800) != 0xF000 or (hw2 & 0xD000) != 0xD000:
        return None
    s = (hw1 >> 10) & 1
    i1 = 1 - (((hw2 >> 13) & 1) ^ s)
    i2 = 1 - (((hw2 >> 11) & 1) ^ s)
    imm = (s << 24) | (i1 << 23) | (i2 << 22) | ((hw1 & 0x3FF) << 12) | ((hw2 & 0x7FF) << 1)
    if s:
        imm -= 1 << 25
    return (pc + 4 + imm) & 0xFFFFFFFF


def find_bl_to(data: bytes, targets: set[int], lo: int = BASE, hi: int | None = None) -> dict[int, list[int]]:
    if hi is None:
        hi = BASE + len(data) - 4
    out: dict[int, list[int]] = {t: [] for t in targets}
    for off in range(lo - BASE, hi - BASE, 2):
        hw1, hw2 = struct.unpack_from("<HH", data, off)
        if (hw1 & 0xF800) == 0xF000 and (hw2 & 0xD000) == 0xD000:
            tgt = decode_thumb_bl(hw1, hw2, BASE + off)
            if tgt in out:
                out[tgt].append(BASE + off)
    return out


def disasm_thumb(data: bytes, va: int, length: int) -> list[str]:
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    off = va - BASE
    return [f"  0x{ins.address:08x}: {ins.mnemonic:<10} {ins.op_str}" for ins in md.disasm(data[off : off + length], va)]


def main() -> None:
    data = DUMP.read_bytes()

    print("=== 1. Callers of 3D LUT Writer (0x0403e87e) & GetSec (0x0403e870) ===")
    lut_calls = find_bl_to(data, {0x0403E87E, 0x0403E870, 0x0403E828})
    for t, cs in sorted(lut_calls.items()):
        print(f"  target 0x{t:08x}: {[hex(c) for c in cs[:12]]}")

    print("\n=== 2. Callers of TCB lookup (0x041ba116) in uITRON region 0x03fc2000..0x03fc9000 ===")
    tcb_calls = find_bl_to(data, {0x041BA116}, 0x03FC2000, 0x03FC9000)[0x041BA116]
    print(f"  Found {len(tcb_calls)} calls: {[hex(c) for c in tcb_calls[:20]]}")

    # Check around 0x03fc4000..0x03fc7000 for dly_tsk (checks in_isr, takes r0 = dlytim, calls tx_thread_sleep!)
    # Let's check ThreadX _tx_thread_sleep: in ThreadX, sleep stores ticks at [thread + 0x4c] (just like 0x03fc2d02: str r7, [r4, #0x4c]!)
    # And calls 0x04074dd8 (_tx_thread_system_suspend)! Let's find all callers of 0x04074dd8!
    print("\n=== 3. Callers of _tx_thread_system_suspend (0x04074dd8) -> dly_tsk / tx_thread_sleep ===")
    susp_calls = find_bl_to(data, {0x04074DD8})[0x04074DD8]
    print(f"  Found {len(susp_calls)} calls to 0x04074dd8: {[hex(c) for c in susp_calls[:20]]}")

    print("\n=== 4. Inspecting FS API cluster (0x04178700, 0x04178928, 0x04179e72) ===")
    fs_calls = find_bl_to(data, {0x04178700, 0x04178928, 0x04179E72})
    for t, cs in sorted(fs_calls.items()):
        print(f"  FS target 0x{t:08x}: {len(cs)} callers (sample: {[hex(c) for c in cs[:6]]})")

    # Check if there is a compact fs_open/read/write/close wrapper cluster like GX80 (0x31777c..0x3178c6)
    # Find callers of 0x04178700 that are tiny wrappers (< 0x100 bytes)
    print("\n=== 5. Checking 3D LUT Writer Caller Context ===")
    for c in lut_calls[0x0403E87E][:2]:
        print(f"\n-- Around 3D LUT writer call @ 0x{c:08x} --")
        print("\n".join(disasm_thumb(data, c - 0x24, 0x54)))


if __name__ == "__main__":
    main()
