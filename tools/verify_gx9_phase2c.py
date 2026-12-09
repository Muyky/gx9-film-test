#!/usr/bin/env python3
"""Verify GX9 dly_tsk / os_sleep_ms, sys_ticks, fs_open/read/write/close, and image-engine push hook."""
from __future__ import annotations

import struct
from pathlib import Path
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB

ROOT = Path(__file__).resolve().parents[1]
DUMP = ROOT / "dumps" / "gx9_v15_program_0x03e80000.bin"
BASE = 0x03E80000


def disasm_thumb(data: bytes, va: int, length: int) -> list[str]:
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    off = va - BASE
    return [f"  0x{ins.address:08x}: {ins.mnemonic:<10} {ins.op_str}" for ins in md.disasm(data[off : off + length], va)]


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


def find_bl_to(data: bytes, target: int) -> list[int]:
    out = []
    for off in range(0, len(data) - 4, 2):
        hw1, hw2 = struct.unpack_from("<HH", data, off)
        if (hw1 & 0xF800) == 0xF000 and (hw2 & 0xD000) == 0xD000:
            if decode_thumb_bl(hw1, hw2, BASE + off) == target:
                out.append(BASE + off)
    return out


def main() -> None:
    data = DUMP.read_bytes()

    print("=== 1. Searching for _tx_thread_sleep (sets [tcb+0x30]=0x0c or 0x0d, [tcb+0x4c]=ticks, calls 0x04074dd8) ===")
    # In ThreadX: TX_SLEEP = 12 (0x0c) or 0x0b? Let's check callers of 0x04074dd8 in 0x03fa3900..0x03fa3b60 and 0x041d4e00..0x041d4f00
    for va in (0x03FA3920, 0x03FA3A50, 0x03FA3AF0):
        print(f"\n-- 0x{va:08x} --")
        print("\n".join(disasm_thumb(data, va, 0x50)[:18]))

    print("\n=== 2. Check all callers of 0x041ba116 (TSKID -> TCB) -> get_pri / chg_pri ===")
    calls = find_bl_to(data, 0x041BA116)
    print(f"  Total callers of 0x041ba116: {len(calls)} -> {[hex(c) for c in calls[:25]]}")

    print("\n=== 3. Check 3D LUT Push Enclosing Function (0x0403e970..0x0403e9da) ===")
    print("\n".join(disasm_thumb(data, 0x0403E980, 0x34)))

    print("\n=== 4. Check FS wrapper at 0x03f9dcc0..0x03f9dd40 ===")
    print("\n".join(disasm_thumb(data, 0x03F9DCC0, 0x70)))


if __name__ == "__main__":
    main()
