#!/usr/bin/env python3
"""Locate GX9 uITRON-on-ThreadX kernel APIs: acre_tsk, dly_tsk, sys_ticks, get_pri, chg_pri, irq_lock."""
from __future__ import annotations

import struct
from pathlib import Path
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_THUMB

ROOT = Path(__file__).resolve().parents[1]
DUMP = ROOT / "dumps" / "gx9_v15_program_0x03e80000.bin"
BASE = 0x03E80000


def disasm(data: bytes, va: int, length: int, thumb: bool = True) -> str:
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB if thumb else CS_MODE_ARM)
    off = va - BASE
    return "\n".join(f"  0x{ins.address:08x}: {ins.mnemonic:<10} {ins.op_str}" for ins in md.disasm(data[off : off + length], va))


def main() -> None:
    data = DUMP.read_bytes()

    print("=== 1. irq_lock @ 0x04326468 (ARM) ===")
    print(disasm(data, 0x04326468, 0x60, thumb=False))

    print("\n=== 2. cre_tsk / acre_tsk around 0x03fc2c00..0x03fc2dc0 (Thumb) ===")
    print(disasm(data, 0x03FC2C10, 0x160, thumb=True))

    # Find callers of tx_thread_sleep / _tx_time_get via ThreadX system clock or uITRON error codes:
    # In uITRON, dly_tsk checks context (blx 0x432643c) and calls tx_thread_sleep.
    # Let's scan 0x03fc2000..0x03fc8000 for all Thumb functions (push {..lr}) and print compact signatures!
    print("\n=== 3. Scanning uITRON region 0x03fc2000..0x03fc6000 for key kernel functions ===")
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    # Find all calls to 0x03fc2a24 (internal cre_tsk helper!) -> acre_tsk also calls 0x03fc2a24!
    for off in range(0x03FC2000 - BASE, 0x03FC6000 - BASE, 2):
        hw1, hw2 = struct.unpack_from("<HH", data, off)
        if (hw1 & 0xF800) == 0xF000 and (hw2 & 0xD000) == 0xD000:
            s = (hw1 >> 10) & 1
            imm = (s << 24) | ((1 - (((hw2 >> 13) & 1) ^ s)) << 23) | ((1 - (((hw2 >> 11) & 1) ^ s)) << 22) | ((hw1 & 0x3FF) << 12) | ((hw2 & 0x7FF) << 1)
            if s:
                imm -= 1 << 25
            tgt = (BASE + off + 4 + imm) & 0xFFFFFFFF
            if tgt == 0x03FC2A24:
                print(f"  Caller of cre_tsk_helper (0x03fc2a24) at 0x{BASE + off:08x}")

    # Also check where _tx_time_get (returns [tx_timer_system_clock]) is!
    # Look for tiny Thumb functions: ldr r0, [pc, #..]; ldr r0, [r0]; bx lr
    print("\n=== 4. Searching for sys_ticks / tx_time_get candidates in 0x03fc0000..0x03fd0000 ===")
    for off in range(0x03FC0000 - BASE, 0x03FD0000 - BASE, 2):
        # 4800 6800 4770 or 4801 6800 4770 (ldr r0, [pc, #0/4]; ldr r0, [r0]; bx lr)
        h0, h1, h2 = struct.unpack_from("<HHH", data, off)
        if (h0 & 0xFF00) == 0x4800 and h1 == 0x6800 and h2 == 0x4770:
            pc_aligned = ((BASE + off + 4) & ~3) + (h0 & 0xFF) * 4
            val = struct.unpack_from("<I", data, pc_aligned - BASE)[0]
            print(f"  0x{BASE + off:08x}: ldr r0, [0x{val:08x}]; bx lr")


if __name__ == "__main__":
    main()
