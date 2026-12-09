#!/usr/bin/env python3
"""Phase 2d offline mapper for DC-GX9 (0x03e80000):
  1. Find _tx_thread_sleep (writes TX_SLEEP=12 to [tcb+0x30] before calling 0x04074dd8) -> dly_tsk
  2. Check 0x041f1968 & 0x041f19ee -> get_pri / chg_pri
  3. Find _tx_time_get / sys_ticks
  4. Find OSD framebuffer size (0x384000 = 1280x720x4) & KEY_PLAY/KEY_DISPLAY xrefs
"""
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


def find_u32(data: bytes, val: int, limit: int = 12) -> list[int]:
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


def main() -> None:
    data = DUMP.read_bytes()
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)

    print("=== 1. Scanning 20 callers of _tx_thread_system_suspend (0x04074dd8) for TX_SLEEP (#0xc -> [tcb+0x30]) ===")
    susp_calls = find_bl_to(data, 0x04074DD8)
    for c in susp_calls:
        ins = list(md.disasm(data[c - 0x50 - BASE : c + 4 - BASE], c - 0x50))
        txt = "\n".join(f"{i.mnemonic} {i.op_str}" for i in ins)
        # Look for #0xc or #12 and #0x30
        if ("#0xc" in txt or "#12" in txt) and "#0x30" in txt:
            print(f"\n-- TX_SLEEP candidate before 0x{c:08x} --")
            print("\n".join(disasm_thumb(data, c - 0x50, 0x60)))

    print("\n=== 2. Inspecting 0x041f1950..0x041f1a30 (paired TCB lookup callers -> get_pri / chg_pri?) ===")
    print("\n".join(disasm_thumb(data, 0x041F1948, 0x70)[:25]))

    print("\n=== 3. Searching for OSD framebuffer size 0x384000 (1280x720x4) & KEY_PLAY/KEY_DISPLAY xrefs ===")
    print("  u32 0x00384000:", [hex(x) for x in find_u32(data, 0x00384000)])
    print("  u32 0x0472dcc8 (KEY_DISPLAY):", [hex(x) for x in find_u32(data, 0x0472DCC8)])
    print("  u32 0x0472dcd4 (KEY_PLAY):   ", [hex(x) for x in find_u32(data, 0x0472DCD4)])

    # Find tiny _tx_time_get: ldr r0, [pc, #..]; ldr r0, [r0]; bx lr in 0x04000000..0x04300000
    print("\n=== 4. Checking callers of 0x04074d00..0x04075000 (ThreadX core) & _tx_time_get candidates ===")
    # Check 0x04074e00..0x04075100 for simple 3-instruction functions
    for off in range(0x04070000 - BASE, 0x04260000 - BASE, 2):
        h0, h1, h2 = struct.unpack_from("<HHH", data, off)
        if (h0 & 0xFF00) == 0x4800 and h1 == 0x6800 and h2 == 0x4770:
            pc_aligned = ((BASE + off + 4) & ~3) + (h0 & 0xFF) * 4
            val = struct.unpack_from("<I", data, pc_aligned - BASE)[0]
            # ThreadX globals live in 0x06xxxxxx or 0x07xxxxxx; filter to likely kernel clock
            if 0x06200000 <= val < 0x06230000:
                print(f"  0x{BASE + off:08x}: ldr r0, [0x{val:08x}]; bx lr")


if __name__ == "__main__":
    main()
