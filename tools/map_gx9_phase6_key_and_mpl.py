#!/usr/bin/env python3
"""Phase 6 offline analysis:
1. Locate uITRON variable memory pool APIs (ref_mpl, pget_mpl, rel_mpl) via uITRON ID-max table around 0x05ecab44.
2. Locate GX9 key scan task / KEY_SCAN / KEY_SITE (10ms dly_tsk callers & key-bitmask writers).
"""

import struct
from pathlib import Path
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB

PROG_BASE = 0x03E80000
prog = Path(r"d:\software\gxfilm\dumps\gx9_v15_program_0x03e80000.bin").read_bytes()
md_t = Cs(CS_ARCH_ARM, CS_MODE_THUMB)


def find_u32(val: int) -> list[int]:
    pat = struct.pack("<I", val)
    out, pos = [], 0
    while True:
        idx = prog.find(pat, pos)
        if idx < 0:
            break
        out.append(PROG_BASE + idx)
        pos = idx + 1
    return out


def find_bl_callers(target: int) -> list[int]:
    callers = []
    n = len(prog)
    for off in range(0, n - 4, 2):
        h0 = prog[off] | (prog[off + 1] << 8)
        if (h0 & 0xF800) != 0xF000:
            continue
        h1 = prog[off + 2] | (prog[off + 3] << 8)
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
        if (PROG_BASE + off + 4 + imm) == target:
            callers.append(PROG_BASE + off)
    return callers


def find_fn_start(addr: int, max_back: int = 0x100) -> int:
    off = addr - PROG_BASE
    for back in range(2, max_back, 2):
        p = off - back
        if p < 0:
            break
        h0 = prog[p] | (prog[p + 1] << 8)
        if (h0 & 0xFF00) == 0xB500 or h0 == 0xE92D:
            return PROG_BASE + p
    return addr - 0x40


print("=== 1. Scan uITRON max_id globals around max_tskid (0x05ecab44) to find MPL APIs ===")
# In uITRON, each object type (TSK, SEM, FLG, DTQ, MBX, MPF, MPL, CYC) has a max_id global near 0x05ecab44!
for g in range(0x05ECAB00, 0x05ECAB80, 4):
    refs = find_u32(g)
    if refs:
        print(f"  0x{g:08x}: {len(refs):2d} refs -> {[hex(x) for x in refs[:10]]}")

print("\n=== 2. Search for ThreadX byte-pool (_tx_byte_allocate / _tx_byte_release / _tx_byte_pool_info_get) ===")
# In ThreadX, byte pool ID magic is 'BYTE' = 0x42595445!
byte_magic_refs = find_u32(0x42595445)
print(f"  'BYTE' (0x42595445) magic refs: {[hex(x) for x in byte_magic_refs[:12]]}")
# Also check 'BLCK' (0x424c434b) for block pool (MPF)
blck_magic_refs = find_u32(0x424C434B)
print(f"  'BLCK' (0x424c434b) magic refs: {[hex(x) for x in blck_magic_refs[:12]]}")

print("\n=== 3. Check 10ms dly_tsk (0x041b2f34) callers in key driver region (0x04130000..0x04160000) ===")
dly_callers = find_bl_callers(0x041B2F34)
print(f"  Total dly_tsk callers: {len(dly_callers)}")
key_dly = [c for c in dly_callers if 0x04130000 <= c <= 0x04170000]
print(f"  dly_tsk callers in 0x04130000..0x04170000: {[hex(c) for c in key_dly]}")
for c in key_dly[:10]:
    insns = list(md_t.disasm(prog[c - 0x20 - PROG_BASE : c + 0x18 - PROG_BASE], c - 0x20))
    ops = " ; ".join(f"{i.mnemonic} {i.op_str}" for i in insns)
    print(f"    @ 0x{c:08x}: {ops[:140]}")

print("\n=== 4. Search for functions accessing both +0x26 and +0x2a (dial offsets like GX80 ks) ===")
# Search for ldrh/ldrsh/strh [rX, #0x26] followed closely by [rX, #0x2a] in 0x04130000..0x04160000
hits = []
for off in range(0x04130000 - PROG_BASE, 0x04160000 - PROG_BASE, 2):
    # Thumb-16 ldrh rY, [rX, #0x26] = 0x8cc0..0x8cff; strh = 0x84c0..0x84ff
    # Thumb-32 ldrsh.w / strh.w / ldrh.w with imm12 = 0x026
    h0 = prog[off] | (prog[off + 1] << 8)
    h1 = prog[off + 2] | (prog[off + 3] << 8)
    is_26 = ((h0 & 0xF7C0) == 0x84C0) or ((h0 & 0xFE10) == 0xF810 and (h1 & 0x0FFF) == 0x026) or ((h0 & 0xFE10) == 0xF820 and (h1 & 0x0FFF) == 0x026)
    if is_26:
        # check within next 0x40 bytes for #0x2a
        chunk = list(md_t.disasm(prog[off : off + 0x40], PROG_BASE + off))
        ops = " ; ".join(f"{i.mnemonic} {i.op_str}" for i in chunk[:14])
        if "#0x2a]" in ops or "#0x28]" in ops:
            hits.append((PROG_BASE + off, ops[:130]))
print(f"  +0x26/+0x2a hits in key module: {len(hits)}")
for a, o in hits[:12]:
    print(f"    0x{a:08x}: {o}")
