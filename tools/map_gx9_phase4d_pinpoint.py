#!/usr/bin/env python3
"""Phase 4d: Pinpoint get_pri, chg_pri, sys_ticks, AVIO_PLANE_SetOsdDisplaySource, and Key Scan."""

import struct
from pathlib import Path
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB

DUMP_DIR = Path(r"d:\software\gxfilm\dumps")
PROG_BASE = 0x03E80000
prog = (DUMP_DIR / "gx9_v15_program_0x03e80000.bin").read_bytes()
md_t = Cs(CS_ARCH_ARM, CS_MODE_THUMB)


def find_bl_callers(buf: bytes, base: int, target: int) -> list[int]:
    callers = []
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
        if (base + off + 4 + imm) == target:
            callers.append(base + off)
    return callers


def find_fn_start(buf: bytes, base: int, addr: int, max_back: int = 0x100) -> int:
    off = addr - base
    for back in range(2, max_back, 2):
        p = off - back
        if p < 0:
            break
        h0 = buf[p] | (buf[p + 1] << 8)
        if (h0 & 0xFF00) == 0xB500 or h0 == 0xE92D:
            # Verify previous halfword is pop/bx/b/nop/padding or literal
            return base + p
    return addr - 0x40


def disasm_t(addr: int, size: int = 0x60) -> list[str]:
    off = addr - PROG_BASE
    return [f"  0x{i.address:08x}: {i.mnemonic:<10s} {i.op_str}" for i in md_t.disasm(prog[off : off + size], addr)]


print("=== 1. All callers of get_tcb_by_id (0x041ba116) ===")
tcb_callers = find_bl_callers(prog, PROG_BASE, 0x041BA116)
print(f"  Total callers: {len(tcb_callers)}")
for c in tcb_callers:
    fn = find_fn_start(prog, PROG_BASE, c, 0xA0)
    insns = list(md_t.disasm(prog[fn - PROG_BASE : fn - PROG_BASE + 0x58], fn))
    # Summarize distinctive constants/offsets
    txt = " | ".join(f"{i.mnemonic} {i.op_str}" for i in insns[:12])
    tags = []
    if "#0x1fe" in txt or "#0x1ff" in txt:
        tags.append("PRI_CHECK")
    if "cbz r0" in txt or "cmp r0, #0" in txt or "cbnz r0" in txt:
        tags.append("TSKID_ZERO_SELF?")
    # Check offsets accessed after BL 0x41ba116
    post = list(md_t.disasm(prog[c + 4 - PROG_BASE : c + 4 - PROG_BASE + 0x48], c + 4))
    post_txt = " ; ".join(f"{i.mnemonic} {i.op_str}" for i in post[:10])
    print(f"  caller 0x{c:08x} (fn ~0x{fn:08x}) {tags}")
    print(f"    head: {txt[:120]}")
    print(f"    post: {post_txt[:130]}")

print("\n=== 2. Search for sys_ticks / _tx_time_get ===")
# Check what reads/writes a global timer tick counter.
# In ThreadX, _tx_timer_system_clock is incremented in _tx_timer_interrupt.
# Let's check callers of dly_tsk (0x041b2f34) and also inspect what global timer 0x04074dd8 reads!
print("  Inspect 0x04074dd8 (wait/dly core) literal pool:")
for off in range(0x04074DD8 - PROG_BASE, 0x04074F80 - PROG_BASE, 4):
    v = struct.unpack_from("<I", prog, off)[0]
    if 0x05000000 <= v < 0x08000000:
        print(f"    lit @ 0x{PROG_BASE+off:08x} -> 0x{v:08x}")

# Also search for uITRON get_tim (takes u64 *p_systim -> stores 2 words at [r0] and [r0, #4] or strd)
# In ThreadX-uITRON, get_tim or tx_time_get is very frequently called!
# Let's find tiny functions (<= 16 bytes) in 0x03fc0000..0x04250000 that load a global and return it,
# and have > 15 BL callers across program!
print("\n  Scanning for high-caller tiny getters (sys_ticks candidates):")
# Pattern: ldr r0, [pc, #imm]; ldr r0, [r0, #0..0x20]; bx lr
# Or: ldr r0, [pc, #imm]; ldr r0, [r0]; bx lr (we checked #0 and #4; check all #imm <= 0x40!)
candidates = []
for off in range(0x03F60000 - PROG_BASE, 0x04350000 - PROG_BASE, 2):
    h0 = prog[off] | (prog[off + 1] << 8)
    # 16-bit Thumb ldr r0, [pc, #imm8*4]: 0x4800..0x48ff
    if (h0 & 0xFF00) == 0x4800:
        h1 = prog[off + 2] | (prog[off + 3] << 8)
        h2 = prog[off + 4] | (prog[off + 5] << 8)
        # ldr r0, [r0, #imm5*4]: (h1 & 0xF83F) == 0x6800, followed by bx lr (0x4770)
        if (h1 & 0xF83F) == 0x6800 and h2 == 0x4770:
            addr = PROG_BASE + off
            imm_pc = (h0 & 0xFF) * 4
            lit_addr = ((addr + 4) & ~3) + imm_pc
            if 0 <= lit_addr - PROG_BASE <= len(prog) - 4:
                val = struct.unpack_from("<I", prog, lit_addr - PROG_BASE)[0]
                if 0x04700000 <= val < 0x08000000:
                    field_off = ((h1 >> 6) & 0x1F) * 4
                    candidates.append((addr, val, field_off))
print(f"  Found {len(candidates)} tiny Thumb global-word getters; counting callers for those with field_off==0 or near tx:")
# Fast single-pass BL caller counter for all candidates!
cand_set = {a: (v, fo) for a, v, fo in candidates}
counts = {a: 0 for a in cand_set}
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
    tgt = PROG_BASE + off + 4 + imm
    if tgt in counts:
        counts[tgt] += 1

top_getters = sorted(counts.items(), key=lambda kv: -kv[1])[:15]
for a, cnt in top_getters:
    v, fo = cand_set[a]
    print(f"    0x{a:08x}: callers={cnt:4d}, *(0x{v:08x} + 0x{fo:x})")

print("\n=== 3. Inspect 116-entry key name table at 0x045563c0 ===")
for i in range(20):
    off = 0x045563C0 - PROG_BASE + i * 8
    code, str_ptr = struct.unpack_from("<II", prog, off)
    if PROG_BASE <= str_ptr < PROG_BASE + len(prog):
        s_off = str_ptr - PROG_BASE
        s_end = prog.find(b"\x00", s_off, s_off + 40)
        s = prog[s_off:s_end].decode("ascii", errors="replace")
    else:
        s = f"<0x{str_ptr:08x}>"
    print(f"  [{i:2d}] code=0x{code:08x} name={s!r}")

print("\n=== 4. Inspect AVIO_PLANE_SetOsdDisplaySource callers ===")
# Find function start before 0x0405f540
fn_osd = find_fn_start(prog, PROG_BASE, 0x0405F540, 0x200)
print(f"  Candidate AVIO_PLANE_SetOsdDisplaySource start: 0x{fn_osd:08x}")
for line in disasm_t(fn_osd, 0x60):
    print(line)
osd_callers = find_bl_callers(prog, PROG_BASE, fn_osd)
print(f"  BL callers of 0x{fn_osd:08x}: {[hex(x) for x in osd_callers[:15]]}")
