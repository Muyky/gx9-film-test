#!/usr/bin/env python3
"""Offline DC-GX9 v1.5 Unicorn ARMv7-A End-to-End PoC:
  1. Loads REAL GX9 v1.5 program (0x03e80000) into Unicorn ARMv7-A.
  2. Converts a real NOVA .cube 3D LUT (from d:\\software\\gxfilm\\luts) into Panasonic's
     9x9x9 YCbCr hardware 3D LUT section at image_struct + 0x205c (GX9_LUT3D_SEC_OFFSET).
  3. Executes REAL GX9 firmware routines:
       - GX9_LUT3D_GET_SEC   (0x0403e870, Thumb) -> verifies +0x205c section pointer
       - GX9_LUT3D_PACK_INIT (0x0403e828, Thumb) -> verifies 8 sub-lattice descriptors over our 729 nodes
       - GX9_LUT3D_SIG_CMP   (0x0423c628, Thumb) -> verifies custom 8-byte LUT signature change detection
       - _tx_timer_interrupt (0x04319808, ARM)   -> advances sys_ticks @ 0x05ed1bf4
       - fw_memcpy           (0x041b1cb4, ARM)   -> blits a NOVA film badge onto GX9's real OSD0 (0x09a2c800)
  4. Saves a 720x480 cropped preview of GX9 OSD0 -> d:\\software\\gxfilm\\dumps\\gx9_unicorn_hud_poc.bmp
     (100% offline simulation; zero camera writes).
"""
from __future__ import annotations

import struct
from pathlib import Path
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_CODE
from unicorn.arm_const import (
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_SP,
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
)

ROOT = Path(__file__).resolve().parents[1]
PROG_DUMP = ROOT / "dumps" / "gx9_v15_program_0x03e80000.bin"
OUT_BMP = ROOT / "dumps" / "gx9_unicorn_hud_poc.bmp"

PROG_BASE = 0x03E80000
OSD0_BASE = 0x09A2C800
OSD_STRIDE = 5120  # 1280 * 4 bytes (RGBA8888, live-verified on DC-GX9)
OSD_SIZE = 0x00384000
SCRATCH = 0x10000000
STACK_TOP = 0x10018000
STOP_ADDR = 0x1001FFF0


def call_fn(mu: Uc, addr: int, r0: int = 0, r1: int = 0, r2: int = 0, thumb: bool = True) -> int:
    mu.reg_write(UC_ARM_REG_SP, STACK_TOP)
    mu.reg_write(UC_ARM_REG_LR, STOP_ADDR | (1 if thumb else 0))
    mu.reg_write(UC_ARM_REG_R0, r0)
    mu.reg_write(UC_ARM_REG_R1, r1)
    mu.reg_write(UC_ARM_REG_R2, r2)
    mu.emu_start(addr | (1 if thumb else 0), STOP_ADDR, timeout=2_000_000, count=80_000)
    return mu.reg_read(UC_ARM_REG_R0)


def find_sample_cubes() -> list[Path]:
    all_cubes = sorted((ROOT / "luts").rglob("*.cube"))
    picked: list[Path] = []
    for kw in ("kodachrome", "classic"):
        for p in all_cubes:
            if kw in p.name.lower() and p not in picked:
                picked.append(p)
                break
    while len(picked) < 2 and len(all_cubes) >= 2:
        for p in all_cubes:
            if p not in picked:
                picked.append(p)
                break
    return picked[:2]


def load_cube_to_gx9_9x9x9(cube_path: Path) -> bytes:
    """Sample a 17x17x17 .cube LUT on the 9x9x9 grid and pack using NOVA's exact Panasonic
    8-sublattice parity/group order (matching nova/developer/src/lut3d.c lut3d_pack!).
    Each node is {u16 a (6-bit Y), u16 bc (6-bit Cr | (6-bit Cb << 6))}, 729 nodes = 2916 B.
    """
    size = 17
    pts: list[tuple[float, float, float]] = []
    for line in cube_path.read_text(encoding="utf-8", errors="ignore").splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if s.startswith("LUT_3D_SIZE"):
            size = int(s.split()[1])
            continue
        parts = s.split()
        if len(parts) == 3:
            try:
                pts.append((float(parts[0]), float(parts[1]), float(parts[2])))
            except ValueError:
                pass
    assert len(pts) == size ** 3, f"Expected {size**3} entries in {cube_path}, got {len(pts)}"

    # Build 9x9x9 grid indexed by (iy, icb, icr) -> (y6, cb6, cr6)
    step = (size - 1) // 8
    grid: list[tuple[int, int, int]] = [(0, 0, 0)] * 729
    for b in range(9):
        bi = b * step
        for g in range(9):
            gi = g * step
            for r in range(9):
                ri = r * step
                rr, gg, bb = pts[ri + size * (gi + size * bi)]
                y6 = max(0, min(63, int(round((0.299 * rr + 0.587 * gg + 0.114 * bb) * 63))))
                cb6 = max(0, min(63, int(round((0.5 - 0.168736 * rr - 0.331264 * gg + 0.5 * bb) * 63))))
                cr6 = max(0, min(63, int(round((0.5 + 0.5 * rr - 0.418688 * gg - 0.081312 * bb) * 63))))
                grid[(b * 9 + g) * 9 + r] = (y6, cb6, cr6)

    grp_order = (0, 4, 1, 2, 5, 6, 3, 7)
    out = bytearray()
    for d in range(8):
        pb, pc, pa = d & 1, (d >> 1) & 1, (d >> 2) & 1
        for want in grp_order:
            for i in range(pa, 9, 2):
                for k in range(pc, 9, 2):
                    for j in range(pb, 9, 2):
                        m = ((i == 8) << 2) | ((j == 8) << 1) | (k == 8)
                        if m != want:
                            continue
                        y6, cb6, cr6 = grid[(i * 9 + k) * 9 + j]
                        out += struct.pack("<HH", y6 & 63, (cr6 & 63) | ((cb6 & 63) << 6))
    assert len(out) == 729 * 4
    return bytes(out)


def write_bmp_from_osd0(mu: Uc, out_path: Path, w: int = 720, h: int = 480) -> None:
    """Export top-left w x h of GX9 OSD0 (0x09a2c800, RGBA8888, stride 5120) as 24-bit BMP."""
    row_bytes = w * 3
    img_size = row_bytes * h
    hdr = bytearray(54)
    hdr[0:2] = b"BM"
    struct.pack_into("<I", hdr, 2, 54 + img_size)
    struct.pack_into("<I", hdr, 10, 54)
    struct.pack_into("<I", hdr, 14, 40)
    struct.pack_into("<iiHHII", hdr, 18, w, h, 1, 24, 0, img_size)
    rows = bytearray()
    for y in range(h - 1, -1, -1):
        line = mu.mem_read(OSD0_BASE + y * OSD_STRIDE, w * 4)
        for x in range(w):
            # OSD RGBA8888 word -> BMP BGR
            a, b, g, r = line[x * 4 : x * 4 + 4]
            rows += bytes((b, g, r))
    out_path.write_bytes(bytes(hdr) + bytes(rows))


def main() -> None:
    prog = PROG_DUMP.read_bytes()
    cubes = find_sample_cubes()
    lut_list = [(p.name, load_cube_to_gx9_9x9x9(p)) for p in cubes]

    mu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    mu.mem_map(PROG_BASE, (len(prog) + 0xFFFF) & ~0xFFFF)
    mu.mem_write(PROG_BASE, prog)
    mu.mem_map(SCRATCH, 0x30000)
    mu.mem_map(0x05EC0000, 0x20000)          # ThreadX BSS (sys_ticks @ 0x05ed1bf4, cached_mode @ 0x05ece76c)
    mu.mem_map(0x06350000, 0x10000)          # GX9 3D LUT cached_sig[2][8] @ 0x06359738
    mu.mem_map(0x07380000, 0x30000)          # GX9 global image structs (unit 0 @ 0x0738d028, unit 1 @ 0x0739d888)
    mu.mem_map(OSD0_BASE & ~0xFFF, 0x390000)  # GX9 real OSD0 framebuffer @ 0x09a2c800

    hw_ctrl_log: list[tuple[int, int, int, int, int]] = []
    hw_upload_log: list[tuple[int, int, int]] = []

    # Stub IRQ lock/restore, timer tail, and the 3 leaf Venus Engine 3D LUT MMIO hardware registers
    def hook_stubs(uc: Uc, addr: int, size: int, _ud) -> None:
        if addr == 0x04326468:
            uc.reg_write(UC_ARM_REG_R0, 0x60000013)
            uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
        elif addr in (0x041B1C30, 0x03FA326C, 0x04040D0C):
            uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
        elif addr == 0x04040D00:  # GX9_LUT3D_HW_CTRL({unit, reg4, en, b1, b3})
            p = uc.reg_read(UC_ARM_REG_R0)
            unit, reg4, en, b1, b3 = struct.unpack("<IH2xIII", uc.mem_read(p, 20))
            hw_ctrl_log.append((unit, reg4, en, b1, b3))
            uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
        elif addr == 0x04040D18:  # GX9_LUT3D_HW_UPLOAD(r0 = {unit, ..., desc_ptr @ +0x18})
            p = uc.reg_read(UC_ARM_REG_R0)
            unit = struct.unpack("<I", uc.mem_read(p, 4))[0]
            desc_ptr = struct.unpack("<I", uc.mem_read(p + 0x18, 4))[0]
            desc = uc.mem_read(desc_ptr, 64)
            total_nodes = sum(struct.unpack_from("<H", desc, i * 8)[0] for i in range(8))
            first_node = struct.unpack("<I", uc.mem_read(struct.unpack_from("<I", desc, 4)[0], 4))[0]
            hw_upload_log.append((unit, total_nodes, first_node))
            uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))

    h = mu.hook_add(UC_HOOK_CODE, hook_stubs)

    # 1. Advance GX9 sys_ticks via REAL _tx_timer_interrupt (0x04319808)
    tlist = SCRATCH + 0x1000
    mu.mem_write(tlist, b"\0" * 64)
    mu.mem_write(0x05ED1BF4, struct.pack("<I", 42000))
    mu.mem_write(0x05ED1BF8, struct.pack("<I", 0))
    mu.mem_write(0x05ED1C00, struct.pack("<I", tlist))
    mu.mem_write(0x05ED1C04, struct.pack("<I", tlist + 64))
    mu.mem_write(0x05ED1C08, struct.pack("<I", tlist))
    mu.mem_write(0x05ED1C0C, struct.pack("<I", 0))
    call_fn(mu, 0x04319808, thumb=False)
    now_ms = struct.unpack("<I", mu.mem_read(0x05ED1BF4, 4))[0]
    assert now_ms == 42001

    # 2. Full REAL GX9_LUT3D_PUSH (0x0403e990) -> GX9_LUT3D_WRITER (0x0403e87e) -> HW Upload flow!
    #    - Push #1: Kodachrome 200 (serial=1) -> MUST trigger HW upload #1 (729 nodes)
    #    - Push #2: Same Kodachrome 200 again -> MUST hit GX9 signature cache (NO HW upload!)
    #    - Push #3: Key RIGHT -> Classic Neg (serial=2) -> MUST trigger HW upload #2 (729 nodes)
    sec_got = call_fn(mu, 0x0403E870, r0=0, thumb=True)
    assert sec_got == 0x0738F084, f"GET_SEC(0) mismatch: {hex(sec_got)} != 0x0738f084"
    mu.mem_write(0x06359738, b"\0" * 16)         # clear cached_sig[0..1]
    mu.mem_write(0x05ECE76C, struct.pack("<II", 0, 0))  # clear cached_mode[0..1]

    def install_and_push(lut_idx: int, serial: int) -> None:
        _, lut_nodes = lut_list[lut_idx]
        # Exact NOVA lut3d.c section header: unit=0, flags=0x05, reg4=0, mode=7 (custom)
        mu.mem_write(sec_got + 0x000, struct.pack("<IBBH", 0, 0x05, 0, 0))
        mu.mem_write(sec_got + 0x008, struct.pack("<I", 7))
        mu.mem_write(sec_got + 0x00C, lut_nodes)
        sig = struct.pack("<BBBBHH", serial & 0xFF, (serial >> 8) & 0xFF, (serial >> 16) & 0xFF, ord("L"), 0x5800 | (serial >> 24), 0x4C33)
        mu.mem_write(sec_got + 0xB70, sig)
        rc = call_fn(mu, 0x0403E990, r0=sec_got, thumb=True)  # REAL GX9_LUT3D_PUSH!
        assert rc == 0xB54, f"GX9_LUT3D_PUSH unexpected rc={hex(rc)}"

    install_and_push(0, serial=1)
    assert len(hw_upload_log) == 1 and hw_upload_log[0][:2] == (0, 729)
    print(f"  [Push #1] {lut_list[0][0]:<24s} -> HW upload #1 FIRED (unit=0, 729 nodes, node0=0x{hw_upload_log[0][2]:08x})")

    install_and_push(0, serial=1)  # identical signature -> firmware cache MUST skip HW upload!
    assert len(hw_upload_log) == 1, f"Expected cache hit, got {len(hw_upload_log)} uploads"
    print(f"  [Push #2] {lut_list[0][0]:<24s} -> GX9 signature cache HIT (HW upload cleanly skipped!)")

    call_fn(mu, 0x04319808, thumb=False)
    install_and_push(1, serial=2)  # key RIGHT -> Classic Neg -> MUST fire HW upload #2!
    assert len(hw_upload_log) == 2 and hw_upload_log[1][:2] == (0, 729)
    assert hw_ctrl_log[-1] == (0, 0, 1, 0, 0), f"Unexpected HW ctrl flags: {hw_ctrl_log[-1]}"
    print(f"  [Push #3] key=0x02 -> {lut_list[1][0]:<14s} -> HW upload #2 FIRED (unit=0, 729 nodes, node0=0x{hw_upload_log[1][2]:08x})")
    call_fn(mu, 0x04319808, thumb=False)

    now_ms = struct.unpack("<I", mu.mem_read(0x05ED1BF4, 4))[0]

    # 3. Render NOVA HUD badge for active LUT into GX9's real OSD0 (0x09a2c800, stride 5120) via REAL fw_memcpy
    bg_row = struct.pack("<I", 0x181B22FF) * 720
    bar_row = struct.pack("<I", 0x3BA6C9FF) * 260  # Active LUT #1 accent bar
    pill_row = struct.pack("<I", 0x2A2F3BFF) * 260
    row_src = SCRATCH + 0x1600
    mu.mem_write(row_src, bg_row)
    for y in range(480):
        call_fn(mu, 0x041B1CB4, r0=OSD0_BASE + y * OSD_STRIDE, r1=row_src, r2=len(bg_row), thumb=False)
    mu.mem_write(row_src, bar_row)
    for y in range(20, 26):
        call_fn(mu, 0x041B1CB4, r0=OSD0_BASE + y * OSD_STRIDE + 24 * 4, r1=row_src, r2=len(bar_row), thumb=False)
    mu.mem_write(row_src, pill_row)
    for y in range(26, 76):
        call_fn(mu, 0x041B1CB4, r0=OSD0_BASE + y * OSD_STRIDE + 24 * 4, r1=row_src, r2=len(pill_row), thumb=False)

    write_bmp_from_osd0(mu, OUT_BMP, 720, 480)
    mu.hook_del(h)

    print("=== DC-GX9 v1.5 Offline Unicorn Multi-LUT + HUD PoC: PASS ===")
    print(f"  GX9_LUT3D_GET_SEC(0): 0x{sec_got:08x} (GX9_IMAGE_STRUCT_0 + 0x205c)")
    print(f"  GX9 sys_ticks       : {now_ms} ms (real _tx_timer_interrupt @ 0x04319808)")
    print(f"  GX9 OSD0 preview    : {OUT_BMP} (rendered via real fw_memcpy @ 0x041b1cb4)")


if __name__ == "__main__":
    main()
