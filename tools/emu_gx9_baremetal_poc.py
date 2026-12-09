#!/usr/bin/env python3
"""Execute the REAL compiled ARMv7-A bare-metal C payload `gx9_nova_poc.bin` (linked at 0x05800000)
on top of the REAL DC-GX9 v1.5 firmware (`program` @ 0x03e80000) inside Unicorn ARMv7-A!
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
POC_BIN = ROOT / "poc" / "gx9_nova_poc.bin"

PROG_BASE = 0x03E80000
POC_BASE = 0x05800000
OSD0_BASE = 0x09A2C800
OSD_STRIDE = 5120
SCRATCH = 0x10000000
STACK_TOP = 0x10018000
STOP_ADDR = 0x1001FFF0


def call_fn(mu: Uc, addr: int, r0: int = 0, r1: int = 0, r2: int = 0, thumb: bool = True) -> int:
    mu.reg_write(UC_ARM_REG_SP, STACK_TOP)
    mu.reg_write(UC_ARM_REG_LR, STOP_ADDR | (1 if thumb else 0))
    mu.reg_write(UC_ARM_REG_R0, r0)
    mu.reg_write(UC_ARM_REG_R1, r1)
    mu.reg_write(UC_ARM_REG_R2, r2)
    mu.emu_start(addr | (1 if thumb else 0), STOP_ADDR, timeout=3_000_000, count=200_000)
    return mu.reg_read(UC_ARM_REG_R0)


def cube_to_9x9x9_ycbcr6(cube_path: Path) -> bytes:
    """Return 729*3 bytes of 6-bit (Y, Cb, Cr) values ready for NOVA/GX9 lut3d_pack()."""
    size = 17
    pts = []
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
    step = (size - 1) // 8
    out = bytearray()
    for b in range(9):
        for g in range(9):
            for r in range(9):
                rr, gg, bb = pts[r * step + size * (g * step + size * (b * step))]
                y6 = max(0, min(63, int(round((0.299 * rr + 0.587 * gg + 0.114 * bb) * 63))))
                cb6 = max(0, min(63, int(round((0.5 - 0.168736 * rr - 0.331264 * gg + 0.5 * bb) * 63))))
                cr6 = max(0, min(63, int(round((0.5 + 0.5 * rr - 0.418688 * gg - 0.081312 * bb) * 63))))
                out += bytes((y6, cb6, cr6))
    assert len(out) == 729 * 3
    return bytes(out)


def main() -> None:
    prog = PROG_DUMP.read_bytes()
    poc = POC_BIN.read_bytes()
    print(f"Loaded bare-metal ARMv7-A payload: {POC_BIN.name} ({len(poc)} bytes @ 0x{POC_BASE:08x})")

    mu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    mu.mem_map(PROG_BASE, (len(prog) + 0xFFFF) & ~0xFFFF)
    mu.mem_write(PROG_BASE, prog)
    mu.mem_map(POC_BASE, 0x20000)
    mu.mem_write(POC_BASE, poc)
    mu.mem_map(SCRATCH, 0x80000)
    mu.mem_map(0x05EC0000, 0x20000)
    mu.mem_map(0x06350000, 0x10000)
    mu.mem_map(0x07380000, 0x30000)
    mu.mem_map(OSD0_BASE & ~0xFFF, 0x390000)

    # Set up kernel globals: sys_ticks, max_tskid, mock TCB, max_mplid, mock MPL pool 3
    mu.mem_write(0x05ED1BF4, struct.pack("<I", 12345))   # sys_ticks = 12345 ms
    mu.mem_write(0x05ECAB44, struct.pack("<I", 64))      # max_tskid
    mock_tcb = SCRATCH + 0x400
    mu.mem_write(mock_tcb, b"\0" * 0x100)
    mu.mem_write(mock_tcb + 0x2C, struct.pack("<I", 110))  # priority = 110
    mu.mem_write(mock_tcb + 0xEC, struct.pack("<I", 1))    # state = active

    mpl_tbl_addr = struct.unpack_from("<I", prog, 0x0407F5A4 - PROG_BASE)[0]
    free_magic = struct.unpack_from("<I", prog, 0x0407F5A8 - PROG_BASE)[0]
    tbl_page = mpl_tbl_addr & ~0xFFFF
    if tbl_page not in (0x05EC0000, 0x05ED0000):
        mu.mem_map(tbl_page, 0x10000)
    mu.mem_write(0x05ECAB5C, struct.pack("<I", 16))  # max_mplid
    mock_pool = SCRATCH + 0x600
    blk0 = SCRATCH + 0x800
    blk1 = blk0 + 0x40008  # 256 KiB free block
    mu.mem_write(mock_pool, b"\0" * 0x60)
    mu.mem_write(mock_pool + 0x08, struct.pack("<II", 0x48000, 1))
    mu.mem_write(mock_pool + 0x14, struct.pack("<I", blk0))
    mu.mem_write(blk0, struct.pack("<II", blk1, free_magic))
    mu.mem_write(blk1, struct.pack("<II", blk0, 0))
    mu.mem_write(mpl_tbl_addr + (3 - 1) * 4, struct.pack("<I", mock_pool))

    hw_uploads: list[tuple[int, int]] = []

    def hook_stubs(uc: Uc, addr: int, size: int, _ud) -> None:
        if addr == 0x0432643C:  # uitron_in_isr
            uc.reg_write(UC_ARM_REG_R0, 0)
            uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
        elif addr == 0x04326468:  # irq_lock
            uc.reg_write(UC_ARM_REG_R0, 0x60000013)
            uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
        elif addr in (0x041B1C30, 0x04040D00, 0x04040D0C):
            uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
        elif addr == 0x041BA116:  # uitron_get_tcb_by_id
            uc.reg_write(UC_ARM_REG_R0, mock_tcb)
            uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
        elif addr == 0x04040D18:  # GX9_LUT3D_HW_UPLOAD
            p = uc.reg_read(UC_ARM_REG_R0)
            unit = struct.unpack("<I", uc.mem_read(p, 4))[0]
            desc_ptr = struct.unpack("<I", uc.mem_read(p + 0x18, 4))[0]
            desc = uc.mem_read(desc_ptr, 64)
            total = sum(struct.unpack_from("<H", desc, i * 8)[0] for i in range(8))
            hw_uploads.append((unit, total))
            uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))

    h = mu.hook_add(UC_HOOK_CODE, hook_stubs)

    cube = next(p for p in sorted((ROOT / "luts").rglob("*.cube")) if "kodachrome" in p.name.lower())
    lut_ycbcr = cube_to_9x9x9_ycbcr6(cube)
    lut_addr = SCRATCH + 0x2000
    state_addr = SCRATCH + 0x3000
    mu.mem_write(lut_addr, lut_ycbcr)

    # Run #1: serial=1 -> full bare-metal C entry -> HW upload #1 + OSD0 badge
    rc1 = call_fn(mu, POC_BASE, r0=lut_addr, r1=1, r2=state_addr, thumb=True)
    fields = struct.unpack("<9I", mu.mem_read(state_addr, 36))
    magic, ticks, lut_sec, push_rc, fmplsz, fblksz, pri, osd_drawn, serial = fields
    assert rc1 == 0 and magic == 0x4E395847 and ticks == 12345 and lut_sec == 0x0738F084 and push_rc == 0x0B54
    assert fmplsz == 0x48000 and fblksz == 0x40000 and pri == 110 and osd_drawn == 1
    assert hw_uploads == [(0, 729)]
    px_accent = struct.unpack("<I", mu.mem_read(OSD0_BASE + 20 * OSD_STRIDE + 24 * 4, 4))[0]
    px_body = struct.unpack("<I", mu.mem_read(OSD0_BASE + 30 * OSD_STRIDE + 24 * 4, 4))[0]
    assert px_accent == 0xD9822BFF and px_body == 0x2A2F3BFF

    # Run #2: serial=1 again -> signature cache hit (no new HW upload)
    rc2 = call_fn(mu, POC_BASE, r0=lut_addr, r1=1, r2=state_addr, thumb=True)
    assert rc2 == 0 and len(hw_uploads) == 1

    # Run #3: serial=2 -> new LUT upload #2 + cyan accent bar on OSD0
    rc3 = call_fn(mu, POC_BASE, r0=lut_addr, r1=2, r2=state_addr, thumb=True)
    assert rc3 == 0 and len(hw_uploads) == 2
    px_accent2 = struct.unpack("<I", mu.mem_read(OSD0_BASE + 20 * OSD_STRIDE + 24 * 4, 4))[0]
    assert px_accent2 == 0x3BA6C9FF

    mu.hook_del(h)
    print("=== REAL BARE-METAL C `gx9_nova_poc.bin` ON REAL GX9 v1.5 FIRMWARE: PASS! ===")
    print(f"  magic='GX9N', sys_ticks={ticks}, lut_sec=0x{lut_sec:08x}, push_rc=0x{push_rc:04x}")
    print(f"  ref_mpl(3): fmplsz=0x{fmplsz:x}, fblksz=0x{fblksz:x} | get_pri(5)={pri}")
    print(f"  HW 3D LUT uploads: {hw_uploads} (Run1=fire, Run2=cache-hit, Run3=fire)")
    print(f"  OSD0 live pixels : accent1=0x{px_accent:08x} -> accent2=0x{px_accent2:08x}, body=0x{px_body:08x}")


if __name__ == "__main__":
    main()
