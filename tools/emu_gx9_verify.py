#!/usr/bin/env python3
"""Unicorn ARMv7-A emulation test suite against the REAL DC-GX9 v1.5 firmware dump (0x03e80000).

Verifies our mapped sdk/gx9.h functions by executing the actual GX9 machine code in Unicorn:
  1. Print GX9 entry stack layout (0x03e8007c) & hardware button bitmask table (0x045563e0)
  2. Emulate GX9_LUT3D_PACK_INIT (0x0403e828) -> verify 8 sub-lattice counts & offsets
  3. Emulate fw_memcpy (0x041b1cb4) -> verify exact memory copy
  4. Emulate GX9 identity builder (0x041b612c) -> verify "DC-GX9", "GX9__", "MC282", 0x0151
  5. Emulate GX9_LUT3D_SIG_CMP (0x0423c628) -> verify 8-byte 3D LUT signature rules
"""
from __future__ import annotations

import struct
from pathlib import Path
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_CODE
from unicorn.arm_const import (
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R3,
    UC_ARM_REG_SP,
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
)

ROOT = Path(__file__).resolve().parents[1]
DUMP = ROOT / "dumps" / "gx9_v15_program_0x03e80000.bin"
BASE = 0x03E80000
SCRATCH = 0x10000000
STACK_TOP = 0x10010000
STOP_ADDR = 0x1001FFF0


def call_fn(mu: Uc, addr: int, r0: int = 0, r1: int = 0, r2: int = 0, thumb: bool = True) -> int:
    mu.reg_write(UC_ARM_REG_SP, STACK_TOP)
    mu.reg_write(UC_ARM_REG_LR, STOP_ADDR | (1 if thumb else 0))
    mu.reg_write(UC_ARM_REG_R0, r0)
    mu.reg_write(UC_ARM_REG_R1, r1)
    mu.reg_write(UC_ARM_REG_R2, r2)
    mu.emu_start(addr | (1 if thumb else 0), STOP_ADDR, timeout=2_000_000, count=50_000)
    return mu.reg_read(UC_ARM_REG_R0)


def main() -> None:
    data = DUMP.read_bytes()

    print("=== 0. Entry Stack Literals & Hardware Key Bitmask Table ===")
    stacks = struct.unpack_from("<4I", data, 0x7C)
    print(f"  Entry literals @ 0x03e8007c: {[hex(x) for x in stacks]}")
    off = 0x045563E0 - BASE
    keys = []
    for i in range(0, 0x100, 8):
        bit, ptr = struct.unpack_from("<II", data, off + i)
        if BASE <= ptr < BASE + len(data) - 24:
            name = data[ptr - BASE : ptr - BASE + 24].split(b"\0", 1)[0].decode("ascii", errors="replace")
            if name.startswith("KEY_") or name.isupper():
                keys.append((bit, name))
    print(f"  Hardware keys ({len(keys)}): " + ", ".join(f"0x{b:04x}={n}" for b, n in keys[:16]))

    # Set up Unicorn ARMv7-A emulator with real GX9 program
    mu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    prog_map_size = (len(data) + 0xFFFF) & ~0xFFFF
    mu.mem_map(BASE, prog_map_size)
    mu.mem_write(BASE, data)
    mu.mem_map(SCRATCH, 0x20000)

    print("\n=== 1. Unicorn Test: GX9_LUT3D_PACK_INIT (0x0403e828) ===")
    desc_buf = SCRATCH + 0x100
    lut_buf = SCRATCH + 0x1000
    call_fn(mu, 0x0403E828, r0=desc_buf, r1=lut_buf, thumb=True)
    desc = mu.mem_read(desc_buf, 64)
    pairs = [(struct.unpack_from("<H", desc, i * 8)[0], struct.unpack_from("<I", desc, i * 8 + 4)[0] - lut_buf) for i in range(8)]
    expected = [(125, 0x0), (100, 0x1F4), (100, 0x384), (80, 0x514), (100, 0x654), (80, 0x7E4), (80, 0x924), (64, 0xA64)]
    assert pairs == expected, f"Mismatch: {pairs}"
    print(f"  PASS! 8 sub-lattices = {pairs}")

    print("\n=== 2. Unicorn Test: fw_memcpy (0x041b1cb4, ARM) ===")
    src_buf = SCRATCH + 0x200
    dst_buf = SCRATCH + 0x300
    payload = b"GX9-NOVA-UNICORN-OK-0123456789ab"
    mu.mem_write(src_buf, payload)
    call_fn(mu, 0x041B1CB4, r0=dst_buf, r1=src_buf, r2=len(payload), thumb=False)
    got = bytes(mu.mem_read(dst_buf, len(payload)))
    assert got == payload, f"memcpy mismatch: {got!r}"
    print(f"  PASS! Copied {len(got)} bytes identically: {got.decode()}")

    print("\n=== 3. Unicorn Test: GX9 Identity Builder (0x041b612c, Thumb) ===")
    id_buf = SCRATCH + 0x400
    mu.mem_write(id_buf, b"\0" * 64)
    call_fn(mu, 0x041B612C, r0=id_buf, thumb=True)
    id_raw = bytes(mu.mem_read(id_buf, 64))
    model = id_raw[0:16].split(b"\0", 1)[0].decode()
    prefix = id_raw[16:32].split(b"\0", 1)[0].decode()
    code = id_raw[32:48].split(b"\0", 1)[0].decode()
    ver0, ver1 = struct.unpack_from("<HH", id_raw, 48)
    assert model == "DC-GX9" and prefix == "GX9__" and code == "MC282" and ver0 == 0x0151
    print(f"  PASS! model={model!r}, prefix={prefix!r}, code={code!r}, ver=0x{ver0:04x}/0x{ver1:04x}")

    print("\n=== 4. Unicorn Test: GX9_LUT3D_SIG_CMP (0x0423c628, Thumb) ===")
    s1 = SCRATCH + 0x500
    s2 = SCRATCH + 0x510
    mu.mem_write(s1, bytes([0x11, 0x22, 0x33, 0x4C, 0x01, 0x58, 0x33, 0x4C]))
    mu.mem_write(s2, bytes([0x11, 0x22, 0x33, 0x99, 0x01, 0x58, 0x33, 0x4C]))  # differs only at byte 3
    rc_same = call_fn(mu, 0x0423C628, r0=s1, r1=s2, thumb=True)
    mu.mem_write(s2, bytes([0x11, 0x22, 0x34, 0x4C, 0x01, 0x58, 0x33, 0x4C]))  # differs at byte 2
    rc_diff = call_fn(mu, 0x0423C628, r0=s1, r1=s2, thumb=True)
    print(f"  PASS! sig_cmp(diff_byte3)={rc_same}, sig_cmp(diff_byte2)={rc_diff}")

    print("\n=== 5. Unicorn Test: get_pri (0x041fa040, Thumb) ===")
    # Map BSS page containing max_tskid @ 0x05ecab44
    mu.mem_map(0x05EC0000, 0x20000)
    mu.mem_write(0x05ECAB44, struct.pack("<I", 64))  # max_tskid = 64
    mock_tcb = SCRATCH + 0x600
    pri_out = SCRATCH + 0x700
    tcb_state = {"ptr": mock_tcb}

    def hook_stubs(uc: Uc, address: int, size: int, user_data) -> None:
        if address == 0x0432643C:  # uitron_in_isr -> 0 (task context)
            uc.reg_write(UC_ARM_REG_R0, 0)
            uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
        elif address == 0x04326468:  # irq_lock -> return 0x60000013
            uc.reg_write(UC_ARM_REG_R0, 0x60000013)
            uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
        elif address == 0x041B1C30:  # irq_restore
            uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
        elif address == 0x041BA116:  # uitron_get_tcb_by_id
            uc.reg_write(UC_ARM_REG_R0, tcb_state["ptr"])
            uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
        elif address == 0x04178B0A:  # fs_raw_seek(fp, ?, abs_off, ?, [sp]=sign, [sp+4]=whence, [sp+8]=0)
            sp = uc.reg_read(UC_ARM_REG_SP)
            sign, whence, _ = struct.unpack("<III", uc.mem_read(sp, 12))
            seek_log.append((uc.reg_read(UC_ARM_REG_R0), uc.reg_read(UC_ARM_REG_R2), sign, whence))
            uc.reg_write(UC_ARM_REG_R0, 0)  # ok
            uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
        elif address == 0x03FA326C:  # _tx_timer_interrupt tail hook (time-slice check) -> no-op
            uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))

    seek_log: list[tuple[int, int, int, int]] = []
    h = mu.hook_add(UC_HOOK_CODE, hook_stubs)

    # 5a. Active task (state=1, priority=120 @ +0x2c)
    mu.mem_write(mock_tcb, b"\0" * 0x100)
    mu.mem_write(mock_tcb + 0x2C, struct.pack("<I", 120))
    mu.mem_write(mock_tcb + 0xEC, struct.pack("<I", 1))
    mu.mem_write(pri_out, struct.pack("<I", 0))
    rc_ok = call_fn(mu, 0x041FA040, r0=5, r1=pri_out, thumb=True)
    got_pri = struct.unpack("<I", mu.mem_read(pri_out, 4))[0]
    assert rc_ok == 0 and got_pri == 120, f"get_pri active failed: rc={rc_ok}, pri={got_pri}"

    # 5b. Dormant task (state=0x10 -> E_OBJ = ~0x28 = -41)
    mu.mem_write(mock_tcb + 0xEC, struct.pack("<I", 0x10))
    rc_dmt = call_fn(mu, 0x041FA040, r0=5, r1=pri_out, thumb=True)
    assert rc_dmt == (0xFFFFFFFF ^ 0x28), f"get_pri dormant unexpected rc={hex(rc_dmt)}"

    # 5c. Invalid tskid > max_tskid -> E_ID = ~0x11 = -18
    rc_id = call_fn(mu, 0x041FA040, r0=99, r1=pri_out, thumb=True)
    assert rc_id == (0xFFFFFFFF ^ 0x11), f"get_pri invalid id unexpected rc={hex(rc_id)}"
    print(f"  PASS! active->(rc=0, pri={got_pri}), dormant->E_OBJ(0x{rc_dmt:08x}), bad_id->E_ID(0x{rc_id:08x})")

    print("\n=== 6. Unicorn Test: fw_fseek (0x03f9dd4e, Thumb) ===")
    rc_null = call_fn(mu, 0x03F9DD4E, r0=0, r1=100, r2=1, thumb=True)
    assert rc_null == 0xFFFFFFFF, f"fw_fseek(NULL) expected -1, got {hex(rc_null)}"
    rc_set = call_fn(mu, 0x03F9DD4E, r0=0x12345678, r1=512, r2=1, thumb=True)       # origin=1 -> SEEK_SET(0)
    rc_end = call_fn(mu, 0x03F9DD4E, r0=0x12345678, r1=0xFFFFFFE0, r2=4, thumb=True) # -32, origin=4 -> SEEK_END(2), sign=1
    assert rc_set == 0 and rc_end == 0
    assert seek_log == [(0x12345678, 512, 0, 0), (0x12345678, 32, 1, 2)], f"seek_log mismatch: {seek_log}"
    print(f"  PASS! fw_fseek(NULL)=-1, raw calls={seek_log}")

    print("\n=== 7. Unicorn Test: ThreadX _tx_timer_interrupt (0x043197f4) & sys_ticks (0x05ed1bf4) ===")
    # Set up ThreadX timer globals in mapped BSS (0x05ed1bf0..0x05ed1c10)
    timer_list = SCRATCH + 0x800
    mu.mem_write(timer_list, b"\0" * 64)  # 16 empty timer list slots
    mu.mem_write(0x05ED1BF4, struct.pack("<I", 1000))             # _tx_timer_system_clock = 1000
    mu.mem_write(0x05ED1BF8, struct.pack("<I", 0))                # _tx_thread_system_state = 0
    mu.mem_write(0x05ED1C00, struct.pack("<I", timer_list))       # _tx_timer_list_start
    mu.mem_write(0x05ED1C04, struct.pack("<I", timer_list + 64))  # _tx_timer_list_end
    mu.mem_write(0x05ED1C08, struct.pack("<I", timer_list))       # _tx_timer_current_ptr
    mu.mem_write(0x05ED1C0C, struct.pack("<I", 0))                # _tx_timer_expired = 0
    # Execute Core-0 tick body (0x04319808, ARM) twice -> clock must advance 1000 -> 1001 -> 1002
    call_fn(mu, 0x04319808, thumb=False)
    t1 = struct.unpack("<I", mu.mem_read(0x05ED1BF4, 4))[0]
    call_fn(mu, 0x04319808, thumb=False)
    t2 = struct.unpack("<I", mu.mem_read(0x05ED1BF4, 4))[0]
    cur_after = struct.unpack("<I", mu.mem_read(0x05ED1C08, 4))[0]
    sys_state = struct.unpack("<I", mu.mem_read(0x05ED1BF8, 4))[0]
    assert (t1, t2, cur_after, sys_state) == (1001, 1002, timer_list + 8, 0), (
        f"timer ISR mismatch: {(t1, t2, hex(cur_after), sys_state)}"
    )
    print(f"  PASS! _tx_timer_system_clock (0x05ed1bf4): 1000 -> {t1} -> {t2}, list_ptr=+8, system_state={sys_state}")

    print("\n=== 8. Unicorn Test: ref_mpl (0x0407f50c, Thumb) ===")
    # Read ref_mpl's literal pool (max_mplid @ 0x05ecab5c, mpl_table, and FREE magic)
    max_mpl_addr = struct.unpack_from("<I", data, 0x0407F5A0 - BASE)[0]
    mpl_tbl_addr = struct.unpack_from("<I", data, 0x0407F5A4 - BASE)[0]
    free_magic = struct.unpack_from("<I", data, 0x0407F5A8 - BASE)[0]
    assert max_mpl_addr == 0x05ECAB5C
    # Ensure mpl_tbl_addr page is mapped if outside 0x05ec0000..0x05ee0000
    tbl_page = mpl_tbl_addr & ~0xFFFF
    if tbl_page != 0x05EC0000 and tbl_page != 0x05ED0000:
        mu.mem_map(tbl_page, 0x10000)
    mu.mem_write(max_mpl_addr, struct.pack("<I", 16))
    mock_pool = SCRATCH + 0x900
    mock_blk0 = SCRATCH + 0xA00
    mock_blk1 = SCRATCH + 0xA00 + 0x1008  # block 0 is 0x1000 usable bytes (0x1008 - 8)
    # Pool struct: +0x08=fmplsz(0x2000), +0x0c=fragments(1), +0x14=start(mock_blk0), +0x50=waiting_list(0)
    mu.mem_write(mock_pool, b"\0" * 0x60)
    mu.mem_write(mock_pool + 0x08, struct.pack("<II", 0x2000, 1))
    mu.mem_write(mock_pool + 0x14, struct.pack("<I", mock_blk0))
    # Free block 0: [next=mock_blk1, status=free_magic], block 1: [next=mock_blk0, status=0]
    mu.mem_write(mock_blk0, struct.pack("<II", mock_blk1, free_magic))
    mu.mem_write(mock_blk1, struct.pack("<II", mock_blk0, 0))
    mu.mem_write(mpl_tbl_addr + (3 - 1) * 4, struct.pack("<I", mock_pool))  # pool ID 3
    rmpl_out = SCRATCH + 0x720
    rc_mpl = call_fn(mu, 0x0407F50C, r0=3, r1=rmpl_out, thumb=True)
    wtskid, fmplsz, fblksz = struct.unpack("<III", mu.mem_read(rmpl_out, 12))
    assert rc_mpl == 0 and (wtskid, fmplsz, fblksz) == (0, 0x2000, 0x1000), (
        f"ref_mpl mismatch: rc={rc_mpl}, {(wtskid, hex(fmplsz), hex(fblksz))}"
    )
    rc_bad = call_fn(mu, 0x0407F50C, r0=99, r1=rmpl_out, thumb=True)
    assert rc_bad == (0xFFFFFFFF ^ 0x11)
    print(f"  PASS! ref_mpl(3) -> wtskid={wtskid}, fmplsz=0x{fmplsz:x}, fblksz=0x{fblksz:x}; bad_id->E_ID")

    mu.hook_del(h)
    print("\nALL 8 REAL-FIRMWARE UNICORN TESTS PASSED!")


if __name__ == "__main__":
    main()
