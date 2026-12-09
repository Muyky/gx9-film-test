#!/usr/bin/env python3
r"""
DC-GX9 v1.5 (MC282) B3 Cold-Boot SD Loader & Dual Anti-Brick Unicorn Suite (7/7)

Runs real compiled poc/gx9_ldr.bin on top of real DC-GX9 v1.5 program.bin + postboot1.bin:
  S1 : 'GXLD' header @ 0x04780000, gx9_sd_entry @ 0x04780009, 0 VFP/NEON instructions
  S2 : Firmware identity mismatch -> returns -199 (GB_WRONGFW), 0 tasks, 0 hooks
  S3 : Layer 1 Safe-Mode at mount (DISP held) -> returns -100 (GB_SAFE), 0 tasks, 0 hooks
  S4 : Layer 1 Safe-Mode during GB_WAIT (DISP held 1000ms) -> exits GB_SAFE, 0 hooks, 0 SD writes
  S5 : SD card write-protect lock ON -> exits GB_SAFE, 0 hooks, 0 SD writes
  S6 : Layer 2 Crash-Loop Fuse (A:\GX9BOOT.RUN):
         (a) STARTING(0) -> trips fuse -> SKIPPED(1), 0 hooks
         (b) STARTING(2) -> trips hard lock -> LOCKED(3), 0 hooks
         (c) LOCKED(3)   -> stays LOCKED(3), 0 hooks
  S7 : Full normal cold-boot (WAIT 600ms -> STARTING -> hooks -> 2000ms settle -> READY(0))
       + Hot-plug card re-insertion -> gx9_sd_entry() detects live 'THRD' TCB -> returns 1 (GB_REENTRY)
"""
from __future__ import annotations

import struct
from pathlib import Path
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_CODE
from unicorn.arm_const import (
    UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
    UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC,
)

ROOT      = Path(r"d:\software\gxfilm")
PROG_PATH = ROOT / "dumps" / "gx9_v15_program_0x03e80000.bin"
PB1_PATH  = ROOT / "firmware" / "decoded_v15" / "postboot1.bin"
ELF_PATH  = ROOT / "poc" / "gx9_ldr.elf"
BIN_PATH  = ROOT / "poc" / "gx9_ldr.bin"
LUTS_PACK = ROOT / "poc" / "GX9LUTS.BIN"

PROG_BASE   = 0x03E80000
PB1_BASE    = 0x047F0000
NOVA_BASE   = 0x04780000
STACK_TOP   = 0x0590F000
STUB_RET    = 0x0590FFF0
FAKE_TCB    = 0x05801000

TX_CLOCK        = 0x05ED1BF4
ST_S2           = 0x06137C90
ST_CARD_PROT    = 0x05EC6951
ST_CARD_RAW     = 0x05EC6952
ST_CAM_MODE     = 0x05EC7090
ST_UI_SCREEN    = 0x05EC0B4C
ST_KS_RAW       = 0x062191A8
ST_KS_EVT       = 0x062191F8

VER_WORD_ADDR   = 0x03F60002
KEY_SITE        = 0x041B5C2C
KEY_SITE_ORIG   = 0xFA90F7FF
HUD_SITE        = 0x047F9E0C
HUD_SITE_ORIG   = 0xF85BF044
LUT_SITE        = 0x0403F31E
LUT_SITE_ORIG   = 0xFB37F7FF

FW_FOPEN        = 0x03F9DC88
FW_FCLOSE       = 0x03F9DCE8
FW_FREAD        = 0x03F9DD02
FW_FWRITE       = 0x03F9DD28
FW_FSEEK        = 0x03F9DD4E
FW_MEMCPY       = 0x041B1CB4
ACRE_TSK        = 0x03FC2820
DLY_TSK         = 0x041B2F34
GET_TCB         = 0x041BA116
IRQ_LOCK        = 0x04326468
IRQ_RESTORE     = 0x041B1C30
DCACHE_CLEAN    = 0x0432688C
ICACHE_ALL      = 0x043269A0

K_DISP          = 0x00000040
FUSE_MAGIC      = 0x52395847
FUSE_READY, FUSE_STARTING, FUSE_SKIPPED, FUSE_LOCKED = 0, 1, 2, 3
GB_ENTRY, GB_WAIT, GB_FUSE_CHECK, GB_INIT, GB_RUNNING, GB_READY = 1, 2, 3, 4, 5, 6
GB_SKIPPED, GB_SAFE, GB_LOCKED, GB_WRONGFW, GB_REENTRY = 8, 9, 10, 11, 12


def make_fuse(state: int, fails: int) -> bytes:
    ck = (FUSE_MAGIC ^ state ^ fails ^ 0xA5A55A5A) & 0xFFFFFFFF
    return struct.pack("<4I", FUSE_MAGIC, state, fails, ck)


def parse_fuse(data: bytes) -> tuple[int, int]:
    m, st, fails, ck = struct.unpack("<4I", data)
    assert m == FUSE_MAGIC and ck == ((FUSE_MAGIC ^ st ^ fails ^ 0xA5A55A5A) & 0xFFFFFFFF)
    return st, fails


def parse_elf32_symbols(path: Path) -> dict[str, int]:
    data = path.read_bytes()
    e_shoff = struct.unpack_from("<I", data, 32)[0]
    e_shentsize, e_shnum = struct.unpack_from("<HH", data, 46)
    syms = {}
    for i in range(e_shnum):
        sh = e_shoff + i * e_shentsize
        sh_type, _, _, sh_off, sh_size, sh_link, _, _, sh_entsize = struct.unpack_from("<IIIIIIIII", data, sh + 4)
        if sh_type == 2:
            str_sh = e_shoff + sh_link * e_shentsize
            str_off = struct.unpack_from("<I", data, str_sh + 16)[0]
            for off in range(sh_off, sh_off + sh_size, sh_entsize):
                st_name, st_value, _, _ = struct.unpack_from("<IIIB", data, off)
                if st_name:
                    end = data.find(b"\x00", str_off + st_name)
                    name = data[str_off + st_name : end].decode("ascii", "ignore")
                    if name:
                        syms[name] = st_value
    return syms


class GX9BootHarness:
    def __init__(self, prog: bytes, pb1: bytes, ldr_bin: bytes, syms: dict[str, int]):
        self.syms = syms
        self.mu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        self.mu.mem_map(PROG_BASE, 0x00970000)
        self.mu.mem_map(PB1_BASE,  0x00440000)
        self.mu.mem_map(0x05800000, 0x00200000)
        self.mu.mem_map(0x05EC0000, 0x00020000)
        self.mu.mem_map(0x06130000, 0x00100000)  # ST_S2 + ST_KS_RAW/EVT
        self.mu.mem_map(0x09A20000, 0x00720000)  # OSD0/1
        self.mu.mem_map(0x19A20000, 0x00720000)  # Uncached OSD0/1

        self.mu.mem_write(PROG_BASE, prog)
        self.mu.mem_write(PB1_BASE, pb1)
        self.mu.mem_write(NOVA_BASE, ldr_bin)

        # Default live-view state
        self.ticks = 1000
        self.mu.mem_write(TX_CLOCK, struct.pack("<I", self.ticks))
        self.mu.mem_write(ST_CARD_RAW, b"\x02")
        self.mu.mem_write(ST_CARD_PROT, b"\x00")
        self.mu.mem_write(ST_CAM_MODE + 0x08, struct.pack("<I", 1))
        self.mu.mem_write(ST_UI_SCREEN, struct.pack("<H", 0x1001))

        self.files: dict[str, bytearray] = {"A:\\GX9LUTS.BIN": bytearray(LUTS_PACK.read_bytes())}
        self.open_fp: dict[int, list] = {}
        self.next_fp = 0x2001
        self.created_tasks: list[tuple[int, int]] = []
        self.dly_calls = 0
        self.max_dly = 500
        self.tcb_alive = False
        self.simulate_scans_after_hooks = False
        self.stop_on_ready = True

        self._install_hooks()

    def _read_cstr(self, addr: int) -> str:
        raw = bytes(self.mu.mem_read(addr, 64))
        end = raw.find(b"\x00")
        return raw[: end if end >= 0 else 64].decode("ascii", "ignore")

    def _install_hooks(self):
        def hook_code(uc, addr, size, user_data):
            if addr == STUB_RET:
                uc.emu_stop()
                return
            if addr == ACRE_TSK:
                pk = uc.reg_read(UC_ARM_REG_R0)
                _, _, fn_ptr, pri, stksz, stk = struct.unpack("<6I", bytes(uc.mem_read(pk, 24)))
                tid = 217 + len(self.created_tasks)
                self.created_tasks.append((tid, fn_ptr))
                uc.reg_write(UC_ARM_REG_R0, tid)
                uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
            elif addr == GET_TCB:
                if self.tcb_alive:
                    uc.mem_write(FAKE_TCB, struct.pack("<I", 0x54485244))  # "THRD"
                    uc.reg_write(UC_ARM_REG_R0, FAKE_TCB)
                else:
                    uc.reg_write(UC_ARM_REG_R0, 0)
                uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
            elif addr == DLY_TSK:
                ms = uc.reg_read(UC_ARM_REG_R0)
                self.ticks += max(1, ms)
                self.dly_calls += 1
                uc.mem_write(TX_CLOCK, struct.pack("<I", self.ticks))
                if self.simulate_scans_after_hooks:
                    # Simulate 100 Hz key hook firing once KEY_SITE is patched
                    op = struct.unpack("<I", bytes(uc.mem_read(KEY_SITE, 4)))[0]
                    if op != KEY_SITE_ORIG:
                        g_ldr_addr = self.syms["g_ldr"]
                        scans = struct.unpack("<I", bytes(uc.mem_read(g_ldr_addr + 4, 4)))[0]
                        uc.mem_write(g_ldr_addr + 4, struct.pack("<I", scans + 2))
                if self.stop_on_ready:
                    st = self.read_boot()["stage"]
                    if st == GB_READY:
                        uc.emu_stop()
                        return
                if self.dly_calls >= self.max_dly:
                    uc.emu_stop()
                    return
                uc.reg_write(UC_ARM_REG_R0, 0)
                uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
            elif addr == FW_FOPEN:
                path = self._read_cstr(uc.reg_read(UC_ARM_REG_R0))
                mode = self._read_cstr(uc.reg_read(UC_ARM_REG_R1))
                if mode.startswith("r"):
                    if path not in self.files:
                        uc.reg_write(UC_ARM_REG_R0, 0)
                    else:
                        fp = self.next_fp; self.next_fp += 1
                        self.open_fp[fp] = [path, 0]
                        uc.reg_write(UC_ARM_REG_R0, fp)
                else:
                    fp = self.next_fp; self.next_fp += 1
                    self.files[path] = bytearray()
                    self.open_fp[fp] = [path, 0]
                    uc.reg_write(UC_ARM_REG_R0, fp)
                uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
            elif addr == FW_FREAD:
                buf, ln, fp = uc.reg_read(UC_ARM_REG_R0), uc.reg_read(UC_ARM_REG_R1), uc.reg_read(UC_ARM_REG_R2)
                path, pos = self.open_fp[fp]
                chunk = bytes(self.files[path][pos : pos + ln])
                uc.mem_write(buf, chunk)
                self.open_fp[fp][1] = pos + len(chunk)
                uc.reg_write(UC_ARM_REG_R0, len(chunk))
                uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
            elif addr == FW_FWRITE:
                buf, ln, fp = uc.reg_read(UC_ARM_REG_R0), uc.reg_read(UC_ARM_REG_R1), uc.reg_read(UC_ARM_REG_R2)
                path, pos = self.open_fp[fp]
                chunk = bytes(uc.mem_read(buf, ln))
                arr = self.files[path]
                if pos + ln > len(arr):
                    arr.extend(b"\x00" * (pos + ln - len(arr)))
                arr[pos : pos + ln] = chunk
                self.open_fp[fp][1] = pos + ln
                uc.reg_write(UC_ARM_REG_R0, ln)
                uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
            elif addr == FW_FSEEK:
                fp, off, org = uc.reg_read(UC_ARM_REG_R0), uc.reg_read(UC_ARM_REG_R1), uc.reg_read(UC_ARM_REG_R2)
                if org == 1:
                    self.open_fp[fp][1] = off
                    uc.reg_write(UC_ARM_REG_R0, 0)
                else:
                    uc.reg_write(UC_ARM_REG_R0, 0xFFFFFFFF)
                uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
            elif addr == FW_FCLOSE:
                uc.reg_write(UC_ARM_REG_R0, 0)
                uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
            elif addr == FW_MEMCPY:
                d, s, n = uc.reg_read(UC_ARM_REG_R0), uc.reg_read(UC_ARM_REG_R1), uc.reg_read(UC_ARM_REG_R2)
                uc.mem_write(d, bytes(uc.mem_read(s, n)))
                uc.reg_write(UC_ARM_REG_R0, d)
                uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
            elif addr in (IRQ_LOCK, IRQ_RESTORE, DCACHE_CLEAN, ICACHE_ALL):
                uc.reg_write(UC_ARM_REG_R0, 0)
                uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))

        for fn in (ACRE_TSK, GET_TCB, DLY_TSK, FW_FOPEN, FW_FREAD, FW_FWRITE, FW_FSEEK, FW_FCLOSE, FW_MEMCPY,
                   IRQ_LOCK, IRQ_RESTORE, DCACHE_CLEAN, ICACHE_ALL, STUB_RET):
            self.mu.hook_add(UC_HOOK_CODE, hook_code, begin=fn, end=fn)

    def call_sd_entry(self) -> int:
        self.mu.reg_write(UC_ARM_REG_SP, STACK_TOP)
        self.mu.reg_write(UC_ARM_REG_LR, STUB_RET)
        self.mu.reg_write(UC_ARM_REG_R0, 0)
        self.mu.emu_start(NOVA_BASE + 9, STUB_RET)
        return struct.unpack("<i", struct.pack("<I", self.mu.reg_read(UC_ARM_REG_R0)))[0]

    def run_boot_task(self) -> None:
        assert self.created_tasks, "No task was created!"
        _, fn_ptr = self.created_tasks[-1]
        self.mu.reg_write(UC_ARM_REG_SP, STACK_TOP - 0x4000)
        self.mu.reg_write(UC_ARM_REG_LR, STUB_RET)
        self.mu.reg_write(UC_ARM_REG_R0, 0)
        self.mu.emu_start(fn_ptr | 1, STUB_RET)

    def read_boot(self) -> dict:
        raw = bytes(self.mu.mem_read(self.syms["g_boot"], 40))
        m, st, fc, te, tr, rk, safe, fuse, fwok, reent = struct.unpack("<10I", raw)
        return dict(magic=m, stage=st, fail_count=fc, t_entry=te, t_ready=tr,
                    raw_keys=rk, safe=safe, fuse=fuse, fw_ok=fwok, reentries=reent)

    def hooks_intact(self) -> bool:
        k = struct.unpack("<I", bytes(self.mu.mem_read(KEY_SITE, 4)))[0]
        h = struct.unpack("<I", bytes(self.mu.mem_read(HUD_SITE, 4)))[0]
        l = struct.unpack("<I", bytes(self.mu.mem_read(LUT_SITE, 4)))[0]
        return k == KEY_SITE_ORIG and h == HUD_SITE_ORIG and l == LUT_SITE_ORIG


def main() -> None:
    prog = PROG_PATH.read_bytes()
    pb1  = PB1_PATH.read_bytes()
    ldr  = BIN_PATH.read_bytes()
    syms = parse_elf32_symbols(ELF_PATH)

    # S1: GXLD header, entry offset +8, 0 VFP/NEON
    magic, api = struct.unpack_from("<2I", ldr, 0)
    assert magic == 0x444C5847 and (api >> 16) == 1 and (api & 0xFFFF) >= 0x0036, f"Bad GXLD header: 0x{magic:08x} 0x{api:08x}"
    assert (syms["gx9_sd_entry"] & ~1) == NOVA_BASE + 8, f"gx9_sd_entry not at +8: 0x{syms['gx9_sd_entry']:08x}"
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    vfp = [ins for ins in md.disasm(ldr[8:], NOVA_BASE + 8)
           if ins.mnemonic.startswith(("vldr", "vstr", "vmov", "vadd", "vsub", "vmul", "vpush", "vpop", "vcvt", "vmla", "fld", "fst"))]
    assert not vfp, f"VFP/NEON found: {[(hex(i.address), i.mnemonic) for i in vfp[:5]]}"
    print(f"[PASS] S1: GXLD header OK (0x{magic:08x}, v3.6), gx9_sd_entry @ +8 (0x{syms['gx9_sd_entry']:08x}), {len(ldr)} B, 0 VFP/NEON")

    # S2: Wrong firmware version
    h = GX9BootHarness(prog, pb1, ldr, syms)
    h.mu.mem_write(VER_WORD_ADDR, struct.pack("<H", 0x0140))
    rc = h.call_sd_entry()
    b = h.read_boot()
    assert rc == -199 and b["stage"] == GB_WRONGFW and not h.created_tasks and h.hooks_intact()
    print("[PASS] S2: Wrong firmware (0x0140) refused at entry (rc=-199, GB_WRONGFW, 0 tasks, 0 hooks)")

    # S3: Layer 1 Safe-Mode at mount (DISP held)
    h = GX9BootHarness(prog, pb1, ldr, syms)
    h.mu.mem_write(ST_KS_RAW, struct.pack("<I", K_DISP))
    rc = h.call_sd_entry()
    b = h.read_boot()
    assert rc == -100 and b["stage"] == GB_SAFE and b["safe"] == 1 and not h.created_tasks and h.hooks_intact()
    print("[PASS] S3: DISP held at card mount -> instant Safe-Mode abort (rc=-100, GB_SAFE, 0 hooks)")

    # S4: Layer 1 Safe-Mode during GB_WAIT (DISP held 1000ms while waiting for live view)
    h = GX9BootHarness(prog, pb1, ldr, syms)
    h.mu.mem_write(ST_UI_SCREEN, struct.pack("<H", 0x3001))  # not yet plain liveview
    rc = h.call_sd_entry()
    assert rc == 217
    h.mu.mem_write(ST_KS_RAW, struct.pack("<I", K_DISP))
    h.run_boot_task()
    b = h.read_boot()
    assert b["stage"] == GB_SAFE and b["safe"] == 1 and h.hooks_intact() and "A:\\GX9BOOT.RUN" not in h.files
    print("[PASS] S4: DISP held 1000ms in GB_WAIT -> Safe-Mode exit (GB_SAFE, 0 hooks, 0 SD writes)")

    # S5: SD card write-protect lock ON
    h = GX9BootHarness(prog, pb1, ldr, syms)
    h.mu.mem_write(ST_CARD_PROT, b"\x01")
    rc = h.call_sd_entry()
    assert rc == 217
    h.run_boot_task()
    b = h.read_boot()
    assert b["stage"] == GB_SAFE and b["safe"] == 1 and h.hooks_intact() and "A:\\GX9BOOT.RUN" not in h.files
    print("[PASS] S5: SD write-protect lock ON -> Safe-Mode exit (GB_SAFE, 0 hooks, 0 SD writes)")

    # S6: Layer 2 Crash-Loop Fuse (STARTING(0)->SKIPPED(1), STARTING(2)->LOCKED(3), LOCKED(3)->LOCKED(3))
    h = GX9BootHarness(prog, pb1, ldr, syms)
    h.files["A:\\GX9BOOT.RUN"] = bytearray(make_fuse(FUSE_STARTING, 0))
    assert h.call_sd_entry() == 217
    h.run_boot_task()
    b = h.read_boot()
    fst, ff = parse_fuse(bytes(h.files["A:\\GX9BOOT.RUN"]))
    assert b["stage"] == GB_SKIPPED and b["fuse"] == 1 and fst == FUSE_SKIPPED and ff == 1 and h.hooks_intact()

    h = GX9BootHarness(prog, pb1, ldr, syms)
    h.files["A:\\GX9BOOT.RUN"] = bytearray(make_fuse(FUSE_STARTING, 2))
    assert h.call_sd_entry() == 217
    h.run_boot_task()
    b = h.read_boot()
    fst, ff = parse_fuse(bytes(h.files["A:\\GX9BOOT.RUN"]))
    assert b["stage"] == GB_LOCKED and b["fuse"] == 1 and fst == FUSE_LOCKED and ff == 3 and h.hooks_intact()

    h = GX9BootHarness(prog, pb1, ldr, syms)
    h.files["A:\\GX9BOOT.RUN"] = bytearray(make_fuse(FUSE_LOCKED, 3))
    assert h.call_sd_entry() == 217
    h.run_boot_task()
    b = h.read_boot()
    assert b["stage"] == GB_LOCKED and h.hooks_intact()
    print("[PASS] S6: Crash-loop fuse verified: STARTING(0)->SKIPPED(1), STARTING(2)->LOCKED(3), LOCKED stays locked (0 hooks)")

    # S7: Normal cold-boot -> READY(0) + Hot-Plug Re-Entry Guard
    h = GX9BootHarness(prog, pb1, ldr, syms)
    h.simulate_scans_after_hooks = True
    assert h.call_sd_entry() == 217
    h.run_boot_task()
    b = h.read_boot()
    fst, ff = parse_fuse(bytes(h.files["A:\\GX9BOOT.RUN"]))
    assert b["stage"] == GB_READY and fst == FUSE_READY and ff == 0 and not h.hooks_intact()

    # Now simulate SD card hot-plug re-insertion while task 217 is alive ('THRD' TCB)
    h.tcb_alive = True
    n_before = len(h.created_tasks)
    rc_re = h.call_sd_entry()
    b2 = h.read_boot()
    assert rc_re == 1 and b2["stage"] == GB_REENTRY and b2["reentries"] == 1 and len(h.created_tasks) == n_before
    print(f"[PASS] S7: Full cold-boot reached GB_READY (t={b['t_ready']}ms, fuse=READY/0) + hot-plug re-entry skipped cleanly (rc=1)")

    print("\n=== ALL 7/7 B3 COLD-BOOT & ANTI-BRICK UNICORN TESTS PASSED! ===")


if __name__ == "__main__":
    main()
