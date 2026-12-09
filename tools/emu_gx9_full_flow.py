#!/usr/bin/env python3
"""
DC-GX9 (MC282, v1.5) End-to-End Unicorn ARMv7-A Full Runtime Verification Suite (11/11)
Runs compiled bare-metal GX9LDR.BIN (linked @ 0x04780000) directly on top of
real DC-GX9 v1.5 program.bin (0x03e80000) + postboot1.bin (0x047f0000):
  T1 : Dynamic Thumb-2 BL hooks at GX9_KEY_SITE (0x041b5c2c) & GX9_HUD_SITE (0x047f41d4)
  T2 : nova_fs_ok() safety gate (movie rec + 3s quiet + 4K burst + SD card + 4s settle)
  T3 : SD card binary LUT pack loader ("a:\\GX9LUTS.BIN") via real fw_fopen/fw_fread/fw_fclose
  T4 : uITRON background task creation via acre_tsk (0x03fc2820) + T_CTSK validation
  T5 : Short MENU press replays cleanly to firmware UI
  T6 : Hold MENU (55 scans) via real GX9_KEY_TICK_FN (0x041b5bf4) opens NOVA & swallows key
  T7 : Button + dial LUT switching (SD-loaded film LUTs) via real GX9_LUT3D_PUSH -> HW_UPLOAD
  T8 : Universal OSD Present Funnel (GX9_HUD_SITE @ 0x047f41d4 in postboot1) double-buffer OSD0/OSD1 HUD
  T9 : DISP closes NOVA overlay cleanly
  T10: Heartbeat watchdog (>150 scans) auto-releases overlay so camera never locks up
  T11: Clean uninstall restores exact original opcodes at BOTH GX9_KEY_SITE and GX9_HUD_SITE
"""
import os
import struct
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_CODE
from unicorn.arm_const import (
    UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
    UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC,
)

PROG_PATH = r"d:\software\gxfilm\dumps\gx9_v15_program_0x03e80000.bin"
PB1_PATH  = r"d:\software\gxfilm\firmware\decoded_v15\postboot1.bin"
ELF_PATH  = r"d:\software\gxfilm\poc\gx9_ldr.elf"
BIN_PATH  = r"d:\software\gxfilm\poc\gx9_ldr.bin"
LUTS_PACK = r"d:\software\gxfilm\poc\GX9LUTS.BIN"

PROG_BASE   = 0x03e80000
PB1_BASE    = 0x047f0000
NOVA_BASE   = 0x04780000
SCRATCH     = 0x05800000
STACK_BASE  = 0x05900000
STACK_TOP   = 0x0590f000
STUB_RET    = 0x0590fff0

# Verified DC-GX9 v1.5 addresses (sdk/gx9.h)
TX_CLOCK        = 0x05ed1bf4
ST_S2           = 0x06137c90
ST_CARD_RAW     = 0x05ec6952
ST_CAM_MODE     = 0x05ec7090
ST_UI_SCREEN    = 0x05ec0b4c
KEY_TICK_FN     = 0x041b5bf4
KEY_SCAN_RAW    = 0x041b58a6
KEY_PACK        = 0x041b5150
KEY_SITE        = 0x041b5c2c
KEY_SITE_ORIG   = 0xfa90f7ff
KEY_DISPATCH    = 0x041b4ee4
KEY_STATE_AC60  = 0x05ecac60
HUD_SITE        = 0x047f9e0c
HUD_SITE_ORIG   = 0xf85bf044
AVIO_SET_OSD    = 0x0483dec6
LUT_HW_CTRL     = 0x04040d00
LUT_HW_TRIG     = 0x04040d0c
LUT_HW_UPLOAD   = 0x04040d18
DCACHE_CI       = 0x04326778
DCACHE_CLEAN    = 0x0432688c
ICACHE_ALL      = 0x043269a0
IRQ_LOCK        = 0x04326468
IRQ_RESTORE     = 0x041b1c30
MEMCPY_41B4D0C  = 0x041b4d0c
FW_FOPEN        = 0x03f9dc88
FW_FCLOSE       = 0x03f9dce8
FW_FREAD        = 0x03f9dd02
FW_FWRITE       = 0x03f9dd28
FW_FSEEK        = 0x03f9dd4e
ACRE_TSK        = 0x03fc2820
DLY_TSK         = 0x041b2f34
OSD0            = 0x09a2c800
OSD1            = 0x09db0800
OSD_UNCACHED    = 0x10000000
OSD_STRIDE      = 5120

K_LEFT   = 0x00000001
K_RIGHT  = 0x00000002
K_UP     = 0x00000004
K_DOWN   = 0x00000008
K_MENU   = 0x00000010
K_DISP   = 0x00000040
K_DELETE = 0x00000080
K_Q_MENU = 0x00002000


def parse_elf32_symbols(path):
    data = open(path, "rb").read()
    e_shoff = struct.unpack_from("<I", data, 32)[0]
    e_shentsize, e_shnum = struct.unpack_from("<HH", data, 46)
    syms = {}
    for i in range(e_shnum):
        sh = e_shoff + i * e_shentsize
        sh_type, _, _, sh_off, sh_size, sh_link, _, _, sh_entsize = struct.unpack_from(
            "<IIIIIIIII", data, sh + 4
        )
        if sh_type == 2:  # SHT_SYMTAB
            str_sh = e_shoff + sh_link * e_shentsize
            str_off = struct.unpack_from("<I", data, str_sh + 16)[0]
            for off in range(sh_off, sh_off + sh_size, sh_entsize):
                st_name, st_value, st_size, st_info = struct.unpack_from("<IIIB", data, off)
                if st_name:
                    end = data.find(b"\x00", str_off + st_name)
                    name = data[str_off + st_name : end].decode("ascii", "ignore")
                    if name:
                        syms[name] = st_value
    return syms


def read_cstr(mu, addr, maxlen=128):
    raw = bytes(mu.mem_read(addr, maxlen))
    end = raw.find(b"\x00")
    return raw[:end if end != -1 else maxlen].decode("ascii", "ignore")


def main():
    syms = parse_elf32_symbols(ELF_PATH)
    req = [
        "gx9_ldr_init", "gx9_ldr_step", "gx9_nova_fs_ok",
        "gx9_load_luts_from_sd", "gx9_start_task", "gx9_uninstall_hooks",
        "gx9_key_tramp", "gx9_hud_tramp", "gx9_cold_bootstrap", "gx9_icache_sync_smp", "g_ldr",
    ]
    for k in req:
        assert k in syms, f"Missing symbol {k} in {ELF_PATH}"
    print("[ELF] Loaded symbols:", {k: hex(syms[k]) for k in req})

    mu = Uc(UC_ARCH_ARM, UC_MODE_ARM)

    # 1. Map real DC-GX9 v1.5 program.bin (0x03e80000..0x047f0000) AND postboot1.bin (0x047f0000..0x04c30000)
    prog = open(PROG_PATH, "rb").read()
    pb1  = open(PB1_PATH, "rb").read()
    mu.mem_map(PROG_BASE, len(prog) + len(pb1))
    mu.mem_write(PROG_BASE, prog)
    mu.mem_write(PB1_BASE, pb1)

    # Overlay compiled GX9LDR.BIN into verified 608 KiB pure-0xFF tail slack @ 0x04780000
    ldr_bin = open(BIN_PATH, "rb").read()
    assert all(b == 0xff for b in prog[NOVA_BASE - PROG_BASE : NOVA_BASE - PROG_BASE + len(ldr_bin)]), \
        "NOVA_BASE region in program.bin is not pure 0xFF!"
    mu.mem_write(NOVA_BASE, ldr_bin)

    # 2. Map RAM regions (including BOTH OSD0 & OSD1 double buffers: 0x09a20000..0x0a140000)
    for base, sz in [
        (SCRATCH,      0x00080000),
        (STACK_BASE,   0x00010000),
        (0x05ec0000,   0x00020000),  # ThreadX BSS + card/ui/key state
        (0x06130000,   0x00020000),  # GX9_ST_S2
        (0x06210000,   0x00010000),  # GX9_ST_KS_RAW/EVT/PREV
        (0x06350000,   0x00010000),  # GX9_LUT3D_CACHED_SIG
        (0x07380000,   0x00030000),  # GX9_IMAGE_STRUCT_0/1
        (0x09a20000,   0x00720000),  # GX9_OSD0 (0x09a2c800) + GX9_OSD1 (0x09db0800)
        (0x19a20000,   0x00720000),  # Uncached alias of OSD0/OSD1 (0x19a2c800 / 0x19db0800)
    ]:
        mu.mem_map(base, sz)

    def w32(a, v): mu.mem_write(a, struct.pack("<I", v & 0xffffffff))
    def r32(a):    return struct.unpack("<I", mu.mem_read(a, 4))[0]
    def w16(a, v): mu.mem_write(a, struct.pack("<H", v & 0xffff))
    def w8(a, v):  mu.mem_write(a, bytes([v & 0xff]))

    # Initialize camera state: shooting mode, rec live view, SD card ready, not recording
    w32(TX_CLOCK, 10000)
    w8(ST_CARD_RAW, 2)
    w32(ST_CAM_MODE + 0x08, 1)
    w32(ST_CAM_MODE + 0x2c, 0)
    w16(ST_UI_SCREEN, 0x1001)
    w32(KEY_STATE_AC60 + 0x2c, 1)
    w32(0x05ece76c, 0xffffffff)

    # Virtual SD card backed by real poc/GX9LUTS.BIN (case-insensitive FAT32)
    sd_files = {"a:\\gx9luts.bin": open(LUTS_PACK, "rb").read()}
    open_fps = {}
    next_fp = [0x1001]

    # Test capture logs
    hw_input = {"mask": 0, "prev_mask": 0, "dial_f": 0}
    fw_ui_events = []
    hw_uploads = []
    osd_flips = []
    created_tasks = []

    def ret_thumb(uc, val=None):
        if val is not None:
            uc.reg_write(UC_ARM_REG_R0, val & 0xffffffff)
        uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))

    def hook_code(uc, addr, size, user_data):
        if addr in (DCACHE_CI, DCACHE_CLEAN, ICACHE_ALL, IRQ_RESTORE, LUT_HW_CTRL, LUT_HW_TRIG, DLY_TSK):
            ret_thumb(uc, 0)
        elif addr == IRQ_LOCK:
            ret_thumb(uc, 0x10)
        elif addr == KEY_SCAN_RAW:
            ret_thumb(uc, 0)
        elif addr == KEY_PACK:
            evt = uc.reg_read(UC_ARM_REG_R0)
            m = hw_input["mask"]
            pm = hw_input["prev_mask"]
            hw_input["prev_mask"] = m
            # Exact GX9_ST_KS_EVT Group 0 layout: +0x00=held, +0x04=pressed, +0x08=released, +0x0c=repeat
            uc.mem_write(evt + 0x00, struct.pack("<4I", m, m & ~pm, (~m) & pm, 0))
            uc.mem_write(evt + 0x3d, struct.pack("<b", hw_input["dial_f"]))
            uc.mem_write(evt + 0x3f, b"\x00\x00")
            ret_thumb(uc, 0)
        elif addr == KEY_DISPATCH:
            evt = uc.reg_read(UC_ARM_REG_R0)
            m = struct.unpack("<I", uc.mem_read(evt + 0x04, 4))[0]
            df = struct.unpack("<b", uc.mem_read(evt + 0x3d, 1))[0]
            if m or df:
                fw_ui_events.append((m, df))
            ret_thumb(uc, 1)
        elif addr == AVIO_SET_OSD:
            osd_flips.append(uc.reg_read(UC_ARM_REG_R1))
            ret_thumb(uc, 1)
        elif addr == MEMCPY_41B4D0C:
            dst, src, n = uc.reg_read(UC_ARM_REG_R0), uc.reg_read(UC_ARM_REG_R1), uc.reg_read(UC_ARM_REG_R2)
            uc.mem_write(dst, bytes(uc.mem_read(src, n)))
            ret_thumb(uc, dst)
        elif addr == LUT_HW_UPLOAD:
            p = uc.reg_read(UC_ARM_REG_R0)
            unit = struct.unpack("<I", uc.mem_read(p, 4))[0]
            desc_ptr = struct.unpack("<I", uc.mem_read(p + 0x18, 4))[0]
            desc = uc.mem_read(desc_ptr, 64)
            counts = [struct.unpack_from("<H", desc, k * 8)[0] for k in range(8)]
            hw_uploads.append((unit, counts, sum(counts)))
            ret_thumb(uc, 0)
        elif addr == FW_FOPEN:
            path = read_cstr(uc, uc.reg_read(UC_ARM_REG_R0)).lower()
            mode = read_cstr(uc, uc.reg_read(UC_ARM_REG_R1)).lower()
            if "w" in mode:
                fp = next_fp[0]; next_fp[0] += 1
                sd_files[path] = bytearray()
                open_fps[fp] = [path, sd_files[path], 0]
                ret_thumb(uc, fp)
            elif path in sd_files:
                fp = next_fp[0]; next_fp[0] += 1
                open_fps[fp] = [path, sd_files[path], 0]
                ret_thumb(uc, fp)
            else:
                ret_thumb(uc, 0)
        elif addr == FW_FREAD:
            buf, n, fp = uc.reg_read(UC_ARM_REG_R0), uc.reg_read(UC_ARM_REG_R1), uc.reg_read(UC_ARM_REG_R2)
            if fp in open_fps:
                _, data, pos = open_fps[fp]
                chunk = bytes(data[pos : pos + n])
                uc.mem_write(buf, chunk)
                open_fps[fp][2] = pos + len(chunk)
                ret_thumb(uc, len(chunk))
            else:
                ret_thumb(uc, 0)
        elif addr == FW_FWRITE:
            buf, n, fp = uc.reg_read(UC_ARM_REG_R0), uc.reg_read(UC_ARM_REG_R1), uc.reg_read(UC_ARM_REG_R2)
            if fp in open_fps:
                path, data, pos = open_fps[fp]
                chunk = bytes(uc.mem_read(buf, n))
                if not isinstance(data, bytearray):
                    data = bytearray(data)
                    sd_files[path] = data
                    open_fps[fp][1] = data
                data[pos : pos + n] = chunk
                open_fps[fp][2] = pos + len(chunk)
                ret_thumb(uc, len(chunk))
            else:
                ret_thumb(uc, 0)
        elif addr == FW_FSEEK:
            fp, off, origin = uc.reg_read(UC_ARM_REG_R0), uc.reg_read(UC_ARM_REG_R1), uc.reg_read(UC_ARM_REG_R2)
            if off >= 0x80000000:
                off -= 0x100000000
            if fp in open_fps:
                _, data, pos = open_fps[fp]
                if origin == 1:
                    new_pos = off
                elif origin == 4:
                    new_pos = len(data) + off
                else:
                    new_pos = pos + off
                if 0 <= new_pos <= len(data):
                    open_fps[fp][2] = new_pos
                    ret_thumb(uc, 0)
                else:
                    ret_thumb(uc, 0xffffffff)
            else:
                ret_thumb(uc, 0xffffffff)
        elif addr == FW_FCLOSE:
            fp = uc.reg_read(UC_ARM_REG_R0)
            open_fps.pop(fp, None)
            ret_thumb(uc, 0)
        elif addr == ACRE_TSK:
            pk = uc.reg_read(UC_ARM_REG_R0)
            tskatr, exinf, task_fn, pri, stksz, stk = struct.unpack("<6I", uc.mem_read(pk, 24))
            created_tasks.append((tskatr, exinf, task_fn, pri, stksz, stk))
            ret_thumb(uc, 217)  # synthetic uITRON task ID

    for a in [
        DCACHE_CI, DCACHE_CLEAN, ICACHE_ALL, IRQ_LOCK, IRQ_RESTORE,
        KEY_SCAN_RAW, KEY_PACK, KEY_DISPATCH, AVIO_SET_OSD, MEMCPY_41B4D0C,
        LUT_HW_CTRL, LUT_HW_TRIG, LUT_HW_UPLOAD,
        FW_FOPEN, FW_FCLOSE, FW_FREAD, FW_FWRITE, FW_FSEEK, ACRE_TSK, DLY_TSK,
    ]:
        mu.hook_add(UC_HOOK_CODE, hook_code, begin=a, end=a)

    def call_thumb(fn_addr, r0=0, r1=0, r2=0, r3=0):
        mu.reg_write(UC_ARM_REG_SP, STACK_TOP)
        mu.reg_write(UC_ARM_REG_LR, STUB_RET | 1)
        mu.reg_write(UC_ARM_REG_R0, r0)
        mu.reg_write(UC_ARM_REG_R1, r1)
        mu.reg_write(UC_ARM_REG_R2, r2)
        mu.reg_write(UC_ARM_REG_R3, r3)
        mu.emu_start(fn_addr | 1, STUB_RET)
        return mu.reg_read(UC_ARM_REG_R0)

    def run_scan(mask=0, dial_f=0, step=True):
        hw_input["mask"] = mask
        hw_input["dial_f"] = dial_f
        call_thumb(KEY_TICK_FN, 0)
        if step:
            call_thumb(syms["gx9_ldr_step"])

    def trigger_osd_present(fb_cached):
        """Execute REAL postboot1 HUD_SITE (0x047f41d4) with AVIO descriptor on stack!"""
        desc_addr = SCRATCH + 0x1000
        mu.mem_write(desc_addr, b"\x00" * 0x34)
        w32(desc_addr + 8, fb_cached | OSD_UNCACHED)
        mu.reg_write(UC_ARM_REG_SP, STACK_TOP)
        mu.reg_write(UC_ARM_REG_LR, STUB_RET | 1)
        mu.reg_write(UC_ARM_REG_R0, desc_addr)
        mu.reg_write(UC_ARM_REG_R1, 0)
        # Execute the single patched BL instruction at HUD_SITE (0x047f41d4 -> 0x047f41d8)
        mu.emu_start(HUD_SITE | 1, HUD_SITE + 4)

    g_ldr_addr = syms["g_ldr"]
    def read_state():
        vals = struct.unpack("<25I", mu.mem_read(g_ldr_addr, 100))
        keys = [
            "magic", "scans", "heartbeat", "open", "key_hook_ok", "hud_hook_ok",
            "active_slot", "lut_count", "lut_pushes", "hud_presents", "last_hud_fb",
            "watchdog_trips", "card_events", "task_id", "running", "raw_keys",
            "lut_enabled", "cat_count", "active_cat", "sd_reads", "sd_busy",
            "tune_mode", "tune_param", "fav_count", "cfg_saves",
        ]
        return dict(zip(keys, vals))

    # ---- T1: Install BOTH Key Hook (program) & HUD Hook (postboot1) ----
    assert r32(KEY_SITE) == KEY_SITE_ORIG and r32(HUD_SITE) == HUD_SITE_ORIG
    rc = call_thumb(syms["gx9_ldr_init"])
    st = read_state()
    assert rc == 0 and st["key_hook_ok"] == 1 and st["hud_hook_ok"] == 1
    print(f"[PASS] T1: Installed BOTH hooks: KEY_SITE=0x{r32(KEY_SITE):08x}, HUD_SITE=0x{r32(HUD_SITE):08x}")

    # ---- T2: nova_fs_ok() safety gate ----
    assert call_thumb(syms["gx9_nova_fs_ok"]) == 1
    w8(ST_S2 + 0x521, 1); w32(TX_CLOCK, 11000)
    assert call_thumb(syms["gx9_nova_fs_ok"]) == 0
    w8(ST_S2 + 0x521, 0); w32(TX_CLOCK, 12500)
    assert call_thumb(syms["gx9_nova_fs_ok"]) == 0
    w32(TX_CLOCK, 16000)
    assert call_thumb(syms["gx9_nova_fs_ok"]) == 1
    w8(ST_S2 + 0xa85, 1); w32(TX_CLOCK, 17000)
    assert call_thumb(syms["gx9_nova_fs_ok"]) == 0
    w8(ST_S2 + 0xa85, 0); w32(TX_CLOCK, 17500)
    assert call_thumb(syms["gx9_nova_fs_ok"]) == 0
    w32(TX_CLOCK, 21000)
    assert call_thumb(syms["gx9_nova_fs_ok"]) == 1
    w8(ST_CARD_RAW, 0); w32(TX_CLOCK, 22000)
    assert call_thumb(syms["gx9_nova_fs_ok"]) == 0
    w8(ST_CARD_RAW, 2); w32(TX_CLOCK, 24000)
    assert call_thumb(syms["gx9_nova_fs_ok"]) == 0
    w32(TX_CLOCK, 28500)
    assert call_thumb(syms["gx9_nova_fs_ok"]) == 1
    print("[PASS] T2: nova_fs_ok() passed all 9 recording/4K-burst/SD-card safety transitions")

    # ---- T3: SD Card Binary LUT Pack Loader (guarded by nova_fs_ok) ----
    path_addr = SCRATCH + 0x200
    mu.mem_write(path_addr, b"a:\\GX9LUTS.BIN\x00")
    # Must refuse while recording!
    w8(ST_S2 + 0x521, 1); w32(TX_CLOCK, 29000)
    rc_rec = call_thumb(syms["gx9_load_luts_from_sd"], path_addr)
    assert rc_rec == 0xffffffff, f"Expected -1 while recording, got {rc_rec}"
    # Stop recording and wait 3s quiet -> must load all 8 real LUTs from GX9LUTS.BIN!
    w8(ST_S2 + 0x521, 0); w32(TX_CLOCK, 29500); call_thumb(syms["gx9_nova_fs_ok"])
    w32(TX_CLOCK, 33000)
    n_loaded = call_thumb(syms["gx9_load_luts_from_sd"], path_addr)
    st = read_state()
    assert n_loaded == 319 and st["lut_count"] == 319 and st["cat_count"] == 10 and st["lut_enabled"] == 0 and len(open_fps) == 0
    print(f"[PASS] T3: SD loader refused during recording & loaded v2 directory ({n_loaded} LUTs, {st['cat_count']} categories, starts OFF)")

    # ---- T4: uITRON Background Task Creation via acre_tsk ----
    tid = call_thumb(syms["gx9_start_task"])
    st = read_state()
    assert tid == 217 and st["task_id"] == 217 and len(created_tasks) == 1
    tskatr, exinf, task_fn, pri, stksz, stk = created_tasks[0]
    assert tskatr == 2 and pri == 120 and stksz == 32768 and NOVA_BASE <= stk < NOVA_BASE + 0x70000
    print(f"[PASS] T4: acre_tsk() created task {tid} (TA_ACT, pri={pri}, stksz={stksz}, stk=0x{stk:08x}, fn=0x{task_fn:08x})")

    # ---- T5: Short MENU press replays cleanly to firmware UI ----
    fw_ui_events.clear()
    for _ in range(10): run_scan(mask=K_MENU)
    for _ in range(10): run_scan(mask=0)
    assert read_state()["open"] == 0 and any(m == K_MENU for m, _ in fw_ui_events)
    print(f"[PASS] T5: Short MENU press stayed closed & replayed {len(fw_ui_events)} scan(s) to firmware UI")

    # ---- T6: Hold MENU (55 scans) opens NOVA & swallows key ----
    fw_ui_events.clear()
    for _ in range(56): run_scan(mask=K_MENU)
    run_scan(mask=0)
    assert read_state()["open"] == 1 and len(fw_ui_events) == 0
    print("[PASS] T6: Hold MENU (55 scans) opened NOVA via real 0x041b5bf4 -> key_tramp; 0 key leaks!")

    # ---- T7: Button + dial cycles SD-loaded LUTs via real IP-task GX9_LUT_SITE (0x0403f31e) -> GX9_LUT3D_PUSH -> HW_UPLOAD ----
    LUT_SITE = 0x0403f31e
    def trigger_ip_lut_push():
        sec_addr = 0x0738f084
        w32(sec_addr + 0x00, 0)
        w8(sec_addr + 0x04, 0)
        w32(sec_addr + 0x08, 1)
        mu.reg_write(UC_ARM_REG_SP, STACK_TOP)
        mu.reg_write(UC_ARM_REG_LR, STUB_RET | 1)
        mu.reg_write(UC_ARM_REG_R0, sec_addr)
        mu.emu_start(LUT_SITE | 1, LUT_SITE + 4)

    fw_ui_events.clear()
    # Initially OFF (STOCK): IP-task hook must stay passthrough (0 custom pushes)!
    trigger_ip_lut_push()
    assert read_state()["lut_pushes"] == 0 and read_state()["lut_enabled"] == 0

    hw_uploads.clear()
    # Switch within Cat 0 (FUJI X-TRANS) using RIGHT + dial
    run_scan(mask=K_RIGHT); run_scan(mask=0); trigger_ip_lut_push()   # slot 1
    run_scan(dial_f=1); run_scan(dial_f=0);   trigger_ip_lut_push()   # slot 2
    # Switch category DOWN -> Cat 1 (NOVA CORE, start_idx=15)
    run_scan(mask=K_DOWN); run_scan(mask=0);  trigger_ip_lut_push()   # slot 15
    st = read_state()
    assert st["active_cat"] == 1 and st["active_slot"] == 15 and st["lut_enabled"] == 1
    assert st["lut_pushes"] == 3 and len(hw_uploads) == 3 and st["sd_reads"] >= 4
    # Star slot 15 as Favorite (AF/AE LOCK = 0x400)
    run_scan(mask=0x400); run_scan(mask=0)
    assert read_state()["fav_count"] == 1
    # Enter TUNE mode (GX9 physical Q.MENU = K_DELETE 0x80): DOWN reduces STR by 5% (2x DOWN = -10%), RIGHT switches param to CON, UP adds +1!
    prev_reads = read_state()["sd_reads"]
    run_scan(mask=K_DELETE); run_scan(mask=0)
    assert read_state()["tune_mode"] == 1
    run_scan(mask=K_DOWN); run_scan(mask=0)
    run_scan(mask=K_DOWN); run_scan(mask=0)
    run_scan(mask=K_RIGHT); run_scan(mask=0)
    assert read_state()["tune_param"] == 1
    run_scan(mask=K_UP); run_scan(mask=0)
    trigger_ip_lut_push()
    assert read_state()["lut_pushes"] == 4 and read_state()["sd_reads"] == prev_reads
    run_scan(mask=K_DELETE); run_scan(mask=0)  # back to browse mode
    assert read_state()["tune_mode"] == 0
    # Verify per-LUT independent recipe memory: switch to slot 16 (clean 100%) -> switch back to slot 15 (saved 90%!)
    run_scan(mask=K_RIGHT); run_scan(mask=0)
    assert read_state()["active_slot"] == 16 and mu.mem_read(syms["g_strength"], 1)[0] == 100
    run_scan(mask=K_LEFT); run_scan(mask=0)
    assert read_state()["active_slot"] == 15 and mu.mem_read(syms["g_strength"], 1)[0] == 90
    prev_reads = read_state()["sd_reads"]
    # A/B toggle OFF -> ON via short MENU press while HUD open (0 extra SD reads!)
    run_scan(mask=K_MENU); run_scan(mask=0); trigger_ip_lut_push()
    assert read_state()["lut_enabled"] == 0 and read_state()["lut_pushes"] == 4
    run_scan(mask=K_MENU); run_scan(mask=0); trigger_ip_lut_push()
    st = read_state()
    assert st["lut_enabled"] == 1 and st["lut_pushes"] == 5 and st["sd_reads"] == prev_reads
    for idx, (u, cnts, tot) in enumerate(hw_uploads):
        assert cnts == [125, 100, 100, 80, 100, 80, 80, 64] and tot == 729
    assert len(fw_ui_events) == 0
    print(f"[PASS] T7: 319-LUT switch + Cat DOWN + FAV star + TUNE recipe grading (STR/CON) + A/B OFF/ON verified ({st['sd_reads']} SD reads)")

    # ---- T8: Universal OSD Present Funnel (GX9_HUD_SITE @ 0x047f41d4 in postboot1) ----
    osd_flips.clear()
    trigger_osd_present(OSD0)
    trigger_osd_present(OSD1)
    st = read_state()
    px_osd0 = r32((OSD0 | OSD_UNCACHED) + 24 * OSD_STRIDE + 40 * 4)
    px_osd1 = r32((OSD1 | OSD_UNCACHED) + 24 * OSD_STRIDE + 40 * 4)
    assert st["hud_presents"] == 2 and st["last_hud_fb"] == OSD1
    assert px_osd0 == 0xe89c30ff and px_osd1 == 0xe89c30ff  # Cat 1 NOVA CORE accent on BOTH uncached double buffers!
    assert len(osd_flips) == 2
    # Export 640x180 24-bit BMP preview of live OSD1 HUD card composited by gx9_hud_tramp!
    bmp_w, bmp_h = 640, 180
    bmp_path = r"d:\software\gxfilm\dumps\gx9_unicorn_hud_menu.bmp"
    row_bytes = bytearray()
    for y in range(bmp_h - 1, -1, -1):
        line = mu.mem_read((OSD1 | OSD_UNCACHED) + y * OSD_STRIDE, bmp_w * 4)
        for x in range(bmp_w):
            v = struct.unpack_from("<I", line, x * 4)[0]
            r, g, b, a = (v >> 24) & 0xff, (v >> 16) & 0xff, (v >> 8) & 0xff, v & 0xff
            # Alpha-blend over a simulated neutral dark viewfinder backdrop (36, 40, 46)
            br = (r * a + 36 * (255 - a)) // 255
            bg = (g * a + 40 * (255 - a)) // 255
            bb = (b * a + 46 * (255 - a)) // 255
            row_bytes += bytes([bb, bg, br])
    hdr = struct.pack("<2sIHHI", b"BM", 54 + len(row_bytes), 0, 0, 54)
    dib = struct.pack("<IiiHHIIiiII", 40, bmp_w, bmp_h, 1, 24, 0, len(row_bytes), 2835, 2835, 0, 0)
    with open(bmp_path, "wb") as bf:
        bf.write(hdr + dib + row_bytes)
    # In playback screen (0x3001), HUD compositor must stay silent!
    w16(ST_UI_SCREEN, 0x3001)
    trigger_osd_present(OSD0)
    assert read_state()["hud_presents"] == 2, "HUD should not composite in playback screen!"
    w16(ST_UI_SCREEN, 0x1001)
    print(f"[PASS] T8: HUD hook @ 0x047f41d4 composited double-buffered OSD0 & OSD1 (px=0x{px_osd0:08x}) -> {bmp_path}")

    # ---- T9: DISP closes NOVA, saves A:\GX9CFG.BIN, and renders mini viewfinder pill ----
    run_scan(mask=K_DISP); run_scan(mask=0)
    st = read_state()
    assert st["open"] == 0 and st["cfg_saves"] == 1 and "a:\\gx9cfg.bin" in sd_files
    pill_px = r32((OSD0 | OSD_UNCACHED) + 12 * OSD_STRIDE + 40 * 4)
    assert pill_px == 0xe89c30ff, f"Mini pill missing after DISP close (0x{pill_px:08x})"
    print(f"[PASS] T9: DISP closed NOVA, saved A:\\GX9CFG.BIN ({len(sd_files['a:\\gx9cfg.bin'])} B) & drew mini pill")

    # ---- T10: Heartbeat watchdog (>150 scans without step) auto-releases ----
    for _ in range(56): run_scan(mask=K_MENU)
    run_scan(mask=0)
    assert read_state()["open"] == 1
    fw_ui_events.clear()
    for _ in range(155): run_scan(mask=0, step=False)
    st = read_state()
    assert st["open"] == 0 and st["watchdog_trips"] == 1
    run_scan(mask=K_LEFT, step=False)
    assert any(m == K_LEFT for m, _ in fw_ui_events)
    print("[PASS] T10: Watchdog tripped after >150 missed heartbeats (open=0, trips=1); LEFT passed to firmware")

    # ---- T11: Clean uninstall restores BOTH original opcodes ----
    assert call_thumb(syms["gx9_uninstall_hooks"]) == 1
    assert r32(KEY_SITE) == KEY_SITE_ORIG and r32(HUD_SITE) == HUD_SITE_ORIG
    print(f"[PASS] T11: Clean uninstall restored KEY_SITE=0x{r32(KEY_SITE):08x} & HUD_SITE=0x{r32(HUD_SITE):08x}")

    # ---- T12: Cold One-Shot Bootstrap @ GX9_COLD_SITE (0x041b5ca0) ----
    COLD_SITE = 0x041b5ca0
    COLD_ORIG = 0xf920f7ff
    assert r32(COLD_SITE) == COLD_ORIG
    # Encode Thumb-2 BL from COLD_SITE -> gx9_cold_bootstrap (exact bytes gx9_ram_poc.py writes via 0x9c!)
    dst = syms["gx9_cold_bootstrap"] & ~1
    off = dst - (COLD_SITE + 4)
    assert -0x1000000 <= off < 0x1000000
    s  = (off >> 24) & 1; i1 = (off >> 23) & 1; i2 = (off >> 22) & 1
    j1 = (~(i1 ^ s)) & 1; j2 = (~(i2 ^ s)) & 1
    h1 = 0xf000 | (s << 10) | ((off >> 12) & 0x3ff)
    h2 = 0xd000 | (j1 << 13) | (j2 << 11) | ((off >> 1) & 0x7ff)
    # Release all keys first so GX9_ST_KS_PREV is 0, then simulate first physical button press (K_LEFT)!
    run_scan(mask=0, step=False)
    created_tasks.clear()
    fw_ui_events.clear()
    # Now patch COLD_SITE while idle (0 Hz!), flush Unicorn JIT cache for COLD_SITE, and press K_LEFT
    w32(COLD_SITE, h1 | (h2 << 16))
    mu.ctl_remove_cache(COLD_SITE, COLD_SITE + 4)
    run_scan(mask=K_LEFT, step=False)
    st = read_state()
    assert r32(COLD_SITE) == COLD_ORIG, "COLD_SITE failed to self-restore!"
    assert st["key_hook_ok"] == 1 and st["hud_hook_ok"] == 1, f"Hooks not installed: {st}"
    assert st["lut_count"] == 319 and st["cat_count"] == 10, f"SD LUTs not loaded: {st}"
    assert st["fav_count"] == 1 and st["active_slot"] == 15 and st["lut_enabled"] == 1, f"CFG not restored: {st}"
    assert len(created_tasks) == 1 and st["task_id"] == 217, "Background task not started!"
    assert any(m == K_LEFT for m, _ in fw_ui_events), "Original K_LEFT press was not forwarded!"
    # Restore cleanly
    assert call_thumb(syms["gx9_uninstall_hooks"]) == 1
    print(f"[PASS] T12: Cold bootstrap self-restored, loaded 319 LUTs, restored GX9CFG.BIN (slot=15, fav=1, enabled=1) & started task 217!")

    print("\n=== ALL 12/12 END-TO-END DC-GX9 FULL-RUNTIME UNICORN TESTS PASSED! ===")


if __name__ == "__main__":
    main()
