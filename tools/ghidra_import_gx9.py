# -*- coding: utf-8 -*-
# Ghidra Python script: Import verified Panasonic DC-GX9 (MC282, v1.5 / 0x0151) symbols & comments.
#
# Usage in Ghidra:
#   1. Import `gx9_v15_program_0x03e80000.bin` as Raw Binary:
#        Language: ARM:LE:32:Cortex (ARMv7-A)
#        Base Address: 0x03e80000
#   2. (Optional) Add `gx9_v15_postboot1_0x04800000.bin` to the same program via
#      File -> Add To Program... at Base Address 0x04800000.
#   3. Open Window -> Script Manager -> run `ghidra_import_gx9.py`.
#
# @category Panasonic.GX9
# @author gxfilm (NOVA GX9 Porting Project)

from ghidra.program.model.symbol import SourceType
from ghidra.program.model.listing import CodeUnit
from ghidra.app.cmd.disassemble import ArmDisassembleCommand

# (address, name, mode: 'T'=Thumb | 'A'=ARM | 'D'=Data, comment)
GX9_SYMBOLS = [
    # ---- Identity & Memory Landmarks ----
    (0x03F1C020, "s_DC_GX9", "D", 'Model string: "DC-GX9"'),
    (0x03F1C040, "s_GX9_PREFIX", "D", 'Firmware prefix string: "GX9__"'),
    (0x03F60002, "g_gx9_fw_version_u16", "D", "Firmware version u16: 0x0151 (v1.5, matches UPD header)"),
    (0x04077110, "s_MC282_1", "D", 'Model code string: "MC282"'),
    (0x041B612C, "gx9_build_identity_struct", "T", "Builds camera identity struct: DC-GX9 / GX9__ / MC282 / 0x0151 (Unicorn verified)"),
    (0x041B6170, "s_MC282_2", "D", 'Model code string: "MC282" (used by gx9_build_identity_struct)'),
    (0x0475022C, "s_ThreadX_Banner", "D", '"ThreadX SMP/Cortex-A7/RVDS Version G5.6.1.5.1 / v2.0rel2.6"'),

    # ---- Crypto / Updater Landmarks ----
    (0x04015264, "updater_ecdsa_verify_caller1", "T", "Updater verification xref -> 0x04622bec"),
    (0x040158A0, "updater_ecdsa_verify_caller2", "T", "Updater verification xref -> 0x04622c48"),
    (0x04554A10, "g_p256_prime_le", "D", "NIST P-256 prime p (32 bytes, LE)"),
    (0x04554A70, "g_p256_generator_le", "D", "NIST P-256 generator G (64 bytes, LE)"),
    (0x0461F8DC, "g_aes_sbox_256", "D", "Standard 256-byte AES S-box (xref @ 0x0402bf6c)"),
    (0x04622BAA, "g_panasonic_ecdsa_pubkey_le", "D", "Official Panasonic 64-byte ECDSA P-256 public key (LE, verified on curve)"),
    (0x04622C3C, "g_panasonic_ecdsa_desc", "D", '{ ptr "ecdsa-p256", len 0x40, ptr g_panasonic_ecdsa_pubkey_le }'),

    # ---- Photo Style & Venus Engine Colour Tables (100% same binary format as GX80) ----
    (0x044CB4BC, "g_venus_gamma_records", "D", "42-byte (stride 0x2a) Venus Engine gamma curve records"),
    (0x044CB940, "g_pstyle_row_table", "D", "Photo Style gamma pointer rows (stride 0x18)"),
    (0x044CBEC0, "g_colour_family_table", "D", "16-axis colour family records (stride 0x13e)"),

    # ---- Hardware 3D LUT (9x9x9 YCbCr) Pipeline (identical section layout to GX80, offset 0x205c) ----
    (0x0403E828, "gx9_lut3d_pack_init", "T", "Init 8 sub-lattice descriptors: counts (125,100,100,80,100,80,80,64) (Unicorn verified)"),
    (0x0403E870, "gx9_lut3d_get_sec", "T", "Returns image_struct + 0x205c (GX80 equiv offset was 0x14e4)"),
    (0x0403E87E, "gx9_lut3d_writer", "T", "Hardware 3D LUT push writer (mode=7 custom, calls gx9_lut3d_sig_cmp & gx9_lut3d_hw_upload)"),
    (0x0403E990, "gx9_lut3d_push", "T", "Hardware 3D LUT push wrapper (takes sec = image + 0x205c; GX80 equiv 0xe6082, Unicorn verified)"),
    (0x0403E9DA, "gx9_chroma_sat_scaler", "T", "Chroma saturation gain scaler (image + 0x99a..0x9a0, 128=1.0)"),
    (0x04040D00, "gx9_lut3d_hw_ctrl", "T", "Hardware 3D LUT control register setter"),
    (0x04040D0C, "gx9_lut3d_hw_trig", "T", "Hardware 3D LUT trigger"),
    (0x04040D18, "gx9_lut3d_hw_upload", "T", "Hardware 3D LUT 8-sublattice table upload"),
    (0x040505CA, "gx9_lut3d_init_5slots", "T", "Initializes 5 x 729-node (2916 B) 3D LUT slots"),
    (0x0423C628, "gx9_lut3d_sig_cmp", "T", "8-byte 3D LUT signature comparator (+0xb70; ignores byte 3) (Unicorn verified)"),

    # ---- File System APIs (C-style wrappers + Raw Panasonic FS) ----
    (0x03F9DC88, "fw_fopen", "T", 'void *fw_fopen(const char *path, const char *mode); mode: "r","r+","w","w+"'),
    (0x03F9DCE8, "fw_fclose", "T", "int fw_fclose(void *fp); 0=ok, -1=err"),
    (0x03F9DD02, "fw_fread", "T", "u32 fw_fread(void *buf, u32 len, void *fp); returns bytes read"),
    (0x03F9DD28, "fw_fwrite", "T", "u32 fw_fwrite(const void *buf, u32 len, void *fp); returns bytes written"),
    (0x03F9DD4E, "fw_fseek", "T", "int fw_fseek(void *fp, int off, int origin); origin 1=SET, 4=END, else CUR (Unicorn verified)"),
    (0x03F9DD94, "fw_ftell", "T", "int fw_ftell(void *fp); returns pos or -1"),
    (0x03F9DDB2, "fw_fsize", "T", "int fw_fsize(void *fp); returns size or -1"),
    (0x03F9DDD6, "fw_fexists", "T", "Checks if path exists by opening read-only via fs_raw_open"),
    (0x04178700, "fs_raw_open", "T", "Low-level Panasonic FS open"),
    (0x04178836, "fs_raw_close", "T", "Low-level Panasonic FS close"),
    (0x04178928, "fs_raw_read", "T", "Low-level Panasonic FS read"),
    (0x041789EA, "fs_raw_write", "T", "Low-level Panasonic FS write"),
    (0x04178B0A, "fs_raw_seek", "T", "Low-level Panasonic FS seek"),
    (0x04178B98, "fs_raw_tell", "T", "Low-level Panasonic FS tell"),
    (0x0417988A, "fs_raw_size", "T", "Low-level Panasonic FS size"),

    # ---- uITRON / ThreadX Kernel APIs ----
    (0x03FC2820, "acre_tsk", "T", "int acre_tsk(const T_CTSK *pk); stksz>=0xc8, pri 1..511"),
    (0x03FC2A24, "uitron_cre_tsk_internal", "T", "Internal task creation helper called by acre_tsk & cre_tsk"),
    (0x03FC2B18, "cre_tsk", "T", "int cre_tsk(ID tskid, const T_CTSK *pk)"),
    (0x03FC2C08, "del_tsk", "T", "int del_tsk(ID tskid); requires TCB state==TTS_DMT(0x10)"),
    (0x0405E618, "sta_tsk", "T", "int sta_tsk(ID tskid, VP_INT stacd)"),
    (0x04074DD8, "uitron_task_wait_core", "T", "Internal ThreadX/uITRON sleep/wait scheduler helper called by dly_tsk"),
    (0x041B2F34, "dly_tsk", "T", "int dly_tsk(u32 ticks); alias os_sleep_ms; sets [tcb+0x4c]=ticks+1"),
    (0x041BA116, "uitron_get_tcb_by_id", "T", "TCB *uitron_get_tcb_by_id(ID tskid); tskid 0 = current task"),
    (0x041D903E, "wup_tsk", "T", "int wup_tsk(ID tskid); checks [tcb+0xf4] wupcnt < 0xff"),
    (0x041FA040, "get_pri", "T", "int get_pri(ID tskid, int *p_tskpri); reads [tcb+0x2c] (Unicorn verified)"),
    (0x0420A77C, "chg_pri", "T", "int chg_pri(ID tskid, int tskpri); pri==0 uses [tcb+0xdc] init_pri"),
    (0x042689D4, "_tx_timer_create", "T", "ThreadX SMP internal timer create"),
    (0x04268A50, "_tx_timer_delete", "T", "ThreadX SMP internal timer delete"),
    (0x043197F4, "_tx_timer_interrupt", "A", "ThreadX SMP timer tick ISR (Core 0 only); increments _tx_timer_system_clock @ 0x05ed1bf4 (Unicorn verified)"),

    # ---- uITRON Variable Memory Pool (MPL) APIs ----
    (0x03F70104, "cre_mpl", "T", "int cre_mpl(ID mplid, const T_CMPL *pk_cmpl)"),
    (0x0407F50C, "ref_mpl", "T", "int ref_mpl(ID mplid, T_RMPL *pk_rmpl); fills {wtskid, fmplsz, fblksz} (Unicorn verified)"),
    (0x04083F7A, "tget_mpl", "T", "int tget_mpl(ID mplid, UINT blksz, VP *p_blk, TMO tmout)"),
    (0x0408AE60, "get_mpl", "T", "int get_mpl(ID mplid, UINT blksz, VP *p_blk); blocking (tmout=-1)"),
    (0x040B27D0, "rel_mpl", "T", "int rel_mpl(ID mplid, VP blk); calls _tx_byte_release @ 0x04204ef0"),
    (0x040DDD3C, "pget_mpl", "T", "int pget_mpl(ID mplid, UINT blksz, VP *p_blk); non-blocking (tmout=0)"),
    (0x04204EF0, "_tx_byte_release", "T", "ThreadX byte-pool block release ('BYTE' magic check)"),
    (0x0426894C, "_tx_byte_pool_create", "T", "ThreadX byte-pool create"),

    # ---- Dual-Bank EEPROM / Settings RAM Mirror ----
    (0x03EA0000, "g_eeprom_mirror_bank_a", "D", "128 KiB Live EEPROM/Settings Mirror Bank A (_PANA @ 0x03eb5aa0)"),
    (0x03EC0000, "g_eeprom_mirror_bank_b", "D", "128 KiB Live EEPROM/Settings Mirror Bank B (_PANA @ 0x03ed5aa0, 99.96% mirror)"),

    # ---- ARMv7-A Cache, IRQ & Low-Level Primitives ----
    (0x041B1C30, "irq_restore", "A", "void irq_restore(u32 state) [ARM mode]"),
    (0x041B1CB4, "fw_memcpy", "A", "void *fw_memcpy(void *dst, const void *src, u32 n) [ARM mode] (Unicorn verified)"),
    (0x0432643C, "uitron_in_isr", "A", "u32 uitron_in_isr(void) [ARM mode]; non-zero inside ISR context"),
    (0x04326468, "irq_lock", "A", "u32 irq_lock(void) [ARM mode]; returns previous CPSR state"),
    (0x04326778, "dcache_clean_invalidate", "A", "void dcache_clean_invalidate(void *addr, u32 len) [ARM mode]"),
    (0x0432688C, "dcache_clean", "A", "void dcache_clean(void *addr, u32 len) [ARM mode]"),
    (0x043269A0, "icache_invalidate_all", "A", "void icache_invalidate_all(void) [ARM mode]"),

    # ---- OSD Display & Key Input Landmarks ----
    (0x0405F50E, "AVIO_PLANE_SetOsdDisplaySource", "T", "Venus Engine VOU OSD plane source setter (out, layer, h, v, hsize, vsize, addr)"),
    (0x04142026, "gx9_key_btn_handler", "T", "Key button event handler (reads [r0+0x04]; callers 0x4142156/23e0/273a/ab82/acf4)"),
    (0x04142D5C, "gx9_key_dial_handler", "T", "Control dial event handler (reads [r0+0x30] & 0x0c000000; callers 0x414408c/46e8)"),
    (0x0414B122, "shell_cmd_key_inject_loop", "T", "Key name lookup loop (116 entries @ g_gx9_key_name_table) -> msg via 0x0426be88"),
    (0x045563C0, "g_gx9_key_name_table", "D", "116-entry {u32 bitmask, const char *name} hardware key table (KEY_LEFT..KEY_FN5, dials)"),

    # ---- postboot1 (0x04800000) Photo Style / WB / Film Grain & DMP EGL/OpenVG Landmarks ----
    (0x047F6D3E, "egl_get_thread_state", "T", "Returns global EGL state (0x07e67774 + 0x1c = 0x07e67790)"),
    (0x047F79B2, "eglCreateWindowSurface", "T", "DMP OpenVG/EGL eglCreateWindowSurface"),
    (0x047F9902, "eglGetCurrentSurface", "T", "DMP OpenVG/EGL eglGetCurrentSurface"),
    (0x047F9C64, "eglSwapBuffers", "T", "DMP OpenVG/EGL eglSwapBuffers — OSD0=0x09a2c800, OSD1=0x09db0800 (1280x720 stride 5120, uncached +0x10000000)"),
    (0x0496421C, "pb1_MakeYCParam_wb_ref", "D", "Literal ref to MakeYCParam WB debug string in postboot1"),
    (0x04964A9C, "s_pb1_FilmMode_Grain", "D", "postboot1 string: prm.effect.ucFilmMode_Set[M_FILMMODE_ADJ_GRAIN_EFFECT]"),
    (0x049F3830, "s_pb1_MakeYCParam_WB", "D", "postboot1 string: MakeYCParam unWBKSet / nWBAdjust_AB / nWBAdjust_GM"),
    (0x04BC4320, "g_pb1_egl_proc_table", "D", "DMP OpenVG/EGL eglGetProcAddress table (eglSwapBuffers=0x047f9c64, eglCreateWindowSurface=0x047f79b2)"),
]


def run():
    mem = currentProgram.getMemory()
    sym_tbl = currentProgram.getSymbolTable()
    listing = currentProgram.getListing()
    applied = 0
    skipped = 0

    for addr_int, name, mode, comment in GX9_SYMBOLS:
        addr = toAddr(addr_int)
        if not mem.contains(addr):
            skipped += 1
            continue

        # Create label
        try:
            sym_tbl.createLabel(addr, name, SourceType.USER_DEFINED)
        except Exception as e:
            printerr("Label failed at 0x%08x (%s): %s" % (addr_int, name, e))

        # Disassemble & create function if code
        if mode in ("T", "A"):
            is_thumb = (mode == "T")
            cmd = ArmDisassembleCommand(addr, None, is_thumb)
            cmd.applyTo(currentProgram, monitor)
            if getFunctionAt(addr) is None:
                createFunction(addr, name)

        # Add plate comment
        listing.setComment(addr, CodeUnit.PLATE_COMMENT, comment)
        applied += 1

    println("[gxfilm] Imported %d DC-GX9 v1.5 symbols (%d skipped because memory block not loaded)." % (applied, skipped))


run()
