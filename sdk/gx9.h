/* DC-GX9 (MC282, firmware v1.5 / 0x0151) SDK — verified offline from live RAM dump at 0x03e80000.
 *
 * WARNING: RESEARCH DRAFT — DO NOT FLASH OR RUN ON A CAMERA WITHOUT FULL UNICORN EMULATION
 * AND ORIGINAL-BYTE VERIFICATION.
 */
#pragma once

typedef unsigned int   u32;
typedef unsigned short u16;
typedef unsigned char  u8;

#define FW(ret, name, addr, ...) static ret (* const name)(__VA_ARGS__) = (ret (*)(__VA_ARGS__))((addr) | 1)

/* ---- Verified Memory Map & Identity Landmarks (DC-GX9 v1.5 / MC282) ---- */
#define GX9_PROGRAM_BASE        0x03e80000u   /* 9,895,936 B (0x00970000), Cortex-A7 SMP */
#define GX9_PROGRAM_SIZE        0x00970000u
#define GX9_MODEL_STR           0x03f1c020u   /* "DC-GX9" */
#define GX9_FW_PREFIX_STR       0x03f1c040u   /* "GX9__" */
#define GX9_VERSION_WORD_ADDR   0x03f60002u   /* u16: 0x0151 for firmware v1.5 (matches UPD header) */
#define GX9_MC282_STR_1         0x04077110u   /* "MC282" */
#define GX9_MC282_STR_2         0x041b6170u   /* "MC282" (used by identity builder @ 0x041b612c) */
#define GX9_THREADX_BANNER      0x0475022cu   /* "ThreadX SMP/Cortex-A7/RVDS Version G5.6.1.5.1 / v2.0rel2.6" */

/* ---- Verified Crypto / Updater Landmarks ---- */
#define GX9_P256_PRIME_LE       0x04554a10u   /* NIST P-256 prime p (LE) */
#define GX9_P256_GEN_LE         0x04554a70u   /* NIST P-256 generator G (LE, 64 B) */
#define GX9_AES_SBOX            0x0461f8dcu   /* Standard 256-byte AES S-box (xref @ 0x0402bf6c) */
#define GX9_ECDSA_PUBKEY_LE     0x04622baau   /* Official Panasonic 64-byte ECDSA P-256 public key (LE) */
#define GX9_ECDSA_DESC          0x04622c3cu   /* { ptr "ecdsa-p256", len 0x40, ptr 0x04622baa } */

/* ---- Verified Photo Style & Colour Pipeline Tables (100% same binary format as GX80!) ---- */
#define GX9_GAMMA_REC_SAMPLE    0x044cb4bcu   /* 42-byte Venus Engine gamma curve records (stride 0x2a) */
#define GX9_PSTYLE_ROW_TABLE    0x044cb940u   /* Photo Style gamma pointer rows (stride 0x18) */
#define GX9_COLOUR_FAMILY_BASE  0x044cbec0u   /* 0x13e-byte 16-axis colour family records (stride 0x13e) */

/* ---- Verified Hardware 3D LUT (9x9x9 YCbCr) & ISP Cascade Pipeline (100% same offsets as GX80!) ---- */
#define GX9_IMAGE_STRUCT_0      0x0738d028u   /* Global Venus Engine image struct unit 0 (0x0405056c(0); unit 1 @ 0x0739d888) */
#define GX9_LUT3D_SEC_OFFSET    0x14e4u       /* Offset inside image struct (matches GX80! 0x0403f318: r4 + 0x14e4) */
#define GX9_LUT3D_TAIL_OFFSET   0x205cu       /* 0x14e4 + 0xb78 tail sub-block returned by 0x0403e870 */
#define GX9_LUT3D_SECTION_0     0x0738e50cu   /* Live 9x9x9 3D LUT section unit 0 = 0x0738d028 + 0x14e4 (real-HW verified!) */
#define GX9_ISP_SITE            0x0403f042u   /* Master ISP push hook site: bl #0x0404051c (r0 = r4 = image struct base!) */
#define GX9_ISP_SITE_ORIG       0xfa6bf001u   /* Original 32-bit Thumb-2 opcode at GX9_ISP_SITE */
#define GX9_ISP_WB1_FN          0x0404051cu   /* Original WB #1 hardware push wrapper called at GX9_ISP_SITE */
#define GX9_WB_OFF_0            0x010u        /* Linear RGB WB gain bank 0 (4 x u16: B, Gb, Gr, R; 1024=1.0, max 0x1fff) */
#define GX9_WB_OFF_1            0x02eu        /* Linear RGB WB gain bank 1 (4 x u16) */
#define GX9_WB_OFF_2            0x044u        /* Linear RGB WB gain bank 2 (4 x u16) */
#define GX9_WB_BASE_OFF         0x04cu        /* Untouched pristine WB gain copy (4 x u16: B, Gb, Gr, R) */
#define GX9_TONE_EN_OFF         0x05cu        /* Tone curve enable section (+0x60 bank1, +0x64 bank2) */
#define GX9_TONE_REC_OFF        0x068u        /* Tone curve 28-segment data (+0x6c widths, +0xa4 bank1, +0xdc bank2) */
#define GX9_CHROMA_SAT_OFF      0x800u        /* 4-channel chroma saturation gains (+0x804..+0x80a, 128=1.0, max 255) */
#define GX9_LUT3D_PACK_INIT     0x0403e828u   /* Initializes 8 sub-lattice descriptors: counts (125,100,100,80,100,80,80,64) */
#define GX9_LUT3D_GET_SEC       0x0403e870u   /* Returns image_struct + 0x205c */
#define GX9_LUT3D_WRITER        0x0403e87eu   /* Hardware 3D LUT push writer (mode 7 custom, sig compare @ 0x0423c628) */
#define GX9_LUT3D_PUSH          0x0403e990u   /* Hardware 3D LUT push wrapper (takes sec = image + 0x14e4; GX80 equiv 0xe6082) */
#define GX9_LUT_SITE            0x0403f31eu   /* Universal IP-task 3D LUT hook site: bl #0x0403e990 (live view + stills!) */
#define GX9_LUT_SITE_ORIG       0xfb37f7ffu   /* Original 32-bit Thumb-2 opcode at GX9_LUT_SITE */
#define GX9_LUT3D_HW_CTRL       0x04040d00u   /* Hardware 3D LUT control register push */
#define GX9_LUT3D_HW_TRIG       0x04040d0cu   /* Hardware 3D LUT trigger */
#define GX9_LUT3D_HW_UPLOAD     0x04040d18u   /* Hardware 3D LUT 8-sublattice DMA/MMIO table upload */
#define GX9_LUT3D_CACHED_SIG    0x06359738u   /* Cached 8-byte signatures [2][8] (unit 0 & 1) */
#define GX9_LUT3D_CACHED_MODE   0x05ece76cu   /* Cached 3D LUT mode [2] (unit 0 & 1) */
#define GX9_LUT3D_ROM_TABLE     0x04693244u   /* Built-in ROM 3D LUT descriptor table */
#define GX9_CHROMA_SAT_SCALER   0x0403e9dau   /* Chroma saturation gain scaler (image + 0x99a..0x9a0, 128=1.0) */
#define GX9_LUT3D_SIG_CMP       0x0423c628u   /* 8-byte 3D LUT signature comparator (+0xb70) */
#define GX9_LUT3D_INIT_5SLOTS   0x040505cau   /* Initializes 5 x 729-node (2916 B) 3D LUT slots */

/* ---- Verified File System APIs (Thumb; standard C-style wrappers + low-level Panasonic FS) ---- */
FW(void *, fw_fopen,  0x03f9dc88u, const char *path, const char *mode); /* mode: "r", "r+", "w", "w+"; NULL on err */
FW(int,    fw_fclose, 0x03f9dce8u, void *fp);                           /* 0 = ok, -1 = err */
FW(u32,    fw_fread,  0x03f9dd02u, void *buf, u32 len, void *fp);       /* returns bytes read */
FW(u32,    fw_fwrite, 0x03f9dd28u, const void *buf, u32 len, void *fp); /* returns bytes written */
FW(int,    fw_fseek,  0x03f9dd4eu, void *fp, int off, int origin);      /* origin: 1=SET, 4=END, else CUR; 0=ok, -1=err */
FW(int,    fw_ftell,  0x03f9dd94u, void *fp);                           /* returns pos or -1 */
FW(int,    fw_fsize,  0x03f9ddb2u, void *fp);                           /* returns size or -1 */
/* Low-level Panasonic FS primitives called by the wrappers above: */
#define GX9_FS_RAW_OPEN         0x04178700u
#define GX9_FS_RAW_CLOSE        0x04178836u
#define GX9_FS_RAW_READ         0x04178928u
#define GX9_FS_RAW_WRITE        0x041789eau
#define GX9_FS_RAW_SEEK         0x04178b0au
#define GX9_FS_RAW_TELL         0x04178b98u
#define GX9_FS_RAW_SIZE         0x0417988au

/* ---- Verified uITRON / ThreadX Kernel APIs (Thumb unless noted) ---- */
typedef struct { u32 tskatr; u32 exinf; void (*task)(u32 exinf); u32 itskpri; u32 stksz; void *stk; } T_CTSK;
#define TA_ACT 2
FW(int,  acre_tsk,    0x03fc2820u, const T_CTSK *pk); /* verified: stksz>=0xc8, pri 1..511, calls 0x03fc2a24 */
FW(int,  cre_tsk,     0x03fc2b18u, int tskid, const T_CTSK *pk);
FW(int,  del_tsk,     0x03fc2c08u, int tskid);
FW(int,  sta_tsk,     0x0405e618u, int tskid, u32 stacd);
FW(int,  dly_tsk,     0x041b2f34u, u32 ticks);        /* verified: TTW_DLY=2, sets [tcb+0x4c]=ticks+1, calls 0x04074dd8 */
FW(void, os_sleep_ms, 0x041b2f34u, u32 ms);           /* alias of dly_tsk */
FW(int,  wup_tsk,     0x041d903eu, int tskid);
FW(int,  get_pri,     0x041fa040u, int tskid, int *pri); /* verified in Unicorn: reads [tcb+0x2c], rejects TTS_DMT(0x10) */
FW(int,  chg_pri,     0x0420a77cu, int tskid, int pri);  /* verified: pri==0 uses [tcb+0xdc] init_pri */
#define GX9_UITRON_GET_TCB      0x041ba116u           /* TCB *get_tcb_by_id(int tskid); tskid 0 = self */
#define GX9_UITRON_MAX_TSKID    0x05ecab44u           /* u32 global max task ID */
#define GX9_TX_TIMER_ISR        0x043197f4u           /* ThreadX SMP _tx_timer_interrupt (ARM, Core 0 only) */
#define GX9_TX_SYSTEM_CLOCK     0x05ed1bf4u           /* ThreadX SMP _tx_timer_system_clock (u32 tick counter, Unicorn verified) */
#define GX9_TX_SYSTEM_STATE     0x05ed1bf8u           /* ThreadX SMP _tx_thread_system_state (ISR nesting depth) */
#define GX9_TX_TIMER_LIST_START 0x05ed1c00u
#define GX9_TX_TIMER_LIST_END   0x05ed1c04u
#define GX9_TX_TIMER_CUR_PTR    0x05ed1c08u
static inline u32 sys_ticks(void) { return *(volatile u32 *)GX9_TX_SYSTEM_CLOCK; }

/* ---- Verified uITRON Variable Memory Pool (MPL) APIs (Thumb) ---- */
typedef struct { u32 wtskid; u32 fmplsz; u32 fblksz; } T_RMPL;
FW(int,  cre_mpl,     0x03f70104u, int mplid, const void *pk_cmpl);
FW(int,  ref_mpl,     0x0407f50cu, int mplid, T_RMPL *pk_rmpl);  /* verified in Unicorn: {wtskid, fmplsz, fblksz} */
FW(int,  tget_mpl,    0x04083f7au, int mplid, u32 blksz, void **p_blk, int tmout);
FW(int,  get_mpl,     0x0408ae60u, int mplid, u32 blksz, void **p_blk);
FW(int,  pget_mpl,    0x040ddd3cu, int mplid, u32 blksz, void **p_blk); /* non-blocking (tmout=0) */
FW(int,  rel_mpl,     0x040b27d0u, int mplid, void *blk);        /* calls _tx_byte_release @ 0x04204ef0 */
#define GX9_UITRON_MAX_MPLID    0x05ecab5cu                      /* u32 global max MPL pool ID */

/* ---- Verified Dual-Bank EEPROM / Settings RAM Mirror (archived read-only) ---- */
#define GX9_EEPROM_MIRROR_A     0x03ea0000u           /* 128 KiB Bank A ("_PANA"/"PANA" @ 0x03eb5aa0) */
#define GX9_EEPROM_MIRROR_B     0x03ec0000u           /* 128 KiB Bank B ("_PANA"/"PANA" @ 0x03ed5aa0; 99.96% mirror) */
#define GX9_EEPROM_PANA_A       0x03eb5aa0u
#define GX9_EEPROM_PANA_B       0x03ed5aa0u

/* ---- Verified Read-Only NAND Logical Partition Reader (B1 audited; ZERO write symbols!) ----
 * Logical address formula: logical = (UPD_Dest - 0x00c40000) + 0x40000000
 *   0x40000000 = postboot1..5 (0x00c40000..0x01800000)
 *   0x40da0000 = eep_ow_a  (128 KiB), 0x40dc0000 = eep_ow_b (128 KiB)
 *   0x40de0000 = eep_adj   (128 KiB), 0x40e00000 = eep_fix  (128 KiB)
 *   0x40e20000 = history   (256 KiB), 0x42440000 = ninsho_db (640 KiB)
 *   0x42520000 = eep_net_a (128 KiB), 0x42540000 = eep_net_b (128 KiB)
 *   0x42560000 = wifi_info (128 KiB), 0x42580000 = nfc_info  (128 KiB)
 */
FW(int, gx9_nand_read_logical, 0x041ffeceu, u32 logical_addr, void *dst, u32 len); /* 0 = ok */
#define GX9_NAND_POSTBOOT3_ADDR 0x40b80000u           /* 128 KiB (used for SHA-256 readback selftest) */
#define GX9_NAND_EEP_OW_A_ADDR  0x40da0000u           /* 128 KiB */
#define GX9_NAND_EEP_OW_B_ADDR  0x40dc0000u           /* 128 KiB */
#define GX9_NAND_EEP_ADJ_ADDR   0x40de0000u           /* 128 KiB */
#define GX9_NAND_EEP_FIX_ADDR   0x40e00000u           /* 128 KiB */
#define GX9_NAND_HISTORY_ADDR   0x40e20000u           /* 256 KiB */
#define GX9_NAND_NINSHO_DB_ADDR 0x42440000u           /* 640 KiB */
#define GX9_NAND_EEP_NET_A_ADDR 0x42520000u           /* 128 KiB */
#define GX9_NAND_EEP_NET_B_ADDR 0x42540000u           /* 128 KiB */
#define GX9_NAND_WIFI_INFO_ADDR 0x42560000u           /* 128 KiB */
#define GX9_NAND_NFC_INFO_ADDR  0x42580000u           /* 128 KiB */

/* ---- Verified ARMv7-A Cache & SMP IRQ Primitives (ARM-mode routines) ---- */
static void (* const dcache_clean_invalidate)(void *addr, u32 len) = (void (*)(void *, u32))0x04326778u;
static void (* const dcache_clean)(void *addr, u32 len)            = (void (*)(void *, u32))0x0432688cu;
static void (* const icache_invalidate_all)(void)                  = (void (*)(void))0x043269a0u;
static u32  (* const uitron_in_isr)(void)                          = (u32  (*)(void))0x0432643cu;
static u32  (* const irq_lock)(void)                               = (u32  (*)(void))0x04326468u;
static void (* const irq_restore)(u32 st)                          = (void (*)(u32))0x041b1c30u;
static void *(* const fw_memcpy)(void *d, const void *s, u32 n)    = (void *(*)(void *, const void *, u32))0x041b1cb4u;

/* ---- Verified OSD Display & Key Input Landmarks ---- */
#define GX9_AVIO_SET_OSD_SRC    0x0405f50eu           /* AVIO_PLANE_SetOsdDisplaySource() */
#define GX9_KEY_STATE_BASE      0x05ec6eb4u           /* Global key/input manager struct (23 refs in 0x0413fd00..0x0414c100) */
#define GX9_KEY_BTN_HANDLER     0x04142026u           /* Button event handler (reads [r0+0x04]; callers 0x4142156/23e0/273a/ab82/acf4) */
#define GX9_KEY_DIAL_HANDLER    0x04142d5cu           /* Control dial event handler (reads [r0+0x30] & 0x0c000000; callers 0x414408c/46e8) */
#define GX9_KEY_NAME_TABLE      0x045563c0u           /* 116-entry {u32 mask, const char *name} table */
#define GX9_KEY_TICK_FN         0x041b5bf4u           /* 100 Hz key scan tick function (increments [0x05ecac60+0x20]) */
#define GX9_KEY_SCAN_RAW        0x041b58a6u           /* Hardware GPIO/ADC raw key & dial scanner (writes GX9_ST_KS_RAW) */
#define GX9_KEY_PACK            0x041b5150u           /* Packs GX9_ST_KS_RAW -> 0x54-byte GX9_ST_KS_EVT (called at GX9_KEY_SITE) */
#define GX9_KEY_SITE            0x041b5c2cu           /* Hook site: bl #0x041b5150 (original opcode 0xfa90f7ff, r0=GX9_ST_KS_EVT) */
#define GX9_KEY_SITE_ORIG       0xfa90f7ffu           /* Original 32-bit Thumb-2 instruction at GX9_KEY_SITE */
#define GX9_KEY_DIFF_FN         0x041b4f22u           /* Compares prev/cur 0x54-byte key events */
#define GX9_KEY_DISPATCH_FN     0x041b4ee4u           /* Dispatches changed 0x54-byte key event to UI */
#define GX9_KEY_PUB_ORIG        0xb085b530u           /* Original 4 bytes at 0x041b4ee4 (push {r4,r5,lr}; sub sp,#0x14) */
#define GX9_KEY_PUB_MUTE        0x47702001u           /* Mute patch: movs r0, #1; bx lr (real-HW verified key mute) */
#define GX9_OSD_PLANE_FN        0x0407f9aau           /* OSD plane control (v[8]=0 hides camera AF/arrow OSD plane) */
#define GX9_COLD_SITE           0x041b5ca0u           /* Cold one-shot bootstrap site: bl #0x041b4ee4 (0 Hz when idle!) */
#define GX9_COLD_SITE_ORIG      0xf920f7ffu           /* Original 32-bit Thumb-2 opcode at GX9_COLD_SITE */
#define GX9_ST_KS_RAW           0x062191a8u           /* Raw hardware key/dial scan struct (GX80 equiv ST_KS) */
#define GX9_ST_KS_EVT           0x062191f8u           /* Packed 0x54-byte key event struct (+0x04=mask, +0x3c=mode, +0x3d/3f/40=dials) */
#define GX9_ST_KS_PREV          0x0621924cu           /* Previous 0x54-byte key event copy */

/* ---- Verified Shooting / Safety / UI State Flags (lock-free volatile loads) ---- */
#define GX9_ST_S2               0x06137c90u           /* Main UI/camera working struct (858 refs; GX80 equiv ST_S2) */
#define GX9_IS_RECORDING_FN     0x041a7d1cu           /* int is_recording(int mode); mode=0 checks +0x521/+0xa85/+0xa86 */
#define GX9_ST_CARD_PROTECTED   0x05ec6951u           /* u8: 1 = SD card write-protected (verified @ 0x041b251a) */
#define GX9_ST_CARD_STATE_RAW   0x05ec6952u           /* u8: 0 = no card, 2 = card ready (verified @ 0x041b254c / 0x041b2660) */
#define GX9_ST_CAM_MODE_BASE    0x05ec7090u           /* Camera mode struct (verified @ 0x041b016a: [+0x2c]?6:[+0x08], 1=shooting) */
#define GX9_ST_UI_SCREEN        0x05ec0b4cu           /* u16: 0x1001 = rec live view, 0x3001 = playback (verified @ 0x041b2eb4) */
#define GX9_ST_RTC              0x05ec662cu           /* 12-byte live RTC struct (copied IRQ-safe by 0x0423825c) */

static inline int gx9_st_recording(void) {
    return (*(volatile u8 *)(GX9_ST_S2 + 0x521u) != 0) ||
           (*(volatile u8 *)(GX9_ST_S2 + 0xa85u) != 0) ||
           (*(volatile u8 *)(GX9_ST_S2 + 0xa86u) != 0);
}
static inline int gx9_st_card_present(void)   { return *(volatile u8 *)GX9_ST_CARD_STATE_RAW != 0; }
static inline int gx9_st_card_protected(void) { return *(volatile u8 *)GX9_ST_CARD_PROTECTED == 1; }
static inline int gx9_st_cam_mode(void) {
    return *(volatile u32 *)(GX9_ST_CAM_MODE_BASE + 0x2cu) ? 6 : (int)*(volatile u32 *)(GX9_ST_CAM_MODE_BASE + 0x08u);
}
static inline int gx9_st_ui_screen(void)      { return (int)*(volatile u16 *)GX9_ST_UI_SCREEN; }
static inline int gx9_st_plain_liveview(void) { return gx9_st_cam_mode() == 1 && gx9_st_ui_screen() == 0x1001; }

/* ---- Verified Safe Unused RAM Window (Live-verified 608 KiB pure 0xFF tail slack in program RWX) ---- */
#define GX9_NOVA_BASE           0x04780000u           /* 448 KiB free window (0x04780000..0x047f0000); within +-16 MiB BL of all hooks! */
#define GX9_NOVA_SIZE           0x00070000u           /* 448 KiB (live dump 0x04758000..0x047f0000 is 100% 0xFF) */
#define GX9_K_LEFT              0x00000001u
#define GX9_K_RIGHT             0x00000002u
#define GX9_K_UP                0x00000004u
#define GX9_K_DOWN              0x00000008u
#define GX9_K_MENU              0x00000010u           /* KEY_CENTER (MENU/SET) */
#define GX9_K_PLAY              0x00000020u
#define GX9_K_DISP              0x00000040u
#define GX9_K_DELETE            0x00000080u
#define GX9_K_SHUTTER_HALF      0x00000100u
#define GX9_K_SHUTTER_FULL      0x00000200u
#define GX9_K_AF_AE_LOCK        0x00000400u
#define GX9_K_MOVIE             0x00000800u
#define GX9_K_Q_MENU            0x00002000u
#define GX9_K_LCD_EVF           0x00004000u
#define GX9_K_FILM              0x00008000u
#define GX9_K_FN1               0x00080000u
#define GX9_K_FN2               0x00100000u
#define GX9_K_FN3               0x00200000u
#define GX9_K_FN4               0x00400000u
#define GX9_K_FN5               0x80000000u

/* ---- Verified postboot1..5 (0x047f0000..0x05570000) & DMP OpenVG/EGL Landmarks ---- */
#define GX9_POSTBOOT1_BASE      0x047f0000u           /* 4,456,448 B (contains DMP EGL/OpenVG @ 0x047f6d00..0x047fa400 + MakeYCParam) */
#define GX9_POSTBOOT2_BASE      0x04c30000u           /* 7,602,176 B */
#define GX9_POSTBOOT3_BASE      0x05370000u           /*   131,072 B */
#define GX9_POSTBOOT4_BASE      0x05390000u           /*   131,072 B */
#define GX9_POSTBOOT5_BASE      0x053b0000u           /* 1,835,008 B */
#define GX9_PB1_MAKE_YC_WB_REF  0x0496421cu           /* MakeYCParam unWBKSet / nWBAdjust_AB / nWBAdjust_GM */
#define GX9_PB1_FILM_GRAIN_STR  0x04964a9cu           /* prm.effect.ucFilmMode_Set[M_FILMMODE_ADJ_GRAIN_EFFECT] */
#define GX9_PB1_EGL_PROC_TABLE  0x04bc4320u           /* DMP OpenVG/EGL eglGetProcAddress {fn_ptr, name_ptr} table */
#define GX9_EGL_CREATE_WINSURF  0x047f79b2u           /* eglCreateWindowSurface (Thumb, in 0x047f0000..0x04800000) */
#define GX9_EGL_GET_CUR_SURF    0x047f9902u           /* eglGetCurrentSurface (Thumb) */
#define GX9_EGL_WAIT_NATIVE     0x047f9c64u           /* eglWaitNative (Thumb) */
#define GX9_EGL_SWAP_BUFFERS    0x047f9ce6u           /* eglSwapBuffers (Thumb; callers 0x480a450, 0x4815cfa, 0x4815f4c) */
#define GX9_HUD_SITE            0x047f9e0cu           /* Universal eglSwapBuffers present site: bl #0x0483dec6 (fires every OpenVG frame!) */
#define GX9_HUD_SITE_ORIG       0xf85bf044u           /* Original 32-bit Thumb-2 opcode at GX9_HUD_SITE */
#define GX9_EGL_PRESENT_FN      0x0483dec6u           /* Original eglSwapBuffers present helper called at GX9_HUD_SITE */
#define GX9_EGL_GET_STATE       0x047f6d3eu           /* Returns global EGL state (0x07e67774 + 0x1c = 0x07e67790) */
#define GX9_EGL_GLOBAL_STATE    0x07e67774u           /* Live verified: +0x24=0x30a1 (EGL_OPENVG_API), +0x44=SURF */
#define GX9_OPENVG_SURF_LIVE    0x0977a200u           /* Live verified: +0x14=720, +0x18=1280, +0x68=DWD(0x09777670) */
#define GX9_OSD0                0x09a2c800u           /* Live verified! Uncached alias: 0x19a2c800, size 0x00384000 */
#define GX9_OSD1                0x09db0800u           /* Live verified! Uncached alias: 0x19db0800, size 0x00384000 */
#define GX9_OSD_UNCACHED_BIT    0x10000000u           /* Same uncached RAM alias bit as GX80! */
#define GX9_OSD_BUF_SIZE        0x00384000u           /* 1280 * 720 * 4 = 3,686,400 bytes */
#define GX9_OSD_WIDTH           1280u
#define GX9_OSD_HEIGHT          720u
#define GX9_OSD_STRIDE          5120u                 /* 1280 * 4 bytes — 100% identical to GX80! */

/* ---- Verified Native Still JPEG Film Grain Hooks (DC-GX9 v1.5 program.bin @ base 0x03e80000) ----
 * Every normal still JPEG capture calls 0x040fc72c(r0 = req) ("is_effect_needed") BEFORE choosing
 * between the fast-path JPEG encoder and the effect/grain pipeline (0x040f9c4c / 0x040fa8b4 ->
 * 0x0420a160 -> 0x0403b0a4 -> worker 0x0403b572 -> 0x0403baee IPC 0x8102 grain blend @ 0x0458f7f2).
 * Hooking all 6 callers of 0x040fc72c (plus 0x041e0b84 for playback/RAW-dev) stamps req+0x158=2,
 * +0x15c=1, +0x160=variant (0=25%, 2=50%, 4=75%) right before 0x040fc72c checks [req+0x158],
 * routing the shot cleanly into Panasonic's native grain stage while keeping all 3D LUT colors intact!
 */
#define GX9_GRAIN_SITE          0x041e0b84u           /* Playback/RAW-dev: bl #0x041dff96 (req+0x188/18c/190) */
#define GX9_GRAIN_SITE_ORIG     0xfa07f7ffu
#define GX9_GRAIN_ORIG_FN       0x041dff96u
#define GX9_GRAIN_REQ_KIND_OFF  0x0188u
#define GX9_GRAIN_REQ_FLAG_OFF  0x018cu
#define GX9_GRAIN_REQ_VAR_OFF   0x0190u

#define GX9_GRAIN_CHK_FN        0x040fc72cu           /* is_effect_needed(req): checks [req+0x158] & [req+0x23c] */
#define GX9_GRAIN_CHK_SITE0     0x040fa398u           /* -> 0x040f9c4c */
#define GX9_GRAIN_CHK_ORIG0     0xf9c8f002u
#define GX9_GRAIN_CHK_SITE1     0x040faf2au           /* -> 0x040fa8b4 */
#define GX9_GRAIN_CHK_ORIG1     0xfbfff001u
#define GX9_GRAIN_CHK_SITE2     0x040fb114u           /* -> 0x040f9c4c */
#define GX9_GRAIN_CHK_ORIG2     0xfb0af001u
#define GX9_GRAIN_CHK_SITE3     0x040fb22au           /* -> 0x040fa8b4 */
#define GX9_GRAIN_CHK_ORIG3     0xfa7ff001u
#define GX9_GRAIN_CHK_SITE4     0x040fb4dcu           /* -> 0x040f9c4c */
#define GX9_GRAIN_CHK_ORIG4     0xf926f001u
#define GX9_GRAIN_CHK_SITE5     0x040fb602u           /* -> 0x040fa8b4 */
#define GX9_GRAIN_CHK_ORIG5     0xf893f001u

#define GX9_GRAIN_158_KIND_OFF  0x0158u
#define GX9_GRAIN_158_FLAG_OFF  0x015cu
#define GX9_GRAIN_158_VAR_OFF   0x0160u
#define GX9_GRAIN_158_ALT_OFF   0x023cu

#define GX9_GRAIN_BLEND_SITE    0x0403b9fau           /* G9 3x3 band blend site: bl #0x0403baee */
#define GX9_GRAIN_BLEND_ORIG    0xf878f000u
#define GX9_GRAIN_BLEND_FN      0x0403baeeu

/* 4 pure Soft-Focus blur passes (bl #0x0403bd70) inside worker 0x0403b572:
 *   SITE0 (0x0403b696): 1/2 downsample for blur   -> SAFE TO SKIP
 *   SITE1 (0x0403b7b2): multi-pass Gaussian blur  -> SAFE TO SKIP
 *   SITE2 (0x0403b852): upsample blur to out_Y/C  -> SAFE TO SKIP
 *   SITE3 (0x0403b954): sharp A_Y/A_C strip DMA   -> MUST KEEP! (do NOT hook!)
 *   SITE4 (0x0403b9d4): blurred D_Y/D_C strip DMA -> SAFE TO SKIP (blend hook fills full D_Y/D_C)
 *   (0x0403ba6c):       final D_Y/D_C writeback   -> MUST KEEP!
 */
#define GX9_GRAIN_BLUR_FN       0x0403bd70u
#define GX9_GRAIN_BLUR_SITE0    0x0403b696u
#define GX9_GRAIN_BLUR_ORIG0    0xfb6bf000u
#define GX9_GRAIN_BLUR_SITE1    0x0403b7b2u
#define GX9_GRAIN_BLUR_ORIG1    0xfaddf000u
#define GX9_GRAIN_BLUR_SITE2    0x0403b852u
#define GX9_GRAIN_BLUR_ORIG2    0xfa8df000u
#define GX9_GRAIN_BLUR_SITE3_KEEP 0x0403b954u         /* MUST KEEP: sharp A_Y/A_C DMA! */
#define GX9_GRAIN_BLUR_ORIG3    0xfa0cf000u
#define GX9_GRAIN_BLUR_SITE4    0x0403b9d4u
#define GX9_GRAIN_BLUR_ORIG4    0xf9ccf000u

/* ---- Remaining Targets for Deeper Offline RE ----
 * - Key scan loop hook site (KEY_SCAN / KEY_SITE) around GX9_KEY_STATE_BASE (0x05ec6eb4)
 * - Variable pool APIs (ref_mpl / pget_mpl / rel_mpl)
 * - Free RAM region for payload linking
 */
