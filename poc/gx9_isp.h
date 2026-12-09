/* GX9 Hardware ISP Cascade Engine (Zero-FPU):
 *   1. 13-bit Linear RGB White Balance Gains (image +0x10/+0x2e/+0x44 from pristine +0x4c..+0x52)
 *   2. 28-segment Hardware Tone Curve / Gamma (image +0x6c widths, +0xa4 bank1, +0xdc bank2)
 *   3. 4-channel Hardware Chroma Saturation (image +0x804..+0x80a with fingerprint anti-compounding)
 *
 * Verified byte-exact against DC-GX9 v1.5 (0x0151) program.bin:
 *   - 0x04041128 / 0x0404117e / 0x040411b8 (WB #1/#2/#3)
 *   - 0x0404121e / 0x04041268 (Tone Curve enable + 28-seg LUT)
 *   - 0x04042fbe (Chroma Saturation 4 x u16)
 */
#pragma once
#include "../sdk/gx9.h"

typedef signed char i8;

#define GX9_TONE_PRESET_COUNT 5u /* 0=STOCK, 1=FILM S, 2=DEEP, 3=MATTE, 4=PUNCH */

typedef struct {
    u32 enabled;        /* 1 = ISP hardware cascade active */
    u32 tone_preset;    /* 0..GX9_TONE_PRESET_COUNT-1 */
    i8  shd;            /* -9..+9 (shadow toe modulation on 28-seg tone curve) */
    i8  sat;            /* -9..+9 (4-ch hardware chroma gain) */
    i8  warmth;         /* -9..+9 (13-bit linear R/B WB gain) */
    i8  tint;           /* -9..+9 (13-bit linear G WB gain) */
    u32 pushes;         /* total ISP frames processed */
    u32 wb_writes;      /* frames where 13-bit linear WB was applied */
    u32 tone_writes;    /* frames where 28-seg tone curve was applied */
    u32 chroma_writes;  /* frames where 4-ch chroma gain was applied */
} gx9_isp_cfg_t;

extern volatile gx9_isp_cfg_t g_isp;

/* Returns short 6-char preset name for HUD */
const char *gx9_tone_preset_name(u32 preset);

/* Reset fingerprint caches (call when switching presets/disabling) */
void gx9_isp_reset_cache(void);

/* Pure integer 13-bit WB / 28-seg Tone Curve / 4-ch Chroma primitives */
int gx9_isp_apply_wb(u8 *image, int r_pct, int g_pct, int b_pct);
int gx9_isp_apply_tone(u8 *image, u32 preset, int shd);
int gx9_isp_apply_chroma(u8 *image, int sat_pct);

/* Called synchronously from gx9_isp_tramp (0x0403f042) with r0 = image struct base */
void gx9_isp_before(u8 *image);
