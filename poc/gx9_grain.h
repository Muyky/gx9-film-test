/* GX9 G9-Class Film Grain Engine (Zero-FPU, freestanding ARMv7-A)
 * Ported from NOVA g9grain.c: 3x3 spatial grain kernel + tone-weighted midtone amplitude
 * curve (knots 64, 68, 115, 100, 64) + deterministic hash-indexed Gaussian LUT.
 * Ready for both offline/host verification and future GX9 still YUV band-blend hook.
 */
#pragma once
#include "../sdk/gx9.h"

#define GX9_GRAIN_OFF    0u
#define GX9_GRAIN_S_LOW  1u
#define GX9_GRAIN_S_MED  2u
#define GX9_GRAIN_S_HIGH 3u
#define GX9_GRAIN_L_LOW  4u
#define GX9_GRAIN_L_MED  5u
#define GX9_GRAIN_L_HIGH 6u
#define GX9_GRAIN_LOW    GX9_GRAIN_S_LOW
#define GX9_GRAIN_MED    GX9_GRAIN_S_MED
#define GX9_GRAIN_HIGH   GX9_GRAIN_S_HIGH
#define GX9_GRAIN_COUNT  7u

/* Returns short 4-char label for HUD ("OFF", "S-LO", "S-MD", "S-HI", "L-LO", "L-MD", "L-HI") */
const char *gx9_grain_name(u32 level);

/* Apply G9-class organic film grain to an 8-bit luma (Y) band in-place or src->dst.
 * level: 1..3 = Small (fine 3x3 silver-halide), 4..6 = Large (2x2 organic cluster + bilinear).
 * cls: 0..5 (0=fine/small picture, 4=standard 20MP, 5=extra coarse).
 * Returns 0 on success, -1 on invalid params. */
int gx9_grain_apply_band(const u8 *src, u8 *dst, u32 w, u32 h, u32 stride,
                         u32 level, u32 cls, u32 seed);
