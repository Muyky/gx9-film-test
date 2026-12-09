/* GX9 G9-Class Film Grain Engine (Zero-FPU, freestanding ARMv7-A)
 * Ported from NOVA g9grain.c: 3x3 spatial grain kernel + tone-weighted midtone amplitude
 * curve (knots 64, 68, 115, 100, 64) + deterministic hash-indexed Gaussian LUT.
 * Ready for both offline/host verification and future GX9 still YUV band-blend hook.
 */
#pragma once
#include "../sdk/gx9.h"

#define GX9_GRAIN_OFF   0u
#define GX9_GRAIN_LOW   1u
#define GX9_GRAIN_MED   2u
#define GX9_GRAIN_HIGH  3u
#define GX9_GRAIN_COUNT 4u

/* Returns short 4-char label for HUD ("OFF", "LOW", "MED", "HIGH") */
const char *gx9_grain_name(u32 level);

/* Apply G9-class 3x3 organic film grain to an 8-bit luma (Y) band in-place or src->dst.
 * cls: 0..5 (0=fine/small picture, 3=standard 20MP, 5=coarse large grain).
 * Returns 0 on success, -1 on invalid params. */
int gx9_grain_apply_band(const u8 *src, u8 *dst, u32 w, u32 h, u32 stride,
                         u32 level, u32 cls, u32 seed);
