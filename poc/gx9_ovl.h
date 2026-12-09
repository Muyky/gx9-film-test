/* GX9 Zero-Flicker Aspect Ratio Frame Guides (XPan / 2.39 / 16:9 / 3:2 / 1:1 / 4:5)
 * Drawn directly into uncached OSD0/OSD1 inside gx9_hud_before() (<20 us/frame, 0 VFP).
 * Geometry: DC-GX9 LCD panel = 864x480 1:1 in 1280x720 OSD; 4:3 live image = x[112..752], y[0..480].
 */
#pragma once
#include "../sdk/gx9.h"

#define GX9_OVL_COUNT 7u /* 0=OFF, 1=XPAN(65:24), 2=2.39, 3=16:9, 4=3:2, 5=1:1, 6=4:5 */

/* Returns short 4-char label for HUD parameter bar */
const char *gx9_ovl_name(u32 mode);

/* Draw current frame guide into both uncached OSD0/OSD1 (called inside gx9_hud_before) */
void gx9_ovl_draw_both(u32 mode);

/* Erase previously drawn frame guide lines cleanly from both OSD0/OSD1 */
void gx9_ovl_clear_both(u32 mode);
