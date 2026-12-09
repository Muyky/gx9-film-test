/* GX9 NOVA-Style 35mm Film Canister Shelf UI (680x380 centered on 864x480 GX9 LCD)
 * Zero-FPU, zero extra BSS (renders directly into uncached OSD0/OSD1 with cylindrical shading).
 */
#pragma once
#include "../sdk/gx9.h"

#define SHELF_BX 92u
#define SHELF_BY 50u
#define SHELF_BW 680u
#define SHELF_BH 380u
#define SHELF_PER_PAGE 8u /* 2 rows x 4 canisters */

typedef struct {
    const char *cat_name;
    u32         cat_color;
    u32         lut_enabled;
    u32         page_idx;     /* 0-based page */
    u32         page_count;   /* total pages in current category */
    u32         item_count;   /* 1..8 canisters visible on this page */
    u32         sel_in_page;  /* 0..(item_count-1) */
    const char *names[SHELF_PER_PAGE];
    u32         colors[SHELF_PER_PAGE];
    u8          starred[SHELF_PER_PAGE];
} gx9_shelf_view_t;

#define SHELF_BAND_H   95u /* 4 bands x 95 rows = 380 rows; band buf = 95*680*4 = 258,400 B (reuses g_card_buf!) */

/* Render full 35mm canister shelf via 4-band offscreen compositor into uncached OSD0 & OSD1 (ZERO flicker!) */
void gx9_shelf_draw_both(const gx9_shelf_view_t *v, u32 *band_scratch);

/* Clear the 680x380 shelf region cleanly from both OSD0 and OSD1 + dsb sy */
void gx9_shelf_clear_both(void);
