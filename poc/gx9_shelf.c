/* GX9 NOVA-Style 35mm Film Canister Shelf UI (Zero-FPU, freestanding ARMv7-A) */
#include "gx9_shelf.h"
#include "gx9_font.h"

/* GX9 OpenVG OSD is big-endian RGBA8888 (0xRRGGBBAA), matching NOVA_RGBA in gx9_ldr.c! */
#define S_RGBA(r, g, b, a) (((u32)(r) << 24) | ((u32)(g) << 16) | ((u32)(b) << 8) | (u32)(a))

/* Band-buffered offscreen compositor state (zero flicker: every OSD pixel written ONCE!) */
static u32 *s_band_buf;
static u32  s_band_y0;
static u32  s_band_y1;

static inline u32 scale_rgb(u32 rgba, u32 num, u32 den)
{
    u32 r = (((rgba >> 24) & 0xffu) * num) / den;
    u32 g = (((rgba >> 16) & 0xffu) * num) / den;
    u32 b = (((rgba >>  8) & 0xffu) * num) / den;
    u32 a = (rgba & 0xffu);
    if (r > 255u) r = 255u;
    if (g > 255u) g = 255u;
    if (b > 255u) b = 255u;
    return S_RGBA(r, g, b, a);
}

static void osd_fill_both(u32 x, u32 y, u32 w, u32 h, u32 col)
{
    if (w == 0u || h == 0u) return;
    if (x < SHELF_BX) { if (x + w <= SHELF_BX) return; w -= (SHELF_BX - x); x = SHELF_BX; }
    u32 rx0 = x - SHELF_BX;
    if (rx0 >= SHELF_BW) return;
    if (rx0 + w > SHELF_BW) w = SHELF_BW - rx0;

    u32 y0 = (y > s_band_y0) ? y : s_band_y0;
    u32 y1 = (y + h < s_band_y1) ? (y + h) : s_band_y1;
    if (y0 >= y1) return;

    for (u32 py = y0; py < y1; py++) {
        u32 *row = s_band_buf + (py - s_band_y0) * SHELF_BW + rx0;
        for (u32 i = 0u; i < w; i++) row[i] = col;
    }
}

static void osd_draw_text_both(u32 x, u32 y, const char *s, u32 scale, u32 col, u32 max_chars)
{
    u32 cx = x;
    u32 cnt = 0u;
    while (*s && cnt < max_chars) {
        u8 ch = (u8)*s++;
        if (ch >= 'a' && ch <= 'z') ch = (u8)(ch - 32u);
        if (ch < 32u || ch > 95u) ch = '?';
        const u8 *g = gx9_font5x7[ch - 32u];
        for (u32 c = 0u; c < 5u; c++) {
            u8 bits = g[c];
            if (!bits) continue;
            for (u32 r = 0u; r < 7u; r++) {
                if (bits & (1u << r)) {
                    osd_fill_both(cx + c * scale, y + r * scale, scale, scale, col);
                }
            }
        }
        cx += 6u * scale;
        cnt++;
    }
}

static void osd_draw_frame_both(u32 x, u32 y, u32 w, u32 h, u32 t, u32 col)
{
    osd_fill_both(x, y, w, t, col);
    osd_fill_both(x, y + h - t, w, t, col);
    osd_fill_both(x, y, t, h, col);
    osd_fill_both(x + w - t, y, t, h, col);
}

/* Draw one 3D-shaded 35mm film canister inside cell (cx, cy, cw=154, ch=126) */
static void draw_canister_cell(u32 cx, u32 cy, const char *name, u32 body_col, int sel, int starred)
{
    u32 cw = 154u, ch = 126u;
    u32 cell_bg = sel ? S_RGBA(32u, 36u, 48u, 248u) : S_RGBA(20u, 22u, 28u, 236u);
    u32 gold    = S_RGBA(246u, 204u, 76u, 255u);
    u32 border  = sel ? gold : S_RGBA(56u, 62u, 76u, 255u);
    u32 metal   = S_RGBA(182u, 188u, 198u, 255u);
    u32 metal_d = S_RGBA( 92u,  98u, 110u, 255u);
    u32 dark    = S_RGBA( 14u,  16u,  20u, 255u);
    u32 white   = S_RGBA(246u, 248u, 252u, 255u);
    u32 leader  = S_RGBA( 72u,  54u,  36u, 255u);

    osd_fill_both(cx, cy, cw, ch, cell_bg);
    osd_draw_frame_both(cx, cy, cw, ch, sel ? 2u : 1u, border);

    /* Canister geometry centered horizontally inside cell */
    u32 bx = cx + 38u;
    u32 by = cy + 18u;
    u32 bw = 54u;
    u32 bh = 74u;

    /* 1. Film leader sticking out right side with 35mm sprocket holes */
    osd_fill_both(bx + bw, by + 16u, 24u, 42u, leader);
    osd_fill_both(bx + bw + 24u, by + 22u, 6u, 30u, leader);
    for (u32 s = 0u; s < 3u; s++) {
        osd_fill_both(bx + bw + 4u + s * 7u, by + 19u, 4u, 4u, cell_bg);
        osd_fill_both(bx + bw + 4u + s * 7u, by + 51u, 4u, 4u, cell_bg);
    }

    /* 2. Top spool hub (silver spindle) + top/bottom metal caps */
    osd_fill_both(bx + 18u, by - 7u, 18u, 7u, metal_d);
    osd_fill_both(bx + 22u, by - 7u,  6u, 7u, metal);
    osd_fill_both(bx - 2u,  by,      bw + 4u, 6u, metal);
    osd_fill_both(bx - 2u,  by + bh, bw + 4u, 6u, metal_d);

    /* 3. Cylindrical 3D-shaded canister body (6 vertical shading bands, 0-FPU!) */
    static const u8 shade[6] = { 130u, 200u, 255u, 225u, 165u, 110u };
    u32 seg_w = bw / 6u; /* 9 px each */
    for (u32 s = 0u; s < 6u; s++) {
        u32 col = scale_rgb(body_col, (u32)shade[s], 220u);
        osd_fill_both(bx + s * seg_w, by + 6u, seg_w, bh - 6u, col);
    }

    /* 4. Classic dark film stripe + DX/35mm accent band across canister */
    osd_fill_both(bx, by + 24u, bw, 22u, S_RGBA(18u, 20u, 26u, 235u));
    osd_fill_both(bx, by + 22u, bw,  2u, white);
    osd_fill_both(bx, by + 46u, bw,  2u, gold);
    osd_draw_text_both(bx + 6u, by + 31u, "35MM", 1u, white, 4u);

    /* 5. Favorite gold star in top-right corner */
    if (starred) {
        osd_draw_text_both(cx + cw - 16u, cy + 6u, "*", 2u, gold, 1u);
    }

    /* 6. Film short label underneath canister */
    osd_draw_text_both(cx + 8u, cy + ch - 18u, name ? name : "-", 1u, sel ? gold : white, 22u);
    (void)dark;
}

static void shelf_render_band(const gx9_shelf_view_t *v)
{
    u32 bg     = S_RGBA( 14u,  16u,  22u, 242u);
    u32 hdr_bg = S_RGBA( 24u,  28u,  38u, 252u);
    u32 white  = S_RGBA(246u, 248u, 252u, 255u);
    u32 muted  = S_RGBA(158u, 166u, 180u, 255u);
    u32 gold   = S_RGBA(246u, 204u,  76u, 255u);
    u32 accent = v->cat_color ? v->cat_color : gold;

    /* Main darkroom container */
    osd_fill_both(SHELF_BX, SHELF_BY, SHELF_BW, SHELF_BH, bg);
    osd_draw_frame_both(SHELF_BX, SHELF_BY, SHELF_BW, SHELF_BH, 2u, accent);

    /* Header bar */
    osd_fill_both(SHELF_BX + 2u, SHELF_BY + 2u, SHELF_BW - 4u, 36u, hdr_bg);
    osd_fill_both(SHELF_BX + 2u, SHELF_BY + 2u, 6u, 36u, accent);
    osd_draw_text_both(SHELF_BX + 18u, SHELF_BY + 13u, "NOVA FILM SHELF", 1u, gold, 16u);
    osd_draw_text_both(SHELF_BX + 140u, SHELF_BY + 13u, v->cat_name ? v->cat_name : "FILMS", 1u, white, 22u);

    /* Page indicator & active status on right side of header */
    char pg[20];
    pg[0] = 'P'; pg[1] = 'G'; pg[2] = ' ';
    u32 p1 = v->page_idx + 1u;
    u32 pt = v->page_count ? v->page_count : 1u;
    u32 k = 3u;
    if (p1 >= 10u) pg[k++] = (char)('0' + (p1 / 10u) % 10u);
    pg[k++] = (char)('0' + (p1 % 10u));
    pg[k++] = '/';
    if (pt >= 10u) pg[k++] = (char)('0' + (pt / 10u) % 10u);
    pg[k++] = (char)('0' + (pt % 10u));
    pg[k] = '\0';
    osd_draw_text_both(SHELF_BX + SHELF_BW - 150u, SHELF_BY + 13u, pg, 1u, muted, 10u);
    osd_draw_text_both(SHELF_BX + SHELF_BW - 72u,  SHELF_BY + 13u,
                       v->lut_enabled ? "[ON]" : "[OFF]", 1u,
                       v->lut_enabled ? gold : muted, 6u);

    /* 2 rows x 4 columns of 35mm film canisters */
    for (u32 idx = 0u; idx < SHELF_PER_PAGE; idx++) {
        u32 row = idx / 4u;
        u32 col = idx % 4u;
        u32 cx  = SHELF_BX + 16u + col * 164u;
        u32 cy  = SHELF_BY + 48u + row * 136u;
        if (cy + 126u <= s_band_y0 || cy >= s_band_y1) continue;
        if (idx < v->item_count) {
            draw_canister_cell(cx, cy, v->names[idx],
                               v->colors[idx] ? v->colors[idx] : accent,
                               idx == v->sel_in_page,
                               v->starred[idx] != 0u);
        } else {
            osd_fill_both(cx, cy, 154u, 126u, S_RGBA(16u, 18u, 24u, 180u));
        }
    }

    /* Footer: large 2x selected film name + key hints */
    u32 fy = SHELF_BY + SHELF_BH - 52u;
    if (fy < s_band_y1) {
        osd_fill_both(SHELF_BX + 2u, fy, SHELF_BW - 4u, 50u, hdr_bg);
        const char *sel_name = (v->sel_in_page < v->item_count && v->names[v->sel_in_page])
                               ? v->names[v->sel_in_page] : "STOCK";
        osd_draw_text_both(SHELF_BX + 18u, fy + 8u, sel_name, 2u, white, 28u);
        osd_draw_text_both(SHELF_BX + 18u, fy + 34u,
                           "L/R/DIAL:FILM  U/D:ROW/CAT  Q:TUNE  AFAE:FAV  PLAY:HUD  DISP:HIDE",
                           1u, muted, 68u);
    }
}

void gx9_shelf_draw_both(const gx9_shelf_view_t *v, u32 *band_scratch)
{
    if (!v || !band_scratch) return;
    s_band_buf = band_scratch;
    u32 o0_base = (GX9_OSD0 | GX9_OSD_UNCACHED_BIT) + SHELF_BX * 4u;
    u32 o1_base = (GX9_OSD1 | GX9_OSD_UNCACHED_BIT) + SHELF_BX * 4u;
    u32 row_bytes = SHELF_BW * 4u;

    for (u32 by = 0u; by < SHELF_BH; by += SHELF_BAND_H) {
        u32 bh = (SHELF_BH - by < SHELF_BAND_H) ? (SHELF_BH - by) : SHELF_BAND_H;
        s_band_y0 = SHELF_BY + by;
        s_band_y1 = s_band_y0 + bh;
        shelf_render_band(v);
        for (u32 r = 0u; r < bh; r++) {
            u32 off = (s_band_y0 + r) * GX9_OSD_STRIDE;
            const u32 *src = s_band_buf + r * SHELF_BW;
            fw_memcpy((void *)(o0_base + off), src, row_bytes);
            fw_memcpy((void *)(o1_base + off), src, row_bytes);
        }
    }
    __asm__ volatile("dsb sy" ::: "memory");
}

void gx9_shelf_clear_both(void)
{
    static u32 s_zero_row[SHELF_BW];
    u32 o0 = (GX9_OSD0 | GX9_OSD_UNCACHED_BIT) + SHELF_BY * GX9_OSD_STRIDE + SHELF_BX * 4u;
    u32 o1 = (GX9_OSD1 | GX9_OSD_UNCACHED_BIT) + SHELF_BY * GX9_OSD_STRIDE + SHELF_BX * 4u;
    u32 bytes = SHELF_BW * 4u;
    for (u32 j = 0u; j < SHELF_BH; j++) {
        fw_memcpy((void *)o0, s_zero_row, bytes);
        fw_memcpy((void *)o1, s_zero_row, bytes);
        o0 += GX9_OSD_STRIDE;
        o1 += GX9_OSD_STRIDE;
    }
    __asm__ volatile("dsb sy" ::: "memory");
}
