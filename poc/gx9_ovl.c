/* GX9 Zero-Flicker Aspect Ratio Frame Guides (Zero-FPU, freestanding ARMv7-A) */
#include "gx9_ovl.h"

/* DC-GX9 4:3 active live-view rectangle on 864x480 panel (1:1 in 1280x720 OSD) */
#define IMG_X0 112u
#define IMG_X1 752u
#define IMG_Y0 0u
#define IMG_Y1 480u

/* Subtle translucent bright silver-gold guide line (GX9 OSD 0xRRGGBBAA byte order) */
#define OVL_RGBA(r, g, b, a) (((u32)(r) << 24) | ((u32)(g) << 16) | ((u32)(b) << 8) | (u32)(a))
#define OVL_LINE_COL   OVL_RGBA(240u, 224u, 176u, 220u)
#define OVL_SHADOW_COL OVL_RGBA( 12u,  14u,  18u, 180u)

typedef struct {
    u8  kind; /* 0 = none, 1 = horizontal letterbox (y0/y1), 2 = vertical pillarbox (x0/x1) */
    u16 a;    /* top y or left x */
    u16 b;    /* bottom y or right x */
} gx9_ovl_geom_t;

static const gx9_ovl_geom_t g_ovl_geom[GX9_OVL_COUNT] = {
    { 0u,   0u,   0u }, /* 0: OFF */
    { 1u, 122u, 358u }, /* 1: XPAN  65:24 (h=236 inside 640x480) */
    { 1u, 106u, 374u }, /* 2: 2.39  CinemaScope (h=268) */
    { 1u,  60u, 420u }, /* 3: 16:9  Widescreen (h=360) */
    { 1u,  27u, 453u }, /* 4: 3:2   35mm Classic (h=426) */
    { 2u, 192u, 672u }, /* 5: 1:1   6x6 Square (w=480 inside 640x480) */
    { 2u, 240u, 624u }, /* 6: 4:5   Medium Format / Portrait (w=384) */
};

static const char * const g_ovl_names[GX9_OVL_COUNT] = {
    "OFF", "XPAN", "2.39", "16:9", "3:2", "1:1", "4:5"
};

const char *gx9_ovl_name(u32 mode)
{
    return (mode < GX9_OVL_COUNT) ? g_ovl_names[mode] : "OFF";
}

static void hline_uc(u32 base_uc, u32 x0, u32 x1, u32 y, u32 col)
{
    if (y >= GX9_OSD_HEIGHT) return;
    volatile u32 *p = (volatile u32 *)(base_uc + y * GX9_OSD_STRIDE + x0 * 4u);
    for (u32 x = x0; x < x1; x++) *p++ = col;
}

static void vline_uc(u32 base_uc, u32 x, u32 y0, u32 y1, u32 col)
{
    if (x >= GX9_OSD_WIDTH) return;
    u32 addr = base_uc + y0 * GX9_OSD_STRIDE + x * 4u;
    for (u32 y = y0; y < y1; y++) {
        *(volatile u32 *)addr = col;
        addr += GX9_OSD_STRIDE;
    }
}

static void paint_guide(u32 mode, u32 main_col, u32 shad_col)
{
    if (mode == 0u || mode >= GX9_OVL_COUNT) return;
    const gx9_ovl_geom_t *g = &g_ovl_geom[mode];
    u32 o0 = GX9_OSD0 | GX9_OSD_UNCACHED_BIT;
    u32 o1 = GX9_OSD1 | GX9_OSD_UNCACHED_BIT;

    if (g->kind == 1u) {
        /* Horizontal letterbox: 1px dark shadow + 1px crisp gold-silver line */
        hline_uc(o0, IMG_X0, IMG_X1, (u32)g->a - 1u, shad_col);
        hline_uc(o0, IMG_X0, IMG_X1, (u32)g->a,      main_col);
        hline_uc(o0, IMG_X0, IMG_X1, (u32)g->b,      main_col);
        hline_uc(o0, IMG_X0, IMG_X1, (u32)g->b + 1u, shad_col);

        hline_uc(o1, IMG_X0, IMG_X1, (u32)g->a - 1u, shad_col);
        hline_uc(o1, IMG_X0, IMG_X1, (u32)g->a,      main_col);
        hline_uc(o1, IMG_X0, IMG_X1, (u32)g->b,      main_col);
        hline_uc(o1, IMG_X0, IMG_X1, (u32)g->b + 1u, shad_col);
    } else if (g->kind == 2u) {
        /* Vertical pillarbox: avoid bottom 44px native exposure bar (y=436..480) */
        u32 y0 = IMG_Y0 + 36u;
        u32 y1 = IMG_Y1 - 44u;
        vline_uc(o0, (u32)g->a - 1u, y0, y1, shad_col);
        vline_uc(o0, (u32)g->a,      y0, y1, main_col);
        vline_uc(o0, (u32)g->b,      y0, y1, main_col);
        vline_uc(o0, (u32)g->b + 1u, y0, y1, shad_col);

        vline_uc(o1, (u32)g->a - 1u, y0, y1, shad_col);
        vline_uc(o1, (u32)g->a,      y0, y1, main_col);
        vline_uc(o1, (u32)g->b,      y0, y1, main_col);
        vline_uc(o1, (u32)g->b + 1u, y0, y1, shad_col);
    }
    __asm__ volatile("dsb sy" ::: "memory");
}

void gx9_ovl_draw_both(u32 mode)
{
    paint_guide(mode, OVL_LINE_COL, OVL_SHADOW_COL);
}

void gx9_ovl_clear_both(u32 mode)
{
    paint_guide(mode, 0u, 0u);
}
