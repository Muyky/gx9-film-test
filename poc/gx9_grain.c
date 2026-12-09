/* GX9 G9-Class Film Grain Engine (Zero-FPU, no libc, ~6 KiB static work memory) */
#include "gx9_grain.h"

#define GRAIN_STRIP 512u
#define GRAIN_MAXW  6000u

/* Calibrated subtle-to-rich organic 35mm film grain sigma per (cls, strength 0..2):
 * Fine 3x3 silver-halide texture; LOW=subtle Portra 400, MED=classic Tri-X, HIGH=rich pushed 1600 */
static const u8 g_sigma[6][3] = {
    {  5, 10, 16 }, {  7, 14, 22 }, {  8, 16, 26 },
    {  9, 18, 30 }, { 10, 20, 34 }, { 12, 24, 40 }
};

/* Slightly boosted sigma for Large 2x2 bilinear grain to compensate bilinear variance attenuation */
static const u8 g_sigma_lg[6][3] = {
    {  7, 13, 21 }, {  9, 17, 27 }, { 10, 20, 32 },
    { 12, 23, 37 }, { 13, 26, 42 }, { 15, 30, 48 }
};

/* 3x3 symmetric kernel weights (center, axial, diagonal), sum = 64 — fine organic grain */
static const u8 g_kern[6][3] = {
    { 40, 5, 1 }, { 40, 5, 1 }, { 40, 5, 1 },
    { 40, 5, 1 }, { 40, 5, 1 }, { 36, 6, 1 }
};

/* G9 tone-dependent grain amplitude curve: peaks in midtones, rolls off in blacks/highlights */
static const u8 g_knots[5] = { 56, 64, 115, 98, 56 };

static const char * const g_grain_names[GX9_GRAIN_COUNT] = {
    "OFF", "S-LO", "S-MD", "S-HI", "L-LO", "L-MD", "L-HI"
};

/* Static work buffers (~3.3 KiB total in BSS); signed i8 centered at 0 for fast inner loop */
static signed char g_ring[3][GRAIN_STRIP + 8u];
static signed char g_lrow[2][(GRAIN_STRIP >> 1) + 8u];
static signed char g_gauss[256];
static u8          g_amp[256];
static int         g_cur_sig = -1;

const char *gx9_grain_name(u32 level)
{
    return (level < GX9_GRAIN_COUNT) ? g_grain_names[level] : "OFF";
}

static inline u32 fmix32(u32 v)
{
    v ^= v >> 16;
    v *= 0x85ebca6bu;
    v ^= v >> 13;
    v *= 0xc2b2ae35u;
    v ^= v >> 16;
    return v;
}

/* Build 256-entry zero-FPU signed normal quantile table centered at 0 (-127..+127) */
static void build_gauss_table(int sigma)
{
    for (u32 i = 0u; i < 256u; i++) {
        u32 h = fmix32(i * 0x27d4eb2du ^ 0x165667b1u);
        int s = (int)(h & 0xffu) + (int)((h >> 8) & 0xffu)
              + (int)((h >> 16) & 0xffu) + (int)((h >> 24) & 0xffu) - 510;
        int v = (s * sigma) / 148;
        if (v < -127) v = -127;
        if (v >  127) v =  127;
        g_gauss[i] = (signed char)v;
    }
}

static void build_amp_table(void)
{
    int k0 = g_knots[0], k1 = g_knots[1], k2 = g_knots[2], k3 = g_knots[3], k4 = g_knots[4];
    for (u32 i = 0u; i < 256u; i++) {
        int v;
        if (i < 64u)       v = k0 + ((k1 - k0) * (int)i) / 64;
        else if (i < 128u) v = k1 + ((k2 - k1) * (int)(i - 64u)) / 64;
        else if (i < 192u) v = k2 + ((k3 - k2) * (int)(i - 128u)) / 64;
        else if (i < 255u) v = k3 + ((k4 - k3) * (int)(i - 192u)) / 64;
        else               v = k4;
        g_amp[i] = (u8)v;
    }
}

/* Ultra-fast 4-pixel-per-step PRNG noise row generator (~4x faster than per-pixel fmix32) */
static void fill_noise_row(signed char *dst, u32 cnt, u32 seed, u32 nx0, u32 ny)
{
    const signed char *g = g_gauss;
    u32 st = fmix32(seed ^ (ny * 0x9e3779b9u) ^ (nx0 * 0x85ebca6bu)) | 1u;
    u32 i = 0u;
    for (; i + 4u <= cnt; i += 4u) {
        st ^= st << 13;
        st ^= st >> 17;
        st ^= st << 5;
        dst[i + 0u] = g[st & 0xffu];
        dst[i + 1u] = g[(st >> 8) & 0xffu];
        dst[i + 2u] = g[(st >> 16) & 0xffu];
        dst[i + 3u] = g[(st >> 24) & 0xffu];
    }
    if (i < cnt) {
        st ^= st << 13;
        st ^= st >> 17;
        st ^= st << 5;
        while (i < cnt) {
            dst[i++] = g[st & 0xffu];
            st >>= 8;
        }
    }
}

/* Filter one coarse 3x3 noise row into out[0..cnt-1] (signed i8, centered at 0) */
static void filter_noise_row(signed char *out, u32 cnt,
                             const signed char *U, const signed char *C, const signed char *D,
                             int kc, int ka, int kd)
{
    int sm = (int)U[0] + (int)D[0], mm = (int)C[0];
    int s0 = (int)U[1] + (int)D[1], m0 = (int)C[1];
    for (u32 i = 0u; i < cnt; i++) {
        int sp = (int)U[i + 2u] + (int)D[i + 2u];
        int mp = (int)C[i + 2u];
        int f  = (kc * m0 + ka * (mm + mp + s0) + kd * (sm + sp)) >> 6;
        if (f < -127) f = -127;
        if (f >  127) f =  127;
        out[i] = (signed char)f;
        sm = s0; s0 = sp; mm = m0; m0 = mp;
    }
}

static inline u8 apply_px(int yv, int f, const u8 *amp)
{
    int nv = yv + (((int)amp[yv] * f) >> 7);
    __asm__("usat %0, #8, %1" : "=r"(nv) : "r"(nv));
    return (u8)nv;
}

int gx9_grain_apply_band(const u8 *src, u8 *dst, u32 w, u32 h, u32 stride,
                         u32 level, u32 cls, u32 seed)
{
    if (level < GX9_GRAIN_S_LOW || level >= GX9_GRAIN_COUNT || cls > 5u) return -1;
    if (!src || !dst || w == 0u || h == 0u || w > GRAIN_MAXW || stride < w) return -1;

    int is_large = (level >= GX9_GRAIN_L_LOW) ? 1 : 0;
    u32 str_idx  = is_large ? (level - GX9_GRAIN_L_LOW) : (level - GX9_GRAIN_S_LOW);
    int sig      = is_large ? (int)g_sigma_lg[cls][str_idx] : (int)g_sigma[cls][str_idx];
    if (sig != g_cur_sig) {
        build_gauss_table(sig);
        build_amp_table();
        g_cur_sig = sig;
    }

    int kc = (int)g_kern[cls][0];
    int ka = (int)g_kern[cls][1];
    int kd = (int)g_kern[cls][2];
    const u8 *amp = g_amp;

    if (!is_large) {
        /* SMALL (Fine 3x3 silver-halide grain at native 1:1 resolution) */
        for (u32 x0 = 0u; x0 < w; x0 += GRAIN_STRIP) {
            u32 sw = (w - x0 < GRAIN_STRIP) ? (w - x0) : GRAIN_STRIP;
            u32 n  = sw + 2u;
            fill_noise_row(g_ring[0], n, seed, x0, 0u);
            fill_noise_row(g_ring[1], n, seed, x0, 1u);

            for (u32 y = 0u; y < h; y++) {
                const signed char *U = g_ring[y % 3u];
                const signed char *C = g_ring[(y + 1u) % 3u];
                signed char       *D = g_ring[(y + 2u) % 3u];
                fill_noise_row(D, n, seed, x0, y + 2u);

                const u8 *Y = src + y * stride + x0;
                u8       *O = dst + y * stride + x0;

                int sm = (int)U[0] + (int)D[0], mm = (int)C[0];
                int s0 = (int)U[1] + (int)D[1], m0 = (int)C[1];
                for (u32 i = 0u; i < sw; i++) {
                    int sp = (int)U[i + 2u] + (int)D[i + 2u];
                    int mp = (int)C[i + 2u];
                    int f  = (kc * m0 + ka * (mm + mp + s0) + kd * (sm + sp)) >> 6;
                    O[i] = apply_px((int)Y[i], f, amp);
                    sm = s0; s0 = sp; mm = m0; m0 = mp;
                }
            }
        }
        return 0;
    }

    /* LARGE (Organic 2x2 silver-halide cluster grain: 3x3 filtered half-grid + bilinear upsample) */
    for (u32 x0 = 0u; x0 < w; x0 += GRAIN_STRIP) {
        u32 sw = (w - x0 < GRAIN_STRIP) ? (w - x0) : GRAIN_STRIP;
        u32 cw = ((sw + 1u) >> 1) + 1u;   /* +1 right neighbor for horizontal bilinear */
        u32 cn = cw + 2u;                 /* +2 border for 3x3 filter */
        u32 cx0 = x0 >> 1;

        fill_noise_row(g_ring[0], cn, seed, cx0, 0u);
        fill_noise_row(g_ring[1], cn, seed, cx0, 1u);
        fill_noise_row(g_ring[2], cn, seed, cx0, 2u);
        filter_noise_row(g_lrow[0], cw, g_ring[0], g_ring[1], g_ring[2], kc, ka, kd);

        u32 ch = (h + 1u) >> 1;
        for (u32 cy = 0u; cy < ch; cy++) {
            const signed char *F0 = g_lrow[cy & 1u];
            signed char       *F1 = g_lrow[(cy + 1u) & 1u];
            u32 ny = cy + 1u;
            fill_noise_row(g_ring[(ny + 2u) % 3u], cn, seed, cx0, ny + 2u);
            filter_noise_row(F1, cw,
                             g_ring[ny % 3u], g_ring[(ny + 1u) % 3u], g_ring[(ny + 2u) % 3u],
                             kc, ka, kd);

            u32 y0 = cy << 1;
            const u8 *Y0 = src + y0 * stride + x0;
            u8       *O0 = dst + y0 * stride + x0;

            /* Even row y0: exact coarse sample on even x, horizontal average on odd x */
            for (u32 i = 0u; i < sw; i += 2u) {
                u32 cx = i >> 1;
                int a0 = (int)F0[cx];
                O0[i] = apply_px((int)Y0[i], a0, amp);
                if (i + 1u < sw) {
                    int a1 = (a0 + (int)F0[cx + 1u]) >> 1;
                    O0[i + 1u] = apply_px((int)Y0[i + 1u], a1, amp);
                }
            }

            /* Odd row y0 + 1: vertical average on even x, 4-way bilinear center on odd x */
            if (y0 + 1u < h) {
                const u8 *Y1 = Y0 + stride;
                u8       *O1 = O0 + stride;
                for (u32 i = 0u; i < sw; i += 2u) {
                    u32 cx = i >> 1;
                    int b0 = ((int)F0[cx] + (int)F1[cx]) >> 1;
                    O1[i] = apply_px((int)Y1[i], b0, amp);
                    if (i + 1u < sw) {
                        int b1 = ((int)F0[cx] + (int)F0[cx + 1u] + (int)F1[cx] + (int)F1[cx + 1u]) >> 2;
                        O1[i + 1u] = apply_px((int)Y1[i + 1u], b1, amp);
                    }
                }
            }
        }
    }
    return 0;
}
