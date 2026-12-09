/* GX9 G9-Class Film Grain Engine (Zero-FPU, no libc, ~6 KiB static work memory) */
#include "gx9_grain.h"

#define GRAIN_STRIP 512u
#define GRAIN_MAXW  6000u

static const u8 g_sigma[6][3] = {
    {  8, 12,  16 }, { 16, 36,  56 }, { 18, 38,  58 },
    { 20, 40,  60 }, { 28, 57,  84 }, { 40, 80, 120 }
};

/* 3x3 symmetric kernel weights (center, axial, diagonal), sum = 64 */
static const u8 g_kern[6][3] = {
    { 40, 5, 1 }, { 40, 5, 1 }, { 40, 5, 1 },
    { 40, 5, 1 }, { 36, 6, 1 }, { 32, 6, 2 }
};

/* G9 tone-dependent grain amplitude curve: peaks in midtones, rolls off in blacks/highlights */
static const u8 g_knots[5] = { 64, 68, 115, 100, 64 };

static const char * const g_grain_names[GX9_GRAIN_COUNT] = {
    "OFF", "LOW", "MED", "HIGH"
};

/* Static work buffers (~2.8 KiB total in BSS) */
static u8  g_ring[3][GRAIN_STRIP + 4u];
static u8  g_gauss[256];
static u8  g_amp[256];
static int g_cur_sig = -1;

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

static inline u32 row_key(u32 seed, u32 ny)
{
    return fmix32(seed ^ (ny * 0x9e3779b9u));
}

static inline u32 noise_idx8(u32 k, u32 nx)
{
    u32 v = (nx + k) * 0x85ebca6bu;
    v ^= v >> 13;
    v *= 0xc2b2ae35u;
    return v >> 24; /* 0..255 */
}

/* Build 256-entry zero-FPU approximate normal quantile table using CLT (sum of 4 uniform taps) */
static void build_gauss_table(int sigma)
{
    for (u32 i = 0u; i < 256u; i++) {
        /* Exact deterministic 4-tap triangular-to-Gaussian mapping in Q8 (-768..+768) */
        u32 h = fmix32(i * 0x27d4eb2du ^ 0x165667b1u);
        int s = (int)(h & 0xffu) + (int)((h >> 8) & 0xffu)
              + (int)((h >> 16) & 0xffu) + (int)((h >> 24) & 0xffu) - 510;
        /* std(s) ~= 147.8; scale s * sigma / 148 -> standard deviation ~= sigma */
        int v = 128 + (s * sigma) / 148;
        if (v < 0) v = 0;
        if (v > 255) v = 255;
        g_gauss[i] = (u8)v;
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

static void fill_noise_row(u8 *dst, u32 cnt, u32 seed, u32 nx0, u32 ny)
{
    u32 k = row_key(seed, ny) + nx0;
    for (u32 i = 0u; i < cnt; i++) {
        dst[i] = g_gauss[noise_idx8(k, i)];
    }
}

int gx9_grain_apply_band(const u8 *src, u8 *dst, u32 w, u32 h, u32 stride,
                         u32 level, u32 cls, u32 seed)
{
    if (level < GX9_GRAIN_LOW || level > GX9_GRAIN_HIGH || cls > 5u) return -1;
    if (!src || !dst || w == 0u || h == 0u || w > GRAIN_MAXW || stride < w) return -1;

    int sig = (int)g_sigma[cls][level - 1u];
    if (sig != g_cur_sig) {
        build_gauss_table(sig);
        build_amp_table();
        g_cur_sig = sig;
    }

    int kc = (int)g_kern[cls][0];
    int ka = (int)g_kern[cls][1];
    int kd = (int)g_kern[cls][2];

    for (u32 x0 = 0u; x0 < w; x0 += GRAIN_STRIP) {
        u32 sw = (w - x0 < GRAIN_STRIP) ? (w - x0) : GRAIN_STRIP;
        u32 n  = sw + 2u;
        fill_noise_row(g_ring[0], n, seed, x0, 0u);
        fill_noise_row(g_ring[1], n, seed, x0, 1u);

        for (u32 y = 0u; y < h; y++) {
            const u8 *U = g_ring[y % 3u];
            const u8 *C = g_ring[(y + 1u) % 3u];
            u8       *D = g_ring[(y + 2u) % 3u];
            fill_noise_row(D, n, seed, x0, y + 2u);

            const u8 *Y = src + y * stride + x0;
            u8       *O = dst + y * stride + x0;

            int sm = (int)U[0] + (int)D[0], mm = (int)C[0];
            int s0 = (int)U[1] + (int)D[1], m0 = (int)C[1];
            for (u32 i = 0u; i < sw; i++) {
                int sp = (int)U[i + 2u] + (int)D[i + 2u];
                int mp = (int)C[i + 2u];
                int f  = (kc * m0 + ka * (mm + mp + s0) + kd * (sm + sp) + 32) >> 6;
                int yv = (int)Y[i];
                int t  = (int)g_amp[yv] * (f - 128);
                int q  = (t + ((t >> 31) & 127)) >> 7;
                int nv = yv + q;
                O[i] = (u8)(nv < 0 ? 0 : (nv > 255 ? 255 : nv));
                sm = s0; s0 = sp; mm = m0; m0 = mp;
            }
        }
    }
    return 0;
}
