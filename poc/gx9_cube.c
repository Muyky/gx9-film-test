/* GX9 Streaming Adobe/Resolve .cube 3D LUT Parser (Zero-FPU, no libc, no 64-bit div) */
#include "gx9_cube.h"

typedef signed short       i16;
typedef long long          s64;
typedef unsigned long long u64;

#define LINE_MAX 256
#define CHUNK    2048
#define NODES    729
#define WORK_NEED(n) (3036u + 12u * (u32)(n) * (u32)(n))

/* Static 4-byte aligned work buffer in BSS (53.75 KiB; GX9_NOVA_SIZE has 448 KiB) */
static u32 g_cube_work[GX9_CUBE_WORK_SIZE / 4u];
static u8  g_cube_tmp_table[GX9_CUBE_TABLE_BYTES];

static u32 udiv64_32(u64 n, u32 d)
{
    u64 r = 0; u32 q = 0;
    for (int i = 63; i >= 0; i--) {
        r = (r << 1) | ((n >> i) & 1u);
        if (r >= d) { r -= d; if (i < 32) q |= 1u << i; }
    }
    return q;
}

static int upc(int c) { return (c >= 'a' && c <= 'z') ? c - 32 : c; }
static int is_sp(int c) { return c == ' ' || c == '\t' || c == '\r' || c == '\f' || c == '\v'; }
static int kw_is(const char *s, const char *kw)
{
    while (*kw) { if (upc((u8)*s) != *kw) return 0; s++; kw++; }
    return *s == 0 || is_sp((u8)*s);
}

static int parse_num(const char **pp, int q, int *ok)
{
    static const u32 p10[10] = { 1, 10, 100, 1000, 10000, 100000, 1000000, 10000000, 100000000, 1000000000 };
    const char *p = *pp; int neg = 0, exp10 = 0, nd = 0, sig = 0; u32 mant = 0;
    while (is_sp((u8)*p)) p++;
    if (*p == '+' || *p == '-') neg = (*p++ == '-');
    while (*p >= '0' && *p <= '9') {
        nd++;
        if (sig < 9) { if (mant || *p != '0') { mant = mant * 10u + (u32)(*p - '0'); sig++; } }
        else exp10++;
        p++;
    }
    if (*p == '.') {
        p++;
        while (*p >= '0' && *p <= '9') {
            nd++;
            if (sig < 9) { if (mant || *p != '0') { mant = mant * 10u + (u32)(*p - '0'); sig++; } exp10--; }
            p++;
        }
    }
    *ok = nd > 0;
    if (nd && (*p == 'e' || *p == 'E')) {
        const char *s = p + 1; int en = 0, e = 0, ed = 0;
        if (*s == '+' || *s == '-') en = (*s++ == '-');
        while (*s >= '0' && *s <= '9') { if (e < 1000) e = e * 10 + (*s - '0'); ed++; s++; }
        if (ed) { exp10 += en ? -e : e; p = s; }
    }
    while (*p && !is_sp((u8)*p)) p++;
    *pp = p;
    u32 lim = 0x7fffffffu >> q, ip, v;
    if (!mant) return 0;
    if (exp10 >= 0) {
        while (exp10-- > 0) { if (mant > lim / 10u) { mant = lim + 1u; break; } mant *= 10u; }
        v = mant > lim ? 0x7fffffffu : (mant << q);
    } else {
        int k = -exp10;
        while (k > 9 && mant) { mant /= 10u; k--; }
        if (!mant) return 0;
        u32 d = p10[k], r;
        ip = mant / d; r = mant % d;
        if (ip > lim) v = 0x7fffffffu;
        else {
            u32 f = 0;
            for (int i = 0; i <= q; i++) { r <<= 1; f <<= 1; if (r >= d) { r -= d; f |= 1u; } }
            f = (f + 1u) >> 1;
            v = (ip << q) + f; if (v > 0x7fffffffu) v = 0x7fffffffu;
        }
    }
    return neg ? -(int)v : (int)v;
}

typedef struct {
    int n;
    int dmin[3], dmax[3];
    u32 den[3];
} cube_geo_t;

static void node_rgb(int i, int rgb[3])
{
    int icr = i % 9, icb = (i / 9) % 9, iy = i / 81;
    int y  = iy  * 32 > 255 ? 255 : iy  * 32;
    int cb = (icb * 32 > 255 ? 255 : icb * 32) - 128;
    int cr = (icr * 32 > 255 ? 255 : icr * 32) - 128;
    int yq = y << 16, cbq = cb << 16, crq = cr << 16;
    rgb[0] = yq + (int)(((s64)crq * 91881) >> 16);
    rgb[1] = yq - (int)(((s64)cbq * 22553) >> 16) - (int)(((s64)crq * 46802) >> 16);
    rgb[2] = yq + (int)(((s64)cbq * 116130) >> 16);
}

static u32 node_pos(const cube_geo_t *g, int c, int ch)
{
    s64 num = (s64)c - (s64)g->dmin[ch] * 255;
    if (num <= 0) return 0u;
    if ((u64)num >= g->den[ch]) return (u32)(g->n - 1) << 16;
    return udiv64_32(((u64)num * (u32)(g->n - 1)) << 16, g->den[ch]);
}

static int clip255(int v) { return v < 0 ? 0 : (v > (255 << 16) ? (255 << 16) : v); }

static void node_cell(const cube_geo_t *g, const int rgbc[3], int i0[3], u32 f[3])
{
    for (int c = 0; c < 3; c++) {
        u32 p = node_pos(g, rgbc[c], c);
        int k = (int)(p >> 16);
        if (k > g->n - 2) k = g->n - 2;
        i0[c] = k;
        f[c] = p - ((u32)k << 16);
    }
}

static int lerp_q16(int a, int b, u32 f) { return a + (int)(((s64)(b - a) * (s64)f) >> 16); }

static void node_eval(const cube_geo_t *g, int i, const i16 *lo, const i16 *hi, int clip, u8 *out)
{
    int rgb[3], rgbc[3], i0[3], o[3]; u32 f[3]; int n = g->n;
    node_rgb(i, rgb);
    for (int c = 0; c < 3; c++) rgbc[c] = clip255(rgb[c]);
    node_cell(g, rgbc, i0, f);
    int e00 = (i0[1] * n + i0[0]) * 3, e01 = e00 + 3, e10 = e00 + n * 3, e11 = e10 + 3;
    for (int c = 0; c < 3; c++) {
        int c00 = lerp_q16(lo[e00 + c], lo[e01 + c], f[0]);
        int c01 = lerp_q16(lo[e10 + c], lo[e11 + c], f[0]);
        int c10 = lerp_q16(hi[e00 + c], hi[e01 + c], f[0]);
        int c11 = lerp_q16(hi[e10 + c], hi[e11 + c], f[0]);
        int v   = lerp_q16(lerp_q16(c00, c01, f[1]), lerp_q16(c10, c11, f[1]), f[2]);
        int v8  = v * 1020;
        o[c]    = clip ? v8 : (rgb[c] + (v8 - rgbc[c]));
    }
    int y  = (int)(((s64)o[0] * 19595 + (s64)o[1] * 38470 + (s64)o[2] * 7471) >> 16);
    int cb = (128 << 16) + (int)(((s64)(o[2] - y) * 36984) >> 16);
    int cr = (128 << 16) + (int)(((s64)(o[0] - y) * 46745) >> 16);
    int t[3] = { y, cb, cr };
    for (int c = 0; c < 3; c++) {
        int v = (t[c] + (2 << 16)) >> 18;
        out[c] = (u8)(v < 0 ? 0 : (v > 63 ? 63 : v));
    }
}

int gx9_cube_convert(const char *path, u8 *table_2187, int clip, char *title_out32)
{
    u8 *w = (u8 *)g_cube_work;
    char *line = (char *)w;
    u8 *chunk = w + LINE_MAX;
    u8 *b0 = chunk + CHUNK;
    i16 *planes = (i16 *)(void *)(b0 + 732); /* 256 + 2048 + 732 = 3036, 4-aligned */

    cube_geo_t g;
    int ll = 0, rc = GX9_CUBE_OK, ri = 0, gi = 0, bi = 0, started = 0, ok = 0;
    u32 count = 0u, total = 0u, plane_vals = 0u;

    if (title_out32) title_out32[0] = '\0';
    g.n = 0;
    for (int c = 0; c < 3; c++) { g.dmin[c] = 0; g.dmax[c] = 1 << 16; }

    void *fp = fw_fopen(path, "r");
    if (!fp) return GX9_CUBE_E_OPEN;
    int fsz = fw_fsize(fp);
    u32 pos = 0u;

    for (int eof = 0; !eof && rc == GX9_CUBE_OK; ) {
        u32 want = CHUNK;
        if (fsz >= 0) {
            u32 left = (pos < (u32)fsz) ? ((u32)fsz - pos) : 0u;
            if (want > left) want = left;
        }
        u32 got = want ? fw_fread(chunk, want, fp) : 0u;
        pos += got;
        if (got == 0u) { eof = 1; chunk[0] = '\n'; got = 1u; }

        for (u32 k = 0u; k < got && rc == GX9_CUBE_OK; k++) {
            int ch = chunk[k];
            if (ch != '\n' && ch != '\r') { if (ll < LINE_MAX - 1) line[ll++] = (char)ch; continue; }
            line[ll] = '\0'; ll = 0;
            const char *s = line;
            while (is_sp((u8)*s)) s++;
            if (!*s || *s == '#') continue;

            if ((*s >= '0' && *s <= '9') || *s == '-' || *s == '+' || *s == '.') {
                int v[3];
                for (int c = 0; c < 3; c++) { v[c] = parse_num(&s, 14, &ok); if (!ok) break; }
                if (!ok) continue;
                if (!started) {
                    if (!g.n) { rc = GX9_CUBE_E_NOSIZE; break; }
                    if (GX9_CUBE_WORK_SIZE < WORK_NEED(g.n)) { rc = GX9_CUBE_E_WORK; break; }
                    for (int c = 0; c < 3; c++) {
                        if (g.dmax[c] <= g.dmin[c]) rc = GX9_CUBE_E_DOMAIN;
                        g.den[c] = (u32)(g.dmax[c] - g.dmin[c]) * 255u;
                    }
                    if (rc != GX9_CUBE_OK) break;
                    for (int i = 0; i < NODES; i++) {
                        int rgb[3], rgbc[3], i0[3]; u32 f[3];
                        node_rgb(i, rgb);
                        for (int c = 0; c < 3; c++) rgbc[c] = clip255(rgb[c]);
                        node_cell(&g, rgbc, i0, f);
                        b0[i] = (u8)i0[2];
                    }
                    plane_vals = (u32)g.n * (u32)g.n * 3u;
                    total = (u32)g.n * (u32)g.n * (u32)g.n;
                    started = 1;
                }
                if (count >= total) { rc = GX9_CUBE_E_COUNT; break; }
                i16 *pl = planes + (bi & 1) * plane_vals + ((u32)gi * (u32)g.n + (u32)ri) * 3u;
                for (int c = 0; c < 3; c++) {
                    pl[c] = (i16)(v[c] > 32767 ? 32767 : (v[c] < -32768 ? -32768 : v[c]));
                }
                count++;
                if (++ri == g.n) {
                    ri = 0;
                    if (++gi == g.n) {
                        gi = 0;
                        if (bi >= 1) {
                            const i16 *lo = planes + ((bi - 1) & 1) * plane_vals;
                            const i16 *hi = planes + (bi & 1) * plane_vals;
                            for (int i = 0; i < NODES; i++) {
                                if (b0[i] == (u8)(bi - 1)) node_eval(&g, i, lo, hi, clip, table_2187 + i * 3);
                            }
                        }
                        bi++;
                    }
                }
                continue;
            }
            if (started) continue;
            if (kw_is(s, "LUT_3D_SIZE")) {
                s += 11; int n = parse_num(&s, 0, &ok);
                if (!ok || n < 2 || n > 65) rc = GX9_CUBE_E_SIZE; else g.n = n;
            } else if (kw_is(s, "LUT_1D_SIZE")) {
                rc = GX9_CUBE_E_1D;
            } else if (kw_is(s, "DOMAIN_MIN") || kw_is(s, "DOMAIN_MAX")) {
                int *d = (s[8] == 'I' || s[8] == 'i') ? g.dmin : g.dmax;
                s += 10; int t[3];
                for (int c = 0; c < 3; c++) { t[c] = parse_num(&s, 16, &ok); if (!ok) break; }
                if (ok) for (int c = 0; c < 3; c++) d[c] = t[c];
            } else if (kw_is(s, "LUT_3D_INPUT_RANGE")) {
                s += 18; int lo = parse_num(&s, 16, &ok), hi = ok ? parse_num(&s, 16, &ok) : 0;
                if (ok) for (int c = 0; c < 3; c++) { g.dmin[c] = lo; g.dmax[c] = hi; }
            } else if (kw_is(s, "TITLE") && title_out32) {
                s += 5; while (is_sp((u8)*s)) s++;
                if (*s == '"') s++;
                int j = 0;
                while (*s && *s != '"' && j < 31) title_out32[j++] = *s++;
                while (j > 0 && is_sp((u8)title_out32[j - 1])) j--;
                title_out32[j] = '\0';
            }
        }
    }
    fw_fclose(fp);
    if (rc == GX9_CUBE_OK && (!started || count != total)) rc = started ? GX9_CUBE_E_COUNT : GX9_CUBE_E_NOSIZE;
    return rc;
}

void gx9_cube_pack_hw(u32 *nodes_729, const u8 *table_2187)
{
    static const u8 grp_order[8] = { 0, 4, 1, 2, 5, 6, 3, 7 };
    u32 n = 0u;
    for (u32 d = 0u; d < 8u; d++) {
        u32 pb = d & 1u, pc = (d >> 1) & 1u, pa = (d >> 2) & 1u;
        for (u32 g = 0u; g < 8u; g++) {
            u32 want = grp_order[g];
            for (u32 i = pa; i <= 8u; i += 2u) {
                for (u32 k = pc; k <= 8u; k += 2u) {
                    for (u32 j = pb; j <= 8u; j += 2u) {
                        u32 m = ((i == 8u) << 2) | ((j == 8u) << 1) | (k == 8u);
                        if (m != want) continue;
                        const u8 *e = table_2187 + ((i * 9u + k) * 9u + j) * 3u;
                        u32 y  = (u32)(e[0] & 63u);
                        u32 cb = (u32)(e[1] & 63u);
                        u32 cr = (u32)(e[2] & 63u);
                        nodes_729[n++] = y | (cr << 16) | (cb << 22);
                    }
                }
            }
        }
    }
}

int gx9_cube_load_hw(const char *path, u32 *nodes_729, int clip, char *title_out32)
{
    int rc = gx9_cube_convert(path, g_cube_tmp_table, clip, title_out32);
    if (rc != GX9_CUBE_OK) return rc;
    gx9_cube_pack_hw(nodes_729, g_cube_tmp_table);
    return GX9_CUBE_OK;
}
