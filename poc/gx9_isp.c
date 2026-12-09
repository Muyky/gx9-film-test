/* GX9 Hardware ISP Cascade Engine (Zero-FPU, freestanding ARMv7-A Thumb-2) */
#include "gx9_isp.h"

#define W16(p, off) (*(volatile u16 *)((u8 *)(p) + (off)))

volatile gx9_isp_cfg_t g_isp = {
    .enabled     = 1u,
    .tone_preset = 0u,
    .shd         = 0,
    .sat         = 0,
    .warmth      = 0,
    .tint        = 0,
    .pushes      = 0u,
    .wb_writes   = 0u,
    .tone_writes = 0u,
    .chroma_writes = 0u,
};

/* Fingerprint guard for Chroma Saturation (+0x804..+0x80a):
 * Prevents compounding when firmware re-pushes a cached image struct without rebuilding it. */
static u16 g_chroma_base[4];
static u16 g_chroma_last[4];
static u32 g_chroma_valid;

/* Original Tone Curve snapshot for clean restore when switching back to STOCK on cached frames */
static u16 g_tone_orig_w[28];
static u16 g_tone_orig_b1[28];
static u16 g_tone_orig_b2[28];
static u32 g_tone_was_active;

/* 28-segment Venus Engine Gamma / Tone Curve records (42 bytes each):
 *   bytes  0..13: 28 x 4-bit log2 widths = [6,6, 7x12, 8x6, 9x4, 10,11,12,12]
 *                 Verified identical between GX9 program.bin @ 0x044cb4bc and NOVA looks.c!
 *   bytes 14..41: 28 x u8 segment increments (real hardware sum ~516..540). */
static const u8 g_tone_recs[GX9_TONE_PRESET_COUNT][42] = {
    /* 0: STOCK (GX9 official Rec 0 @ 0x044cb4bc, sum=517; used as base when shd != 0) */
    {
        0x66,0x77,0x77,0x77,0x77,0x77,0x77,0x88,0x88,0x88,0x99,0x99,0xba,0xcc,
         6, 8,17,19,23,23,25,25,27,26,25,24,21,17,
        27,22,18,16,13,12,17,14, 9, 8,10,18,26,21
    },
    /* 1: FILM S (NOVA verified Kodak/Fuji film curve from looks.c, sum=516: smooth toe + gentle shoulder) */
    {
        0x66,0x77,0x77,0x77,0x77,0x77,0x77,0x88,0x88,0x88,0x99,0x99,0xba,0xcc,
        10,13,33,30,26,23,20,19,17,15,14,13,12,12,
        22,20,18,14,13,11,19,16,14,11,17,23,35,26
    },
    /* 2: DEEP (crushed rich film shadows + crisp midtone separation, sum=517) */
    {
        0x66,0x77,0x77,0x77,0x77,0x77,0x77,0x88,0x88,0x88,0x99,0x99,0xba,0xcc,
         3, 5,11,15,21,25,28,28,29,28,26,25,22,18,
        29,23,19,16,13,12,17,14, 9, 8,10,18,26,21
    },
    /* 3: MATTE (vintage lifted faded blacks + compressed highlight roll-off, sum=516) */
    {
        0x66,0x77,0x77,0x77,0x77,0x77,0x77,0x88,0x88,0x88,0x99,0x99,0xba,0xcc,
        22,22,34,28,24,22,19,18,16,15,14,13,12,12,
        21,19,17,14,13,11,18,15,13,11,16,21,31,25
    },
    /* 4: PUNCH (NOVA verified L.Monochrome D high-dynamic S-curve, sum=519) */
    {
        0x66,0x77,0x77,0x77,0x77,0x77,0x77,0x88,0x88,0x88,0x99,0x99,0xba,0xcc,
        14,16,26,19,15,15,15,19,17,16,17,17,15,17,
        33,28,24,18,15,12,19,15,11, 7,13,18,33,31
    },
};

static const char * const g_tone_names[GX9_TONE_PRESET_COUNT] = {
    "STOCK ", "FILM S", "DEEP  ", "MATTE ", "PUNCH "
};

const char *gx9_tone_preset_name(u32 preset)
{
    return (preset < GX9_TONE_PRESET_COUNT) ? g_tone_names[preset] : "STOCK ";
}

void gx9_isp_reset_cache(void)
{
    g_chroma_valid = 0u;
}

static u32 scale_pct(u32 v, int pct, u32 maxv)
{
    if (pct <= 0) return 0u;
    u32 r = (v * (u32)pct + 50u) / 100u;
    return (r > maxv) ? maxv : r;
}

int gx9_isp_apply_wb(u8 *image, int r_pct, int g_pct, int b_pct)
{
    u16 b0 = W16(image, GX9_WB_BASE_OFF + 0u);
    u16 g1 = W16(image, GX9_WB_BASE_OFF + 2u);
    u16 g2 = W16(image, GX9_WB_BASE_OFF + 4u);
    u16 r0 = W16(image, GX9_WB_BASE_OFF + 6u);

    /* Safety guard: skip uninitialized/neutral-sentinel/out-of-range WB structs */
    if (b0 < 0x80u || r0 < 0x80u || b0 > 0x1fffu || r0 > 0x1fffu) return 0;
    if (b0 == 0x400u && g1 == 0x400u && g2 == 0x400u && r0 == 0x400u) return 0;

    if (r_pct < 40) r_pct = 40; else if (r_pct > 250) r_pct = 250;
    if (g_pct < 40) g_pct = 40; else if (g_pct > 250) g_pct = 250;
    if (b_pct < 40) b_pct = 40; else if (b_pct > 250) b_pct = 250;

    u16 sb = (b_pct == 100) ? b0 : (u16)scale_pct(b0, b_pct, 0x1fffu);
    u16 s1 = (g_pct == 100) ? g1 : (u16)scale_pct(g1, g_pct, 0x1fffu);
    u16 s2 = (g_pct == 100) ? g2 : (u16)scale_pct(g2, g_pct, 0x1fffu);
    u16 sr = (r_pct == 100) ? r0 : (u16)scale_pct(r0, r_pct, 0x1fffu);

    static const u16 offs[3] = { GX9_WB_OFF_0, GX9_WB_OFF_1, GX9_WB_OFF_2 };
    for (u32 i = 0u; i < 3u; i++) {
        u32 o = offs[i];
        W16(image, o + 0u) = sb;
        W16(image, o + 2u) = s1;
        W16(image, o + 4u) = s2;
        W16(image, o + 6u) = sr;
    }
    return 1;
}

int gx9_isp_apply_tone(u8 *image, u32 preset, int shd)
{
    if (preset >= GX9_TONE_PRESET_COUNT) preset = 0u;
    const u8 *rec = g_tone_recs[preset];

    /* Snapshot stock curve once before first override so returning to STOCK restores cleanly */
    if (!g_tone_was_active) {
        for (u32 i = 0u; i < 28u; i++) {
            g_tone_orig_w[i]  = W16(image, GX9_TONE_REC_OFF + 0x04u + 2u * i);
            g_tone_orig_b1[i] = W16(image, GX9_TONE_REC_OFF + 0x3cu + 2u * i);
            g_tone_orig_b2[i] = W16(image, GX9_TONE_REC_OFF + 0x74u + 2u * i);
        }
        g_tone_was_active = 1u;
    }

    /* Write 28 width nibbles (+0x6c) and 28 bank-1/bank-2 increments (+0xa4/+0xdc).
     * When shd != 0, modulate the first 4 shadow toe segments gently (positive = lift shadows,
     * negative = deepen shadows) and compensate mid-tones to preserve peak white. */
    for (u32 i = 0u; i < 28u; i++) {
        u32 nib = (u32)((rec[i >> 1] >> ((i & 1u) * 4u)) & 15u);
        int inc = (int)rec[14u + i];
        if (shd != 0) {
            if (i < 4u) {
                inc += (shd * (int)(4u - i) + (shd > 0 ? 2 : -2)) / 4;
            } else if (i >= 8u && i < 16u) {
                inc -= (shd + (shd > 0 ? 2 : -2)) / 4;
            }
            if (inc < 1) inc = 1;
            if (inc > 120) inc = 120;
        }
        W16(image, GX9_TONE_REC_OFF + 0x04u + 2u * i) = (u16)nib;
        W16(image, GX9_TONE_REC_OFF + 0x3cu + 2u * i) = (u16)inc;
        W16(image, GX9_TONE_REC_OFF + 0x74u + 2u * i) = (u16)inc;
    }
    return 1;
}

int gx9_isp_apply_chroma(u8 *image, int sat_pct)
{
    u16 cur[4];
    int matches_last = (g_chroma_valid != 0u);
    for (u32 i = 0u; i < 4u; i++) {
        cur[i] = W16(image, GX9_CHROMA_SAT_OFF + 4u + 2u * i);
        if (matches_last && cur[i] != g_chroma_last[i]) matches_last = 0;
    }
    /* If firmware rebuilt the image struct, refresh pristine base gains;
     * if firmware re-pushed our previously scaled buffer, re-scale from saved base (idempotent!). */
    if (!matches_last) {
        for (u32 i = 0u; i < 4u; i++) g_chroma_base[i] = cur[i];
        g_chroma_valid = 1u;
    }
    if (sat_pct < 0) sat_pct = 0;
    if (sat_pct > 250) sat_pct = 250;
    for (u32 i = 0u; i < 4u; i++) {
        u16 nv = (u16)scale_pct(g_chroma_base[i], sat_pct, 255u);
        W16(image, GX9_CHROMA_SAT_OFF + 4u + 2u * i) = nv;
        g_chroma_last[i] = nv;
    }
    return 1;
}

void gx9_isp_before(u8 *image)
{
    if (!image) return;
    g_isp.pushes++;
    if (!g_isp.enabled) return;

    int wrm = (int)g_isp.warmth;
    int tnt = (int)g_isp.tint;
    if (wrm != 0 || tnt != 0) {
        /* 13-bit linear RGB WB shift: ~3% per step on R/B (warmth) and G (tint) */
        int r_pct = 100 + wrm * 3;
        int b_pct = 100 - wrm * 3;
        int g_pct = 100 - tnt * 3;
        if (gx9_isp_apply_wb(image, r_pct, g_pct, b_pct)) {
            g_isp.wb_writes++;
        }
    }

    u32 tp = g_isp.tone_preset;
    int shd = (int)g_isp.shd;
    if (tp != 0u || shd != 0) {
        if (gx9_isp_apply_tone(image, tp, shd)) {
            g_isp.tone_writes++;
        }
    } else if (g_tone_was_active) {
        for (u32 i = 0u; i < 28u; i++) {
            W16(image, GX9_TONE_REC_OFF + 0x04u + 2u * i) = g_tone_orig_w[i];
            W16(image, GX9_TONE_REC_OFF + 0x3cu + 2u * i) = g_tone_orig_b1[i];
            W16(image, GX9_TONE_REC_OFF + 0x74u + 2u * i) = g_tone_orig_b2[i];
        }
        g_tone_was_active = 0u;
    }

    int sat = (int)g_isp.sat;
    if (sat != 0) {
        int sat_pct = 100 + sat * 10; /* -9..+9 -> 10%..190% */
        if (gx9_isp_apply_chroma(image, sat_pct)) {
            g_isp.chroma_writes++;
        }
    }
}
