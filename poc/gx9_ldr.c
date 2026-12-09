/* DC-GX9 v1.5 GX9LDR v3 — Full NOVA-Class Film Simulation & Recipe Runtime
 *
 * Features (Zero-FPU, strictly volatile RAM, 100% stock on battery pull):
 *   1. nova_fs_ok() safety gate (recording quiet window + SD card settle window)
 *   2. 100 Hz key/dial hook at GX9_KEY_SITE (0x041b5c2c) with dial coalescing & watchdog
 *   3. Offscreen pre-rendered zero-flicker HUD card (560x124) + compact viewfinder pill badge
 *   4. Streaming v2 SD LUT pack ("A:\GX9LUTS.BIN"): 10 categories, 319 film 3D LUTs
 *   5. Real-time Zero-FPU 9x9x9 YCbCr 3D LUT Recipe Engine:
 *      - Strength (0..100%), Contrast (-4..+4), Saturation (-4..+4), Warmth (-4..+4), Tint (-4..+4)
 *      - Double-buffered lock-free swap into IP-task GX9_LUT_SITE (live view + JPEG stills!)
 *   6. Favorites virtual category (up to 32 starred LUTs) + SD config persistence ("A:\GX9CFG.BIN")
 */
#include "../sdk/gx9.h"
#include "gx9_font.h"
#include "gx9_isp.h"
#include "gx9_cube.h"
#include "gx9_ovl.h"
#include "gx9_grain.h"
#include "gx9_shelf.h"

typedef signed char  i8;
typedef signed short i16;

#define FS_QUIET_MS     3000u
#define CARD_SETTLE_MS  4000u
#define HOLD_SCANS      55u
#define HEARTBEAT_MAX   150u
#define QN              32u

#define LUT_PACK_MAGIC  0x4c395847u /* "GX9L" */
#define LUT_PACK_VER    2u
#define CFG_MAGIC       0x43395847u /* "GX9C" */
#define CFG_VER         4u          /* v4: per-LUT independent recipe memory for ALL 384 LUTs! */
#define EV_OPEN_HUD     0x80000000u
#define EV_DIAL_INC     0x40000000u
#define EV_DIAL_DEC     0x20000000u
#define MAX_CATS        16u
#define MAX_LUTS        384u
#define MAX_FAVS        32u
#define CAT_FAV_ID      0xffu

#define LUT_PATH_SD     "A:\\GX9LUTS.BIN"
#define CFG_PATH_SD     "A:\\GX9CFG.BIN"
#define RUN_PATH_SD     "A:\\GX9BOOT.RUN"

#define GXLD_MAGIC      0x444c5847u /* "GXLD" */
#define GXLD_API_VER    0x00010052u /* API v1, GX9LDR v5.2 (0x07 Y+Cb+Cr 3D LUT + S/L Grain + CFG Persist) */
#define FUSE_MAGIC      0x52395847u /* "GX9R" */
#define FUSE_MAX_FAILS  3u
#define READY_STABLE_MS 600u
#define SAFE_HOLD_MS    1000u
#define UP_SETTLE_MS    2000u

#define HUD_BX          40u
#define HUD_BY          24u
#define HUD_BW          560u
#define HUD_BH          124u

#define PILL_BX         40u
#define PILL_BY         12u
#define PILL_BW         300u
#define PILL_BH         24u

extern void gx9_key_tramp(void);
extern void gx9_hud_tramp(void);
extern void gx9_lut_tramp(void);
extern void gx9_isp_tramp(void);
extern void gx9_grain_tramp(void);
extern void gx9_grain_chk_tramp(void);
extern void gx9_grain_blend_tramp(void);
extern void gx9_skip_blur_tramp(void);
extern void gx9_cold_bootstrap(void);
extern void gx9_icache_sync_smp(u32 addr, u32 bytes);
extern u32  __bss_start[];
extern u32  __bss_end[];

typedef struct {
    u32 magic;
    u32 version;
    u32 cat_count;
    u32 lut_count;
} gx9_lut_hdr_v2_t;

typedef struct {
    char name[16];
    u16  start_idx;
    u16  count;
    u32  color_rgba;
} gx9_cat_t;

typedef struct {
    char name[28];
    u16  cat_id;
    u16  flags;
} gx9_lut_meta_t;

typedef struct {
    u32 sig_lo;
    u32 sig_hi;
    u32 nodes[729];
} gx9_lut_blob_t;

typedef struct {
    u8  strength;     /* 0..100 step 5 (0xff/uninit -> 100) */
    i8  shd;          /* -9..+9 (shadow tone) */
    i8  sat;          /* -9..+9 */
    i8  warmth;       /* -9..+9 */
    i8  tint;         /* -9..+9 */
    u8  used;         /* 1 = customized by user */
} gx9_recipe_t;       /* 6 bytes * 384 LUTs = 2,304 bytes */

typedef struct {
    u32 magic;
    u32 version;
    u16 active_slot;
    u16 active_cat;
    u8  lut_enabled;
    u8  reserved0;
    u16 fav_count;    /* 0..MAX_FAVS */
    u16 favs[MAX_FAVS];
    gx9_recipe_t recipes[MAX_LUTS];
    u32 checksum;
} gx9_cfg_t;

typedef struct {
    u32 magic;            /* 0x4758394c "GX9L" */
    u32 scans;            /* total 100 Hz key scans intercepted */
    u32 heartbeat;        /* scans since last gx9_ldr_step() */
    u32 open;             /* 1 = NOVA overlay open (keys/dials swallowed) */
    u32 key_hook_ok;      /* 1 = key hook installed at GX9_KEY_SITE */
    u32 hud_hook_ok;      /* 1 = HUD compositor hook installed at GX9_HUD_SITE */
    u32 active_slot;      /* active global LUT index 0..(lut_count-1) */
    u32 lut_count;        /* total LUTs in directory (up to 384) */
    u32 lut_pushes;       /* total GX9_LUT3D_PUSH frames overridden */
    u32 hud_presents;     /* total OSD frames composited inside gx9_hud_before() */
    u32 last_hud_fb;      /* last OSD buffer address composited */
    u32 watchdog_trips;   /* count of heartbeat watchdog auto-releases */
    u32 card_events;      /* SD card remove/insert transitions */
    u32 task_id;          /* uITRON task ID returned by acre_tsk() */
    u32 running;          /* 1 = background task loop active */
    u32 raw_keys;         /* last raw button mask from GX9_ST_KS_EVT+0x00 */
    u32 lut_enabled;      /* 0 = OFF (STOCK), 1 = ACTIVE 3D LUT */
    u32 cat_count;        /* loaded category count (up to 16) */
    u32 active_cat;       /* active category index 0..(cat_count-1) or CAT_FAV_ID */
    u32 sd_reads;         /* total on-demand SD LUT blob reads */
    u32 sd_busy;          /* 1 = last SD read deferred by nova_fs_ok() */
    u32 tune_mode;        /* 0 = browse LUT/CAT, 1 = tune recipe params */
    u32 tune_param;       /* 0=STR, 1=CON, 2=SAT, 3=WRM, 4=TNT */
    u32 fav_count;        /* number of starred LUTs (0..32) */
    u32 cfg_saves;        /* total successful A:\GX9CFG.BIN saves */
    u32 q_head;
    u32 q_tail;
    u32 q_keys[QN];
    /* v4.0 extensions (appended to preserve v3.x binary state layout!) */
    u32 isp_hook_ok;      /* 1 = master ISP cascade hook installed at GX9_ISP_SITE */
    u32 isp_hw_mode;      /* 1 = offload WB/Tone/Chroma to ISP HW, 0 = legacy 3D LUT SW grading */
    u32 tone_preset;      /* 0=STOCK, 1=FILM S, 2=DEEP, 3=MATTE, 4=PUNCH */
    u32 cube_count;       /* count of auto-discovered SD .cube files (A:\CUSTOM1..8.CUB) */
    u32 key_mute_active;  /* 1 = GX9_KEY_DISPATCH_FN (0x041b4ee4) muted while HUD open */
    u32 ovl_mode;         /* 0=OFF, 1=XPAN, 2=2.39, 3=16:9, 4=3:2, 5=1:1, 6=4:5 */
    u32 shelf_mode;       /* 0=compact HUD card, 1=full 35mm film canister shelf */
    u32 grain_level;      /* 0=OFF, 1..3=S-LO/S-MD/S-HI (fine), 4..6=L-LO/L-MD/L-HI (large) */
    u32 grain_hook_ok;    /* count of installed still JPEG grain hooks (12 = all ok) */
    u32 grain_shots;      /* total still JPEG shots with film grain injected */
} gx9_ldr_state_t;

volatile gx9_ldr_state_t g_ldr = { .magic = 0x4758394cu };

static gx9_cat_t      g_cats[MAX_CATS];
static gx9_lut_meta_t g_lut_meta[MAX_LUTS];
static gx9_lut_blob_t g_raw_lut;       /* Unmodified LUT blob read from SD */
static gx9_lut_blob_t g_lut_buf[2];    /* Double-buffered graded LUT for IP task */
static u8             g_id_y[729];     /* Precomputed 9x9x9 identity lattice */
static u8             g_id_cb[729];
static u8             g_id_cr[729];
static u8             g_dither_q[729]; /* 4-phase spatial dither (0..3) for 0.25-LSB sub-pixel WB/Tint/Shadow! */

static volatile u32   g_active_buf;
static volatile u32   g_lut_was_active;
static u32            g_lut_serial;
static u32            g_loaded_slot;
static u32            g_data_offset;
static u32            g_pack_lut_count;
#define MAX_SD_CUBES  8u
static char           g_cube_paths[MAX_SD_CUBES][24];

/* Recipe parameters & favorites */
static u8  g_strength;   /* 0..100 step 10 */
static i8  g_contrast;   /* -4..+4 */
static i8  g_sat;        /* -4..+4 */
static i8           g_warmth;     /* -9..+9 */
static i8           g_tint;       /* -9..+9 */
static u16          g_favs[MAX_FAVS];
static gx9_recipe_t g_recipes[MAX_LUTS]; /* Independent recipe for EVERY LUT (2.25 KiB) */
static gx9_cfg_t    g_cfg_io;            /* Static I/O buffer (keeps stack tiny!) */
static u32          g_cfg_dirty;
static u32 g_cfg_wait_ticks;

/* Offscreen pre-rendered card & pill buffers + cached shelf view (zero flicker!) */
static u32 g_card_buf[HUD_BH][HUD_BW];
static u32 g_card_corner_px;
static u32 g_pill_corner_px;
static gx9_shelf_view_t g_shelf_view;
static u32 g_shelf_corner_px;

/* 32 KiB uITRON task stack (safe for Panasonic FAT32 driver stack depth!) */
static u32 g_task_stack[8192];

static u32 fs_rec_seen;
static int fs_rec_was;
static u32 fs_card_back;
static int fs_card_was = 1;

static u32 prev_raw;
static u32 hold_scans;
static u32 replay_bits;
static u32 replay_scans;
static u32 wait_release;
static u32 combo_fired;

static void q_push(u32 k)
{
    u32 h = g_ldr.q_head;
    if (h - g_ldr.q_tail < QN) {
        g_ldr.q_keys[h & (QN - 1u)] = k;
        g_ldr.q_head = h + 1u;
    }
}

static int q_pop(u32 *out)
{
    if (g_ldr.q_tail == g_ldr.q_head) return 0;
    *out = g_ldr.q_keys[g_ldr.q_tail & (QN - 1u)];
    g_ldr.q_tail++;
    return 1;
}

/* ---- 1. Safety Gate: nova_fs_ok() ---- */
int gx9_nova_fs_ok(void)
{
    u32 now = sys_ticks();
    int rec = gx9_st_recording();
    int card = gx9_st_card_present();

    if (rec || fs_rec_was) {
        fs_rec_seen = now ? now : 1u;
    }
    fs_rec_was = rec;

    if (!card) {
        if (fs_card_was) g_ldr.card_events++;
        fs_card_was = 0;
        return 0;
    }
    if (!fs_card_was) {
        fs_card_was = 1;
        fs_card_back = now ? now : 1u;
        g_ldr.card_events++;
    }
    if (fs_card_back && (now - fs_card_back) < CARD_SETTLE_MS) return 0;
    if (rec) return 0;
    if (fs_rec_seen && (now - fs_rec_seen) < FS_QUIET_MS) return 0;
    return 1;
}

/* Forward declarations for watchdog failsafe unmute & grain uninstall */
static void gx9_set_key_mute(int enable);
extern volatile u32 g_grain_armed;

/* ---- 2. 100 Hz Key/Dial Filter (called from gx9_key_tramp) ---- */
void gx9_key_after(u8 *evt)
{
    volatile u32 *held_p = (volatile u32 *)(evt + 0x00u);
    volatile u32 *pres_p = (volatile u32 *)(evt + 0x04u);
    volatile u32 *rel_p  = (volatile u32 *)(evt + 0x08u);
    volatile u32 *rep_p  = (volatile u32 *)(evt + 0x0cu);
    volatile i8  *dial_f = (volatile i8  *)(evt + 0x3du);
    volatile i8  *dial_r = (volatile i8  *)(evt + 0x3fu);
    volatile i8  *dial_3 = (volatile i8  *)(evt + 0x40u);

    u32 raw = *held_p;
    g_ldr.scans++;
    g_ldr.raw_keys = raw;

    /* Watchdog: if main task stops stepping for >150 scans, stay out of the way */
    if (++g_ldr.heartbeat > HEARTBEAT_MAX) {
        if (g_ldr.open) {
            g_ldr.open = 0;
            g_ldr.watchdog_trips++;
        }
        if (g_ldr.key_mute_active) gx9_set_key_mute(0);
        wait_release = 0;
        hold_scans = 0;
        replay_scans = 0;
        combo_fired = 0;
        prev_raw = raw;
        return;
    }

    if (g_ldr.open) {
        u32 pressed = raw & ~prev_raw;
        if (pressed) q_push(pressed);

        int d = (int)(*dial_f) + (int)(*dial_r) + (int)(*dial_3);
        if (d > 0) q_push(EV_DIAL_INC);
        else if (d < 0) q_push(EV_DIAL_DEC);

        *held_p = 0u;
        *pres_p = 0u;
        *rel_p  = 0u;
        *rep_p  = 0u;
        *dial_f = 0;
        *dial_r = 0;
        *dial_3 = 0;
        replay_scans = 0;
        hold_scans = 0;
        combo_fired = 0;
        wait_release = 1;
        prev_raw = raw;
        return;
    }

    if (wait_release) {
        if (raw) {
            *held_p = 0u;
            *pres_p = 0u;
            *rel_p  = 0u;
            *rep_p  = 0u;
            prev_raw = raw;
            return;
        }
        *rel_p = 0u;
        wait_release = 0;
    }

    if (raw & GX9_K_MENU) {
        if (!combo_fired) {
            hold_scans++;
            *held_p &= ~GX9_K_MENU;
            *pres_p &= ~GX9_K_MENU;
            *rel_p  &= ~GX9_K_MENU;
            *rep_p  &= ~GX9_K_MENU;
            if (hold_scans >= HOLD_SCANS) {
                combo_fired = 1;
                hold_scans = 0;
                g_ldr.open = 1;
                q_push(0x80000000u);
                wait_release = 1;
                *held_p = 0u;
                *pres_p = 0u;
                *rel_p  = 0u;
                *rep_p  = 0u;
            }
        } else {
            *held_p &= ~GX9_K_MENU;
            *pres_p &= ~GX9_K_MENU;
            *rel_p  &= ~GX9_K_MENU;
            *rep_p  &= ~GX9_K_MENU;
        }
    } else {
        if (hold_scans && !combo_fired) {
            replay_bits = GX9_K_MENU;
            replay_scans = 8u;
        }
        hold_scans = 0;
        combo_fired = 0;
    }

    if (replay_scans) {
        if (replay_scans == 8u) *pres_p |= replay_bits;
        *held_p |= replay_bits;
        replay_scans--;
    }
    prev_raw = raw;
}

/* ---- 3. Zero-FPU 9x9x9 YCbCr 3D LUT Recipe Engine ---- */
static inline int clamp_i(int v, int lo, int hi)
{
    if (v < lo) return lo;
    if (v > hi) return hi;
    return v;
}

static void gx9_init_identity_lut(void)
{
    static const u8 grp_order[8] = { 0, 4, 1, 2, 5, 6, 3, 7 };
    u32 idx = 0u;
    for (u32 d = 0u; d < 8u; d++) {
        u32 pb = d & 1u, pc = (d >> 1) & 1u, pa = (d >> 2) & 1u;
        for (u32 g = 0u; g < 8u; g++) {
            u32 want = grp_order[g];
            for (u32 i = pa; i < 9u; i += 2u) {
                for (u32 k = pc; k < 9u; k += 2u) {
                    for (u32 j = pb; j < 9u; j += 2u) {
                        u32 m = ((i == 8u ? 1u : 0u) << 2) |
                                ((j == 8u ? 1u : 0u) << 1) |
                                (k == 8u ? 1u : 0u);
                        if (m != want) continue;
                        g_id_y[idx]     = (u8)((i * 63u + 4u) / 8u);
                        g_id_cb[idx]    = (u8)((k * 63u + 4u) / 8u);
                        g_id_cr[idx]    = (u8)((j * 63u + 4u) / 8u);
                        g_dither_q[idx] = (u8)((i + 2u * j + 3u * k) & 3u);
                        idx++;
                    }
                }
            }
        }
    }
}

/* 4x Sub-LSB spatial dithering across the 9x9x9 hardware trilinear lattice:
 * q_steps is in quarter-LSBs (e.g. +1 = +0.25 LSB ~120K, +4 = +1.0 LSB). */
static inline int sub_lsb_dither(int q_steps, int q_phase)
{
    int base = q_steps / 4;
    int rem  = q_steps - base * 4;
    if (rem > 0 && q_phase < rem) return base + 1;
    if (rem < 0 && q_phase < -rem) return base - 1;
    return base;
}

static void gx9_sync_isp_state(void)
{
    int active = (g_ldr.lut_enabled && g_ldr.isp_hw_mode && g_ldr.isp_hook_ok) ? 1 : 0;
    g_isp.enabled     = (u32)active;
    g_isp.tone_preset = g_ldr.tone_preset;
    g_isp.shd         = g_contrast;
    g_isp.sat         = g_sat;
    g_isp.warmth      = g_warmth;
    g_isp.tint        = g_tint;
    if (!active) gx9_isp_reset_cache();
}

static void gx9_build_graded_lut(void)
{
    u32 next_buf = g_active_buf ^ 1u;
    gx9_lut_blob_t *dst = &g_lut_buf[next_buf];

    gx9_sync_isp_state();
    int hw_offload = (g_ldr.isp_hw_mode && g_ldr.isp_hook_ok) ? 1 : 0;

    int str = (int)g_strength;
    int shd = hw_offload ? 0 : (int)g_contrast;
    int sat = hw_offload ? 0 : (int)g_sat;
    int wrm = hw_offload ? 0 : (int)g_warmth;
    int tnt = hw_offload ? 0 : (int)g_tint;

    if (str == 100 && shd == 0 && sat == 0 && wrm == 0 && tnt == 0) {
        fw_memcpy(dst, &g_raw_lut, sizeof(gx9_lut_blob_t));
    } else {
        int sat_mul = 24 + sat * 2; /* 6..42 (0.25x..1.75x, ~8.3% per step) */
        for (u32 n = 0u; n < 729u; n++) {
            u32 raw = g_raw_lut.nodes[n];
            int fy  = (int)(raw & 63u);
            int fcr = (int)((raw >> 16) & 63u);
            int fcb = (int)((raw >> 22) & 63u);

            int iy  = (int)g_id_y[n];
            int icb = (int)g_id_cb[n];
            int icr = (int)g_id_cr[n];
            int qp  = (int)g_dither_q[n];

            /* 1. Strength blend between identity and film LUT (5% step) */
            int y  = (iy  * (100 - str) + fy  * str + 50) / 100;
            int cb = (icb * (100 - str) + fcb * str + 50) / 100;
            int cr = (icr * (100 - str) + fcr * str + 50) / 100;
            y = clamp_i(y, 0, 63);

            /* 2. Saturation around neutral chroma (32) */
            if (sat != 0) {
                int dcb = (cb - 32) * sat_mul;
                int dcr = (cr - 32) * sat_mul;
                cb = 32 + ((dcb >= 0) ? (dcb + 12) / 24 : (dcb - 12) / 24);
                cr = 32 + ((dcr >= 0) ? (dcr + 12) / 24 : (dcr - 12) / 24);
            }

            /* 3. Shadow Tone (SHD: -9..+9, cool cyan <-> warm brown in shadows y < 32, 0.25 LSB/step) */
            if (shd != 0 && iy > 0 && iy < 32) {
                int sw = (iy <= 16) ? iy : (32 - iy); /* peaks at shadow mid (iy=16), 0 at pure black & mid-gray */
                int q_shd = (shd * sw + 8) / 16;
                cr += sub_lsb_dither(q_shd, qp);
                cb -= sub_lsb_dither(q_shd, (qp + 1) & 3);
            }

            /* 4. Global Warmth & Tint: 4x sub-LSB dithered (0.25 LSB/step ~120K!) with black/white rolloff */
            if (wrm != 0 || tnt != 0) {
                int w = (iy < 32) ? iy : (63 - iy);
                if (w > 16) w = 16;
                int q_cr = ((wrm + tnt) * w) / 16;
                int q_cb = ((-wrm + tnt) * w) / 16;
                cr += sub_lsb_dither(q_cr, qp);
                cb += sub_lsb_dither(q_cb, (qp + 2) & 3);
            }

            cb = clamp_i(cb, 0, 63);
            cr = clamp_i(cr, 0, 63);
            dst->nodes[n] = (u32)y | ((u32)cr << 16) | ((u32)cb << 22);
        }
    }

    /* Monotonic serial signature matching NOVA lut3d.c sig_write():
     * Firmware GX9_LUT3D_SIG_CMP (0x0423c628) compares bytes 0,1,2 and u16@4,u16@6 (IGNORES byte 3!).
     * Putting monotonic serial in bytes 0,1,2 + byte 4 guarantees EVERY edit uploads live in 16ms! */
    u32 ser = ++g_lut_serial;
    dst->sig_lo = (ser & 0x00ffffffu) | ((u32)'L' << 24);
    dst->sig_hi = 0x5800u | ((ser >> 24) & 0xffu);

    __asm__ volatile("dmb sy" ::: "memory");
    g_active_buf = next_buf;
}

/* ---- 4. Favorites & Per-LUT Recipe Memory + Config Persistence (A:\GX9CFG.BIN) ---- */
static int fav_find(u32 slot)
{
    for (u32 i = 0u; i < g_ldr.fav_count; i++) {
        if ((u32)g_favs[i] == slot) return (int)i;
    }
    return -1;
}

static void fav_sync_current_recipe(void)
{
    u32 slot = g_ldr.active_slot;
    if (slot >= MAX_LUTS) return;
    gx9_recipe_t *r = &g_recipes[slot];
    r->strength = g_strength;
    r->shd      = g_contrast;
    r->sat      = g_sat;
    r->warmth   = g_warmth;
    r->tint     = g_tint;
    r->used     = (g_strength != 100u || g_contrast != 0 || g_sat != 0 || g_warmth != 0 || g_tint != 0) ? 1u : 0u;
}

static void recipe_load_for_slot(u32 slot)
{
    if (slot < MAX_LUTS && g_recipes[slot].used) {
        const gx9_recipe_t *r = &g_recipes[slot];
        g_strength = r->strength;
        g_contrast = r->shd;
        g_sat      = r->sat;
        g_warmth   = r->warmth;
        g_tint     = r->tint;
    } else {
        g_strength = 100u;
        g_contrast = 0;
        g_sat      = 0;
        g_warmth   = 0;
        g_tint     = 0;
    }
}

static void fav_toggle(u32 slot)
{
    int idx = fav_find(slot);
    if (idx >= 0) {
        for (u32 i = (u32)idx; i + 1u < g_ldr.fav_count; i++) {
            g_favs[i] = g_favs[i + 1u];
        }
        g_ldr.fav_count--;
        if (g_ldr.active_cat == CAT_FAV_ID && g_ldr.fav_count == 0u) {
            g_ldr.active_cat = g_lut_meta[slot].cat_id;
        }
    } else if (g_ldr.fav_count < MAX_FAVS) {
        g_favs[g_ldr.fav_count++] = (u16)slot;
    }
    g_cfg_dirty = 1u;
    g_cfg_wait_ticks = 0u;
}

static u32 cfg_checksum(const gx9_cfg_t *c)
{
    const u8 *p = (const u8 *)c;
    u32 h = 2166136261u;
    u32 len = (u32)((const u8 *)&c->checksum - p);
    for (u32 i = 0u; i < len; i++) {
        h ^= p[i];
        h *= 16777619u;
    }
    return h;
}

static int gx9_save_cfg_to_sd(void)
{
    if (!gx9_nova_fs_ok()) return -1;
    if (gx9_st_card_protected()) { g_cfg_dirty = 0u; return -4; }

    for (u32 i = 0u; i < sizeof(g_cfg_io); i++) ((u8 *)&g_cfg_io)[i] = 0u;
    g_cfg_io.magic       = CFG_MAGIC;
    g_cfg_io.version     = CFG_VER;
    g_cfg_io.active_slot = (u16)g_ldr.active_slot;
    g_cfg_io.active_cat  = (u16)g_ldr.active_cat;
    g_cfg_io.lut_enabled = (u8)((g_ldr.lut_enabled ? 1u : 0u) | ((g_ldr.ovl_mode & 0x7u) << 4));
    g_cfg_io.reserved0   = (u8)((g_ldr.grain_level & 0x7u) | ((g_ldr.tone_preset & 0x7u) << 3));
    g_cfg_io.fav_count   = (u16)g_ldr.fav_count;
    for (u32 i = 0u; i < g_ldr.fav_count && i < MAX_FAVS; i++) g_cfg_io.favs[i] = g_favs[i];
    fw_memcpy(g_cfg_io.recipes, g_recipes, sizeof(g_recipes));
    g_cfg_io.checksum    = cfg_checksum(&g_cfg_io);

    void *fp = fw_fopen(CFG_PATH_SD, "w");
    if (!fp) return -2;
    g_ldr.heartbeat = 0u;
    u32 nw = fw_fwrite(&g_cfg_io, sizeof(g_cfg_io), fp);
    fw_fclose(fp);
    if (nw != sizeof(g_cfg_io)) return -3;

    g_cfg_dirty = 0u;
    g_ldr.cfg_saves++;
    return 0;
}

/* ---- 5. Offscreen Pre-Rendered Zero-Flicker HUD + Mini Viewfinder Pill ---- */
#define NOVA_RGBA(r, g, b, a) (((u32)(r) << 24) | ((u32)(g) << 16) | ((u32)(b) << 8) | (u32)(a))

static char *append_u32(char *p, u32 v)
{
    char tmp[10];
    u32 n = 0u;
    if (v == 0u) { *p++ = '0'; return p; }
    while (v > 0u && n < 10u) { tmp[n++] = (char)('0' + (v % 10u)); v /= 10u; }
    while (n > 0u) *p++ = tmp[--n];
    return p;
}

static char *append_signed(char *p, int v)
{
    if (v > 0) { *p++ = '+'; return append_u32(p, (u32)v); }
    if (v < 0) { *p++ = '-'; return append_u32(p, (u32)(-v)); }
    *p++ = '0';
    return p;
}

static void card_fill_rect(u32 x0, u32 y0, u32 w, u32 h, u32 col)
{
    if (x0 >= HUD_BW || y0 >= HUD_BH) return;
    if (x0 + w > HUD_BW) w = HUD_BW - x0;
    if (y0 + h > HUD_BH) h = HUD_BH - y0;
    for (u32 y = 0u; y < h; y++) {
        u32 *row = g_card_buf[y0 + y];
        for (u32 x = 0u; x < w; x++) row[x0 + x] = col;
    }
}

static void card_draw_text(u32 x0, u32 y0, const char *s, u32 scale, u32 col)
{
    u32 cx = x0;
    while (*s) {
        unsigned char ch = (unsigned char)*s++;
        if (ch >= 'a' && ch <= 'z') ch = (unsigned char)(ch - 32u);
        if (ch < 0x20u || ch > 0x5fu) ch = '?';
        const unsigned char *glyph = gx9_font5x7[ch - 0x20u];
        for (u32 c = 0u; c < 5u; c++) {
            unsigned char bits = glyph[c];
            for (u32 r = 0u; r < 7u; r++) {
                if (bits & (1u << r)) {
                    for (u32 dy = 0u; dy < scale; dy++) {
                        u32 py = y0 + r * scale + dy;
                        if (py >= HUD_BH) continue;
                        u32 *row = g_card_buf[py];
                        for (u32 dx = 0u; dx < scale; dx++) {
                            u32 px = cx + c * scale + dx;
                            if (px < HUD_BW) row[px] = col;
                        }
                    }
                }
            }
        }
        cx += 6u * scale;
    }
}

static void gx9_render_card_offscreen(void)
{
    u32 enabled = g_ldr.lut_enabled;
    u32 cat_id  = g_ldr.active_cat;
    u32 slot    = g_ldr.active_slot;

    u32 accent = NOVA_RGBA(120, 128, 144, 255);
    const char *cat_name = "NO PACK";
    u32 pos_in_cat = 0u;
    u32 cat_total  = 0u;

    if (cat_id == CAT_FAV_ID && g_ldr.fav_count > 0u) {
        cat_name  = "FAVORITES";
        cat_total = g_ldr.fav_count;
        int fi = fav_find(slot);
        pos_in_cat = (fi >= 0) ? (u32)(fi + 1) : 1u;
        if (enabled) accent = NOVA_RGBA(240, 196, 48, 255);
    } else if (g_ldr.cat_count > 0u && cat_id < g_ldr.cat_count) {
        const gx9_cat_t *c = &g_cats[cat_id];
        cat_name  = c->name;
        cat_total = c->count;
        if (slot >= c->start_idx) pos_in_cat = (slot - c->start_idx) + 1u;
        if (enabled) accent = c->color_rgba;
    }

    u32 bg     = NOVA_RGBA( 16,  18,  24, 238);
    u32 bar_bg = NOVA_RGBA( 28,  32,  42, 255);
    u32 border = NOVA_RGBA( 56,  62,  74, 255);
    u32 white  = NOVA_RGBA(244, 246, 250, 255);
    u32 muted  = NOVA_RGBA(160, 168, 184, 255);
    u32 gold   = NOVA_RGBA(244, 200,  56, 255);
    u32 warn   = NOVA_RGBA(240, 184,  64, 255);
    u32 dark   = NOVA_RGBA( 16,  18,  22, 255);

    card_fill_rect(0u, 0u, HUD_BW, HUD_BH, bg);
    card_fill_rect(0u, 0u, HUD_BW, 2u, border);
    card_fill_rect(0u, HUD_BH - 2u, HUD_BW, 2u, border);
    card_fill_rect(0u, 0u, 10u, HUD_BH, accent);

    /* Top bar: status badge + category + [pos/total] + *FAV */
    const char *badge = g_ldr.tune_mode ? "TUNE" : (enabled ? "NOVA" : "OFF ");
    card_fill_rect(20u, 10u, 64u, 22u, g_ldr.tune_mode ? gold : accent);
    card_draw_text(26u, 14u, badge, 2u, dark);

    card_draw_text(96u, 14u, cat_name, 2u, enabled ? accent : muted);

    if (cat_total > 0u) {
        char cnt_str[16];
        char *p = cnt_str;
        *p++ = '['; p = append_u32(p, pos_in_cat); *p++ = '/'; p = append_u32(p, cat_total); *p++ = ']'; *p = '\0';
        card_draw_text(356u, 14u, cnt_str, 2u, muted);
    }

    if (fav_find(slot) >= 0) {
        card_draw_text(484u, 14u, "*FAV", 2u, gold);
    }

    /* Main Film LUT Name (2x crisp bitmap font) */
    const char *name = "NO LUT LOADED";
    if (!enabled) {
        name = "STOCK COLOR (OFF)";
    } else if (g_ldr.lut_count > 0u && slot < g_ldr.lut_count) {
        name = g_lut_meta[slot].name;
    }
    card_draw_text(20u, 42u, name, 2u, enabled ? white : muted);

    /* Recipe Parameter Bar (STR / SHD / SAT / WRM / TNT / G:Curve / M:Mask / N:Grain) */
    card_fill_rect(20u, 70u, 524u, 22u, bar_bg);
    static const char * const labels[8] = { "S:", "D:", "C:", "W:", "T:", "G:", "M:", "N:" };
    int vals[8] = {
        (int)g_strength, (int)g_contrast, (int)g_sat, (int)g_warmth, (int)g_tint,
        (int)g_ldr.tone_preset, (int)g_ldr.ovl_mode, (int)g_ldr.grain_level
    };
    for (u32 i = 0u; i < 8u; i++) {
        u32 px = 21u + i * 65u;
        int sel = (g_ldr.tune_mode && g_ldr.tune_param == i);
        if (sel) card_fill_rect(px - 1u, 72u, 63u, 18u, gold);
        char buf[16];
        char *p = buf;
        const char *lb = labels[i];
        while (*lb) *p++ = *lb++;
        if (i == 0u)      { p = append_u32(p, (u32)vals[0]); *p++ = '%'; }
        else if (i == 5u) { const char *tn = gx9_tone_preset_name((u32)vals[5]); for (u32 k = 0u; k < 4u && tn[k] && tn[k] != ' '; k++) *p++ = tn[k]; }
        else if (i == 6u) { const char *mn = gx9_ovl_name((u32)vals[6]); while (*mn) *p++ = *mn++; }
        else if (i == 7u) { const char *gn = gx9_grain_name((u32)vals[7]); while (*gn) *p++ = *gn++; }
        else              { p = append_signed(p, vals[i]); }
        *p = '\0';
        u32 tc = sel ? dark : ((i == 0u ? vals[0] != 100 : vals[i] != 0) ? white : muted);
        card_draw_text(px + 1u, 77u, buf, 1u, tc);
    }

    /* Bottom dynamic hint bar */
    if (g_ldr.sd_busy) {
        card_draw_text(20u, 102u, "SD BUSY - WAIT FOR QUIET WINDOW", 1u, warn);
    } else if (g_ldr.tune_mode) {
        card_draw_text(20u, 102u, "L/R:PARAM  U/D/DIAL:ADJ  AFAE:RESET  Q/PLAY:BACK", 1u, gold);
    } else {
        card_draw_text(20u, 102u, "L/R:LUT  U/D:CAT  Q:TUNE  PLAY:SHELF  AFAE:FAV  DISP:HIDE", 1u, muted);
    }

    g_card_corner_px = accent;
    g_pill_corner_px = 0u;
}

static void gx9_render_pill_offscreen(void)
{
    if (!g_ldr.lut_enabled || g_ldr.lut_count == 0u) {
        g_pill_corner_px = 0u;
        return;
    }
    u32 slot = g_ldr.active_slot;
    u32 cat_id = g_lut_meta[slot].cat_id;
    u32 accent = (cat_id < g_ldr.cat_count) ? g_cats[cat_id].color_rgba : NOVA_RGBA(232, 156, 48, 255);
    u32 bg     = NOVA_RGBA( 16,  18,  24, 200);
    u32 white  = NOVA_RGBA(244, 246, 250, 255);

    card_fill_rect(0u, 0u, PILL_BW, PILL_BH, bg);
    card_fill_rect(0u, 0u, 6u, PILL_BH, accent);
    card_draw_text(12u, 8u, g_lut_meta[slot].name, 1u, white);
    g_pill_corner_px = accent;
    g_card_corner_px = 0u;
}

static void gx9_blit_rect_into(u32 fb_cached, u32 bx, u32 by, u32 bw, u32 bh)
{
    /* Write directly to uncached DRAM alias (0x19xxxxxx) so OpenVG DMA & LCD scanout
     * see every pixel immediately with ZERO D-cache incoherency and ZERO flicker! */
    u32 fb_uc = fb_cached | GX9_OSD_UNCACHED_BIT;
    for (u32 y = 0u; y < bh; y++) {
        u32 dst = fb_uc + (by + y) * GX9_OSD_STRIDE + bx * 4u;
        fw_memcpy((void *)dst, g_card_buf[y], bw * 4u);
    }
    __asm__ volatile("dsb sy" ::: "memory");
}

static void gx9_clear_rect_both(u32 bx, u32 by, u32 bw, u32 bh)
{
    for (u32 x = 0u; x < bw; x++) g_card_buf[0][x] = 0u;
    u32 o0 = GX9_OSD0 | GX9_OSD_UNCACHED_BIT;
    u32 o1 = GX9_OSD1 | GX9_OSD_UNCACHED_BIT;
    for (u32 y = 0u; y < bh; y++) {
        fw_memcpy((void *)(o0 + (by + y) * GX9_OSD_STRIDE + bx * 4u), g_card_buf[0], bw * 4u);
        fw_memcpy((void *)(o1 + (by + y) * GX9_OSD_STRIDE + bx * 4u), g_card_buf[0], bw * 4u);
    }
    __asm__ volatile("dsb sy" ::: "memory");
}

static void gx9_paint_hud_both(void)
{
    if (gx9_st_ui_screen() != 0x1001) return;
    gx9_render_card_offscreen();
    gx9_blit_rect_into(GX9_OSD0, HUD_BX, HUD_BY, HUD_BW, HUD_BH);
    gx9_blit_rect_into(GX9_OSD1, HUD_BX, HUD_BY, HUD_BW, HUD_BH);
}

static void gx9_paint_pill_both(void)
{
    if (gx9_st_ui_screen() != 0x1001) return;
    gx9_render_pill_offscreen();
    if (g_pill_corner_px) {
        gx9_blit_rect_into(GX9_OSD0, PILL_BX, PILL_BY, PILL_BW, PILL_BH);
        gx9_blit_rect_into(GX9_OSD1, PILL_BX, PILL_BY, PILL_BW, PILL_BH);
    }
}

static void gx9_paint_shelf_current(void)
{
    gx9_shelf_view_t *v = &g_shelf_view;
    v->lut_enabled = g_ldr.lut_enabled;
    v->item_count  = 0u;
    v->sel_in_page = 0u;
    v->page_idx    = 0u;
    v->page_count  = 1u;

    if (g_ldr.active_cat == CAT_FAV_ID && g_ldr.fav_count > 0u) {
        v->cat_name  = "FAVORITES";
        v->cat_color = NOVA_RGBA(246, 204, 76, 255);
        u32 total = g_ldr.fav_count;
        u32 pos = 0u;
        for (u32 i = 0u; i < total; i++) {
            if (g_favs[i] == g_ldr.active_slot) { pos = i; break; }
        }
        v->page_idx   = pos / SHELF_PER_PAGE;
        v->page_count = (total + SHELF_PER_PAGE - 1u) / SHELF_PER_PAGE;
        u32 base = v->page_idx * SHELF_PER_PAGE;
        for (u32 k = 0u; k < SHELF_PER_PAGE && (base + k) < total; k++) {
            u32 sl = g_favs[base + k];
            u32 cid = (sl < g_ldr.lut_count) ? g_lut_meta[sl].cat_id : 0u;
            v->names[k]   = (sl < g_ldr.lut_count) ? g_lut_meta[sl].name : "-";
            v->colors[k]  = (cid < g_ldr.cat_count) ? g_cats[cid].color_rgba : v->cat_color;
            v->starred[k] = 1u;
            if (base + k == pos) v->sel_in_page = k;
            v->item_count++;
        }
    } else if (g_ldr.cat_count > 0u) {
        u32 cid = (g_ldr.active_cat < g_ldr.cat_count) ? g_ldr.active_cat : 0u;
        const gx9_cat_t *c = &g_cats[cid];
        v->cat_name  = c->name;
        v->cat_color = c->color_rgba;
        u32 total = c->count;
        u32 pos = (g_ldr.active_slot >= c->start_idx && g_ldr.active_slot < c->start_idx + total)
                  ? (g_ldr.active_slot - c->start_idx) : 0u;
        v->page_idx   = pos / SHELF_PER_PAGE;
        v->page_count = total ? ((total + SHELF_PER_PAGE - 1u) / SHELF_PER_PAGE) : 1u;
        u32 base = v->page_idx * SHELF_PER_PAGE;
        for (u32 k = 0u; k < SHELF_PER_PAGE && (base + k) < total; k++) {
            u32 sl = c->start_idx + base + k;
            v->names[k]   = g_lut_meta[sl].name;
            v->colors[k]  = c->color_rgba;
            v->starred[k] = (fav_find(sl) >= 0) ? 1u : 0u;
            if (base + k == pos) v->sel_in_page = k;
            v->item_count++;
        }
    } else {
        v->cat_name  = "NO LUTS";
        v->cat_color = NOVA_RGBA(246, 204, 76, 255);
    }

    g_shelf_corner_px = v->cat_color ? v->cat_color : NOVA_RGBA(246, 204, 76, 255);
    gx9_shelf_draw_both(v, &g_card_buf[0][0]);
}

void gx9_hud_before(void)
{
    if (gx9_st_ui_screen() != 0x1001) return;
    if (!g_ldr.open && !g_ldr.lut_enabled && g_ldr.ovl_mode == 0u) return;

    /* Called inside eglSwapBuffers (0x047f9e0c) right after OpenVG finishes rendering
     * and right BEFORE hardware display flip -> 100% physical zero-flicker compositing! */
    if (g_ldr.open) {
        if (g_ldr.shelf_mode && g_shelf_corner_px != 0u) {
            gx9_shelf_draw_both(&g_shelf_view, &g_card_buf[0][0]);
        } else if (!g_ldr.shelf_mode && g_card_corner_px) {
            gx9_blit_rect_into(GX9_OSD0, HUD_BX, HUD_BY, HUD_BW, HUD_BH);
            gx9_blit_rect_into(GX9_OSD1, HUD_BX, HUD_BY, HUD_BW, HUD_BH);
        }
    } else if (g_ldr.lut_enabled) {
        if (g_pill_corner_px) {
            gx9_blit_rect_into(GX9_OSD0, PILL_BX, PILL_BY, PILL_BW, PILL_BH);
            gx9_blit_rect_into(GX9_OSD1, PILL_BX, PILL_BY, PILL_BW, PILL_BH);
        }
    }
    if (g_ldr.ovl_mode != 0u && !(g_ldr.open && g_ldr.shelf_mode)) {
        gx9_ovl_draw_both(g_ldr.ovl_mode);
    }
    g_ldr.hud_presents++;
    g_ldr.last_hud_fb = GX9_OSD1;
}

/* ---- 6. Dynamic Thumb-2 BL Patcher (Key + HUD + LUT Hooks) ---- */
static void patch_u32(u32 addr, u32 val)
{
    u32 irq = irq_lock();
    *(volatile u32 *)addr = val;
    gx9_icache_sync_smp(addr, 4u);
    irq_restore(irq);
}

static int encode_thumb2_bl(u32 site, u32 target, u32 *out_insn)
{
    u32 dst = target & ~1u;
    int off = (int)dst - (int)(site + 4u);
    if (off < -0x1000000 || off >= 0x1000000) return 0;

    u32 uoff = (u32)off;
    u32 s  = (uoff >> 24) & 1u;
    u32 i1 = (uoff >> 23) & 1u;
    u32 i2 = (uoff >> 22) & 1u;
    u32 j1 = (~(i1 ^ s)) & 1u;
    u32 j2 = (~(i2 ^ s)) & 1u;
    u16 h1 = (u16)(0xf000u | (s << 10) | ((uoff >> 12) & 0x3ffu));
    u16 h2 = (u16)(0xd000u | (j1 << 13) | (j2 << 11) | ((uoff >> 1) & 0x7ffu));
    *out_insn = (u32)h1 | ((u32)h2 << 16);
    return 1;
}

static void gx9_set_key_mute(int enable)
{
    if (enable) {
        if (!g_ldr.key_mute_active && *(volatile u32 *)GX9_KEY_DISPATCH_FN == GX9_KEY_PUB_ORIG) {
            patch_u32(GX9_KEY_DISPATCH_FN, GX9_KEY_PUB_MUTE);
            g_ldr.key_mute_active = 1u;
        }
    } else {
        if (g_ldr.key_mute_active || *(volatile u32 *)GX9_KEY_DISPATCH_FN == GX9_KEY_PUB_MUTE) {
            patch_u32(GX9_KEY_DISPATCH_FN, GX9_KEY_PUB_ORIG);
            g_ldr.key_mute_active = 0u;
        }
    }
}

int gx9_install_hooks(void)
{
    u32 insn;
    if (*(volatile u32 *)GX9_KEY_SITE == GX9_KEY_SITE_ORIG &&
        encode_thumb2_bl(GX9_KEY_SITE, (u32)&gx9_key_tramp, &insn)) {
        patch_u32(GX9_KEY_SITE, insn);
        g_ldr.key_hook_ok = 1u;
    }
    if (*(volatile u32 *)GX9_HUD_SITE == GX9_HUD_SITE_ORIG &&
        encode_thumb2_bl(GX9_HUD_SITE, (u32)&gx9_hud_tramp, &insn)) {
        patch_u32(GX9_HUD_SITE, insn);
        g_ldr.hud_hook_ok = 1u;
    }
    if (*(volatile u32 *)GX9_LUT_SITE == GX9_LUT_SITE_ORIG &&
        encode_thumb2_bl(GX9_LUT_SITE, (u32)&gx9_lut_tramp, &insn)) {
        patch_u32(GX9_LUT_SITE, insn);
    }
    if (*(volatile u32 *)GX9_ISP_SITE == GX9_ISP_SITE_ORIG &&
        encode_thumb2_bl(GX9_ISP_SITE, (u32)&gx9_isp_tramp, &insn)) {
        patch_u32(GX9_ISP_SITE, insn);
        g_ldr.isp_hook_ok = 1u;
    }
    static const struct { u32 site; u32 orig; void (*tramp)(void); } grn_sites[12] = {
        { GX9_GRAIN_SITE,       GX9_GRAIN_SITE_ORIG,  gx9_grain_tramp       },
        { GX9_GRAIN_CHK_SITE0,  GX9_GRAIN_CHK_ORIG0,  gx9_grain_chk_tramp   },
        { GX9_GRAIN_CHK_SITE1,  GX9_GRAIN_CHK_ORIG1,  gx9_grain_chk_tramp   },
        { GX9_GRAIN_CHK_SITE2,  GX9_GRAIN_CHK_ORIG2,  gx9_grain_chk_tramp   },
        { GX9_GRAIN_CHK_SITE3,  GX9_GRAIN_CHK_ORIG3,  gx9_grain_chk_tramp   },
        { GX9_GRAIN_CHK_SITE4,  GX9_GRAIN_CHK_ORIG4,  gx9_grain_chk_tramp   },
        { GX9_GRAIN_CHK_SITE5,  GX9_GRAIN_CHK_ORIG5,  gx9_grain_chk_tramp   },
        { GX9_GRAIN_BLEND_SITE, GX9_GRAIN_BLEND_ORIG, gx9_grain_blend_tramp },
        { GX9_GRAIN_BLUR_SITE0, GX9_GRAIN_BLUR_ORIG0, gx9_skip_blur_tramp   },
        { GX9_GRAIN_BLUR_SITE1, GX9_GRAIN_BLUR_ORIG1, gx9_skip_blur_tramp   },
        { GX9_GRAIN_BLUR_SITE2, GX9_GRAIN_BLUR_ORIG2, gx9_skip_blur_tramp   },
        /* KEEP GX9_GRAIN_BLUR_SITE3 (0x0403b954): it is the hardware DMA that populates sharp A_Y/A_C! */
        { GX9_GRAIN_BLUR_SITE4, GX9_GRAIN_BLUR_ORIG4, gx9_skip_blur_tramp   },
    };
    u32 g_ok = 0u;
    for (u32 i = 0u; i < 12u; i++) {
        if (*(volatile u32 *)grn_sites[i].site == grn_sites[i].orig &&
            encode_thumb2_bl(grn_sites[i].site, (u32)grn_sites[i].tramp, &insn)) {
            patch_u32(grn_sites[i].site, insn);
            g_ok++;
        }
    }
    g_ldr.grain_hook_ok = g_ok;
    return (g_ldr.key_hook_ok && g_ldr.hud_hook_ok) ? 1 : 0;
}

int gx9_uninstall_hooks(void)
{
    gx9_set_key_mute(0);
    g_isp.enabled = 0u;
    if (g_ldr.key_hook_ok) {
        patch_u32(GX9_KEY_SITE, GX9_KEY_SITE_ORIG);
        g_ldr.key_hook_ok = 0u;
    }
    if (g_ldr.hud_hook_ok) {
        patch_u32(GX9_HUD_SITE, GX9_HUD_SITE_ORIG);
        g_ldr.hud_hook_ok = 0u;
    }
    if (*(volatile u32 *)GX9_LUT_SITE != GX9_LUT_SITE_ORIG) {
        patch_u32(GX9_LUT_SITE, GX9_LUT_SITE_ORIG);
    }
    if (g_ldr.isp_hook_ok || *(volatile u32 *)GX9_ISP_SITE != GX9_ISP_SITE_ORIG) {
        patch_u32(GX9_ISP_SITE, GX9_ISP_SITE_ORIG);
        g_ldr.isp_hook_ok = 0u;
    }
    static const struct { u32 site; u32 orig; } grn_origs[12] = {
        { GX9_GRAIN_SITE,       GX9_GRAIN_SITE_ORIG  },
        { GX9_GRAIN_CHK_SITE0,  GX9_GRAIN_CHK_ORIG0  },
        { GX9_GRAIN_CHK_SITE1,  GX9_GRAIN_CHK_ORIG1  },
        { GX9_GRAIN_CHK_SITE2,  GX9_GRAIN_CHK_ORIG2  },
        { GX9_GRAIN_CHK_SITE3,  GX9_GRAIN_CHK_ORIG3  },
        { GX9_GRAIN_CHK_SITE4,  GX9_GRAIN_CHK_ORIG4  },
        { GX9_GRAIN_CHK_SITE5,  GX9_GRAIN_CHK_ORIG5  },
        { GX9_GRAIN_BLEND_SITE, GX9_GRAIN_BLEND_ORIG },
        { GX9_GRAIN_BLUR_SITE0, GX9_GRAIN_BLUR_ORIG0 },
        { GX9_GRAIN_BLUR_SITE1, GX9_GRAIN_BLUR_ORIG1 },
        { GX9_GRAIN_BLUR_SITE2, GX9_GRAIN_BLUR_ORIG2 },
        { GX9_GRAIN_BLUR_SITE4, GX9_GRAIN_BLUR_ORIG4 },
    };
    for (u32 i = 0u; i < 12u; i++) {
        if (*(volatile u32 *)grn_origs[i].site != grn_origs[i].orig) {
            patch_u32(grn_origs[i].site, grn_origs[i].orig);
        }
    }
    g_grain_armed = 0u;
    g_ldr.grain_hook_ok = 0u;
    return 1;
}

/* ---- 7. Streaming v2 SD Card LUT Pack & Config Loader ---- */
static int gx9_stream_lut_blob(u32 slot_idx)
{
    if (g_ldr.lut_count == 0u || slot_idx >= g_ldr.lut_count) return -1;
    if (slot_idx == g_loaded_slot && g_ldr.sd_reads > 0u) {
        gx9_build_graded_lut();
        g_ldr.sd_busy = 0u;
        return 0;
    }
    if (!gx9_nova_fs_ok()) {
        g_ldr.sd_busy = 1u;
        return -2;
    }

    if (slot_idx >= g_pack_lut_count) {
        u32 ci = slot_idx - g_pack_lut_count;
        if (ci >= g_ldr.cube_count) return -3;
        g_ldr.heartbeat = 0u;
        int crc = gx9_cube_load_hw(g_cube_paths[ci], g_raw_lut.nodes, 0, (char *)0);
        if (crc != GX9_CUBE_OK) {
            g_ldr.sd_busy = 1u;
            return -4;
        }
        g_loaded_slot = slot_idx;
        g_ldr.sd_reads++;
        g_ldr.sd_busy = 0u;
        gx9_build_graded_lut();
        return 0;
    }

    void *fp = fw_fopen(LUT_PATH_SD, "r");
    if (!fp) {
        g_ldr.sd_busy = 1u;
        return -3;
    }

    int off = (int)(g_data_offset + slot_idx * (u32)sizeof(gx9_lut_blob_t));
    int rc = fw_fseek(fp, off, 1); /* origin 1 = SEEK_SET */
    u32 nr = 0u;
    if (rc == 0) {
        g_ldr.heartbeat = 0u;
        nr = fw_fread(&g_raw_lut, sizeof(gx9_lut_blob_t), fp);
    }
    fw_fclose(fp);

    if (rc != 0 || nr != sizeof(gx9_lut_blob_t)) {
        g_ldr.sd_busy = 1u;
        return -4;
    }

    g_loaded_slot = slot_idx;
    g_ldr.sd_reads++;
    g_ldr.sd_busy = 0u;
    gx9_build_graded_lut();
    return 0;
}

static void gx9_load_cfg_from_sd(void)
{
    if (!gx9_nova_fs_ok()) return;
    void *fp = fw_fopen(CFG_PATH_SD, "r");
    if (!fp) return;
    u32 nr = fw_fread(&g_cfg_io, sizeof(g_cfg_io), fp);
    fw_fclose(fp);
    if (nr != sizeof(g_cfg_io) || g_cfg_io.magic != CFG_MAGIC || g_cfg_io.version != CFG_VER ||
        g_cfg_io.checksum != cfg_checksum(&g_cfg_io)) {
        return;
    }

    u32 fc = g_cfg_io.fav_count;
    if (fc > MAX_FAVS) fc = MAX_FAVS;
    g_ldr.fav_count = 0u;
    for (u32 i = 0u; i < fc; i++) {
        if (g_cfg_io.favs[i] < g_ldr.lut_count) g_favs[g_ldr.fav_count++] = g_cfg_io.favs[i];
    }

    for (u32 i = 0u; i < MAX_LUTS; i++) {
        gx9_recipe_t r = g_cfg_io.recipes[i];
        if (r.used) {
            if (r.strength > 100u || (r.strength % 5u) != 0u) r.strength = 100u;
            r.shd    = (i8)clamp_i(r.shd,    -9, 9);
            r.sat    = (i8)clamp_i(r.sat,    -9, 9);
            r.warmth = (i8)clamp_i(r.warmth, -9, 9);
            r.tint   = (i8)clamp_i(r.tint,   -9, 9);
            g_recipes[i] = r;
        }
    }

    if (g_cfg_io.active_slot < g_ldr.lut_count) {
        g_ldr.active_slot = g_cfg_io.active_slot;
        if (g_cfg_io.active_cat == CAT_FAV_ID && g_ldr.fav_count > 0u) {
            g_ldr.active_cat = CAT_FAV_ID;
        } else if (g_cfg_io.active_cat < g_ldr.cat_count) {
            g_ldr.active_cat = g_cfg_io.active_cat;
        } else {
            g_ldr.active_cat = g_lut_meta[g_cfg_io.active_slot].cat_id;
        }
        recipe_load_for_slot(g_ldr.active_slot);
        gx9_stream_lut_blob(g_ldr.active_slot);
    }
    g_ldr.lut_enabled = (g_cfg_io.lut_enabled & 1u) ? 1u : 0u;
    u32 saved_ovl = (u32)((g_cfg_io.lut_enabled >> 4) & 0x7u);
    u32 saved_grn = (u32)(g_cfg_io.reserved0 & 0x7u);
    u32 saved_tp  = (u32)((g_cfg_io.reserved0 >> 3) & 0x7u);
    g_ldr.ovl_mode    = (saved_ovl < GX9_OVL_COUNT) ? saved_ovl : 0u;
    g_ldr.grain_level = (saved_grn < GX9_GRAIN_COUNT) ? saved_grn : 0u;
    g_ldr.tone_preset = (saved_tp  < GX9_TONE_PRESET_COUNT) ? saved_tp : 0u;
}

int gx9_load_luts_from_sd(const char *path)
{
    if (!gx9_nova_fs_ok()) return -1;

    void *fp = fw_fopen(path, "r");
    if (!fp) return -2;

    gx9_lut_hdr_v2_t hdr;
    u32 n = fw_fread(&hdr, sizeof(hdr), fp);
    if (n != sizeof(hdr) || hdr.magic != LUT_PACK_MAGIC || hdr.version != LUT_PACK_VER ||
        hdr.cat_count == 0u || hdr.cat_count > MAX_CATS ||
        hdr.lut_count == 0u || hdr.lut_count > MAX_LUTS) {
        fw_fclose(fp);
        return -3;
    }

    u32 cat_bytes = hdr.cat_count * (u32)sizeof(gx9_cat_t);
    u32 dir_bytes = hdr.lut_count * (u32)sizeof(gx9_lut_meta_t);

    g_ldr.heartbeat = 0u;
    if (fw_fread(g_cats, cat_bytes, fp) != cat_bytes) { fw_fclose(fp); return -4; }
    g_ldr.heartbeat = 0u;
    if (fw_fread(g_lut_meta, dir_bytes, fp) != dir_bytes) { fw_fclose(fp); return -5; }

    g_data_offset = (u32)sizeof(hdr) + cat_bytes + dir_bytes;

    u32 first_ok = 0u;
    if (fw_fread(&g_raw_lut, sizeof(gx9_lut_blob_t), fp) == sizeof(gx9_lut_blob_t)) {
        first_ok = 1u;
    }
    fw_fclose(fp);

    g_ldr.cat_count   = hdr.cat_count;
    g_ldr.lut_count   = hdr.lut_count;
    g_pack_lut_count  = hdr.lut_count;
    g_ldr.cube_count  = 0u;
    g_ldr.active_cat  = 0u;
    g_ldr.active_slot = 0u;
    g_ldr.lut_enabled = 0u;
    g_strength        = 100u;
    g_contrast        = 0;
    g_sat             = 0;
    g_warmth          = 0;
    g_tint            = 0;
    g_active_buf      = 0u;
    g_loaded_slot     = 0u;
    if (first_ok) {
        g_ldr.sd_reads = 1u;
        gx9_build_graded_lut();
    }

    /* Auto-discover optional SD .cube files: A:\CUSTOM1.CUB .. A:\CUSTOM8.CUB */
    if (g_ldr.cat_count < MAX_CATS && g_ldr.lut_count < MAX_LUTS) {
        u32 start_slot = g_ldr.lut_count;
        u32 found = 0u;
        for (u32 ci = 0u; ci < MAX_SD_CUBES && g_ldr.lut_count < MAX_LUTS; ci++) {
            char p[24] = "A:\\CUSTOM1.CUB";
            p[9] = (char)('1' + ci);
            void *cfp = fw_fopen(p, "r");
            if (!cfp) continue;
            fw_fclose(cfp);
            for (u32 k = 0u; k < 15u; k++) g_cube_paths[found][k] = p[k];
            gx9_lut_meta_t *m = &g_lut_meta[g_ldr.lut_count];
            m->cat_id = (u8)g_ldr.cat_count;
            m->flags  = 1u;
            m->name[0]='C'; m->name[1]='U'; m->name[2]='S'; m->name[3]='T';
            m->name[4]='O'; m->name[5]='M'; m->name[6]=' '; m->name[7]=(char)('1' + ci);
            m->name[8]=' '; m->name[9]='('; m->name[10]='C'; m->name[11]='U';
            m->name[12]='B'; m->name[13]='E'; m->name[14]=')'; m->name[15]='\0';
            g_ldr.lut_count++;
            found++;
        }
        if (found > 0u) {
            gx9_cat_t *c = &g_cats[g_ldr.cat_count];
            const char *cn = "CUSTOM .CUBE";
            for (u32 k = 0u; k < 13u; k++) c->name[k] = cn[k];
            c->start_idx  = (u16)start_slot;
            c->count      = (u16)found;
            c->color_rgba = NOVA_RGBA(76, 208, 240, 255);
            g_ldr.cat_count++;
            g_ldr.cube_count = found;
        }
    }

    /* Restore saved favorites, recipe parameters & last active film if A:\GX9CFG.BIN exists */
    gx9_load_cfg_from_sd();
    gx9_sync_isp_state();
    if (g_ldr.lut_enabled) gx9_render_pill_offscreen();
    return (int)g_ldr.lut_count;
}

/* ---- 8. Hardware 9x9x9 3D LUT Hook (runs synchronously inside Venus Engine IP task!) ---- */
void gx9_lut_before(u8 *sec)
{
    if (!g_ldr.lut_enabled || g_ldr.lut_count == 0u || g_ldr.sd_reads == 0u) {
        if (g_lut_was_active) {
            sec[0x004u]            = 0u;
            *(u32 *)(sec + 0x008u) = 0u;
            g_lut_was_active = 0u;
        }
        return;
    }

    const gx9_lut_blob_t *b = &g_lut_buf[g_active_buf & 1u];
    sec[0x004u]            = 0x07u;   /* Hardware 3D LUT enable flags (bit0 + bit1 = FULL Y+Cb+Cr absolute 3D LUT!) */
    *(u16 *)(sec + 0x006u) = 0u;
    *(u32 *)(sec + 0x008u) = 7u;      /* Mode 7 = custom 9x9x9 3D LUT */
    fw_memcpy(sec + 0x00cu, b->nodes, 729u * 4u);
    *(u32 *)(sec + 0xb70u) = b->sig_lo;
    *(u16 *)(sec + 0xb74u) = (u16)(b->sig_hi & 0xffffu);
    *(u16 *)(sec + 0xb76u) = 0x4c33u; /* "3L" magic */
    g_lut_was_active = 1u;
    g_ldr.lut_pushes++;
}

/* ---- 8b. G9-Class 3x3 Sharp Still JPEG Film Grain Hooks ---- */
volatile u32 g_grain_armed;
static u32 g_grain_band_seq;

u32 gx9_grain_can_skip(void)
{
    u32 lvl = g_ldr.grain_level;
    return (g_grain_armed != 0u && lvl >= 1u && lvl < GX9_GRAIN_COUNT) ? 1u : 0u;
}

static inline void gx9_dcache_flush_aligned(void *p, u32 n)
{
    if (!p || n == 0u) return;
    u32 lo = (u32)p & ~63u;
    u32 hi = ((u32)p + n + 63u) & ~63u;
    dcache_clean_invalidate((void *)lo, hi - lo);
}

static void gx9_grain_stamp(u8 *req, u32 kind_off, u32 flag_off, u32 var_off)
{
    u32 lvl = g_ldr.grain_level;
    if (!req || lvl == 0u || lvl >= GX9_GRAIN_COUNT) { g_grain_armed = 0u; return; }
    /* Safety guard: NEVER override if the shot already has a native Panasonic creative effect! */
    if (*(volatile u32 *)(req + kind_off) != 0u) { g_grain_armed = 0u; return; }
    *(volatile u32 *)(req + kind_off) = 2u; /* route shot through worker 0x0403b572 -> 0x0403b9fa */
    *(volatile u32 *)(req + flag_off) = 1u;
    *(volatile u32 *)(req + var_off)  = 0u; /* fallback weight 25% if blend hook skipped */
    g_grain_armed = 1u;
    g_ldr.grain_shots++;
}

void gx9_grain_on_req(u8 *req)
{
    gx9_grain_stamp(req, GX9_GRAIN_REQ_KIND_OFF, GX9_GRAIN_REQ_FLAG_OFF, GX9_GRAIN_REQ_VAR_OFF);
}

void gx9_grain_on_req_158(u8 *req)
{
    if (!req) return;
    /* Guard: skip if shot already has secondary effect at +0x23c */
    if (*(volatile u32 *)(req + GX9_GRAIN_158_ALT_OFF) != 0u) { g_grain_armed = 0u; return; }
    gx9_grain_stamp(req, GX9_GRAIN_158_KIND_OFF, GX9_GRAIN_158_FLAG_OFF, GX9_GRAIN_158_VAR_OFF);
}

static inline u8 *gx9_cpu_ptr(u32 a)
{
    /* Exact bus->CPU alias conversion verified in GX9 IPC 0x8102 server @ 0x04026f36 */
    if (a - 0x20000000u < 0x10000000u) return (u8 *)a;
    if (a < 0x50000000u) return (u8 *)(a & 0x0fffffffu);
    return (u8 *)((a & 0x0fffffffu) - 0x40000000u);
}

int gx9_grain_blend_hook(u32 *rq)
{
    typedef int (*fw_blend_fn_t)(u32 *rq);
    u32 lvl = g_ldr.grain_level;

    /* If NOVA grain is OFF or this is a native effect, run stock FW_BLEND(rq) */
    if (!rq || lvl == 0u || lvl >= GX9_GRAIN_COUNT || !g_grain_armed) {
        return ((fw_blend_fn_t)(GX9_GRAIN_BLEND_FN | 1u))(rq);
    }

    u32 fmt    = rq[0];
    u32 w      = rq[1];
    u32 h      = rq[2];
    u32 stride = rq[10];
    if (fmt == 2u) { stride <<= 1; fmt = 0u; }
    if (w == 0u || h == 0u || w > 6000u || stride < w) {
        return ((fw_blend_fn_t)(GX9_GRAIN_BLEND_FN | 1u))(rq);
    }

    /* Fast path: SKIP redundant IPC 0x8102 Soft-Focus blend AND the 4 pure blur passes!
     * Handles both full-res still (rq[19]==0) and playback thumbnail (rq[19]==1) cleanly! */
    u32 ch = (fmt == 0u) ? h : ((h + 1u) >> 1);
    u8 *ay = gx9_cpu_ptr(rq[5]);
    u8 *ac = gx9_cpu_ptr(rq[6]);
    u8 *dy = gx9_cpu_ptr(rq[12]);
    u8 *dc = gx9_cpu_ptr(rq[13]);

    u32 y_bytes = h * stride;
    u32 c_bytes = ch * stride;
    gx9_dcache_flush_aligned(ay, y_bytes);
    gx9_dcache_flush_aligned(ac, c_bytes);

    /* 1. Fast bulk copy ORIGINAL SHARP chroma A_C -> D_C (full stride incl. alignment padding) */
    if (ac != dc) {
        fw_memcpy(dc, ac, c_bytes);
    }

    /* 2. Apply fast calibrated G9 3x3 organic film grain directly from ORIGINAL SHARP A_Y -> D_Y */
    if (rq[19] != 0u) {
        /* Playback thumbnail: fast direct sharp copy (incl. alignment padding) */
        if (ay != dy) {
            fw_memcpy(dy, ay, y_bytes);
        }
    } else {
        u32 cls = (w >= 4000u) ? 4u : ((w >= 2500u) ? 3u : 2u);
        u32 seed = sys_ticks() ^ ((u32)ay) ^ (++g_grain_band_seq * 0x9e3779b9u);
        gx9_grain_apply_band(ay, dy, w, h, stride, lvl, cls, seed);
        if (w < stride && ay != dy) {
            u32 pad = stride - w;
            for (u32 y = 0u; y < h; y++) {
                fw_memcpy(dy + y * stride + w, ay + y * stride + w, pad);
            }
        }
    }

    /* 3. Flush 64B-aligned sharp grained D_Y/D_C back to DRAM for hardware JPEG encoder */
    gx9_dcache_flush_aligned(dy, y_bytes);
    gx9_dcache_flush_aligned(dc, c_bytes);
    return 1;
}

int gx9_apply_lut_slot(u32 slot_idx, u32 keep_fav_cat)
{
    if (g_ldr.lut_count == 0u || slot_idx >= g_ldr.lut_count) return -1;
    if (slot_idx != g_ldr.active_slot) {
        /* Load saved personal recipe for starred LUTs, or clean defaults for non-starred LUTs */
        recipe_load_for_slot(slot_idx);
    }
    int rc = gx9_stream_lut_blob(slot_idx);
    if (rc != 0) return rc;
    g_ldr.active_slot = slot_idx;
    if (!keep_fav_cat) g_ldr.active_cat = g_lut_meta[slot_idx].cat_id;
    g_ldr.lut_enabled = 1u;
    gx9_sync_isp_state();
    g_cfg_dirty = 1u;
    g_cfg_wait_ticks = 0u;
    return 0;
}

/* ---- 9. Main Periodic Step & uITRON Background Task ---- */
int gx9_ldr_step(void)
{
    g_ldr.heartbeat = 0u;

    u32 ev;
    int changed = 0;
    int lr_delta = 0;
    int ud_delta = 0;
    int dial_delta = 0;
    int toggle_onoff = 0;
    int toggle_tune = 0;
    int toggle_shelf = 0;
    int do_fav_or_reset = 0;
    int do_close = 0;
    int do_open_paint = 0;

    while (q_pop(&ev)) {
        if (ev == EV_OPEN_HUD) {
            do_open_paint = 1;
        } else if (ev == EV_DIAL_INC) {
            dial_delta++;
        } else if (ev == EV_DIAL_DEC) {
            dial_delta--;
        } else if (ev & GX9_K_DISP) {
            do_close = 1;
        } else if (ev & (GX9_K_DELETE | GX9_K_Q_MENU)) {
            toggle_tune ^= 1;
        } else if (ev & GX9_K_PLAY) {
            toggle_shelf ^= 1;
        } else if (ev & GX9_K_MENU) {
            toggle_onoff ^= 1;
        } else if (ev & GX9_K_AF_AE_LOCK) {
            do_fav_or_reset = 1;
        } else if (ev & GX9_K_RIGHT) {
            lr_delta++;
        } else if (ev & GX9_K_LEFT) {
            lr_delta--;
        } else if (ev & GX9_K_DOWN) {
            ud_delta++;
        } else if (ev & GX9_K_UP) {
            ud_delta--;
        }
    }

    if (do_close) {
        u32 was_shelf = g_ldr.shelf_mode;
        g_ldr.open = 0u;
        g_ldr.tune_mode = 0u;
        g_ldr.shelf_mode = 0u;
        gx9_set_key_mute(0);
        if (was_shelf) { gx9_shelf_clear_both(); g_shelf_corner_px = 0u; }
        gx9_clear_rect_both(HUD_BX, HUD_BY, HUD_BW, HUD_BH);
        g_card_corner_px = 0u;
        if (g_ldr.lut_enabled) gx9_paint_pill_both();
        if (g_ldr.ovl_mode != 0u) gx9_ovl_draw_both(g_ldr.ovl_mode);
        if (g_cfg_dirty) gx9_save_cfg_to_sd();
        return 1;
    }

    if (do_open_paint) {
        /* Clear mini pill before drawing full card */
        gx9_clear_rect_both(PILL_BX, PILL_BY, PILL_BW, PILL_BH);
        g_pill_corner_px = 0u;
    }

    if (toggle_shelf) {
        if (g_ldr.shelf_mode) {
            g_ldr.shelf_mode = 0u;
            g_shelf_corner_px = 0u;
            gx9_shelf_clear_both();
            if (g_ldr.ovl_mode != 0u) gx9_ovl_draw_both(g_ldr.ovl_mode);
        } else {
            g_ldr.shelf_mode = 1u;
            g_ldr.tune_mode = 0u;
            gx9_clear_rect_both(HUD_BX, HUD_BY, HUD_BW, HUD_BH);
            g_card_corner_px = 0u;
        }
        changed = 1;
    }

    if (toggle_tune) {
        if (g_ldr.shelf_mode) {
            g_ldr.shelf_mode = 0u;
            g_shelf_corner_px = 0u;
            gx9_shelf_clear_both();
            g_ldr.tune_mode = 1u;
        } else {
            g_ldr.tune_mode ^= 1u;
        }
        changed = 1;
    }

    if (g_ldr.tune_mode) {
        /* ---- TUNE MODE: L/R selects parameter (STR/SHD/SAT/WRM/TNT/G:Curve/M:Mask/N:Grain), U/D or DIAL adjusts ---- */
        if (lr_delta != 0) {
            int np = ((int)g_ldr.tune_param + lr_delta) % 8;
            if (np < 0) np += 8;
            g_ldr.tune_param = (u32)np;
            changed = 1;
        }
        int val_delta = (-ud_delta) + dial_delta; /* UP (+1) / DOWN (-1) / DIAL (+1/-1) */
        if (val_delta != 0) {
            switch (g_ldr.tune_param) {
                case 0u: g_strength = (u8)clamp_i((int)g_strength + val_delta * 5, 0, 100); break;
                case 1u: g_contrast = (i8)clamp_i((int)g_contrast + val_delta, -9, 9); break;
                case 2u: g_sat      = (i8)clamp_i((int)g_sat      + val_delta, -9, 9); break;
                case 3u: g_warmth   = (i8)clamp_i((int)g_warmth   + val_delta, -9, 9); break;
                case 4u: g_tint     = (i8)clamp_i((int)g_tint     + val_delta, -9, 9); break;
                case 5u: {
                    int tp = ((int)g_ldr.tone_preset + val_delta) % (int)GX9_TONE_PRESET_COUNT;
                    if (tp < 0) tp += (int)GX9_TONE_PRESET_COUNT;
                    g_ldr.tone_preset = (u32)tp;
                    break;
                }
                case 6u: {
                    u32 old_m = g_ldr.ovl_mode;
                    int nm = ((int)old_m + val_delta) % (int)GX9_OVL_COUNT;
                    if (nm < 0) nm += (int)GX9_OVL_COUNT;
                    if (old_m != 0u) gx9_ovl_clear_both(old_m);
                    g_ldr.ovl_mode = (u32)nm;
                    if (g_ldr.ovl_mode != 0u) gx9_ovl_draw_both(g_ldr.ovl_mode);
                    break;
                }
                case 7u: {
                    int ng = ((int)g_ldr.grain_level + val_delta) % (int)GX9_GRAIN_COUNT;
                    if (ng < 0) ng += (int)GX9_GRAIN_COUNT;
                    g_ldr.grain_level = (u32)ng;
                    if (g_ldr.grain_level == 0u) g_grain_armed = 0u;
                    break;
                }
            }
            if (g_ldr.sd_reads > 0u) {
                gx9_build_graded_lut();
                g_ldr.lut_enabled = 1u;
            } else {
                gx9_sync_isp_state();
            }
            fav_sync_current_recipe();
            g_cfg_dirty = 1u;
            g_cfg_wait_ticks = 0u;
            changed = 1;
        }
        if (do_fav_or_reset) {
            if (g_ldr.ovl_mode != 0u) gx9_ovl_clear_both(g_ldr.ovl_mode);
            g_strength = 100u; g_contrast = 0; g_sat = 0; g_warmth = 0; g_tint = 0;
            g_ldr.tone_preset = 0u; g_ldr.ovl_mode = 0u; g_ldr.grain_level = 0u; g_grain_armed = 0u;
            if (g_ldr.sd_reads > 0u) gx9_build_graded_lut(); else gx9_sync_isp_state();
            fav_sync_current_recipe();
            g_cfg_dirty = 1u;
            g_cfg_wait_ticks = 0u;
            changed = 1;
        }
    } else {
        /* ---- BROWSE MODE: U/D switches category (incl. FAVORITES), L/R or DIAL switches LUT, DEL stars ---- */
        int browse_lr = lr_delta + dial_delta;
        if (ud_delta != 0 && g_ldr.cat_count > 0u) {
            int has_fav = (g_ldr.fav_count > 0u) ? 1 : 0;
            int total_cats = (int)g_ldr.cat_count + has_fav;
            int cur_idx = (g_ldr.active_cat == CAT_FAV_ID) ? 0 : ((int)g_ldr.active_cat + has_fav);
            int next_idx = (cur_idx + ud_delta) % total_cats;
            if (next_idx < 0) next_idx += total_cats;

            if (has_fav && next_idx == 0) {
                g_ldr.active_cat = CAT_FAV_ID;
                gx9_apply_lut_slot(g_favs[0], 1u);
            } else {
                u32 nc = (u32)(next_idx - has_fav);
                g_ldr.active_cat = nc;
                gx9_apply_lut_slot(g_cats[nc].start_idx, 0u);
            }
            changed = 1;
        } else if (browse_lr != 0 && g_ldr.cat_count > 0u) {
            if (g_ldr.active_cat == CAT_FAV_ID && g_ldr.fav_count > 0u) {
                int pos = fav_find(g_ldr.active_slot);
                if (pos < 0) pos = 0;
                pos = (pos + browse_lr) % (int)g_ldr.fav_count;
                if (pos < 0) pos += (int)g_ldr.fav_count;
                gx9_apply_lut_slot(g_favs[pos], 1u);
                changed = 1;
            } else {
                const gx9_cat_t *c = &g_cats[g_ldr.active_cat];
                if (c->count > 0u) {
                    int pos = (int)g_ldr.active_slot - (int)c->start_idx;
                    if (pos < 0 || pos >= (int)c->count) pos = 0;
                    pos = (pos + browse_lr) % (int)c->count;
                    if (pos < 0) pos += (int)c->count;
                    gx9_apply_lut_slot(c->start_idx + (u32)pos, 0u);
                    changed = 1;
                }
            }
        }
        if (do_fav_or_reset && g_ldr.lut_count > 0u) {
            fav_toggle(g_ldr.active_slot);
            changed = 1;
        }
    }

    if (toggle_onoff && g_ldr.lut_count > 0u) {
        if (g_ldr.lut_enabled) {
            g_ldr.lut_enabled = 0u;
            g_ldr.sd_busy = 0u;
            gx9_sync_isp_state();
            g_cfg_dirty = 1u;
            g_cfg_wait_ticks = 0u;
        } else {
            gx9_apply_lut_slot(g_ldr.active_slot, g_ldr.active_cat == CAT_FAV_ID ? 1u : 0u);
        }
        changed = 1;
    }

    gx9_set_key_mute(g_ldr.open ? 1 : 0);

    if (do_open_paint || changed) {
        if (g_ldr.open) {
            if (g_ldr.shelf_mode) gx9_paint_shelf_current();
            else                  gx9_paint_hud_both();
        }
        return 1;
    }

    /* Debounced background config save (~600ms after last edit) */
    if (g_cfg_dirty && ++g_cfg_wait_ticks >= 30u) {
        g_cfg_wait_ticks = 0u;
        gx9_save_cfg_to_sd();
    }

    /* Zero-flicker anti-overwrite guard via uncached OSD corner pixel check */
    if (gx9_st_ui_screen() == 0x1001) {
        if (g_ldr.open && g_ldr.shelf_mode && g_shelf_corner_px != 0u) {
            u32 off = SHELF_BY * GX9_OSD_STRIDE + SHELF_BX * 4u;
            if (*(volatile u32 *)((GX9_OSD0 | GX9_OSD_UNCACHED_BIT) + off) != g_shelf_corner_px ||
                *(volatile u32 *)((GX9_OSD1 | GX9_OSD_UNCACHED_BIT) + off) != g_shelf_corner_px) {
                gx9_shelf_draw_both(&g_shelf_view, &g_card_buf[0][0]);
            }
        } else if (g_ldr.open && !g_ldr.shelf_mode && g_card_corner_px != 0u) {
            u32 off = HUD_BY * GX9_OSD_STRIDE + HUD_BX * 4u;
            if (*(volatile u32 *)((GX9_OSD0 | GX9_OSD_UNCACHED_BIT) + off) != g_card_corner_px)
                gx9_blit_rect_into(GX9_OSD0, HUD_BX, HUD_BY, HUD_BW, HUD_BH);
            if (*(volatile u32 *)((GX9_OSD1 | GX9_OSD_UNCACHED_BIT) + off) != g_card_corner_px)
                gx9_blit_rect_into(GX9_OSD1, HUD_BX, HUD_BY, HUD_BW, HUD_BH);
        } else if (!g_ldr.open && g_ldr.lut_enabled && g_pill_corner_px != 0u) {
            u32 off = PILL_BY * GX9_OSD_STRIDE + PILL_BX * 4u;
            if (*(volatile u32 *)((GX9_OSD0 | GX9_OSD_UNCACHED_BIT) + off) != g_pill_corner_px)
                gx9_blit_rect_into(GX9_OSD0, PILL_BX, PILL_BY, PILL_BW, PILL_BH);
            if (*(volatile u32 *)((GX9_OSD1 | GX9_OSD_UNCACHED_BIT) + off) != g_pill_corner_px)
                gx9_blit_rect_into(GX9_OSD1, PILL_BX, PILL_BY, PILL_BW, PILL_BH);
        }
    }
    return 0;
}

static void gx9_bg_task(u32 exinf)
{
    (void)exinf;
    while (g_ldr.running) {
        gx9_ldr_step();
        dly_tsk(20u);
    }
}

int gx9_start_task(void)
{
    T_CTSK pk;
    pk.tskatr  = TA_ACT;
    pk.exinf   = 0u;
    pk.task    = gx9_bg_task;
    pk.itskpri = 120u;
    pk.stksz   = sizeof(g_task_stack);
    pk.stk     = g_task_stack;

    g_ldr.running = 1u;
    int tid = acre_tsk(&pk);
    if (tid > 0) g_ldr.task_id = (u32)tid;
    return tid;
}

/* ---- Entry point at 0x04780000 ---- */
__attribute__((section(".text.entry")))
int gx9_ldr_init(void)
{
    for (u32 *p = __bss_start; p < __bss_end; p++) *p = 0u;
    g_ldr.magic = 0x4758394cu;
    g_ldr.heartbeat = 0u;
    g_ldr.open = 0u;
    g_ldr.isp_hw_mode = 1u;
    g_ldr.tone_preset = 0u;
    g_strength = 100u;
    gx9_init_identity_lut();
    if (!gx9_install_hooks()) return -1;
    gx9_sync_isp_state();
    return 0;
}

/* Called ONCE from gx9_cold_bootstrap (0x041b5ca0) on first button press after USB RAM upload */
void gx9_cold_init_once(void)
{
    patch_u32(GX9_COLD_SITE, GX9_COLD_SITE_ORIG);
    if (gx9_ldr_init() == 0) {
        gx9_load_luts_from_sd(LUT_PATH_SD);
        gx9_start_task();
    }
}

/* ---- 10. B3 Cold-Boot SD Loader Header, Hot-Plug Guard & Dual Anti-Brick Safety ---- */
__attribute__((section(".gxld_hdr"), used))
const u32 gx9_gxld_header[2] = { GXLD_MAGIC, GXLD_API_VER };

enum {
    GB_NONE = 0,
    GB_ENTRY = 1,
    GB_WAIT = 2,
    GB_FUSE_CHECK = 3,
    GB_INIT = 4,
    GB_RUNNING = 5,
    GB_READY = 6,
    GB_SKIPPED = 8,
    GB_SAFE = 9,
    GB_LOCKED = 10,
    GB_WRONGFW = 11,
    GB_REENTRY = 12
};

enum {
    FUSE_READY = 0,
    FUSE_STARTING = 1,
    FUSE_SKIPPED = 2,
    FUSE_LOCKED = 3
};

typedef struct {
    u32 magic;       /* FUSE_MAGIC "GX9R" */
    u32 state;       /* FUSE_* */
    u32 fail_count;  /* consecutive failed boots (0..FUSE_MAX_FAILS) */
    u32 checksum;    /* magic ^ state ^ fail_count ^ 0xa5a55a5a */
} gx9_boot_fuse_t;

typedef struct {
    u32 magic;          /* 0x544f4f42 "BOOT" */
    u32 stage;          /* GB_* */
    u32 fail_count;     /* last read/updated fail_count */
    u32 t_entry;        /* sys_ticks() at gx9_sd_entry */
    u32 t_ready;        /* sys_ticks() when promoted to GB_READY */
    u32 raw_keys_boot;  /* raw key mask sampled during boot */
    u32 safe_triggered; /* 1 = DISP held or write-protected card */
    u32 fuse_tripped;   /* 1 = previous boot crashed in STARTING */
    u32 fw_ok;          /* 1 = DC-GX9 v1.5 identity & opcodes verified */
    u32 reentries;      /* count of hot-plug re-entry skips */
} gx9_boot_t;

volatile gx9_boot_t g_boot = { .magic = 0x544f4f42u };

static inline u32 fuse_cksum(u32 state, u32 fails)
{
    return FUSE_MAGIC ^ state ^ fails ^ 0xa5a55a5au;
}

static int gx9_fuse_read(gx9_boot_fuse_t *out)
{
    void *fp = fw_fopen(RUN_PATH_SD, "r");
    if (!fp) return 0;
    u32 nr = fw_fread(out, sizeof(*out), fp);
    fw_fclose(fp);
    if (nr != sizeof(*out) || out->magic != FUSE_MAGIC ||
        out->checksum != fuse_cksum(out->state, out->fail_count)) {
        return 0;
    }
    return 1;
}

static int gx9_fuse_write(u32 state, u32 fails)
{
    if (gx9_st_card_protected() || !gx9_st_card_present()) return 0;
    gx9_boot_fuse_t f;
    f.magic = FUSE_MAGIC;
    f.state = state;
    f.fail_count = fails;
    f.checksum = fuse_cksum(state, fails);
    void *fp = fw_fopen(RUN_PATH_SD, "w");
    if (!fp) return 0;
    u32 nw = fw_fwrite(&f, sizeof(f), fp);
    fw_fclose(fp);
    return (nw == sizeof(f)) ? 1 : 0;
}

static int gx9_fw_identity_ok(void)
{
    if (*(volatile u16 *)GX9_VERSION_WORD_ADDR != 0x0151u) return 0;
    const volatile u8 *m = (const volatile u8 *)GX9_MODEL_STR;
    if (m[0] != 'D' || m[1] != 'C' || m[2] != '-' || m[3] != 'G' || m[4] != 'X' || m[5] != '9') return 0;
    if (*(volatile u32 *)GX9_KEY_SITE != GX9_KEY_SITE_ORIG) return 0;
    if (*(volatile u32 *)GX9_LUT_SITE != GX9_LUT_SITE_ORIG) return 0;
    return 1;
}

static int gx9_task_alive(void)
{
    if (g_ldr.magic != 0x4758394cu || !g_ldr.running || g_ldr.task_id == 0u || g_ldr.task_id > 512u) {
        return 0;
    }
    typedef u32 *(*get_tcb_fn)(int);
    get_tcb_fn get_tcb = (get_tcb_fn)(GX9_UITRON_GET_TCB | 1u);
    u32 *tcb = get_tcb((int)g_ldr.task_id);
    if (!tcb) return 0;
    return (tcb[0] == 0x54485244u) ? 1 : 0; /* ThreadX TCB magic "THRD" */
}

static inline u32 gx9_sample_boot_keys(void)
{
    u32 k_evt = *(volatile u32 *)GX9_ST_KS_EVT;
    u32 k_raw = *(volatile u32 *)GX9_ST_KS_RAW;
    return k_evt | k_raw;
}

/* Deferred cold-boot state machine: WAIT -> SAFE/FUSE CHECK -> INIT -> RUNNING -> READY */
static void gx9_sd_boot_task(u32 exinf)
{
    (void)exinf;
    g_boot.stage = GB_WAIT;
    u32 stable_since = 0u;
    u32 safe_since = 0u;

    /* 1. Wait until Live View + postboot1 are stable for READY_STABLE_MS (600ms),
     *    while continuously polling DISP safe-mode hold (1000ms). */
    for (;;) {
        u32 now = sys_ticks();
        u32 keys = gx9_sample_boot_keys();
        g_boot.raw_keys_boot = keys;

        if (keys & GX9_K_DISP) {
            if (!safe_since) safe_since = now ? now : 1u;
            if ((now - safe_since) >= SAFE_HOLD_MS) {
                g_boot.safe_triggered = 1u;
                g_boot.stage = GB_SAFE;
                return; /* Exit task cleanly: ZERO hooks installed */
            }
        } else {
            safe_since = 0u;
        }

        int pb1_ok = (*(volatile u32 *)GX9_HUD_SITE == GX9_HUD_SITE_ORIG);
        if (gx9_st_plain_liveview() && pb1_ok && gx9_st_card_present() && !gx9_st_recording()) {
            if (!stable_since) stable_since = now ? now : 1u;
            if ((now - stable_since) >= READY_STABLE_MS) break;
        } else {
            stable_since = 0u;
        }
        dly_tsk(20u);
    }

    /* 2. Crash-loop fuse check (A:\GX9BOOT.RUN) + write-protect guard */
    g_boot.stage = GB_FUSE_CHECK;
    if (gx9_st_card_protected()) {
        g_boot.safe_triggered = 1u;
        g_boot.stage = GB_SAFE;
        return; /* Read-only card: stay inert rather than risk partial fuse state */
    }

    gx9_boot_fuse_t f;
    u32 fails = 0u;
    if (gx9_fuse_read(&f)) {
        fails = f.fail_count;
        g_boot.fail_count = fails;
        if (f.state == FUSE_LOCKED || fails >= FUSE_MAX_FAILS) {
            g_boot.fuse_tripped = 1u;
            g_boot.stage = GB_LOCKED;
            return; /* Hard fuse lock after 3 consecutive boot crashes */
        }
        if (f.state == FUSE_STARTING) {
            /* Previous boot never reached READY -> trip fuse & skip this boot! */
            fails++;
            g_boot.fail_count = fails;
            g_boot.fuse_tripped = 1u;
            if (fails >= FUSE_MAX_FAILS) {
                gx9_fuse_write(FUSE_LOCKED, fails);
                g_boot.stage = GB_LOCKED;
            } else {
                gx9_fuse_write(FUSE_SKIPPED, fails);
                g_boot.stage = GB_SKIPPED;
            }
            return; /* ZERO hooks installed! */
        }
    }

    /* 3. Arm fuse ("STARTING") immediately before installing hooks */
    g_boot.stage = GB_INIT;
    gx9_fuse_write(FUSE_STARTING, fails);

    g_ldr.magic = 0x4758394cu;
    g_ldr.heartbeat = 0u;
    g_ldr.open = 0u;
    g_strength = 100u;
    gx9_init_identity_lut();
    if (!gx9_install_hooks()) {
        /* Hook verification failed: disarm fuse as SKIPPED and exit cleanly */
        gx9_fuse_write(FUSE_SKIPPED, fails + 1u);
        g_boot.stage = GB_SKIPPED;
        return;
    }

    gx9_load_luts_from_sd(LUT_PATH_SD);
    g_ldr.running = 1u;
    g_boot.stage = GB_RUNNING;

    /* 4. Main loop with UP_SETTLE_MS (2000ms) survival confirmation -> promote to READY */
    u32 t_up = sys_ticks();
    u32 ready_written = 0u;
    while (g_ldr.running) {
        gx9_ldr_step();
        if (!ready_written) {
            u32 now = sys_ticks();
            if ((now - t_up) >= UP_SETTLE_MS && g_ldr.scans > 0u) {
                gx9_fuse_write(FUSE_READY, 0u);
                g_boot.fail_count = 0u;
                g_boot.t_ready = now;
                g_boot.stage = GB_READY;
                ready_written = 1u;
            }
        }
        dly_tsk(20u);
    }
}

/* Minimal SD Cold-Boot Entry at 0x04780008 (Thumb 0x04780009, right after 8-byte 'GXLD' header) */
__attribute__((section(".text.sd_entry"), used))
int gx9_sd_entry(void *arg)
{
    (void)arg;
    /* 1. Hot-plug / card re-insertion guard: never disturb an already-live GX9LDR task */
    if (gx9_task_alive()) {
        g_boot.reentries++;
        g_boot.stage = GB_REENTRY;
        return 1;
    }

    /* 2. Instant hardware Safe-Mode key check (DISP held during card mount) */
    u32 keys = gx9_sample_boot_keys();
    if (keys & GX9_K_DISP) {
        g_boot.magic = 0x544f4f42u;
        g_boot.raw_keys_boot = keys;
        g_boot.safe_triggered = 1u;
        g_boot.stage = GB_SAFE;
        return -100;
    }

    /* 3. Strict DC-GX9 v1.5 identity & original-opcode gate */
    if (!gx9_fw_identity_ok()) {
        g_boot.magic = 0x544f4f42u;
        g_boot.fw_ok = 0u;
        g_boot.stage = GB_WRONGFW;
        return -199;
    }

    /* 4. Clear BSS and spawn deferred boot task (ZERO hooks or SD I/O in mount context!) */
    for (u32 *p = __bss_start; p < __bss_end; p++) *p = 0u;
    g_boot.magic = 0x544f4f42u;
    g_boot.fw_ok = 1u;
    g_boot.stage = GB_ENTRY;
    g_boot.t_entry = sys_ticks();

    T_CTSK pk;
    pk.tskatr  = TA_ACT;
    pk.exinf   = 0u;
    pk.task    = gx9_sd_boot_task;
    pk.itskpri = 120u;
    pk.stksz   = sizeof(g_task_stack);
    pk.stk     = g_task_stack;

    int tid = acre_tsk(&pk);
    if (tid > 0) g_ldr.task_id = (u32)tid;
    return tid;
}
