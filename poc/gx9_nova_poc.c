/* DC-GX9 v1.5 (MC282) Freestanding ARMv7-A Bare-Metal NOVA PoC Payload.
 *
 * Compiles cleanly against sdk/gx9.h with:
 *   arm-none-eabi-gcc -mcpu=cortex-a7 -mthumb -ffreestanding -nostdlib -O2 -Wall -Wextra \
 *       -T gx9_poc.ld -Wl,--gc-sections gx9_nova_poc.c -o gx9_nova_poc.elf
 *   arm-none-eabi-objcopy -O binary gx9_nova_poc.elf gx9_nova_poc.bin
 *
 * Strictly offline / Unicorn ARMv7-A verification build.
 */
#include "../sdk/gx9.h"

#define W16(p, off) (*(volatile u16 *)((u8 *)(p) + (off)))
#define W32(p, off) (*(volatile u32 *)((u8 *)(p) + (off)))

/* Firmware function wrappers for GX9 3D LUT pipeline */
FW(u8 *, gx9_lut3d_get_sec, GX9_LUT3D_GET_SEC, u32 unit);
FW(u32,  gx9_lut3d_push,    GX9_LUT3D_PUSH,    u8 *sec);

typedef struct {
    u32 magic;       /* 0x4E395847 = 'GX9N' */
    u32 ticks;       /* sys_ticks() readback */
    u32 lut_sec;     /* GX9_LUT3D_GET_SEC(0) -> 0x0738f084 */
    u32 push_rc;     /* GX9_LUT3D_PUSH() return value -> 0x0b54 */
    u32 mpl_fmplsz;  /* ref_mpl(3) free pool bytes */
    u32 mpl_fblksz;  /* ref_mpl(3) max free block bytes */
    u32 task_pri;    /* get_pri(5) priority readback */
    u32 osd_drawn;   /* 1 when OSD0 badge blit succeeded */
    u32 serial;      /* last applied 3D LUT serial */
} gx9_poc_state_t;

static const u8 grp_order[8] = { 0, 4, 1, 2, 5, 6, 3, 7 };

/* Exact NOVA lut3d.c 8-sublattice 9x9x9 YCbCr packer (729 nodes = 2916 bytes). */
static void gx9_lut3d_pack(u16 *packed, const u8 *lut_9x9x9_rgb_ycbcr)
{
    u32 n = 0, d, g, i, j, k;
    for (d = 0; d < 8; d++) {
        u32 pb = d & 1, pc = (d >> 1) & 1, pa = (d >> 2) & 1;
        for (g = 0; g < 8; g++) {
            u32 want = grp_order[g];
            for (i = pa; i <= 8; i += 2) {
                for (k = pc; k <= 8; k += 2) {
                    for (j = pb; j <= 8; j += 2) {
                        u32 m = ((i == 8) << 2) | ((j == 8) << 1) | (k == 8);
                        const u8 *e;
                        if (m != want) continue;
                        e = lut_9x9x9_rgb_ycbcr + ((i * 9 + k) * 9 + j) * 3;
                        packed[2 * n]     = (u16)(e[0] & 63);
                        packed[2 * n + 1] = (u16)((e[2] & 63) | ((u32)(e[1] & 63) << 6));
                        n++;
                    }
                }
            }
        }
    }
}

static void gx9_sig_write(u8 *sec, u32 serial)
{
    sec[0xb70] = (u8)serial;
    sec[0xb71] = (u8)(serial >> 8);
    sec[0xb72] = (u8)(serial >> 16);
    sec[0xb73] = 'L';
    W16(sec, 0xb74) = (u16)(0x5800u | (serial >> 24));
    W16(sec, 0xb76) = 0x4c33u;
}

static void gx9_draw_osd0_badge(u32 x0, u32 y0, u32 w, u32 h, u32 accent_rgba, u32 body_rgba)
{
    static u32 row_buf[260];
    u32 x, y;
    if (w > 260) w = 260;

    /* Top 6px accent bar */
    for (x = 0; x < w; x++) row_buf[x] = accent_rgba;
    for (y = 0; y < 6 && y < h; y++) {
        fw_memcpy((void *)(GX9_OSD0 + (y0 + y) * GX9_OSD_STRIDE + x0 * 4), row_buf, w * 4);
    }

    /* Remaining pill body */
    for (x = 0; x < w; x++) row_buf[x] = body_rgba;
    for (y = 6; y < h; y++) {
        fw_memcpy((void *)(GX9_OSD0 + (y0 + y) * GX9_OSD_STRIDE + x0 * 4), row_buf, w * 4);
    }
}

/* Bare-metal entry point (placed at 0x05800000 via .text.entry):
 *   r0 = pointer to 729*3 (2187-byte) 6-bit YCbCr 9x9x9 LUT grid
 *   r1 = serial number (1, 2, ...)
 *   r2 = pointer to output gx9_poc_state_t
 * Returns 0 on full success, non-zero error code otherwise.
 */
__attribute__((section(".text.entry")))
int gx9_poc_entry(const u8 *lut_ycbcr, u32 serial, gx9_poc_state_t *out)
{
    T_RMPL rmpl = {0, 0, 0};
    int pri = 0;
    u8 *sec;
    u32 push_rc;

    if (!lut_ycbcr || !out) return -1;

    /* 1. Query real GX9 kernel state (sys_ticks, ref_mpl, get_pri) */
    out->magic = 0x4E395847u; /* 'GX9N' */
    out->ticks = sys_ticks();
    if (ref_mpl(3, &rmpl) != 0) return -2;
    out->mpl_fmplsz = rmpl.fmplsz;
    out->mpl_fblksz = rmpl.fblksz;
    if (get_pri(5, &pri) != 0) return -3;
    out->task_pri = (u32)pri;

    /* 2. Install & push 9x9x9 3D LUT via real GX9 firmware routines */
    sec = gx9_lut3d_get_sec(0);
    out->lut_sec = (u32)sec;
    gx9_lut3d_pack((u16 *)(sec + 0x0c), lut_ycbcr);
    sec[0x04] = 0x05;
    W16(sec, 0x06) = 0;
    W32(sec, 0x08) = 7; /* mode 7 = custom 3D LUT */
    gx9_sig_write(sec, serial);

    push_rc = gx9_lut3d_push(sec);
    out->push_rc = push_rc;
    out->serial = serial;
    if (push_rc != 0x0b54u) return -4;

    /* 3. Draw NOVA HUD badge onto real GX9 OSD0 (0x09a2c800, stride 5120) */
    gx9_draw_osd0_badge(24, 20, 260, 56, (serial & 1) ? 0xD9822BFFu : 0x3BA6C9FFu, 0x2A2F3BFFu);
    out->osd_drawn = 1;
    return 0;
}
