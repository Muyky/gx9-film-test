    .syntax unified
    .thumb
    .text

    .global gx9_key_tramp
    .thumb_func
gx9_key_tramp:
    @ Replaces "bl #0x041b5150" at GX9_KEY_SITE (0x041b5c2c).
    @ Entry: r0 = GX9_ST_KS_EVT (0x062191f8), r1 = GX9_ST_KS_RAW (0x062191a8), r2 = r8
    push {r4, lr}
    mov r4, r0
    ldr r12, key_pack_fn
    blx r12                     @ call original GX9_KEY_PACK (0x041b5150)
    mov r0, r4
    bl gx9_key_after            @ filter/swallow buttons & dials before diff/dispatch
    pop {r4, pc}

    .align 2
key_pack_fn:
    .word 0x041b5151            @ GX9_KEY_PACK | 1 (Thumb)

    .global gx9_hud_tramp
    .thumb_func
gx9_hud_tramp:
    @ Replaces "bl #0x0483dec6" at GX9_HUD_SITE (0x047f9e0c) inside eglSwapBuffers!
    @ Fires on EVERY OpenVG frame right after GPU render finishes and right BEFORE display flip.
    push {r0-r3, r12, lr}
    bl gx9_hud_before           @ blit pre-rendered NOVA HUD into uncached OSD0/OSD1 before flip
    pop {r0-r3, r12, lr}
    ldr r12, egl_present_fn
    bx r12                      @ tail-call real eglSwapBuffers present helper (0x0483dec6)

    .align 2
egl_present_fn:
    .word 0x0483dec7            @ GX9_EGL_PRESENT_FN | 1 (Thumb)

    .global gx9_lut_tramp
    .thumb_func
gx9_lut_tramp:
    @ Replaces "bl #0x0403e990" at GX9_LUT_SITE (0x0403f31e) inside Venus Engine IP task!
    @ Entry: r0 = sec (image + 0x14e4)
    push {r4, lr}
    mov r4, r0
    bl gx9_lut_before           @ stamp active film LUT into sec inside IP task's HW lock
    mov r0, r4
    ldr r12, lut_push_fn
    blx r12                     @ call real GX9_LUT3D_PUSH (0x0403e990)
    pop {r4, pc}

    .align 2
lut_push_fn:
    .word 0x0403e991            @ GX9_LUT3D_PUSH | 1 (Thumb)

    .global gx9_isp_tramp
    .thumb_func
gx9_isp_tramp:
    @ Replaces "bl #0x0404051c" at GX9_ISP_SITE (0x0403f042) inside Venus Engine AVIO push!
    @ Entry: r0 = r4 = image struct base (before WB, Tone Curve, Chroma, 3D LUT pushes)
    push {r4, lr}
    mov r4, r0
    bl gx9_isp_before           @ apply 13-bit linear WB, 28-seg Tone Curve, 4-ch Chroma
    mov r0, r4
    ldr r12, isp_wb1_fn
    blx r12                     @ call real GX9_ISP_WB1_FN (0x0404051c)
    pop {r4, pc}

    .align 2
isp_wb1_fn:
    .word 0x0404051d            @ GX9_ISP_WB1_FN | 1 (Thumb)

    .global gx9_grain_tramp
    .thumb_func
gx9_grain_tramp:
    @ Replaces "bl #0x041dff96" at GX9_GRAIN_SITE (0x041e0b84)
    push {r0-r3, r12, lr}
    bl gx9_grain_on_req
    pop {r0-r3, r12, lr}
    movw r12, #0xff97
    movt r12, #0x041d           @ GX9_GRAIN_ORIG_FN | 1 (Thumb)
    bx r12

    .global gx9_grain_chk_tramp
    .thumb_func
gx9_grain_chk_tramp:
    @ Replaces "bl #0x040fc72c" (is_effect_needed) at all 6 still-capture call sites!
    @ Entry: r0 = still JPEG req struct. Stamps req+0x158=2/+0x15c=1/+0x160=var before 0x040fc72c checks it!
    push {r0-r3, r12, lr}
    bl gx9_grain_on_req_158
    pop {r0-r3, r12, lr}
    movw r12, #0xc72d
    movt r12, #0x040f           @ GX9_GRAIN_CHK_FN | 1 (Thumb)
    bx r12

    .global gx9_grain_blend_tramp
    .thumb_func
gx9_grain_blend_tramp:
    @ Replaces "bl #0x0403baee" at GX9_GRAIN_BLEND_SITE (0x0403b9fa) inside worker 0x0403b572!
    b gx9_grain_blend_hook

    .global gx9_skip_blur_tramp
    .thumb_func
gx9_skip_blur_tramp:
    @ Replaces the 4 wasted Soft-Focus blur calls (0x0403b696/b7b2/b852/b9d4 -> bl #0x0403bd70)
    @ inside worker 0x0403b572 (keeping 0x0403b954 sharp A-DMA and 0x0403ba6c final writeback!).
    @ Checks BOTH g_grain_armed != 0 AND g_ldr.grain_level in 1..3 via gx9_grain_can_skip().
    @ Note: Thumb-2 POP never alters APSR flags, so r0-r3/r12/lr are preserved verbatim for fallback!
    push {r0-r3, r12, lr}
    bl gx9_grain_can_skip
    cmp r0, #0
    pop {r0-r3, r12, lr}
    beq 1f
    movs r0, #0
    bx lr
1:
    movw r12, #0xbd71
    movt r12, #0x0403           @ GX9_GRAIN_BLUR_FN | 1 (Thumb)
    bx r12

    .global gx9_cold_bootstrap
    .thumb_func
gx9_cold_bootstrap:
    @ One-shot cold bootstrap replacing "bl #0x041b4ee4" at GX9_COLD_SITE (0x041b5ca0).
    @ Fires ONCE on first physical button press after USB RAM upload:
    @   1. Self-restores GX9_COLD_SITE -> 0xf920f7ff atomically with SMP cache sync
    @   2. Runs gx9_cold_init_once() (zero BSS, install KEY+HUD hooks, load SD LUTs, start task)
    @   3. Forwards original r0 cleanly to real GX9_KEY_DISPATCH_FN (0x041b4ee4)
    push {r4, lr}
    mov r4, r0
    bl gx9_cold_init_once
    mov r0, r4
    ldr r12, key_dispatch_fn
    blx r12
    pop {r4, pc}

    .align 2
key_dispatch_fn:
    .word 0x041b4ee5            @ GX9_KEY_DISPATCH_FN | 1 (Thumb)

    .global gx9_icache_sync_smp
    .thumb_func
gx9_icache_sync_smp:
    @ void gx9_icache_sync_smp(u32 addr, u32 bytes)
    @ Standard Cortex-A7 SMP code-patch cache sync (DCCMVAC + ICIALLUIS + BPIALLIS + DSB + ISB)
    bic r2, r0, #31
    add r1, r0, r1
    add r1, r1, #31
    bic r1, r1, #31
    dsb sy
1:
    cmp r2, r1
    bhs 2f
    mcr p15, 0, r2, c7, c10, 1  @ DCCMVAC (clean D-cache line to PoU/PoC)
    add r2, r2, #32
    b 1b
2:
    dsb sy
    movs r0, #0
    mcr p15, 0, r0, c7, c1, 0   @ ICIALLUIS (invalidate I-cache all inner-shareable cores)
    mcr p15, 0, r0, c7, c5, 0   @ ICIALLU   (invalidate local I-cache)
    mcr p15, 0, r0, c7, c1, 6   @ BPIALLIS  (invalidate branch predictor all cores)
    mcr p15, 0, r0, c7, c5, 6   @ BPIALL    (invalidate local branch predictor)
    dsb sy
    isb
    bx lr
