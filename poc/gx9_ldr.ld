/* DC-GX9 v1.5 GX9LDR bare-metal linker script (v3.6: GXLD header + SD entry @ +8)
 * Linked at GX9_NOVA_BASE = 0x04780000 (live-verified 610 KiB pure 0xFF tail slack in program RWX).
 *   0x04780000..0x04780007 : 8-byte 'GXLD' header (magic + api/version)
 *   0x04780008             : gx9_sd_entry (Thumb entry 0x04780009 for SD cold-boot loader)
 * Distance from GX9_KEY_SITE (0x041b5c2c) = +5.79 MiB (well within +-16 MiB Thumb-2 BL!).
 * Distance from GX9_EGL_SWAP_BUFFERS (0x047f9c64) = -487 KiB (well within +-16 MiB Thumb-2 BL!).
 */
ENTRY(gx9_sd_entry)

SECTIONS
{
    . = 0x04780000;
    .text : {
        KEEP(*(.gxld_hdr))
        KEEP(*(.text.sd_entry))
        KEEP(*(.text.entry))
        *(.text*)
        *(.rodata*)
    }
    . = ALIGN(4);
    .data : {
        *(.data*)
    }
    . = ALIGN(4);
    .bss (NOLOAD) : {
        __bss_start = .;
        *(.bss*)
        *(COMMON)
        __bss_end = .;
    }
    /DISCARD/ : {
        *(.ARM.exidx*)
        *(.ARM.extab*)
        *(.comment*)
        *(.note*)
    }
}
