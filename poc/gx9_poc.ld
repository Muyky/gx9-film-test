/* Bare-metal linker script for DC-GX9 v1.5 NOVA-style PoC payload (Unicorn verified).
 * Placed at 0x05800000 (inside the 0x05570000..0x05ebffff gap between postboot5 and ThreadX BSS).
 */
ENTRY(gx9_poc_entry)

SECTIONS {
    . = 0x05800000;
    .text : {
        KEEP(*(.text.entry))
        *(.text .text.*)
        *(.rodata .rodata.*)
    }
    .data : {
        *(.data .data.*)
    }
    .bss : {
        __bss_start = .;
        *(.bss .bss.* COMMON)
        __bss_end = .;
    }
    /DISCARD/ : {
        *(.ARM.exidx* .ARM.extab* .comment* .note*)
    }
}
