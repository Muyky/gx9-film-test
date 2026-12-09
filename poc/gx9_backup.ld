/* DC-GX9 v1.5 Read-Only NAND/EEPROM Backup PoC Linker Script (B2)
 * Transient RAM-only execution at GX9_NOVA_BASE (0x04780000).
 */
ENTRY(gx9_backup_start)

SECTIONS
{
    . = 0x04780000;
    .text : {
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
