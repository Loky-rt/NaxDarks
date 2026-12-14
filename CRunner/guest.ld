/*
 * NaxDarks RISC-V guest linker script.
 *
 * Base address must match RV_RAM_BASE + 0x80000 in rvvm_nax.c.
 * The .rvhdr section is placed first so the interpreter can locate it
 * by scanning the section header table and write the argument pointer
 * and length before starting the guest.
 *
 * Compatible with musl crt (no -nostartfiles needed): includes
 * .init_array / .fini_array / .got for proper libc initialization.
 */
ENTRY(_start)
SECTIONS {
    . = 0x40080000;
    .rvhdr       : { *(.rvhdr) }
    .init        : { *(.init) }
    .text        : { *(.text .text.*) }
    .fini        : { *(.fini) }
    .rodata      : { *(.rodata .rodata.* .eh_frame .eh_frame_hdr) }
    .preinit_array : {
        PROVIDE_HIDDEN(__preinit_array_start = .);
        *(.preinit_array*)
        PROVIDE_HIDDEN(__preinit_array_end = .);
    }
    .init_array  : {
        PROVIDE_HIDDEN(__init_array_start = .);
        *(.init_array*)
        PROVIDE_HIDDEN(__init_array_end = .);
    }
    .fini_array  : {
        PROVIDE_HIDDEN(__fini_array_start = .);
        *(.fini_array*)
        PROVIDE_HIDDEN(__fini_array_end = .);
    }
    .data        : { *(.data .data.*) }
    .sdata       : { *(.sdata .sdata.* .gnu.linkonce.s.*) }
    .got         : { *(.got .got.*) }
    .tdata       : { *(.tdata .tdata.*) }
    .tbss        : { *(.tbss .tbss.*) }
    .bss         : { *(.bss .bss.* COMMON) }
    .sbss        : { *(.sbss .sbss.*) }
    _end = .;
    /DISCARD/    : { *(.debug* .comment .riscv.attributes .note*) }
}
