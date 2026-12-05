/*
 * rvvm_nax.h -- RV32IMA interpreter for NaxDarks BOF execution.
 *
 * Runs a static RV32 musl executable inside a 64 MiB PROT_READ|PROT_WRITE
 * arena.  Guest ecall instructions enter a Linux syscall gate; guest RAM
 * is never mapped executable.  EDR sees data operations, not code execution.
 *
 * API mirrors nax_bof_execute() so the caller can switch between native
 * and RISC-V mode with the same wire format.
 */
#ifndef RVVM_NAX_H
#define RVVM_NAX_H

#include <stdint.h>

/*
 * Execute a pre-compiled RISC-V BOF (static ELF32 linked with musl + guest shim).
 *
 *   elf_data / elf_size  -- the complete ELF image
 *   args     / args_size -- packed BOF arguments (Cobalt Strike format)
 *   output   / output_len -- receives malloc'd output (caller frees)
 *
 * Returns 0 on success, -1 on error (output contains the error message).
 */
int nax_rvvm_execute(const uint8_t *elf_data, uint32_t elf_size,
                     const uint8_t *args,     uint32_t args_size,
                     char **output, uint32_t *output_len);

/*
 * Request immediate stop of the running RISC-V interpreter.
 * Sets rv_stopped = 1, which breaks the instruction loop within
 * the current RV_CHUNK iteration (~4096 instructions).
 * Safe to call from any thread.
 */
void nax_rvvm_stop(void);

#endif /* RVVM_NAX_H */
