/*
 * API mirrors bof_async.h where it makes sense:
 *   nax_rvvm_async_start  > launch VM in a background thread
 *   nax_rvvm_async_drain  > collect completed result via callback
 *   nax_rvvm_async_busy   > check if the VM slot is occupied
 *   nax_rvvm_async_kill   > request cancellation (best-effort)
 */
#ifndef RVVM_ASYNC_H
#define RVVM_ASYNC_H

#include <stdint.h>

/* Result status codes (same as bof_async.h / nax_linux.h) */
#ifndef NAX_STATUS_OK
#define NAX_STATUS_OK  0x00u
#endif
#ifndef NAX_STATUS_ERR
#define NAX_STATUS_ERR 0x01u
#endif

/*
 * Start a RISC-V BOF in the background.
 *
 * Returns 0 on success, -1 if the VM slot is already busy.
 * elf_data/args_data are deep-copied internally — caller can free originals.
 */
int nax_rvvm_async_start(uint32_t task_id,
                         const uint8_t *elf_data, uint32_t elf_size,
                         const uint8_t *args_data, uint32_t args_size);

/*
 * Check for a completed RISC-V job and invoke callback.
 * callback(task_id, status, output, output_len, user_data)
 * Called from the heartbeat loop alongside nax_async_drain().
 */
typedef void (*rvvm_async_result_cb)(uint32_t task_id, uint8_t status,
                                     const char *output, uint32_t output_len,
                                     void *user_data);
void nax_rvvm_async_drain(rvvm_async_result_cb cb, void *user_data);

/*
 * Returns 1 if the VM slot is occupied (running or completed-not-drained).
 */
int nax_rvvm_async_busy(void);

/*
 * Best-effort kill: not truly interruptible (the VM loop has no check),
 * but marks the job so drain() discards its result.
 * Returns 0 on success, -1 if no job is running.
 */
int nax_rvvm_async_kill(void);

/*
 * Returns the task_id of the currently occupied RV32 slot,
 * or 0 if the slot is free.
 */
uint32_t nax_rvvm_async_task_id(void);

#endif /* RVVM_ASYNC_H */
