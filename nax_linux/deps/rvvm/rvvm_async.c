/*
 * rvvm_async.c -- Single-slot async execution for RISC-V VM BOFs.
 *
 * The interpreter (rvvm_nax.c) uses static global state, so only one
 * RV32 BOF can run at a time.  This module wraps it in a pthread with
 * the same drain/callback pattern as bof_async so the transport
 * heartbeat loop can collect results without blocking.
 */

#include "rvvm_async.h"
#include "rvvm_nax.h"

#include <pthread.h>
#include <stdlib.h>
#include <string.h>

/* single-slot state */

typedef enum {
    RVVM_SLOT_FREE      = 0,
    RVVM_SLOT_RUNNING   = 1,
    RVVM_SLOT_COMPLETED = 2
} rvvm_slot_state_t;

typedef struct {
    /* Config set before thread starts, read-only after */
    uint8_t  *elf_data;
    uint32_t  elf_size;
    uint8_t  *args_data;
    uint32_t  args_size;
    uint32_t  task_id;

    /* Runtime */
    pthread_t        thread;
    rvvm_slot_state_t state;

    /* Result written by worker, read by drain */
    char     *output;
    uint32_t  output_len;
    uint8_t   status;

    /* Kill flag */
    volatile int killed;
} rvvm_slot_t;

static rvvm_slot_t     g_rvvm_slot;
static pthread_mutex_t g_rvvm_lock = PTHREAD_MUTEX_INITIALIZER;

/* worker thread  */

static void *rvvm_worker(void *arg)
{
    rvvm_slot_t *slot = (rvvm_slot_t *)arg;

    char     *out     = NULL;
    uint32_t  out_len = 0;

    int rc = nax_rvvm_execute(slot->elf_data, slot->elf_size,
                              slot->args_data, slot->args_size,
                              &out, &out_len);

    pthread_mutex_lock(&g_rvvm_lock);

    if (slot->killed) {
        /* Job was killed while running — discard result, free slot */
        free(out);
        free(slot->elf_data);
        free(slot->args_data);
        slot->elf_data  = NULL;
        slot->args_data = NULL;
        slot->output    = NULL;
        slot->output_len = 0;
        slot->state = RVVM_SLOT_FREE;
    } else {
        slot->output     = out;
        slot->output_len = out_len;
        slot->status     = (rc == 0) ? NAX_STATUS_OK : NAX_STATUS_ERR;
        slot->state      = RVVM_SLOT_COMPLETED;
    }

    pthread_mutex_unlock(&g_rvvm_lock);
    return NULL;
}

/* public API */

int nax_rvvm_async_start(uint32_t task_id,
                         const uint8_t *elf_data, uint32_t elf_size,
                         const uint8_t *args_data, uint32_t args_size)
{
    pthread_mutex_lock(&g_rvvm_lock);

    if (g_rvvm_slot.state != RVVM_SLOT_FREE) {
        pthread_mutex_unlock(&g_rvvm_lock);
        return -1;   /* VM busy */
    }

    /* Deep copy input data */
    uint8_t *elf_copy = (uint8_t *)malloc(elf_size);
    if (!elf_copy) {
        pthread_mutex_unlock(&g_rvvm_lock);
        return -1;
    }
    memcpy(elf_copy, elf_data, elf_size);

    uint8_t *args_copy = NULL;
    if (args_data && args_size > 0) {
        args_copy = (uint8_t *)malloc(args_size);
        if (!args_copy) {
            free(elf_copy);
            pthread_mutex_unlock(&g_rvvm_lock);
            return -1;
        }
        memcpy(args_copy, args_data, args_size);
    }

    g_rvvm_slot.elf_data   = elf_copy;
    g_rvvm_slot.elf_size   = elf_size;
    g_rvvm_slot.args_data  = args_copy;
    g_rvvm_slot.args_size  = args_size;
    g_rvvm_slot.task_id    = task_id;
    g_rvvm_slot.output     = NULL;
    g_rvvm_slot.output_len = 0;
    g_rvvm_slot.status     = NAX_STATUS_OK;
    g_rvvm_slot.killed     = 0;
    g_rvvm_slot.state      = RVVM_SLOT_RUNNING;

    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);

    int err = pthread_create(&g_rvvm_slot.thread, &attr, rvvm_worker, &g_rvvm_slot);
    pthread_attr_destroy(&attr);

    if (err != 0) {
        free(elf_copy);
        free(args_copy);
        g_rvvm_slot.elf_data  = NULL;
        g_rvvm_slot.args_data = NULL;
        g_rvvm_slot.state     = RVVM_SLOT_FREE;
        pthread_mutex_unlock(&g_rvvm_lock);
        return -1;
    }

    pthread_mutex_unlock(&g_rvvm_lock);
    return 0;
}

void nax_rvvm_async_drain(rvvm_async_result_cb cb, void *user_data)
{
    pthread_mutex_lock(&g_rvvm_lock);

    if (g_rvvm_slot.state != RVVM_SLOT_COMPLETED) {
        pthread_mutex_unlock(&g_rvvm_lock);
        return;
    }

    /* Harvest result */
    uint32_t task_id    = g_rvvm_slot.task_id;
    uint8_t  status     = g_rvvm_slot.status;
    char    *output     = g_rvvm_slot.output;
    uint32_t output_len = g_rvvm_slot.output_len;

    /* Free deep copies */
    free(g_rvvm_slot.elf_data);
    free(g_rvvm_slot.args_data);
    g_rvvm_slot.elf_data   = NULL;
    g_rvvm_slot.args_data  = NULL;
    g_rvvm_slot.output     = NULL;
    g_rvvm_slot.output_len = 0;
    g_rvvm_slot.state      = RVVM_SLOT_FREE;

    pthread_mutex_unlock(&g_rvvm_lock);

    /* Invoke callback outside lock */
    if (cb)
        cb(task_id, status, output, output_len, user_data);

    free(output);
}

int nax_rvvm_async_busy(void)
{
    pthread_mutex_lock(&g_rvvm_lock);
    int busy = (g_rvvm_slot.state != RVVM_SLOT_FREE);
    pthread_mutex_unlock(&g_rvvm_lock);
    return busy;
}

int nax_rvvm_async_kill(void)
{
    pthread_mutex_lock(&g_rvvm_lock);

    if (g_rvvm_slot.state != RVVM_SLOT_RUNNING) {
        pthread_mutex_unlock(&g_rvvm_lock);
        return -1;
    }

    g_rvvm_slot.killed = 1;
    nax_rvvm_stop();              /* break the interpreter loop immediately */
    pthread_mutex_unlock(&g_rvvm_lock);
    return 0;
}

uint32_t nax_rvvm_async_task_id(void)
{
    pthread_mutex_lock(&g_rvvm_lock);
    uint32_t tid = (g_rvvm_slot.state != RVVM_SLOT_FREE) ? g_rvvm_slot.task_id : 0;
    pthread_mutex_unlock(&g_rvvm_lock);
    return tid;
}
