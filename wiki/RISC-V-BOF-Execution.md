# RISC-V BOF Execution

NaxDarks supports dual-mode BOF execution: **native** (ELF BOF SDK) and **RISC-V** (VM). Both use the same wire format. The native mode is documented in [BOF-Integration](BOF-Integration.md); this document covers the RISC-V path.

---

## Overview

```
┌─────────────────────────────────────────────────────────────────────┐
│                         Agent (NaxDarks)                            │
│                                                                     │
│  ┌──────────────┐    ┌──────────────┐                              │
│  │  Transport    │    │  Commands    │                              │
│  │              │    │              │                              │
│  │  tcp.c       │──▶│  commands.c  │                              │
│  │  https.c     │    │              │                              │
│  │  tcp_bind.c  │    │  CMD_BOF ────│──▶ nax_bof_execute()        │
│  │  graph.c     │    │  CMD_BOF_RV ─│──▶ nax_rvvm_execute()      │
│  │  gitlab.c    │    │              │                              │
│  └──────────────┘    └──────────────┘                              │
│                                                                     │
│  ┌─────────────────────────────────────────────────────────────────┐│
│  │  deps/rvvm/                                                     ││
│  │                                                                 ││
│  │  rvvm_nax.c   ← RV64IMA interpreter + Linux syscall gate       ││
│  │  rvvm_nax.h   ← public API: nax_rvvm_execute()                 ││
│  │  mini-rv64ima.h ← upstream interpreter core (cnlohr)            ││
│  │                                                                 ││
│  │  Flow:                                                          ││
│  │    1. mmap(64 MiB, PROT_READ|PROT_WRITE) — never PROT_EXEC     ││
│  │    2. Load ELF64 segments into guest RAM                        ││
│  │    3. Build Linux initial stack (auxv, env, argv)               ││
│  │    4. Run interpreter: musl _start → go(args, len)              ││
│  │    5. ecall → rv_guest_syscall() → host syscall                 ││
│  │    6. Capture stdout/stderr writes as output                    ││
│  │    7. Zero + munmap arena                                       ││
│  └─────────────────────────────────────────────────────────────────┘│
│                                                                     │
│  deps/rvvm/                                                        │
│  ├── rvvm_nax.c         ← interpreter + syscall gate (~1240 lines) │
│  ├── rvvm_nax.h         ← API header                               │
│  └── mini-rv64ima.h     ← core (included, not linked)              │
└─────────────────────────────────────────────────────────────────────┘
```

---

## Why RISC-V

- **Architecture-independent**: the same `.rv64` binary runs on x86_64, ARM64 and RISC-V64 agents without recompilation.
- **EDR evasion**: guest memory is `PROT_READ|PROT_WRITE`, never executable. The interpreter is a data-processing loop — no JIT, no mprotect to `RX`.
- **Isolation**: a crash in the BOF cannot take down the agent; the 64 MiB arena is unmapped and the agent continues.

### strace comparison: `bof_rv` vs `bof` (ELF BOF SDK)

![strace mmap/mprotect comparison](../img/img_2.png)

The RISC-V path performs a single `mmap(64 MiB, PROT_READ|PROT_WRITE)` with no subsequent `mprotect` — the memory is never marked executable. The native ELF BOF path (`bof`) maps a smaller region and then issues a chain of `mprotect` calls flipping pages to `PROT_EXEC`, which is the pattern EDRs flag.

Raw strace output (both modes captured on the same agent process):

```
# ── bof_rv (RISC-V VM) ── pid 84610 = rvvm_async worker thread ──
[pid 84610] 12:49:23.326503 mmap(NULL, 67108864, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0) = 0x7f9ac3a00000
[pid 84610] 12:49:51.864399 munmap(0x7f9ac3a00000, 67108864) = 0
[pid 84610] 12:49:51.864806 madvise(0x7f9ac7bd8000, 8368128, MADV_DONTNEED) = 0
[pid 84610] 12:49:51.864920 +++ exited with 0 +++

# ── bof (native ELF BOF SDK) ── pid 86319 = bof_async worker thread ──
[pid 86319] 12:51:42.800336 mmap(NULL, 77824, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0) = 0x7f9ac7bc5000
[pid 86319] 12:51:42.803056 mprotect(0x7f9ac7bc5000, 4096, PROT_READ|PROT_EXEC) = 0
[pid 86319] 12:51:42.803198 mprotect(0x7f9ac7bc6000, 4096, PROT_READ|PROT_WRITE) = 0
[pid 86319] 12:51:42.803272 mprotect(0x7f9ac7bc7000, 4096, PROT_READ|PROT_WRITE) = 0
[pid 86319] 12:51:42.803362 mprotect(0x7f9ac7bc8000, 4096, PROT_READ|PROT_EXEC) = 0
[pid 86319] 12:51:42.803489 mprotect(0x7f9ac7bc9000, 4096, PROT_READ|PROT_EXEC) = 0
[pid 86319] 12:51:42.803552 mprotect(0x7f9ac7bca000, 4096, PROT_READ|PROT_EXEC) = 0
[pid 86319] 12:51:42.803605 mprotect(0x7f9ac7bcb000, 4096, PROT_READ|PROT_EXEC) = 0
[pid 86319] 12:51:42.803649 mprotect(0x7f9ac7bcc000, 4096, PROT_READ) = 0
[pid 86319] 12:51:42.803694 mprotect(0x7f9ac7bcd000, 4096, PROT_READ|PROT_EXEC) = 0
[pid 86319] 12:51:42.803742 mprotect(0x7f9ac7bce000, 4096, PROT_READ|PROT_EXEC) = 0
[pid 86319] 12:51:42.803788 mprotect(0x7f9ac7bcf000, 4096, PROT_READ|PROT_EXEC) = 0
[pid 86319] 12:51:42.803833 mprotect(0x7f9ac7bd0000, 4096, PROT_READ) = 0
[pid 86319] 12:51:42.803880 mprotect(0x7f9ac7bd1000, 4096, PROT_READ|PROT_EXEC) = 0
[pid 86319] 12:51:42.803926 mprotect(0x7f9ac7bd2000, 4096, PROT_READ) = 0
[pid 86319] 12:51:42.803970 mprotect(0x7f9ac7bd3000, 4096, PROT_READ|PROT_EXEC) = 0
[pid 86319] 12:51:42.804026 mprotect(0x7f9ac7bd4000, 4096, PROT_READ) = 0
[pid 86319] 12:51:42.804071 mprotect(0x7f9ac7bd5000, 4096, PROT_READ|PROT_WRITE) = 0
[pid 86319] 12:51:42.804116 mprotect(0x7f9ac7bd6000, 4096, PROT_READ|PROT_WRITE) = 0
[pid 86319] 12:51:42.804159 mprotect(0x7f9ac7bd7000, 4096, PROT_READ|PROT_EXEC) = 0
[pid 86319] 12:52:07.420020 mprotect(0x7f9ac7bc5000, 77824, PROT_READ|PROT_WRITE) = 0
[pid 86319] 12:52:07.420259 munmap(0x7f9ac7bc5000, 77824) = 0
[pid 86319] 12:52:07.420351 madvise(0x7f9ac7bd8000, 8368128, MADV_DONTNEED) = 0
[pid 86319] 12:52:07.420430 +++ exited with 0 +++
```

Key difference: `bof_rv` has **zero `mprotect` calls** — the 64 MiB arena is never executable. The native `bof` path issues **19 `mprotect` calls**, 10 of which flip pages to `PROT_EXEC`.

---

## Command Registration

The command is registered in `ax_config.axs`:

```
let cmd_bof_rv = ax.create_command("bof_rv",
    "Execute a RISC-V BOF via VM (EDR evasion — no executable memory)",
    "bof_rv {file} {args}");
cmd_bof_rv.addArgFile("file", true, "Static RV64 musl ELF (compiled with rvguest shim)");
cmd_bof_rv.addArgString("args", false,
    "Packed args: comma-separated type:value (str:hello,int:42,short:1)");
```

Command ID: `NAX_CMD_BOF_RV = 0x54` (defined in `nax_linux.h`).

---

## Wire Format

Identical to `CMD_BOF` (0x50):

```
┌──────────────────┬───────────────────┬──────────────────┬───────────────────┐
│ bof_size: 4B LE  │ bof_data: N bytes │ args_size: 4B LE │ args_data: N bytes│
└──────────────────┴───────────────────┴──────────────────┴───────────────────┘
```

The difference is in the payload: `bof_data` is a **static ELF64 executable** (linked with musl) instead of a relocatable `.o`.

The Go plugin (`pl_commands.go`) validates ELF magic and `ELFCLASS64` before sending.

---

## Agent Dispatch

```c
// commands.c
case NAX_CMD_BOF_RV:  return cmd_bof_rv(a, t, out, out_len);
```

`cmd_bof_rv()` parses the wire format and launches the VM in a background thread via `nax_rvvm_async_start()`. The underlying synchronous API still exists:

```c
// rvvm_nax.h — synchronous, blocks until guest exits (currently unused by cmd_bof_rv)
int nax_rvvm_execute(const uint8_t *elf_data, uint32_t elf_size,
                     const uint8_t *args,     uint32_t args_size,
                     char **output, uint32_t *output_len);

// rvvm_async.h — async wrapper, used by cmd_bof_rv since Nov 2026
int nax_rvvm_async_start(uint32_t task_id,
                         const uint8_t *elf_data, uint32_t elf_size,
                         const uint8_t *args_data, uint32_t args_size);
```

`nax_rvvm_async_start()` deep-copies the ELF and args, spawns a detached pthread that runs the VM interpreter, and returns immediately. The command returns `NAX_STATUS_ASYNC`. If the single slot is already occupied, it returns an error: `bof_rv: VM slot busy (max 1 concurrent RV64 BOF)`.

Results are harvested by each transport's heartbeat loop via `nax_rvvm_async_drain()`, which invokes the transport's existing async callback to send the output back to the C2.

### Switching Between Sync and Async

To switch modes, edit two things in `commands.c`:

**1. Includes** (top of BOF section, ~line 1114):

```c
// Async (current):
#include "rvvm_nax.h"
#include "rvvm_async.h"

// Sync: remove rvvm_async.h, keep rvvm_nax.h
#include "rvvm_nax.h"
```

**2. Body of `cmd_bof_rv()`** — replace the block after args parsing:

Current (async):
```c
    /* Launch RISC-V VM in background thread — single slot, non-blocking */
    int rc = nax_rvvm_async_start(t->task_id, bof_data, bof_size,
                                  bof_args, bof_args_len);
    if (rc < 0) {
        *out = (uint8_t *)strdup("bof_rv: VM slot busy (max 1 concurrent RV64 BOF)");
        *out_len = (uint32_t)strlen((char *)*out);
        return NAX_STATUS_ERR;
    }

    *out = NULL;
    *out_len = 0;
    return NAX_STATUS_ASYNC;
```

Sync alternative (original code before async was added):
```c
    /* Execute via RISC-V VM — memory never mapped executable */
    char *bof_output = NULL;
    uint32_t bof_output_len = 0;
    int rc = nax_rvvm_execute(bof_data, bof_size,
                              bof_args, bof_args_len,
                              &bof_output, &bof_output_len);

    if (bof_output && bof_output_len > 0) {
        *out = (uint8_t *)bof_output;
        *out_len = bof_output_len;
    } else {
        *out = (uint8_t *)strdup(rc == 0 ? "(no output)" : "RVVM: execution failed");
        *out_len = (uint32_t)strlen((char *)*out);
        if (bof_output) free(bof_output);
    }

    return (rc == 0) ? NAX_STATUS_OK : NAX_STATUS_ERR;
```

The sync path blocks the heartbeat loop until the BOF finishes and returns the output directly. The async path returns `NAX_STATUS_ASYNC` immediately and delivers the result on a later heartbeat cycle via `nax_rvvm_async_drain()`.

**Transport files (`gitlab.c`, `graph.c`, `https.c`, `tcp.c`, `tcp_bind.c`) do not need changes.** The `nax_rvvm_async_drain()` calls in each transport's heartbeat loop are safe to leave in place — when no async RV64 BOF has been launched (slot state is `FREE`), the drain checks the mutex, finds nothing to harvest, and returns immediately with zero overhead.

`rvvm_async.c` can also remain in the Makefile — it adds no overhead if unused.

---

## Build Integration

`rvvm_nax.c` is compiled directly into the agent alongside the other source files. Every transport mode includes it:

```makefile
RVVM_DIR    := deps/rvvm
RVVM_SRC    := $(RVVM_DIR)/rvvm_nax.c
RVVM_ASYNC  := $(RVVM_DIR)/rvvm_async.c

SRCS := src/agent.c ... $(RVVM_SRC) $(RVVM_ASYNC) src/Transport/tcp.c
```

No separate library — the interpreter and async wrapper are part of the agent binary.

---

## Async Execution

The RVVM interpreter uses static global state (`rv_ram`, `rv_out`, `rv_stopped`, etc.), so only **one RV64 BOF can run at a time**. A dedicated single-slot async module (`rvvm_async.h` / `rvvm_async.c`) wraps the interpreter in a detached pthread.

### Concurrency Model

```
┌─────────────────────────────────────────┐
│            Agent Process                │
│                                         │
│  ┌─────────────┐   ┌────────────────┐   │
│  │  bof_async   │   │  rvvm_async    │   │
│  │  (8 slots)   │   │  (1 slot)      │   │
│  │              │   │                │   │
│  │  Native BOFs │   │  RV64 BOF      │   │
│  │  x64/arm64   │   │  (VM thread)   │   │
│  └──────┬───────┘   └───────┬────────┘   │
│         │                   │            │
│         ▼                   ▼            │
│  ┌──────────────────────────────────┐    │
│  │  Heartbeat loop (per transport)  │    │
│  │  nax_async_drain()               │    │
│  │  nax_rvvm_async_drain()          │    │
│  └──────────────────────────────────┘    │
└─────────────────────────────────────────┘
```

- Up to **8 native BOFs** + **1 RV64 BOF** can run in parallel
- A second RV64 BOF returns: `bof_rv: VM slot busy (max 1 concurrent RV64 BOF)`
- Results are drained via callbacks in the transport heartbeat loop, same path as native async results

### Sync API (`rvvm_nax.h`)

```c
// Blocks until guest program exits. Returns 0 on success, -1 on error.
// Caller must free(*output) after use.
int nax_rvvm_execute(const uint8_t *elf_data, uint32_t elf_size,
                     const uint8_t *args,     uint32_t args_size,
                     char **output, uint32_t *output_len);
```

Currently unused by `cmd_bof_rv` but available for direct invocation (see [Switching Between Sync and Async](#switching-between-sync-and-async)).

### Async API (`rvvm_async.h`)

```c
// Launch RV64 BOF in background thread (deep-copies ELF + args)
// Returns 0 on success, -1 if slot busy
int nax_rvvm_async_start(uint32_t task_id,
                         const uint8_t *elf_data, uint32_t elf_size,
                         const uint8_t *args_data, uint32_t args_size);

// Harvest completed result — called in heartbeat loop
typedef void (*rvvm_async_result_cb)(uint32_t task_id, uint8_t status,
                                     const char *output, uint32_t output_len,
                                     void *user_data);
void nax_rvvm_async_drain(rvvm_async_result_cb cb, void *user_data);

// Check if VM slot is occupied (1 = busy, 0 = free)
int nax_rvvm_async_busy(void);

// Best-effort kill (sets flag; VM has no preemption point)
int nax_rvvm_async_kill(void);
```

### Why Not Extend `bof_async`

The native async BOF library (`libelf_bof_x64.a` / `libelf_bof_arm64.a`) is **precompiled** — no source available. The RVVM needs a single-slot design due to static global state. A separate module keeps both concerns cleanly isolated.

---

## Guest Memory Layout

```
0x80000000 ┌─────────────────────┐ RV_RAM_BASE
           │   (reserved)        │
0x80080000 ├─────────────────────┤
           │   ELF image         │ Code + data + BSS
           │   ...               │
           │   BRK heap →        │ Grows upward
           │                     │
0x80480000 ├─────────────────────┤ RV_EXEC_IMAGE_END (max 4 MiB image)
           │                     │
0x80700000 ├─────────────────────┤ RV_MAP_BASE
           │   mmap arena        │ 51 MiB (RV_MAP_SIZE = 0x03300000)
           │   (grows →)         │ Page bitmap: rv_map_used[]
           │                     │
0x83c00000 ├─────────────────────┤ RV_EXEC_STACK_TOP
           │   Stack             │ Grows downward (←)
           │                     │
0x83e00000 ├─────────────────────┤ RV_EXEC_ARGS_BASE
           │   BOF arguments     │ Wire-format packed args
           │                     │
0x84000000 └─────────────────────┘ RV_RAM_END (64 MiB total)
```

The entire arena is a single `mmap(PROT_READ|PROT_WRITE)` mapping. It is zeroed and unmapped after each execution.

---

## Guest File Descriptor Isolation

The gate maintains an isolation table that prevents BOFs from touching agent-internal FDs:

| Constant | Value | Description |
|----------|-------|-------------|
| `RV_GUEST_FD_BASE` | 1024 | Guest FDs start at this offset |
| `RV_GUEST_FD_SLOTS` | 64 | Maximum simultaneous open files |

When a BOF calls `openat()`, the gate opens the file on the host, allocates a slot, and returns `RV_GUEST_FD_BASE + slot` to the guest. When the BOF calls `close()`, the slot is freed and the host FD is closed. All slots are force-closed when the VM exits (`rv_guest_fds_reset()`).

Guest FDs for stdout (1) and stderr (2) are captured into the output buffer — not written to the agent's actual stdout.

### AT_FDCWD Sign Extension Fix

After the RV32→RV64 migration, `openat()` and other `*at()` syscalls broke when the guest passed `AT_FDCWD` (`-100`). The root cause: Clang/LLVM codegen for RV64 sometimes sign-extends `AT_FDCWD` only to 32 bits, producing `0x00000000FFFFFF9C` in the register instead of the expected `0xFFFFFFFFFFFFFF9C`. A naive `== AT_FDCWD` comparison fails because the host sees `-100` as `0xFFFFFFFFFFFFFF9C`.

The fix is `rv_guest_dirfd()`, which normalizes the raw guest register before passing it to host syscalls:

```c
static int rv_guest_dirfd(uint64_t raw) {
    /* Compare as int32_t: works whether the interpreter sign-extends
       AT_FDCWD to full 64-bit (0xffffffffffffff9c) or only to 32-bit
       (0x00000000ffffff9c).  No valid guest FD overlaps (base=1024). */
    if ((int32_t)(uint32_t)raw == -100) return -100; /* AT_FDCWD */
    return rv_guest_fd_host_of((int)raw);
}
```

The cast chain `(int32_t)(uint32_t)raw` truncates the value to 32 bits and sign-extends, catching both representations. No collision risk exists: guest FDs start at `RV_GUEST_FD_BASE` (1024), far below `0xFFFFFF9C` (4,294,967,196). The function also translates guest FDs to host FDs via `rv_guest_fd_host_of()` in a single step.

All `*at()` syscalls in the gate (`openat`, `fstatat`, `fchmodat`, `fchownat`, `faccessat`, `mkdirat`, `unlinkat`, `symlinkat`, `linkat`, `renameat2`, `readlinkat`, `utimensat`) route their dirfd argument through `rv_guest_dirfd()`.

---

## Output Capture

Guest `write()` calls to FD 1 (stdout) and FD 2 (stderr) are appended to `rv_out`, a dynamically-grown buffer capped at `RV_OUT_CAP` (4 MiB). When the limit is reached, the interpreter sets an error and stops.

The UART MMIO address (`0x10000000`) also appends single bytes to the output buffer.

---

## Syscall Gate

The gate (`rv_guest_syscall()`) intercepts RISC-V `ecall` instructions and translates them to host Linux syscalls. Guest addresses are bounds-checked via `rv_gptr()` before any host call.

### Supported Syscalls

**Process & identity:**
`exit(93)`, `exit_group(94)`, `getpid(172)`, `getppid(173)`, `getuid(174)`, `geteuid(175)`, `getgid(176)`, `getegid(177)`, `getgroups(158)`, `uname(160)`, `sched_getaffinity(123)`, `sysinfo(179)`

**Files & directories:**
`openat(56)`, `close(57)`, `read(63)`, `readv(65)`, `write(64)`, `writev(66)`, `lseek(62)`, `getdents64(61)`, `readlinkat(78)`, `fchmodat(53)`, `fchownat(54)`, `faccessat(48)`, `statx(291)`, `fstatat(79)`, `statfs(43)`, `mkdirat(34)`, `unlinkat(35)`, `symlinkat(36)`, `linkat(37)`, `renameat2(276)`, `utimensat(88)`, `utimensat_time64(412)`, `getcwd(17)`, `fcntl(25)`

**Memory & runtime:**
`brk(214)`, `mmap(222)`, `mmap2(192)`, `munmap(215)`, `mprotect(226)`, `set_tid_address(96)`, `set_robust_list(99)`, `rseq(293)`, `prlimit64(261)`, `getrandom(278)`, `clock_gettime64(403)`

**Network:**
`socket(198)`, `bind(200)`, `connect(203)`, `sendto(206)`, `recvfrom(207)`, `setsockopt(208)`, `getsockopt(209)`, `recvmsg(212)`

**Polling:**
`ppoll(73)`, `ppoll_time64(414)`

**Unsupported (return `-ENOSYS`):**
`clone`, `fork`, `execve`, `waitid`, `wait4`, `kill`, and any syscall not listed above.

### Struct Translation

With RV64, most kernel structures match the host's native 64-bit layout (`long` = 8 bytes on both sides), so the gate passes them through without translation. The few remaining cases:

| Structure | Host size | Guest size | Notes |
|-----------|-----------|------------|-------|
| `struct statfs` | 120 B (x86_64) | 120 B (musl RV64) | Native 64-bit layout — no translation needed. |
| `struct sysinfo` | 112 B | 112 B | `long` = 8 bytes on both sides — direct pass-through. |
| `struct stat` | — | — | Gate uses `statx(291)` internally. |
| `struct timespec` | 16 B | 16 B | Native `{i64 tv_sec, i64 tv_nsec}` — matches host layout. |

---

## Execution Limits

| Resource | Limit | Constant |
|----------|-------|----------|
| Guest RAM | 64 MiB | `RV_RAM_SIZE` |
| ELF image | 4 MiB max | `RV_EXEC_IMAGE_END - 0x80080000` |
| mmap arena | 51 MiB | `RV_MAP_SIZE` |
| Output buffer | 4 MiB | `RV_OUT_CAP` |
| Instruction budget | ~281 trillion (`0x1000000000000`, `uint64_t`) | `RV_MAX_INSNS` |
| Open FDs | 64 | `RV_GUEST_FD_SLOTS` |
| Threads | 1 (single-thread) | — |
| BOF args | ~2 MiB | `RV_BOF_ARGS_MAX` |

---

## Toolchain Requirements

BOFs must be compiled with:

```
-march=rv64ima -mabi=lp64
```

| Flag | Requirement | Reason |
|------|------------|--------|
| `-march=rv64ima` | Integer + Multiply + Atomic only | No F/D extensions — the interpreter has no FPU hardware |
| `-mabi=lp64` | Soft-float ABI (`lp64`, not `lp64d`) | Ensures float/double args pass in integer registers via musl soft-float |

**Recommended toolchain**: `zig cc` — it supports arbitrary `-march`/`-mabi` combinations and links against musl out of the box.

**Incompatible toolchains**: prebuilt musl.cc cross-compilers (e.g. `riscv64-linux-musl-cross`) ship with `-mabi=lp64d` (double-float ABI) and RVC (compressed instructions) enabled by default. Both are incompatible: `lp64d` ABI passes floats in F/D registers that the RV64IMA interpreter does not implement, and RVC (16-bit compressed instructions) generates opcodes the interpreter does not decode.

---

## BOF Compatibility Rules

A BOF that follows these rules compiles and runs correctly in both native and RV64 mode without `#ifdef`.

### 1. No process creation

The VM is single-threaded with no fork/clone support. BOFs that call `fork()`, `exec*()`, `system()`, `popen()`, or `waitpid()` are **incompatible** with RV64 and must use native mode only.

### 2. Use `unsigned long long` for large values

`unsigned long` is **8 bytes** on RV64 (same as x86_64), so this is no longer a portability issue. However, for BOFs that must also compile for RV32 (legacy), use `unsigned long long` or `uint64_t` for values that can exceed 4 GiB:

```c
/* WRONG on RV32 — overflows for disks > 4 GB (safe on RV64) */
unsigned long total = blocks * frsize;

/* CORRECT — works on both */
unsigned long long total = (unsigned long long)blocks * frsize;
```

### 3. Avoid floating point when possible

RV64IMA has **no FPU** (no F/D extensions). `float`/`double` operations work via musl soft-float emulation but add significant overhead. Prefer integer arithmetic:

```c
/* AVOID — pulls in soft-float */
snprintf(buf, cap, "%.1fG", (double)bytes / (1024*1024*1024));

/* PREFER — pure integer */
unsigned long long tenths = (bytes * 10ULL) / 1073741824ULL;
snprintf(buf, cap, "%llu.%lluG", tenths / 10, tenths % 10);
```

### 4. Use correct printf formats

| Type | Correct | Incorrect |
|------|---------|-----------|
| `unsigned long long` | `%llu` | `%lu` (truncates on RV32; safe on RV64 but not portable) |
| `long long` | `%lld` | `%ld` |
| `uint64_t` | `%llu` or `PRIu64` | `%lu` |
| `size_t` | `%zu` | `%lu` |

### 5. No inline assembly

x86 or ARM inline assembly will not compile. Use only standard C.

### 6. Stay within FD limits

Do not open more than 64 files simultaneously. The gate returns `-EMFILE` when all slots are used.

### 7. Output limit

Total output (stdout + stderr) must stay under 4 MiB. The interpreter stops when the limit is reached.

---

## References

| File | Description |
|------|-------------|
| `nax_linux/deps/rvvm/rvvm_nax.c` | Interpreter + syscall gate |
| `nax_linux/deps/rvvm/rvvm_nax.h` | Public API: `nax_rvvm_execute()` |
| `nax_linux/deps/rvvm/rvvm_async.c` | Single-slot async wrapper |
| `nax_linux/deps/rvvm/rvvm_async.h` | Async API: `nax_rvvm_async_start()` / `drain()` |
| `nax_linux/deps/rvvm/mini-rv64ima.h` | Interpreter core (cnlohr) |
| `nax_linux/src/Commands/commands.c` | `cmd_bof_rv()` dispatch |
| `nax_linux/include/nax_linux.h` | `NAX_CMD_BOF_RV = 0x54` |
| `agent_naxdarks_linux/pl_commands.go` | Go plugin: ELF validation + wire packing |
| `agent_naxdarks_linux/ax_config.axs` | Command registration |
| [BOF-Integration](BOF-Integration.md) | Native BOF execution (ELF BOF SDK) |

---

## Acknowledgments

The RISC-V VM implementation is based on the RVVM module from [emp3r0r](https://github.com/jm33-m0/emp3r0r) by [jm33-m0](https://github.com/jm33-m0), licensed under MIT. The interpreter core (`mini-rv64ima.h`, derived from `mini-rv32ima.h`) is by [cnlohr](https://github.com/cnlohr/mini-rv32ima).
