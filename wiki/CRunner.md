# CRunner

CRunner is a **service extender** that provides a C code execution environment integrated into the Adaptix UI. Write C code in the built-in editor (or pick from templates), and CRunner compiles it server-side into a RISC-V static binary and sends it to the selected agent for execution via `bof_rv`.

---

## How It Works

```
 Operator                  Teamserver                    Agent
    |                          |                            |
    |  [Write C code / pick    |                            |
    |   template in UI]        |                            |
    |                          |                            |
    |  run_code {code, id} --> |                            |
    |                          |  1. Write source to        |
    |                          |     /tmp/crunner_<id>_<ts>.c|
    |                          |                            |
    |                          |  2. zig cc                 |
    |                          |     -target riscv64-linux-musl
    |                          |     -static -Os            |
    |                          |     -mcpu=generic_rv64+m+a |
    |                          |     -mcmodel=medany        |
    |                          |     -T guest.ld            |
    |                          |     → .rv64 binary         |
    |                          |                            |
    |  <-- compile_error       |  (if compilation fails)    |
    |                          |                            |
    |                          |  3. bof_rv <binary>  ----> |
    |                          |     (via TsAxScriptParse   |
    |                          |      AndExecuteResult)     |
    |                          |                            |
    |  <-- executed (task ID)  |                            |
    |                          |          output ---------> |
    |                          |     (appears in agent      |
    |                          |      terminal)             |
```

1. The operator writes C code in the UI editor or selects a template
2. The code is sent to the teamserver (`run_code` service command)
3. The teamserver writes the source to a temp file and compiles it with `zig cc` targeting `riscv64-linux-musl` as a static binary
4. On success, the compiled binary is sent to the agent via `bof_rv` (RISC-V BOF execution)
5. The agent executes the binary asynchronously in a background thread via the RISC-V VM
6. Output appears in the agent's terminal in the Adaptix UI

---

## Requirements

| Requirement | Detail |
|-------------|--------|
| **Zig compiler** | Must be installed on the teamserver (`zig` in PATH, or custom path in `config.yaml`) |
| **Agent support** | Agents with `bof_rv` command (NaxDarks with RISC-V VM enabled) |

Install zig: https://ziglang.org/download/

---

## Configuration

`config.yaml`:

```yaml
extender_type: "service"
extender_file: "service_crunner.so"
ax_file: "ax_config.axs"

service_name: "CRunner"
service_config: |
  zig_path: "zig"
```

| Field | Description |
|-------|-------------|
| `zig_path` | Path to the `zig` binary. Defaults to `"zig"` (expects it in PATH) |

---

## Compilation Flags

The teamserver compiles user code with the following flags:

```
zig cc \
  -target riscv64-linux-musl \
  -static \
  -Os \
  -mcpu=generic_rv64+m+a \
  -mcmodel=medany \
  -T guest.ld \
  <source>.c \
  -o <output>.rv64
```

| Flag | Purpose |
|------|---------|
| `-target riscv64-linux-musl` | Cross-compile to RISC-V 64-bit with musl libc |
| `-static` | Statically link — no shared library dependencies on the agent |
| `-Os` | Optimize for size |
| `-mcpu=generic_rv64+m+a` | RV64 base ISA + multiply + atomic extensions |
| `-mcmodel=medany` | Medium-any code model for position-independent addressing |
| `-T guest.ld` | Custom linker script — base address `0x40080000` (must match `RV_RAM_BASE + 0x80000` in the RISC-V VM) |

---

## Linker Script (`guest.ld`)

The custom linker script places the binary at a fixed base address that the RISC-V VM expects:

```
ENTRY(_start)
SECTIONS {
    . = 0x40080000;
    .rvhdr       : { *(.rvhdr) }
    .text        : { *(.text .text.*) }
    .rodata      : { *(.rodata .rodata.* .eh_frame .eh_frame_hdr) }
    .init_array  : { ... }
    .fini_array  : { ... }
    .data        : { *(.data .data.*) }
    .got         : { *(.got .got.*) }
    .bss         : { *(.bss .bss.* COMMON) }
    /DISCARD/    : { *(.debug* .comment .riscv.attributes .note*) }
}
```

The `.rvhdr` section is placed first so the VM interpreter can locate it and write the argument pointer and length before starting the guest. The script is compatible with musl crt (no `-nostartfiles` needed) — it includes `.init_array`, `.fini_array`, and `.got` for proper libc initialization.

---

## UI Components

### Dock Panel

A persistent panel showing all connected agents with a run counter:

| Column | Description |
|--------|-------------|
| ID | Agent internal ID |
| Name | Agent name |
| Computer | Hostname |
| User | Username |
| OS | Operating system (Win/Lin/Mac) |
| Runs | Number of CRunner executions on this agent |

Run counts persist across sessions via `TsExtenderDataSave`.

### Context Menu

Right-click any NaxDarks agent in the main session table → **C Runner** → **Execute C...** to open the run dialog pre-selecting that agent.

### Run Dialog

| Element | Description |
|---------|-------------|
| Target Agent | Dropdown — all connected agents |
| Template | Dropdown — select a code template |
| C Code | Editor — write or modify C code |
| Output | Read-only — compilation errors and status |
| Run | Compile and execute on the selected agent |
| Clear | Clear the output area |

---

## Templates

7 built-in templates:

| Template | Description |
|----------|-------------|
| Empty main() | Minimal `main()` with printf |
| System Info | Hostname, PID, UID, GID, kernel version, RAM, uptime (`uname`, `sysinfo`) |
| Process List | Enumerate `/proc` — PID, PPID, COMM |
| TCP Connections | Parse `/proc/net/tcp` — local/remote address, state |
| Read File | Read and print a file with line numbers (default: `/etc/passwd`) |
| Directory Listing | List directory entries with type and size (default: `/tmp`) |
| HTTP Connect | TCP connect + HTTP GET to a host (default: `1.1.1.1:80`) |

Templates use standard C with musl libc — `stdio.h`, `stdlib.h`, `string.h`, `unistd.h`, `dirent.h`, `sys/utsname.h`, `sys/sysinfo.h`, `sys/socket.h`, `netinet/in.h`, `arpa/inet.h`.

---

## Service Commands

CRunner exposes two service commands via the Adaptix plugin API:

| Command | Description |
|---------|-------------|
| `list_agents` | Returns the list of connected agents with run counts |
| `run_code` | Compiles the provided C code and executes it on the target agent |

### `run_code` flow

```
run_code { code: "...", agent_id: 123 }
  → validate code and agent_id
  → verify agent exists (TsAgentGetById)
  → write source to /tmp/crunner_<id>_<ts>.c
  → zig cc → .rv64
  → on error: send compile_error with stderr
  → on success: TsAxScriptParseAndExecuteResult("bof_rv <binary>")
  → send executed { task_id, agent_id }
  → broadcast execution_log to all operators
  → increment run count (TsExtenderDataSave)
  → cleanup temp files
```

---

## Data Messages

Messages between the backend (Go) and the UI (AXS):

| Action | Direction | Data |
|--------|-----------|------|
| `agents_list` | Server → UI | `{ agents: [...] }` — agent list with run counts |
| `status` | Server → UI | `{ message: "..." }` — progress update |
| `compile_error` | Server → UI | `{ message: "..." }` — zig stderr output |
| `executed` | Server → UI | `{ message, task_id, agent_id }` — success confirmation |
| `execution_log` | Server → All | `{ operator, agent_id, computer, username, size, task_id, time }` — broadcast to all operators |
| `error` | Server → UI | `{ message: "..." }` — generic error |

---

## Limitations

CRunner code runs inside a RISC-V 64-bit software interpreter (`rvvm_nax.c`), not natively on the host CPU. The VM emulates a subset of Linux, so certain categories of C code will compile successfully but **fail at runtime**.

### ISA Restrictions

The compilation target is `generic_rv64+m+a` — the RV64 base integer ISA plus Multiply (M) and Atomic (A) extensions. The following are **not available**:

| Extension | Impact |
|-----------|--------|
| **F/D** (floating point) | `float`, `double` arithmetic, `math.h` functions (`sin`, `sqrt`, etc.) — will cause illegal instruction traps |
| **C** (compressed) | No 16-bit compressed instructions — not a code issue, only affects binary size |
| **V** (vector) | No SIMD/vector intrinsics |

> **Rule of thumb:** stick to integer arithmetic. If you need "floating point", use fixed-point or integer-scaled math.

### Memory Limits

| Resource | Limit |
|----------|-------|
| Total VM RAM | 64 MiB |
| Max ELF image size | ~4.5 MiB (segments must fit below `RV_EXEC_IMAGE_END`) |
| Heap + mmap arena | ~51 MiB |
| Stack | ~2 MiB (60 MiB to 62 MiB region) |
| Max output (stdout/stderr) | 4 MB |
| Guest file descriptors | 64 simultaneous |

Exceeding the RAM limit causes the VM to terminate with a memory error. Output beyond 4 MB is truncated.

### No Threading / No Multiprocessing

The VM runs a **single-threaded** interpreter loop with static global state. Only one RISC-V BOF executes at a time (single-slot in `rvvm_async.c`).

**Will fail at runtime:**
- `pthread_create`, `pthread_mutex_*`, any pthreads usage
- `fork()`, `vfork()`, `clone()`
- `execve()`, `system()`, `popen()`

Code that `#include <pthread.h>` will compile (musl provides the headers), but any thread creation call will return an error or trigger an unsupported syscall.

### No Signal Handling

The syscall gate does not implement `sigaction`, `sigprocmask`, `signal`, `rt_sigaction`, or any signal-related syscalls.

**Will fail at runtime:**
- `signal(SIGINT, handler)`
- `sigaction()`
- `alarm()`
- `setitimer()`

### No Pipes / No fd Duplication

Not implemented: `pipe()`, `pipe2()`, `dup()`, `dup2()`, `dup3()`.

**Will fail at runtime:**
- Redirecting stdout/stderr via `dup2`
- Inter-process communication via pipes
- Any code that calls `popen()` (depends on `fork` + `pipe` + `exec`)

### No ioctl

The syscall gate does not implement `ioctl`. Code that interacts with terminal settings (`tcgetattr`, `tcsetattr`), device drivers, or terminal size queries (`TIOCGWINSZ`) will fail.

### Limited Networking

The VM supports **client-side** networking only:

| Supported | Not Supported |
|-----------|---------------|
| `socket()` | `listen()` |
| `bind()` | `accept()` |
| `connect()` | `epoll_*()` |
| `sendto()` / `recvfrom()` | `select()` |
| `setsockopt()` / `getsockopt()` | `eventfd()` |
| `recvmsg()` | `sendmsg()` |
| `ppoll()` | |

**Can do:** TCP/UDP client connections, DNS resolution (manual), HTTP requests over raw sockets.

**Cannot do:** listen for incoming connections (no server sockets), use `epoll` or `select` for I/O multiplexing (only `ppoll` is available).

### stdout / stderr Capture

Writes to file descriptors 1 (stdout) and 2 (stderr) are captured into an in-memory output buffer and sent back to the operator — they do NOT write to the host's actual stdout/stderr. This is by design for C2 output collection, but means:

- `printf` / `fprintf(stdout, ...)` → goes to the output buffer (correct behavior)
- Output exceeding 4 MB is truncated
- No interactive stdin — `scanf()`, `fgets(stdin, ...)`, `getchar()` are not usable

### Code That Works

Standard C code using integer arithmetic, file I/O, directory enumeration, process info, networking (client), and string manipulation works correctly. The 7 built-in templates demonstrate the supported patterns:

- File reading/writing (`open`, `read`, `write`, `close`)
- Directory listing (`opendir`, `readdir`)
- Process enumeration (reading `/proc`)
- Network info (parsing `/proc/net/tcp`)
- System info (`uname`, `sysinfo`)
- TCP client connections (`socket`, `connect`, `send`, `recv`)
- Standard string/memory operations (`strlen`, `memcpy`, `snprintf`, etc.)

---

## Files

```
CRunner/
├── config.yaml      # Extender configuration (service type, zig path)
├── go.mod           # Go module (axc2 v2.0.14)
├── pl_main.go       # Plugin entry point (InitPlugin, Call dispatcher)
├── runner.go        # Compilation + execution logic, agent listing, run counts
├── guest.ld         # RISC-V linker script (base address 0x40080000)
└── ax_config.axs    # UI: dock panel, context menu, run dialog, templates
```
