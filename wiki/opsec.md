# OPSEC Module

The OPSEC module provides anti-debug, anti-VM, and self-destruct capabilities. It is a **compile-time option** — when disabled, all OPSEC functions compile to no-ops with zero overhead.

- Sleep Obfuscation: Always active, on HTTPS, GitLab, and Graph transports
- Pre-profile string obfuscation: Always active on all transports

---

## Enabling OPSEC

Check the **"OPSEC"** checkbox in the Adaptix build UI, or pass the flag manually:

```bash
make NAX_OPSEC=1
```

When disabled (`NAX_OPSEC=0`, the default), the header stubs all calls to `((void)0)`:

```c
#ifdef NAX_OPSEC
void nax_opsec_check(void);
void nax_opsec_heartbeat(void);
void nax_opsec_cleanup(void);
#else
#define nax_opsec_check()     ((void)0)
#define nax_opsec_heartbeat() ((void)0)
#define nax_opsec_cleanup()   ((void)0)
#endif
```

No binary bloat, no conditional branches — the preprocessor removes everything.

---

## Three Layers

The module operates at three points in the agent lifecycle:

```
Agent start
    │
    ├── nax_opsec_check()           ← Layer 1: Startup
    │     Debugger attached?
    │     Running in a VM?
    │     → self-delete + exit
    │
    ├── C2 communication begins
    │
    ├── nax_opsec_heartbeat()       ← Layer 2: Periodic (every heartbeat)
    │     TracerPid != 0?
    │     → self-delete + exit
    │
    ├── ... agent runs ...
    │
    └── nax_opsec_cleanup()         ← Layer 3: Exit
          Delete binary from disk
          Zero environment memory
```

---

## Layer 1: Startup Checks

`nax_opsec_check()` runs **before any C2 communication**. If any check triggers, the agent self-deletes and exits silently with `_exit(0)` — no error message, no log, no cleanup.

> **Note:** `prctl(PR_SET_DUMPABLE, 0)` was removed in commit `3aa9eb4` because it interfered with in-memory injection techniques. Memory dump protection is now handled by Sleep Obfuscation (Layer 4) instead.

### Debugger Detection

| Check | Method | Threshold |
|-------|--------|-----------|
| **TracerPid** | Read `/proc/self/status`, parse `TracerPid:` field | Any value ≠ 0 |
| **Timing** | Measure 100k loop iterations with `CLOCK_MONOTONIC` | > 50ms (normal: < 5ms) |

TracerPid detects `gdb`, `strace`, `ltrace`, and any `PTRACE_ATTACH`. The timing check catches single-stepping debuggers that don't appear in TracerPid.

### Virtual Machine Detection

| Check | Method | Detects |
|-------|--------|---------|
| **CPUID hypervisor bit** | `CPUID` leaf 1, ECX bit 31 | Any hypervisor (x86_64 only) |
| **DMI/SMBIOS strings** | Read `/sys/class/dmi/id/{product_name,sys_vendor,board_vendor,bios_vendor}` | VirtualBox, VMware, QEMU, KVM, Xen, Hyper-V, Parallels, Bochs, Amazon EC2 |
| **MAC OUI prefix** | Read `/sys/class/net/*/address`, compare first 3 bytes | VirtualBox (`08:00:27`, `0a:00:27`), VMware (`00:0c:29`, `00:50:56`, `00:05:69`), QEMU/KVM (`52:54:00`), Hyper-V (`00:15:5d`), Xen (`00:16:3e`), Parallels (`00:1c:42`) |

> **Note:** The CPUID check is x86_64 only. On ARM64 it always returns 0 (no detection).

---

## Layer 2: Periodic Heartbeat

`nax_opsec_heartbeat()` is called on **every heartbeat cycle** in all five transports (HTTPS, TCP connect-out, TCP bind, GitLab, Microsoft Graph). It performs a single lightweight check:

```c
void nax_opsec_heartbeat(void) {
    if (detect_tracer()) {
        self_delete();
        zero_memory();
        _exit(0);
    }
}
```

This catches debuggers attached **after** startup — an analyst who attaches `gdb` or `strace` to the running agent process. The check is a single `open` + `read` + `strstr` on `/proc/self/status`, fast enough to run every heartbeat without measurable overhead.

---

## Layer 3: Exit Cleanup

`nax_opsec_cleanup()` runs when the agent exits normally (operator sends `exit`, or the transport loop terminates). It performs two actions:

### Self-delete

First, if the agent was launched via the Stub Packer, deletes the stub binary using the path stored in the `NAX_STUB_PATH` environment variable. Then reads `/proc/self/exe` to find the agent binary path on disk and calls `unlink()`. Skips the agent binary if running from `memfd` (the path contains `memfd:` or `(deleted)`), since there's no file to delete.

### Memory zeroing

Zeros all environment variable strings in memory (`environ[]`). This prevents forensic recovery of sensitive data (credentials, paths, hostnames) from a process memory dump after the agent exits.

---

## Layer 4: Sleep Obfuscation

The HTTPS, GitLab, and Graph transports automatically obfuscate sensitive data during sleep cycles to protect against memory forensics and runtime analysis.

### What it protects

| Data | Size | Location | Description |
|------|------|----------|-------------|
| `a->cfg.aes_key` | `16 bytes` | `Heap` | `AES-128 session encryption key` |
| `a->session_id` / `session_uid` | `16 bytes` | `Heap` | `Session identifier (hex string in HTTPS, binary UID in GitLab/Graph)` |
| `pivot->aes_key` | `16 bytes each` | `Heap` | `AES key for each pivot child connection` |
| `g_profile` | `~2KB` | `Global` | `Full malleable C2 profile structure (HTTPS only)` |

### How it works

1. Generate random key — 64 bytes from /dev/urandom per sleep cycle
2. XOR sensitive data — In-place XOR in heap memory: `a->cfg.aes_key`, `a->session_id`/`session_uid`, pivot children `aes_key` & `g_profile` (HTTPS only)
3. Scramble key into global store — XOR the key with a one-time pad derived from stack entropy + time, store in a static global buffer
4. Zero stack key — Overwrite the local key buffer before sleeping
5. Sleep — Data remains obfuscated during the entire sleep period
6. Restore — Recover key from scrambled store, XOR again to decrypt, wipe store and scramble value

### Key characteristics

1. Per-cycle random key — Each sleep uses a different 64-byte XOR key
2. No mprotect calls — All data stays in heap (no suspicious permission changes)
3. Zero syscalls for key storage — The XOR key is stored scrambled in a static global buffer (no memfd, no fd operations)
4. Transparent restoration — Data is automatically restored after waking
5. Volatile qualifiers — Prevents compiler optimizations from exposing data

### Limitations

1. Only active in HTTPS, GitLab, and Graph transport modes (not TCP connect-out or TCP bind)
2. Only protects data during sleep — not during active communication

---

## Layer 5: Pre-Profile String Obfuscation

Pre-profile strings (URIs, headers, User-Agent, comm name) are no longer hardcoded in the binary. Instead, they are emitted by the agent plugin (`pl_main.go`) as per-character volatile stores in `nax_config.h`, configured by the operator when creating the listener.

### Configurable pre-profile fields

| Field | Macro | Description |
|-------|-------|-------------|
| GET URI | `NAX_URI_GET_WRITE(p)` | Bootstrap GET path (e.g. `/news/feed`) |
| POST URI | `NAX_URI_POST_WRITE(p)` | Bootstrap POST path (e.g. `/api/submit`) |
| Beacon header | `NAX_BEACON_HDR_WRITE(p)` | Session ID header name (e.g. `X-Beacon-Id`) |
| Public header | `NAX_PUBLIC_HDR_WRITE(p)` | Registration public header (e.g. `X-NaX-Public`) |
| User-Agent | `NAX_UA_WRITE(p)` | HTTP User-Agent string |
| Comm name | `NAX_COMM_NAME_WRITE(p)` | Process name shown in `/proc/self/comm` |

### How it works

Each macro writes the string one byte at a time using volatile stores:

```c
#define NAX_URI_GET_WRITE( p ) do { \
    (p)[0]='/'; (p)[1]='n'; (p)[2]='e'; (p)[3]='w'; \
    (p)[4]='s'; (p)[5]='/'; (p)[6]='f'; (p)[7]='e'; \
    (p)[8]='e'; (p)[9]='d'; (p)[10]='\0'; \
} while(0)
```

The compiler cannot fold these into a string literal — no contiguous bytes appear in `.rodata`. `strings` on the binary shows nothing.

### OPSEC benefit

Before this change, running `strings <agent>` on any NaxDarks binary revealed the pre-profile defaults (`/news/feed`, `/api/submit`, `X-Beacon-Id`, `Mozilla/5.0...`, `dbus-daemon`) as static IOCs that could identify the implant. These strings are now:

1. **Not in the binary** — generated per-byte at runtime
2. **Operator-configurable** — set when creating the listener, not hardcoded in source
3. **Unique per deployment** — different operators use different values

---

## Self-Destruct Behavior

When a hostile environment is detected, the agent:

1. **Deletes its binary** from disk via `unlink()` (and the stub binary if launched via Stub Packer)
2. **Zeros environment memory** to prevent forensic recovery
3. **Exits with `_exit(0)`** — no atexit handlers, no stdio flush, no signal

The exit is indistinguishable from a normal process termination. No error message is written to stdout, stderr, or syslog.

---

## Integration Points

| File | Call | When |
|------|------|------|
| `agent.c:66` | `nax_opsec_check()` | Before C2 connection |
| `https.c:1037` | `nax_opsec_heartbeat()` | Every HTTPS heartbeat |
| `tcp.c:692` | `nax_opsec_heartbeat()` | Every TCP heartbeat |
| `tcp_bind.c:775` | `nax_opsec_heartbeat()` | Every TCP bind heartbeat |
| `gitlab.c:861` | `nax_opsec_heartbeat()` | Every GitLab heartbeat |
| `graph.c:803` | `nax_opsec_heartbeat()` | Every Graph heartbeat |
| `agent.c:146` | `nax_opsec_cleanup()` | Agent exit |

---

## Considerations

**False positives in labs:** The VM detection will trigger on any virtualized environment, including operator lab VMs. Disable OPSEC when testing in VirtualBox/VMware/QEMU.

**Cloud targets:** EC2, Azure, GCP instances are detected as VMs (DMI strings + MAC OUI). If operating against cloud infrastructure, OPSEC should be disabled or the VM checks should be customized.

**Containers:** Docker/LXC containers on bare metal pass all VM checks (no hypervisor, no VM MAC). The OPSEC module does not detect containers — that's handled by the `container_detect` BOF instead.

---

## References

- **Implementation:** `nax_linux/src/Opsec/opsec.c`
- **Header:** `nax_linux/include/opsec.h`
- **Pre-profile config:** `nax_linux/include/nax_config.h` (auto-generated)
- **Config generator:** `agent_naxdarks_linux/pl_main.go` → `BuildPayload()`
- **Build flag:** `NAX_OPSEC=1` in Makefile or OPSEC checkbox in Adaptix UI
