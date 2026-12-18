# Installation

## Prerequisites

Install all build dependencies (x64 + ARM64 cross-compilation):

```bash
bash install-dep.sh
```

This installs: `gcc`, `make`, `gcc-aarch64-linux-gnu`, `libssl-dev`, `libcurl4-openssl-dev`, `zlib1g-dev` (x64 + arm64).

Go 1.26.5+ is required for the server plugins — install from [go.dev/dl](https://go.dev/dl/).

Zig is required by the CRunner extender to compile guest programs (`riscv64-linux-musl` target) — install from [ziglang.org/download](https://ziglang.org/download/).

---

## Install with axtool (Recommended)

`axtool` is the official Adaptix extension manager. From the root of the Adaptix repository:

```bash
./dist/axtool adaptix.spec ext install /path/to/NaxDarks [-f] [-d]
```

| Flag | Description |
|------|-------------|
| `-f` | Force reinstall / overwrite existing extension |
| `-d` | Install apt packages from `deps:` declared in the extension spec |

**Example:**

```bash
./dist/axtool adaptix.spec ext install ~/Downloads/project/NaxDarks -f
```

### Uninstall

```bash
./dist/axtool adaptix.spec ext uninstall agent_naxdarks_linux -c
./dist/axtool adaptix.spec ext uninstall listener_naxdarks_linux_https -c
./dist/axtool adaptix.spec ext uninstall listener_naxdarks_linux_tcp -c
./dist/axtool adaptix.spec ext uninstall listener_naxdarks_linux_graph -c
./dist/axtool adaptix.spec ext uninstall listener_naxdarks_linux_gitlab -c
./dist/axtool adaptix.spec ext uninstall service_crunner -c
```

The `-c` flag removes compiled artifacts.

---

## What Gets Installed

| Component | Type | Description |
|-----------|------|-------------|
| `agent_naxdarks_linux` | Agent plugin (`.so`) | Handles agent builds, command dispatch, result processing |
| `listener_naxdarks_linux_https` | Listener plugin (`.so`) | HTTPS listener with malleable C2 profile support |
| `listener_naxdarks_linux_tcp` | Listener plugin (`.so`) | TCP connect-out/pivot listener |
| `listener_naxdarks_linux_graph` | Listener plugin (`.so`) | Azure/Graph dead-drop listener |
| `listener_naxdarks_linux_gitlab` | Listener plugin (`.so`) | GitLab Repository Files dead-drop listener |
| `service_crunner` | Service plugin (`.so`) | Execute pure C code on agents via RISC-V interpreter |

---

## Requirements

| Tool | Purpose |
|------|---------|
| `gcc` | x86_64 agent compilation |
| `gcc-aarch64-linux-gnu` | ARM64 cross-compilation |
| `libssl-dev` | TLS for TCP and pivot transports |
| `libcurl4-openssl-dev` | HTTP/2 HTTPS transport |
| `zlib1g-dev` | Compression (zip command) |
| `make` | Build system |
| `go 1.26.5+` | Go plugin compilation |
| `zig` | CRunner guest program compilation (riscv64-linux-musl) |
