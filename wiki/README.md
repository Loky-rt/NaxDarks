# NaxDarks Wiki

Documentation for the NaxDarks Linux C2 agent — wire protocol, transport modes, BOF execution, evasion techniques, and development guides.

## Architecture

Core design and protocol documentation.

| Page | Description |
|------|-------------|
| [Wire Protocol](Wire-Protocol.md) | Frame format (6-byte header), message types (`REGISTER`, `HEARTBEAT`, `RESULT`), command IDs, AES-128-CBC encryption |
| [Malleable C2 Profiles](Malleable-C2-Profiles.md) | HTTPS profile v2 system — encoding pipeline, URI/header/cookie customization, XOR masking, runtime switching via `profile_update` command |
| [Transport](transport.md) | Five transport modes: HTTPS, TCP Connect, TCP Bind, Microsoft Graph (Azure dead-drop), GitLab (dead-drop) — connection flow, in-memory execution, tunneling |

## BOF System

ELF BOF execution with native and RISC-V paths.

| Page | Description |
|------|-------------|
| [BOF Integration](BOF-Integration.md) | ELF BOF SDK integration, sync vs async dispatch, pre-built static library consumption, Beacon API reference |
| [RISC-V BOF Execution](RISC-V-BOF-Execution.md) | Dual-mode BOF execution (native + RISC-V VM), VM internals, async background thread, wire format compatibility |

## Evasion

Anti-analysis and payload protection.

| Page | Description |
|------|-------------|
| [OPSEC Module](opsec.md) | Anti-debug, anti-VM, self-destruct capabilities, sleep obfuscation (XOR-based memory protection), compile-time toggle |
| [Stub Packer](Stub-Packer.md) | Encrypted ELF loader — AES-128-CBC stub (~3KB), compile-time key derivation, anti-`strings` protection |

## Extenders

Service extenders integrated into the Adaptix UI.

| Page | Description |
|------|-------------|
| [CRunner](CRunner.md) | C code execution environment — write C in the UI editor, server-side compilation with `zig cc` to RISC-V, execution via `bof_rv` on the agent |

## Development

Build, deploy, and extend.

| Page | Description |
|------|-------------|
| [Installation](installation.md) | Prerequisites, build dependencies (x64 + ARM64), Makefile targets, `axtool` extension manager |
| [Registering Commands](register_commands.md) | End-to-end walkthrough: define command ID, implement C handler, add Go command builder + result decoder, register in AxScript |
