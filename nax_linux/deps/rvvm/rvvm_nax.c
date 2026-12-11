/*
 * rvvm_nax.c -- RV64IMA interpreter for NaxDarks.
 *
 * Loads a static RV64 musl executable into a 64 MiB anonymous mapping
 * (PROT_READ|PROT_WRITE, never PROT_EXEC), runs mini-rv64ima in a loop,
 * and proxies guest ecall instructions through a Linux syscall gate.
 *
 * The gate translates guest addresses, isolates guest file descriptors
 * from the agent's own descriptors, and captures stdout/stderr writes
 * as the BOF output buffer.
 *
 * Based on emp3r0r-5 rvvm.c (MIT).  Adapted for NaxDarks:
 *   - compiled directly into the agent (no .so, no elfload)
 *   - no host bridge syscalls (NaxDarks BOFs use standard POSIX via musl)
 *   - API signature mirrors nax_bof_execute() for drop-in use
 *
 * Migrated from RV32IMA to RV64IMA:
 *   - ELF64 loader (64-byte ehdr, 56-byte phdr, 64-byte shdr)
 *   - 64-bit memory bus helpers (rv_rd64, rv_wr64)
 *   - 64-bit syscall arguments and single-register return
 *   - RV64 stat/sysinfo guest struct layouts (8-byte fields)
 *   - 8-byte pointers on guest stack (argc, argv, envp, auxv)
 *   - .rvhdr section: 24 bytes (3 × uint64_t)
 */

#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/sysinfo.h>
#include <sys/vfs.h>
#include <sys/utsname.h>
#include <time.h>
#include <unistd.h>

#include "rvvm_nax.h"

extern char **environ;

/* Host SYS_renameat2 may be absent in older toolchains */
#ifndef SYS_renameat2
#  if defined(__x86_64__)
#    define SYS_renameat2 316
#  elif defined(__aarch64__)
#    define SYS_renameat2 276
#  elif defined(__riscv)
#    define SYS_renameat2 276
#  else
#    define SYS_renameat2 316
#  endif
#endif

/* arena layout */

#define RV_RAM_BASE      0x40000000u
#define RV_RAM_SIZE      (64u << 20)          /* 64 MiB */
#define RV_RAM_END       (RV_RAM_BASE + RV_RAM_SIZE)
#define RV_MAX_RW_COUNT  0x7ffff000ULL        /* Linux MAX_RW_COUNT */
#define RV_TRAP_PC   RV_RAM_END

#define RV_UART_MMIO 0x10000000u          /* byte console */
#define RV_EXIT_MMIO 0x10001000u          /* exit register */

#define RV_EXEC_IMAGE_END  (RV_RAM_BASE + 0x00480000u)  /* max image top (4.5 MiB from base) */
#define RV_PHDR_BASE       RV_RAM_BASE
#define RV_MAP_BASE        (RV_RAM_BASE + 0x00700000u)  /* mmap arena start (7 MiB from base) */
#define RV_MAP_SIZE        0x03300000u                   /* 51 MiB */
#define RV_EXEC_STACK_TOP  (RV_RAM_BASE + 0x03c00000u)  /* stack top (60 MiB from base) */
#define RV_EXEC_ARGS_BASE  (RV_RAM_BASE + 0x03e00000u)  /* args base (62 MiB from base) */
#define RV_EXEC_ARGS_TOP   (RV_RAM_END - 8u)

#define RV_CHUNK     4096u
#define RV_MAX_INSNS 0x1000000000000ULL       /* instruction budget (~137 billion) */
#define RV_OUT_CAP   (4u << 20)           /* 4 MB max output (matches BOF_OUTPUT_MAX) */
#define RV_BOF_ARGS_MAX (RV_EXEC_ARGS_TOP - RV_EXEC_ARGS_BASE)

/* ELF64 constants */
#define RV_ELFCLASS64  2
#define RV_ELFDATA2LSB 1
#define RV_EV_CURRENT  1
#define RV_ET_EXEC     2
#define RV_EM_RISCV    243
#define RV_PT_LOAD     1
#define RV_ELF64_EHDR  64
#define RV_ELF64_PHDR  56
#define RV_ELF64_SHDR  64

/* Linux RISC-V syscall numbers (same for RV32 and RV64) */
#define RV_SYS_GETCWD          17
#define RV_SYS_FCNTL           25
#define RV_SYS_MKDIRAT         34
#define RV_SYS_UNLINKAT        35
#define RV_SYS_SYMLINKAT       36
#define RV_SYS_LINKAT          37
#define RV_SYS_RENAMEAT2       276
#define RV_SYS_FACCESSAT       48
#define RV_SYS_FCHMODAT        53
#define RV_SYS_FCHOWNAT        54
#define RV_SYS_UTIMENSAT       88
#define RV_SYS_FSTATAT         79
#define RV_SYS_OPENAT          56
#define RV_SYS_CLOSE           57
#define RV_SYS_GETDENTS64      61
#define RV_SYS_LSEEK           62
#define RV_SYS_READ            63
#define RV_SYS_WRITE           64
#define RV_SYS_READV           65
#define RV_SYS_WRITEV          66
#define RV_SYS_PPOLL           73
#define RV_SYS_READLINKAT      78
#define RV_SYS_EXIT            93
#define RV_SYS_EXIT_GROUP      94
#define RV_SYS_SET_TID_ADDRESS 96
#define RV_SYS_SET_ROBUST_LIST 99
#define RV_SYS_SCHED_GETAFFINITY 123
#define RV_SYS_GETGROUPS       158
#define RV_SYS_UNAME           160
#define RV_SYS_SYSINFO         179
#define RV_SYS_GETPID          172
#define RV_SYS_GETPPID         173
#define RV_SYS_GETUID          174
#define RV_SYS_GETEUID         175
#define RV_SYS_GETGID          176
#define RV_SYS_GETEGID         177
#define RV_SYS_BRK             214
#define RV_SYS_MUNMAP          215
#define RV_SYS_MMAP            222
#define RV_SYS_MPROTECT        226
#define RV_SYS_PRLIMIT64       261
#define RV_SYS_GETRANDOM       278
#define RV_SYS_STATX           291
#define RV_SYS_RSEQ            293
#define RV_SYS_STATFS          43
#define RV_SYS_CLOCK_GETTIME   113

/* Network syscalls */
#define RV_SYS_SOCKET      198
#define RV_SYS_BIND        200
#define RV_SYS_CONNECT     203
#define RV_SYS_SENDTO      206
#define RV_SYS_RECVFROM    207
#define RV_SYS_SETSOCKOPT  208
#define RV_SYS_GETSOCKOPT  209
#define RV_SYS_RECVMSG     212

#define RV_POLL_MAX_FDS    64
#define RV_SOCKADDR_MAX    128

/* interpreter state */

static uint8_t *rv_ram;
static char    *rv_out;
static size_t   rv_out_len;
static size_t   rv_out_cap;
static char     rv_err[160];
static int      rv_guest_status;
static int      rv_stopped;
static int      rv_bad_bus;
static uint64_t rv_insn_budget;
static uint32_t rv_heap_cur;
static uint32_t rv_brk_min;

/* mmap arena page bitmap */
#define RV_MAP_PAGES (RV_MAP_SIZE / 4096u)
static uint8_t rv_map_used[RV_MAP_PAGES];

/* Guest file descriptor isolation table */
#define RV_GUEST_FD_BASE  1024
#define RV_GUEST_FD_SLOTS 64

static int     rv_guest_fd_host[RV_GUEST_FD_SLOTS];
static uint8_t rv_guest_fd_used[RV_GUEST_FD_SLOTS];

/* local byte helpers */

static void rv_memzero(void *dst, size_t n) {
    unsigned char *d = (unsigned char *)dst;
    for (size_t i = 0; i < n; i++) d[i] = 0;
}

static void rv_memcpy(void *dst, const void *src, size_t n) {
    unsigned char *d = (unsigned char *)dst;
    const unsigned char *s = (const unsigned char *)src;
    for (size_t i = 0; i < n; i++) d[i] = s[i];
}

static size_t rv_name_len(const char *s, size_t avail) {
    size_t n = 0;
    while (n < avail && s[n] != '\0') n++;
    return n;
}

static int rv_name_eq(const char *a, size_t alen, const char *b, size_t blen) {
    if (alen != blen) return 0;
    for (size_t i = 0; i < alen; i++)
        if (a[i] != b[i]) return 0;
    return 1;
}

/* error handling */

static void rv_set_err(const char *msg) {
    size_t i = 0;
    if (rv_err[0] != '\0') return;
    while (msg[i] != '\0' && i < sizeof(rv_err) - 1) {
        rv_err[i] = msg[i]; i++;
    }
    rv_err[i] = '\0';
}

static void rv_set_err_hex(const char *prefix, uint64_t value) {
    static const char hex[] = "0123456789abcdef";
    char text[22] = " at 0x";
    for (size_t i = 0; i < 16; i++)
        text[6 + i] = hex[(value >> (60 - 4 * i)) & 0xfu];
    char msg[160];
    size_t p = 0;
    while (prefix[p] != '\0' && p < sizeof(msg) - 23) { msg[p] = prefix[p]; p++; }
    for (size_t i = 0; i < 22 && p < sizeof(msg) - 1; i++) msg[p++] = text[i];
    msg[p] = '\0';
    rv_set_err(msg);
}

/* output buffer */

static int rv_out_reserve(size_t extra) {
    size_t need = rv_out_len + extra + 1u;
    if (need <= rv_out_cap) return 0;
    size_t cap = rv_out_cap != 0 ? rv_out_cap : 256u;
    while (cap < need) cap <<= 1;
    if (cap > RV_OUT_CAP) cap = RV_OUT_CAP;
    char *p = (char *)realloc(rv_out, cap);
    if (p == NULL) { rv_set_err("out of memory"); rv_stopped = 1; return -1; }
    rv_out = p;
    rv_out_cap = cap;
    return 0;
}

static int rv_out_append(const void *data, size_t len) {
    if (len > RV_OUT_CAP - 1u - rv_out_len) {
        rv_set_err("output limit reached"); rv_stopped = 1; return -1;
    }
    if (rv_out_reserve(len) != 0) return -1;
    if (len > 0) rv_memcpy(rv_out + rv_out_len, data, len);
    rv_out_len += len;
    rv_out[rv_out_len] = '\0';
    return 0;
}

/* guest FD isolation */

static void rv_guest_fds_reset(void) {
    for (int i = 0; i < RV_GUEST_FD_SLOTS; i++) {
        if (!rv_guest_fd_used[i]) continue;
        if (rv_guest_fd_host[i] >= 0) close(rv_guest_fd_host[i]);
        rv_guest_fd_used[i] = 0;
        rv_guest_fd_host[i] = -1;
    }
}

static int rv_guest_fd_alloc(int host_fd) {
    if (host_fd < 0) return -1;
    for (int i = 0; i < RV_GUEST_FD_SLOTS; i++) {
        if (rv_guest_fd_used[i]) continue;
        rv_guest_fd_used[i] = 1;
        rv_guest_fd_host[i] = host_fd;
        return RV_GUEST_FD_BASE + i;
    }
    return -1;
}

static int rv_guest_fd_host_of(int guest_fd) {
    int slot = guest_fd - RV_GUEST_FD_BASE;
    if (slot < 0 || slot >= RV_GUEST_FD_SLOTS || !rv_guest_fd_used[slot])
        return -1;
    return rv_guest_fd_host[slot];
}

static int rv_guest_fd_take(int guest_fd) {
    int slot = guest_fd - RV_GUEST_FD_BASE;
    if (slot < 0 || slot >= RV_GUEST_FD_SLOTS || !rv_guest_fd_used[slot])
        return -1;
    rv_guest_fd_used[slot] = 0;
    int host_fd = rv_guest_fd_host[slot];
    rv_guest_fd_host[slot] = -1;
    return host_fd;
}

static int rv_guest_dirfd(uint64_t raw) {
    /* Compare as int32_t: works whether the interpreter sign-extends
       AT_FDCWD to full 64-bit (0xffffffffffffff9c) or only to 32-bit
       (0x00000000ffffff9c).  No valid guest FD overlaps (base=1024). */
    if ((int32_t)(uint32_t)raw == -100) return -100; /* AT_FDCWD */
    return rv_guest_fd_host_of((int)raw);
}

/* guest RAM */

static int rv_ram_map(void) {
    if (rv_ram != NULL) return 0;
    void *p = mmap(NULL, RV_RAM_SIZE, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) { rv_set_err("out of memory"); return -1; }
    rv_ram = (uint8_t *)p;
    return 0;
}

static void rv_ram_unmap(void) {
    if (rv_ram == NULL) return;
    munmap(rv_ram, RV_RAM_SIZE);
    rv_ram = NULL;
}

/* bounds-checked memory bus */

static int rv_in_ram(uint32_t off, uint32_t n) {
    return off <= RV_RAM_SIZE && n <= RV_RAM_SIZE - off;
}

static uint8_t rv_rd8(uint32_t off)   { if (!rv_in_ram(off,1)) { rv_bad_bus=1; return 0; } return rv_ram[off]; }
static uint16_t rv_rd16(uint32_t off) { if (!rv_in_ram(off,2)) { rv_bad_bus=1; return 0; } return (uint16_t)(rv_ram[off] | ((uint16_t)rv_ram[off+1]<<8)); }
static uint32_t rv_rd32(uint32_t off) { if (!rv_in_ram(off,4)) { rv_bad_bus=1; return 0; } return (uint32_t)rv_ram[off] | ((uint32_t)rv_ram[off+1]<<8) | ((uint32_t)rv_ram[off+2]<<16) | ((uint32_t)rv_ram[off+3]<<24); }
static uint64_t rv_rd64(uint32_t off) { if (!rv_in_ram(off,8)) { rv_bad_bus=1; return 0; } return (uint64_t)rv_rd32(off) | ((uint64_t)rv_rd32(off+4)<<32); }

static void rv_wr8(uint32_t off, uint8_t v)   { if (!rv_in_ram(off,1)) { rv_bad_bus=1; return; } rv_ram[off]=v; }
static void rv_wr16(uint32_t off, uint16_t v) { if (!rv_in_ram(off,2)) { rv_bad_bus=1; return; } rv_ram[off]=(uint8_t)v; rv_ram[off+1]=(uint8_t)(v>>8); }
static void rv_wr32(uint32_t off, uint32_t v) { if (!rv_in_ram(off,4)) { rv_bad_bus=1; return; } rv_ram[off]=(uint8_t)v; rv_ram[off+1]=(uint8_t)(v>>8); rv_ram[off+2]=(uint8_t)(v>>16); rv_ram[off+3]=(uint8_t)(v>>24); }
static void rv_wr64(uint32_t off, uint64_t v) { if (!rv_in_ram(off,8)) { rv_bad_bus=1; return; } rv_wr32(off,(uint32_t)v); rv_wr32(off+4,(uint32_t)(v>>32)); }

/* MMIO */

static void rv_mmio_store(uint64_t addr, uint64_t val) {
    if (rv_stopped) return;
    switch ((uint32_t)addr) {
    case RV_UART_MMIO: { uint8_t ch = (uint8_t)val; if (rv_out_append(&ch,1)!=0) rv_stopped=1; return; }
    case RV_EXIT_MMIO: rv_guest_status = (int)(int32_t)(uint32_t)val; rv_stopped = 1; return;
    default: rv_set_err("bad mmio store"); rv_stopped = 1; return;
    }
}

static uint64_t rv_mmio_load(uint64_t addr) {
    (void)addr; rv_set_err("bad mmio load"); rv_stopped = 1; return 0;
}

/* interpreter core */

#define MINI_RV64_RAM_SIZE          RV_RAM_SIZE
#define MINIRV64_RAM_IMAGE_OFFSET   RV_RAM_BASE
#define MINIRV64WARN(...)           ((void)0)
#define MINIRV64_HANDLE_MEM_STORE_CONTROL(a, v)  rv_mmio_store((uint64_t)(a), (uint64_t)(v))
#define MINIRV64_HANDLE_MEM_LOAD_CONTROL(a, v)   ((v) = rv_mmio_load((uint64_t)(a)))
#define MINIRV64_CUSTOM_MEMORY_BUS 1
#define MINIRV64_STORE1(ofs, val) rv_wr8((uint32_t)(ofs), (uint8_t)(val))
#define MINIRV64_STORE2(ofs, val) rv_wr16((uint32_t)(ofs), (uint16_t)(val))
#define MINIRV64_STORE4(ofs, val) rv_wr32((uint32_t)(ofs), (uint32_t)(val))
#define MINIRV64_STORE8(ofs, val) rv_wr64((uint32_t)(ofs), (uint64_t)(val))
#define MINIRV64_LOAD1(ofs)       rv_rd8((uint32_t)(ofs))
#define MINIRV64_LOAD2(ofs)       rv_rd16((uint32_t)(ofs))
#define MINIRV64_LOAD4(ofs)       rv_rd32((uint32_t)(ofs))
#define MINIRV64_LOAD8(ofs)       rv_rd64((uint32_t)(ofs))
#define MINIRV64_LOAD1_SIGNED(ofs) ((int8_t)rv_rd8((uint32_t)(ofs)))
#define MINIRV64_LOAD2_SIGNED(ofs) ((int16_t)rv_rd16((uint32_t)(ofs)))
#define MINIRV64_LOAD4_SIGNED(ofs) ((int32_t)rv_rd32((uint32_t)(ofs)))

struct MiniRV64IMAState;
static void rv_host_postexec(struct MiniRV64IMAState *state, uint64_t *pc,
                             uint32_t ir, uint64_t *trap);

#define MINIRV64_POSTEXEC(pc, ir, trap) rv_host_postexec(state, &(pc), (ir), &(trap))

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-parameter"
#define MINIRV64_IMPLEMENTATION
#include "mini-rv64ima.h"
#pragma GCC diagnostic pop

/* guest pointer translation */

static uint8_t *rv_gptr(uint64_t addr, uint64_t len) {
    if (addr < RV_RAM_BASE)
        return NULL;

    uint64_t off64 = addr - RV_RAM_BASE;

    if (off64 > RV_RAM_SIZE)
        return NULL;

    if (len > (uint64_t)RV_RAM_SIZE - off64)
        return NULL;

    return rv_ram + (uint32_t)off64;
}

static uint16_t rv_le16(const uint8_t *p) {
    return (uint16_t)(p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t rv_le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1]<<8) | ((uint32_t)p[2]<<16) | ((uint32_t)p[3]<<24);
}

static uint64_t rv_le64(const uint8_t *p) {
    return (uint64_t)rv_le32(p) | ((uint64_t)rv_le32(p+4) << 32);
}

static int rv_range_ok(size_t off, size_t len, size_t total) {
    return off <= total && len <= total - off;
}

/* open flag translation (asm-generic > host) */

/*
 * RV uses asm-generic/fcntl.h flag values.  On x86_64 these match the host,
 * but on ARM64 four flags are swapped around:
 *
 *   Flag          asm-generic (RV/x86_64)   ARM64
 *   O_DIRECTORY   0x10000                     0x4000
 *   O_NOFOLLOW    0x20000                     0x8000
 *   O_DIRECT      0x4000                      0x10000
 *   O_LARGEFILE   0x8000                      0x20000
 *
 * Without translation, musl's automatic O_LARGEFILE (0x8000) becomes
 * O_NOFOLLOW on ARM64, breaking symlinks like /proc/mounts.
 */

#define RV_O_DIRECTORY  0x10000
#define RV_O_NOFOLLOW   0x20000
#define RV_O_DIRECT     0x4000
#define RV_O_LARGEFILE  0x8000

static int rv_translate_open_flags(uint64_t guest_flags) {
    int host = (int)(guest_flags & ~(uint64_t)(RV_O_DIRECTORY | RV_O_NOFOLLOW |
                                                RV_O_DIRECT    | RV_O_LARGEFILE));
    if (guest_flags & RV_O_DIRECTORY) host |= O_DIRECTORY;
    if (guest_flags & RV_O_NOFOLLOW)  host |= O_NOFOLLOW;
    if (guest_flags & RV_O_DIRECT)    host |= O_DIRECT;
    if (guest_flags & RV_O_LARGEFILE) host |= O_LARGEFILE;
    return host;
}

/* guest path extraction */

static int rv_guest_path(uint64_t addr, char *out, size_t cap) {
    if (cap == 0) return -1;
    for (size_t i = 0; i < cap; i++) {
        if (addr < RV_RAM_BASE || addr - RV_RAM_BASE >= RV_RAM_SIZE) return -1;
        out[i] = (char)rv_ram[(uint32_t)(addr - RV_RAM_BASE)];
        if (out[i] == '\0') return 0;
        addr++;
    }
    out[cap - 1] = '\0';
    return -1;
}

/* guest mmap arena */

static uint64_t rv_guest_mmap(uint64_t len) {
    if (len == 0 || len > RV_MAP_SIZE) return 0;
    uint32_t len32 = (uint32_t)len;
    if (len32 > UINT32_MAX - 4095u) return 0;
    size_t pages = ((size_t)len32 + 4095u) >> 12;
    for (size_t i = 0; i + pages <= RV_MAP_PAGES; i++) {
        if (rv_map_used[i]) continue;
        size_t j = i;
        while (j < i + pages && !rv_map_used[j]) j++;
        if (j != i + pages) { i = j; continue; }
        for (j = i; j < i + pages; j++) rv_map_used[j] = 1;
        uint32_t addr = RV_MAP_BASE + (uint32_t)i * 4096u;
        rv_memzero(rv_ram + (addr - RV_RAM_BASE), pages * 4096u);
        return (uint64_t)addr;
    }
    return 0;
}

static void rv_guest_munmap(uint64_t addr, uint64_t len) {
    if (len == 0 || addr < RV_MAP_BASE || addr - RV_MAP_BASE >= RV_MAP_SIZE) return;
    size_t first = (size_t)((uint32_t)(addr - RV_MAP_BASE)) >> 12;
    size_t pages = ((size_t)(uint32_t)len + 4095u) >> 12;
    if (first + pages > RV_MAP_PAGES) pages = RV_MAP_PAGES - first;
    for (size_t i = 0; i < pages; i++) rv_map_used[first + i] = 0;
}

/* RNG */

static int rv_random_fill(void *dst, size_t len) {
    uint8_t *out = (uint8_t *)dst;
    size_t off = 0;
    while (off < len) {
        long n = syscall(SYS_getrandom, out + off, len - off, 0);
        if (n > 0) { off += (size_t)n; continue; }
        if (n < 0 && errno == EINTR) continue;
        break;
    }
    if (off == len) return 0;
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    while (off < len) {
        ssize_t n = read(fd, out + off, len - off);
        if (n > 0) { off += (size_t)n; continue; }
        if (n < 0 && errno == EINTR) continue;
        break;
    }
    int saved = errno;
    close(fd);
    return off == len ? 0 : (errno = saved, -1);
}

/* ppoll gate */

static int64_t rv_guest_ppoll(uint64_t fds_addr, uint64_t nfds,
                              uint64_t tsp_addr, uint64_t sigmask) {
    if (sigmask != 0) return -ENOSYS;
    if (nfds > RV_POLL_MAX_FDS) return -EINVAL;
    size_t bytes = (size_t)nfds * sizeof(struct pollfd);
    struct pollfd *fds = NULL;
    if (bytes > 0) {
        const void *guest = rv_gptr(fds_addr, (uint32_t)bytes);
        if (guest == NULL) return -EINVAL;
        fds = (struct pollfd *)malloc(bytes);
        if (fds == NULL) return -ENOMEM;
        rv_memcpy(fds, guest, bytes);
    }
    uint8_t invalid[RV_POLL_MAX_FDS];
    int has_invalid = 0;
    rv_memzero(invalid, sizeof(invalid));
    for (uint32_t i = 0; i < (uint32_t)nfds; i++) {
        int host_fd = rv_guest_fd_host_of(fds[i].fd);
        if (host_fd < 0) { invalid[i] = 1; has_invalid = 1; fds[i].fd = -1; }
        else fds[i].fd = host_fd;
    }
    int timeout_ms = -1;
    if (tsp_addr != 0) {
        /* RV64 timespec: { int64_t tv_sec, int64_t tv_nsec } = 16 bytes */
        const uint8_t *g = rv_gptr(tsp_addr, 16u);
        if (g == NULL) { free(fds); return -EINVAL; }
        int64_t sec = 0, nsec = 0;
        memcpy(&sec, g, 8); memcpy(&nsec, g+8, 8);
        if (sec<0||nsec<0||nsec>=1000000000||sec>(INT32_MAX-1000)/1000) { free(fds); return -EINVAL; }
        timeout_ms = (int)(sec*1000 + (nsec+999999)/1000000);
    }
    if (has_invalid) timeout_ms = 0;
    int r = poll(fds, (nfds_t)nfds, timeout_ms);
    int saved = errno;
    if (r >= 0) { for (uint32_t i=0; i<(uint32_t)nfds; i++) { if (invalid[i]) { fds[i].revents=POLLNVAL; r++; } } }
    if (r >= 0 && bytes > 0) {
        void *back = rv_gptr(fds_addr, (uint32_t)bytes);
        if (back) rv_memcpy(back, fds, bytes);
    }
    free(fds);
    return r < 0 ? -saved : r;
}

/* syscall gate — RV64 uses uint64_t arguments, single register return */

static int64_t rv_guest_syscall(uint64_t nr, uint64_t a0, uint64_t a1,
                                uint64_t a2, uint64_t a3, uint64_t a4,
                                uint64_t a5) {
    (void)a4; (void)a5;
    switch ((uint32_t)nr) {
    case RV_SYS_EXIT:
    case RV_SYS_EXIT_GROUP:
        rv_guest_status = (int)(int32_t)(uint32_t)a0; rv_stopped = 1; return 0;
    case RV_SYS_BRK:
        if (a0 != 0) {
            uint32_t want = (uint32_t)a0;
            if (want < rv_brk_min) want = rv_brk_min;
            if (want <= RV_MAP_BASE) rv_heap_cur = want;
        }
        return (int64_t)(uint64_t)rv_heap_cur;
    case RV_SYS_MMAP: { uint64_t p = rv_guest_mmap(a1); return p==0 ? -ENOMEM : (int64_t)p; }
    case RV_SYS_MUNMAP: rv_guest_munmap(a0, a1); return 0;
    case RV_SYS_MPROTECT: return 0;
    case RV_SYS_SET_TID_ADDRESS: return getpid();
    case RV_SYS_SET_ROBUST_LIST:
    case RV_SYS_RSEQ: return 0;
    case RV_SYS_PRLIMIT64: return 0;

    case RV_SYS_FCNTL: {
        int fd = rv_guest_fd_host_of((int)a0);
        if (fd < 0) return -EBADF;
        int cmd = (int)a1;
        int host_cmd = cmd;
        struct flock fl;
        void *gfl = NULL;
        void *arg = (void *)(uintptr_t)a2;
        switch (cmd) {
        case 5: case 6: case 7: case 12: case 13: case 14: case 36: case 37: case 38:
            gfl = rv_gptr(a2, sizeof(fl));
            if (gfl == NULL) return -EINVAL;
            rv_memcpy(&fl, gfl, sizeof(fl));
            arg = &fl;
            if (cmd==12) host_cmd=5; else if (cmd==13) host_cmd=6; else if (cmd==14) host_cmd=7;
            break;
        default: break;
        }
        int r = fcntl(fd, host_cmd, arg);
        if (r < 0) return -errno;
        if (gfl != NULL) rv_memcpy(gfl, &fl, sizeof(fl));
        return r;
    }

    /* Network syscalls */
    case RV_SYS_SOCKET: {
        int host_fd = socket((int)a0, (int)a1 | SOCK_CLOEXEC, (int)a2);
        if (host_fd < 0) return -errno;
        int guest_fd = rv_guest_fd_alloc(host_fd);
        if (guest_fd < 0) { close(host_fd); return -EMFILE; }
        return guest_fd;
    }
    case RV_SYS_BIND: {
        int fd = rv_guest_fd_host_of((int)a0); if (fd<0) return -EBADF;
        const void *addr = rv_gptr(a1, (uint32_t)a2);
        return addr==NULL ? -EINVAL : (bind(fd,(const struct sockaddr*)addr,(socklen_t)a2)<0 ? -errno : 0);
    }
    case RV_SYS_CONNECT: {
        int fd = rv_guest_fd_host_of((int)a0); if (fd<0) return -EBADF;
        const void *addr = rv_gptr(a1, (uint32_t)a2);
        if (a2 > RV_SOCKADDR_MAX || (addr==NULL && a2!=0)) return -EINVAL;
        return connect(fd,(const struct sockaddr*)addr,(socklen_t)a2)<0 ? -errno : 0;
    }
    case RV_SYS_SENDTO: {
        int fd = rv_guest_fd_host_of((int)a0); if (fd<0) return -EBADF;
        const void *buf = rv_gptr(a1, (uint32_t)a2);
        const void *addr = rv_gptr(a4, (uint32_t)a5);
        if (buf==NULL || (a5>0 && addr==NULL)) return -EINVAL;
        ssize_t n = sendto(fd,buf,(size_t)a2,(int)a3,(const struct sockaddr*)addr,(socklen_t)a5);
        return n<0 ? -errno : n;
    }
    case RV_SYS_RECVFROM: {
        int fd = rv_guest_fd_host_of((int)a0); if (fd<0) return -EBADF;
        struct sockaddr *addr = NULL; void *alenp = NULL; socklen_t alen = 0;
        void *buf = rv_gptr(a1, (uint32_t)a2); if (buf==NULL) return -EINVAL;
        if (a4 != 0) {
            alenp = rv_gptr(a5, sizeof(alen)); if (alenp==NULL) return -EINVAL;
            rv_memcpy(&alen, alenp, sizeof(alen));
            addr = (struct sockaddr *)rv_gptr(a4, alen); if (addr==NULL) return -EINVAL;
        }
        ssize_t n = recvfrom(fd, buf, (size_t)a2, (int)a3, addr, alenp ? &alen : NULL);
        if (n >= 0 && alenp) rv_memcpy(alenp, &alen, sizeof(alen));
        return n<0 ? -errno : n;
    }
    case RV_SYS_SETSOCKOPT: {
        int fd = rv_guest_fd_host_of((int)a0); if (fd<0) return -EBADF;
        int level = (int)a1, optname = (int)a2;
        const void *opt = rv_gptr(a3, (uint32_t)a4);
        if (opt==NULL && a4!=0) return -EINVAL;
        /* RV64 guest struct timeval = { long, long } = 16 bytes, matches host on 64-bit */
        return setsockopt(fd,level,optname,opt,(socklen_t)a4)<0 ? -errno : 0;
    }
    case RV_SYS_GETSOCKOPT: {
        int fd = rv_guest_fd_host_of((int)a0); if (fd<0) return -EBADF;
        socklen_t optlen = 0;
        void *optlenp = rv_gptr(a4, sizeof(optlen)); if (optlenp==NULL) return -EINVAL;
        rv_memcpy(&optlen, optlenp, sizeof(optlen));
        if (optlen > 512) return -EINVAL;
        void *optval = rv_gptr(a3, optlen);
        if (optval==NULL && optlen!=0) return -EINVAL;
        if (getsockopt(fd,(int)a1,(int)a2,optval,&optlen)<0) return -errno;
        rv_memcpy(optlenp, &optlen, sizeof(optlen));
        return 0;
    }

    case RV_SYS_PPOLL:
        return rv_guest_ppoll(a0, a1, a2, a3);

    case RV_SYS_RECVMSG: {
        int fd = rv_guest_fd_host_of((int)a0); if (fd<0) return -EBADF;
        /* RV64 struct msghdr: pointers are 8 bytes
           off  0: msg_name (8)      off  8: msg_namelen (4) + pad(4)
           off 16: msg_iov (8)       off 24: msg_iovlen (8)
           off 32: msg_control (8)   off 40: msg_controllen (8)
           off 48: msg_flags (4)     total ~56 bytes */
        uint8_t *g = rv_gptr(a1, 56); if (g==NULL) return -EINVAL;
        uint64_t gname=rv_le64(g+0);
        uint32_t namelen=(uint32_t)rv_le32(g+8);
        uint64_t giov=rv_le64(g+16);
        uint64_t iovcnt=rv_le64(g+24);
        uint64_t gctl=rv_le64(g+32);
        uint64_t ctllen=rv_le64(g+40);
        if (iovcnt > 16) return -EINVAL;
        /* RV64 iovec: { void* iov_base (8), size_t iov_len (8) } = 16 bytes */
        uint8_t *giovp = rv_gptr(giov, (uint32_t)(iovcnt*16u));
        if (giovp==NULL && iovcnt!=0) return -EINVAL;
        struct iovec iov[16];
        for (uint32_t i=0; i<(uint32_t)iovcnt; i++) {
            uint64_t base=rv_le64(giovp+i*16u);
            uint64_t len=rv_le64(giovp+i*16u+8);
            void *p=rv_gptr(base,(uint32_t)len); if(p==NULL) return -EINVAL;
            iov[i].iov_base=p; iov[i].iov_len=(size_t)len;
        }
        struct msghdr msg; rv_memzero(&msg, sizeof(msg));
        msg.msg_name=rv_gptr(gname,namelen); msg.msg_namelen=namelen;
        msg.msg_iov=iov; msg.msg_iovlen=(size_t)iovcnt;
        msg.msg_control=rv_gptr(gctl,(uint32_t)ctllen); msg.msg_controllen=(size_t)ctllen;
        if ((namelen!=0 && msg.msg_name==NULL)||(ctllen!=0 && msg.msg_control==NULL)) return -EFAULT;
        ssize_t n = recvmsg(fd,&msg,(int)a2);
        if (n<0) return -errno;
        /* Write back updated fields */
        uint32_t goff = (uint32_t)(g - rv_ram);
        rv_wr32(goff+8,(uint32_t)msg.msg_namelen);
        rv_wr64(goff+40,(uint64_t)msg.msg_controllen);
        rv_wr32(goff+48,(uint32_t)msg.msg_flags);
        return n;
    }

    case RV_SYS_LSEEK: {
        int fd = rv_guest_fd_host_of((int)a0); if (fd<0) return -EBADF;
        /* RV64: offset is a single 64-bit value in a1 */
        off_t off = (off_t)(int64_t)a1;
        off_t r = lseek(fd, off, (int)a2);
        return r<0 ? -errno : r;
    }
    case RV_SYS_SCHED_GETAFFINITY: {
        pid_t pid = (pid_t)(int32_t)(uint32_t)a0;
        if (pid != 0 && (uint32_t)pid != (uint32_t)getpid()) return -EINVAL;
        void *mask = rv_gptr(a2, a1); if (mask==NULL) return -EFAULT;
        long r = syscall(SYS_sched_getaffinity, pid, (size_t)a1, mask);
        return r<0 ? -errno : r;
    }
    case RV_SYS_GETDENTS64: {
        int fd = rv_guest_fd_host_of((int)a0); if (fd<0) return -EBADF;
        void *dst = rv_gptr(a1, a2); if (dst==NULL) return -EINVAL;
        long n = syscall(SYS_getdents64, fd, dst, (size_t)a2);
        return n<0 ? -errno : n;
    }
    case RV_SYS_STATX: {
        char path[1024];
        int dfd = rv_guest_dirfd(a0); if (dfd==-1) return -EBADF;
        void *dst = rv_gptr(a4, 256); if (dst==NULL) return -EINVAL;
        if (rv_guest_path(a1, path, sizeof(path))!=0) return -EINVAL;
        long n = syscall(SYS_statx, dfd, path, (int)a2, (unsigned int)a3, dst);
        return n<0 ? -errno : n;
    }
    case RV_SYS_CLOCK_GETTIME: {
        /* RV64 uses SYS_clock_gettime (113), not the time64 variant.
           Guest struct timespec: { int64_t tv_sec, int64_t tv_nsec } = 16 bytes */
        if (rv_gptr(a1, 16)==NULL) return -EINVAL;
        struct timespec ts;
        if (clock_gettime((clockid_t)(int32_t)(uint32_t)a0, &ts)!=0) return -errno;
        uint32_t off = (uint32_t)(a1 - RV_RAM_BASE);
        rv_wr64(off, (uint64_t)ts.tv_sec);
        rv_wr64(off+8, (uint64_t)ts.tv_nsec);
        return 0;
    }
    case RV_SYS_GETRANDOM: {
        void *dst = rv_gptr(a0, a1); if (dst==NULL) return -EFAULT;
        if (rv_random_fill(dst, (size_t)a1)!=0) return -errno;
        return (int64_t)a1;
    }
    case RV_SYS_GETCWD: {
        char *dst = (char *)rv_gptr(a0, a1); if (dst==NULL) return -EINVAL;
        return getcwd(dst, (size_t)a1)==NULL ? -errno : (int64_t)a1;
    }
    case RV_SYS_OPENAT: {
        char path[1024];
        int dfd = rv_guest_dirfd(a0); if (dfd==-1) return -EBADF;
        if (rv_guest_path(a1, path, sizeof(path))!=0) return -EINVAL;
        int host_fd = openat(dfd, path, rv_translate_open_flags(a2) | O_CLOEXEC, (mode_t)a3);
        if (host_fd<0) return -errno;
        int guest_fd = rv_guest_fd_alloc(host_fd);
        if (guest_fd<0) { close(host_fd); return -EMFILE; }
        return guest_fd;
    }
    case RV_SYS_CLOSE: {
        int host_fd = rv_guest_fd_take((int)a0);
        if (host_fd<0) return -EBADF;
        return close(host_fd)<0 ? -errno : 0;
    }
    case RV_SYS_READ: {
        int fd = rv_guest_fd_host_of((int)a0); if (fd<0) return -EBADF;
        void *dst = rv_gptr(a1, a2); if (dst==NULL) return -EINVAL;
        ssize_t n = read(fd, dst, (size_t)a2);
        return n<0 ? -errno : n;
    }
    case RV_SYS_WRITE: {
        const void *src = rv_gptr(a1, a2); if (src==NULL) return -EINVAL;
        if (a0==1 || a0==2) { if (rv_out_append(src, (size_t)a2)!=0) return -ENOSPC; return (int64_t)a2; }
        int fd = rv_guest_fd_host_of((int)a0); if (fd<0) return -EBADF;
        ssize_t n = write(fd, src, (size_t)a2);
        return n<0 ? -errno : n;
    }
    case RV_SYS_READV: {
        if (a2>64) return -EINVAL;
        int fd = rv_guest_fd_host_of((int)a0); if (fd<0) return -EBADF;
        /* RV64 iovec: { void* (8), size_t (8) } = 16 bytes each */
        const uint8_t *iov = rv_gptr(a1, a2*16u);
        if (iov==NULL && a2!=0) return -EINVAL;
        /* Import and validate all iovecs before any I/O.
         * This prevents a read() from corrupting iovec descriptors
         * that overlap with destination buffers in guest memory. */
        struct { uint64_t len; void *ptr; } vec[64];
        uint32_t cnt = (uint32_t)a2;
        for (uint32_t i=0; i<cnt; i++) {
            uint64_t base = rv_le64(iov+i*16u);
            uint64_t n    = rv_le64(iov+i*16u+8);
            if (n > RV_MAX_RW_COUNT) n = RV_MAX_RW_COUNT;
            vec[i].len = n;
            vec[i].ptr = n ? rv_gptr(base, n) : NULL;
            if (n && vec[i].ptr==NULL) return -EINVAL;
        }
        /* Perform I/O with global transfer limit */
        int64_t total = 0;
        uint64_t remaining = RV_MAX_RW_COUNT;
        for (uint32_t i=0; i<cnt; i++) {
            uint64_t n = vec[i].len;
            if (n==0) continue;
            if (remaining==0) break;
            if (n > remaining) n = remaining;
            ssize_t got = read(fd, vec[i].ptr, (size_t)n);
            if (got<0) return total>0 ? total : -errno;
            total += got;
            remaining -= (uint64_t)got;
            if ((uint64_t)got < n) break;
        }
        return total;
    }
    case RV_SYS_WRITEV: {
        if (a2>64) return -EINVAL;
        /* RV64 iovec: 16 bytes each */
        const uint8_t *iov = rv_gptr(a1, a2*16u);
        if (iov==NULL && a2!=0) return -EINVAL;
        int fd = -1;
        int is_stdio = (a0==1 || a0==2);
        if (!is_stdio) { fd = rv_guest_fd_host_of((int)a0); if (fd<0) return -EBADF; }
        /* Import and validate all iovecs before any I/O */
        struct { uint64_t len; const void *ptr; } wvec[64];
        uint32_t cnt = (uint32_t)a2;
        for (uint32_t i=0; i<cnt; i++) {
            uint64_t base = rv_le64(iov+i*16u);
            uint64_t n    = rv_le64(iov+i*16u+8);
            if (n > RV_MAX_RW_COUNT) n = RV_MAX_RW_COUNT;
            wvec[i].len = n;
            wvec[i].ptr = n ? rv_gptr(base, n) : NULL;
            if (n && wvec[i].ptr==NULL) return -EINVAL;
        }
        /* Perform I/O with global transfer limit */
        int64_t total = 0;
        uint64_t remaining = RV_MAX_RW_COUNT;
        for (uint32_t i=0; i<cnt; i++) {
            uint64_t n = wvec[i].len;
            if (n==0) continue;
            if (remaining==0) break;
            if (n > remaining) n = remaining;
            if (is_stdio) {
                if (rv_out_append(wvec[i].ptr,(size_t)n)!=0) return total>0 ? total : -ENOSPC;
                total += (int64_t)n;
                remaining -= n;
            } else {
                ssize_t written = write(fd, wvec[i].ptr, (size_t)n);
                if (written<0) return total>0 ? total : -errno;
                total += written;
                remaining -= (uint64_t)written;
                if ((uint64_t)written < n) break;
            }
        }
        return total;
    }
    case RV_SYS_READLINKAT: {
        char path[1024];
        int dfd = rv_guest_dirfd(a0); if (dfd==-1) return -EBADF;
        void *dst = rv_gptr(a2, a3);
        if (dst==NULL || rv_guest_path(a1,path,sizeof(path))!=0) return -EINVAL;
        ssize_t n = readlinkat(dfd, path, (char *)dst, (size_t)a3);
        return n<0 ? -errno : n;
    }
    case RV_SYS_FCHMODAT: {
        char path[1024];
        int dfd = rv_guest_dirfd(a0); if (dfd==-1) return -EBADF;
        if (rv_guest_path(a1,path,sizeof(path))!=0) return -EINVAL;
        return fchmodat(dfd,path,(mode_t)a2,0)<0 ? -errno : 0;
    }
    case RV_SYS_FCHOWNAT: {
        char path[1024];
        int dfd = rv_guest_dirfd(a0); if (dfd==-1) return -EBADF;
        if (rv_guest_path(a1,path,sizeof(path))!=0) return -EINVAL;
        return fchownat(dfd,path,(uid_t)a2,(gid_t)a3,(int)a4)<0 ? -errno : 0;
    }
    case RV_SYS_UTIMENSAT: {
        char path[1024];
        int dfd = rv_guest_dirfd(a0); if (dfd==-1) return -EBADF;
        const char *p = NULL;
        if (a1 != 0) {
            if (rv_guest_path(a1,path,sizeof(path))!=0) return -EINVAL;
            p = path;
        }
        struct timespec ts[2];
        const struct timespec *tsp = NULL;
        if (a2 != 0) {
            /* RV64 timespec: { int64_t tv_sec (8), int64_t tv_nsec (8) } = 16 bytes each */
            uint8_t *gts = rv_gptr(a2, 32);
            if (gts == NULL) return -EFAULT;
            int64_t sec0, sec1, nsec0, nsec1;
            memcpy(&sec0,  gts+0,  8); memcpy(&nsec0, gts+8,  8);
            memcpy(&sec1,  gts+16, 8); memcpy(&nsec1, gts+24, 8);
            ts[0].tv_sec = (time_t)sec0; ts[0].tv_nsec = (long)nsec0;
            ts[1].tv_sec = (time_t)sec1; ts[1].tv_nsec = (long)nsec1;
            tsp = ts;
        }
        return utimensat(dfd, p, tsp, (int)a3)<0 ? -errno : 0;
    }
    case RV_SYS_FACCESSAT: {
        char path[1024];
        int dfd = rv_guest_dirfd(a0); if (dfd==-1) return -EBADF;
        if (rv_guest_path(a1,path,sizeof(path))!=0) return -EINVAL;
        return faccessat(dfd,path,(int)a2,0)<0 ? -errno : 0;
    }
    case RV_SYS_MKDIRAT: {
        char path[1024];
        int dfd = rv_guest_dirfd(a0); if (dfd==-1) return -EBADF;
        if (rv_guest_path(a1,path,sizeof(path))!=0) return -EINVAL;
        return mkdirat(dfd,path,(mode_t)a2)<0 ? -errno : 0;
    }
    case RV_SYS_UNLINKAT: {
        char path[1024];
        int dfd = rv_guest_dirfd(a0); if (dfd==-1) return -EBADF;
        if (rv_guest_path(a1,path,sizeof(path))!=0) return -EINVAL;
        return unlinkat(dfd,path,(int)a2)<0 ? -errno : 0;
    }
    case RV_SYS_SYMLINKAT: {
        char target[1024], linkpath[1024];
        if (rv_guest_path(a0,target,sizeof(target))!=0) return -EINVAL;
        int dfd = rv_guest_dirfd(a1); if (dfd==-1) return -EBADF;
        if (rv_guest_path(a2,linkpath,sizeof(linkpath))!=0) return -EINVAL;
        return symlinkat(target,dfd,linkpath)<0 ? -errno : 0;
    }
    case RV_SYS_LINKAT: {
        char oldpath[1024], newpath[1024];
        int olddfd = rv_guest_dirfd(a0); if (olddfd==-1) return -EBADF;
        if (rv_guest_path(a1,oldpath,sizeof(oldpath))!=0) return -EINVAL;
        int newdfd = rv_guest_dirfd(a2); if (newdfd==-1) return -EBADF;
        if (rv_guest_path(a3,newpath,sizeof(newpath))!=0) return -EINVAL;
        return linkat(olddfd,oldpath,newdfd,newpath,(int)a4)<0 ? -errno : 0;
    }
    case RV_SYS_RENAMEAT2: {
        char oldpath[1024], newpath[1024];
        int olddfd = rv_guest_dirfd(a0); if (olddfd==-1) return -EBADF;
        if (rv_guest_path(a1,oldpath,sizeof(oldpath))!=0) return -EINVAL;
        int newdfd = rv_guest_dirfd(a2); if (newdfd==-1) return -EBADF;
        if (rv_guest_path(a3,newpath,sizeof(newpath))!=0) return -EINVAL;
        long r = syscall(SYS_renameat2, olddfd, oldpath, newdfd, newpath, (unsigned int)a4);
        return r<0 ? -errno : 0;
    }
    case RV_SYS_FSTATAT: {
        char path[1024];
        int dfd = rv_guest_dirfd(a0); if (dfd==-1) return -EBADF;
        if (rv_guest_path(a1,path,sizeof(path))!=0) return -EINVAL;
        struct stat hst;
        int r = fstatat(dfd, path, &hst, (int)a3);
        if (r<0) return -errno;
        /* Write guest stat struct (riscv64 / musl layout, 128 bytes)
           RV64 layout: same field order as RV32 but timespec nsec fields
           are int64_t (8 bytes) instead of int32_t (4 bytes).
           Actually for RV64, musl uses the standard new-style stat:
           all fields same width as host x86_64.
           Syscall args: a0=dirfd, a1=path, a2=statbuf, a3=flags */
        void *dst = rv_gptr(a2, 128); if (dst==NULL) return -EFAULT;
        rv_memzero(dst, 128);
        uint8_t *d = (uint8_t *)dst;
        /* st_dev      off  0 */ uint64_t dev = (uint64_t)hst.st_dev;  memcpy(d+0, &dev, 8);
        /* st_ino      off  8 */ uint64_t ino = (uint64_t)hst.st_ino;  memcpy(d+8, &ino, 8);
        /* st_mode     off 16 */ uint32_t mode = (uint32_t)hst.st_mode; memcpy(d+16, &mode, 4);
        /* st_nlink    off 20 */ uint32_t nlink = (uint32_t)hst.st_nlink; memcpy(d+20, &nlink, 4);
        /* st_uid      off 24 */ uint32_t uid = (uint32_t)hst.st_uid;  memcpy(d+24, &uid, 4);
        /* st_gid      off 28 */ uint32_t gid = (uint32_t)hst.st_gid;  memcpy(d+28, &gid, 4);
        /* st_rdev     off 32 */ uint64_t rdev = (uint64_t)hst.st_rdev; memcpy(d+32, &rdev, 8);
        /* padding     off 40 */
        /* st_size     off 48 */ int64_t sz = (int64_t)hst.st_size;    memcpy(d+48, &sz, 8);
        /* st_blksize  off 56 */ uint32_t blksz = (uint32_t)hst.st_blksize; memcpy(d+56, &blksz, 4);
        /* padding     off 60 */
        /* st_blocks   off 64 */ int64_t blks = (int64_t)hst.st_blocks; memcpy(d+64, &blks, 8);
        /* st_atim     off 72 */ int64_t at_s = (int64_t)hst.st_atim.tv_sec;  memcpy(d+72, &at_s, 8);
                                 int64_t at_n = (int64_t)hst.st_atim.tv_nsec; memcpy(d+80, &at_n, 8);
        /* st_mtim     off 88 */ int64_t mt_s = (int64_t)hst.st_mtim.tv_sec;  memcpy(d+88, &mt_s, 8);
                                 int64_t mt_n = (int64_t)hst.st_mtim.tv_nsec; memcpy(d+96, &mt_n, 8);
        /* st_ctim     off104 */ int64_t ct_s = (int64_t)hst.st_ctim.tv_sec;  memcpy(d+104, &ct_s, 8);
                                 int64_t ct_n = (int64_t)hst.st_ctim.tv_nsec; memcpy(d+112, &ct_n, 8);
        return 0;
    }
    case RV_SYS_GETGROUPS: {
        if (a0>65536u) return -EINVAL;
        gid_t *dst = (gid_t *)rv_gptr(a1, (uint32_t)(a0*(uint32_t)sizeof(gid_t)));
        if (dst==NULL && a0!=0) return -EINVAL;
        int n = getgroups((int)a0, dst);
        return n<0 ? -errno : n;
    }
    case RV_SYS_UNAME: {
        struct utsname *u = (struct utsname *)rv_gptr(a0, sizeof(*u));
        if (u==NULL) return -EINVAL;
        return uname(u)<0 ? -errno : 0;
    }
    case RV_SYS_SYSINFO: {
        struct sysinfo si;
        if (sysinfo(&si) != 0) return -errno;
        /* RV64 struct sysinfo: unsigned long = 8 bytes.
           off  0: long uptime (8)        off  8: ulong loads[3] (24)
           off 32: totalram (8)           off 40: freeram (8)
           off 48: sharedram (8)          off 56: bufferram (8)
           off 64: totalswap (8)          off 72: freeswap (8)
           off 80: u16 procs (2)          off 82: u16 pad (2) + 4 pad
           off 88: totalhigh (8)          off 96: freehigh (8)
           off104: u32 mem_unit (4)       off108: _f[] padding
           total ~112 bytes */
        void *dst = rv_gptr(a0, 112); if (dst==NULL) return -EFAULT;
        rv_memzero(dst, 112);
        uint8_t *d = (uint8_t *)dst;
        /* Host is 64-bit, so values fit directly — no scaling needed */
        uint64_t v;
        v=(uint64_t)si.uptime;    memcpy(d+0,  &v, 8);
        v=(uint64_t)si.loads[0];  memcpy(d+8,  &v, 8);
        v=(uint64_t)si.loads[1];  memcpy(d+16, &v, 8);
        v=(uint64_t)si.loads[2];  memcpy(d+24, &v, 8);
        v=(uint64_t)si.totalram;  memcpy(d+32, &v, 8);
        v=(uint64_t)si.freeram;   memcpy(d+40, &v, 8);
        v=(uint64_t)si.sharedram; memcpy(d+48, &v, 8);
        v=(uint64_t)si.bufferram; memcpy(d+56, &v, 8);
        v=(uint64_t)si.totalswap; memcpy(d+64, &v, 8);
        v=(uint64_t)si.freeswap;  memcpy(d+72, &v, 8);
        uint16_t p=si.procs;      memcpy(d+80, &p, 2);
        v=(uint64_t)si.totalhigh; memcpy(d+88, &v, 8);
        v=(uint64_t)si.freehigh;  memcpy(d+96, &v, 8);
        uint32_t unit = si.mem_unit; memcpy(d+104, &unit, 4);
        return 0;
    }
    case RV_SYS_GETPID:  return getpid();
    case RV_SYS_GETPPID: return getppid();
    case RV_SYS_GETUID:  return getuid();
    case RV_SYS_GETEUID: return geteuid();
    case RV_SYS_GETGID:  return getgid();
    case RV_SYS_GETEGID: return getegid();

    /* ---- Filesystem info ---- */
    case RV_SYS_STATFS: {
        /* RV64 musl: SYS_statfs (43), a0=path, a1=buf
           struct statfs (generic, fsblkcnt_t = u64):
           off  0: ulong f_type (8)     off  8: ulong f_bsize (8)
           off 16: u64 f_blocks (8)     off 24: u64 f_bfree (8)
           off 32: u64 f_bavail (8)     off 40: u64 f_files (8)
           off 48: u64 f_ffree (8)      off 56: fsid_t (8)
           off 64: ulong f_namelen (8)  off 72: ulong f_frsize (8)
           off 80: ulong f_flags (8)    off 88: ulong f_spare[4] (32)
           total = 120 bytes */
        char path[1024];
        if (rv_guest_path(a0, path, sizeof(path)) != 0) return -EINVAL;
        struct statfs hst;
        if (statfs(path, &hst) != 0) return -errno;
        uint8_t *d = rv_gptr(a1, 120);
        if (!d) return -EFAULT;
        rv_memzero(d, 120);
        uint64_t v64;
        v64 = (uint64_t)hst.f_type;    memcpy(d +  0, &v64, 8);
        v64 = (uint64_t)hst.f_bsize;   memcpy(d +  8, &v64, 8);
        v64 = (uint64_t)hst.f_blocks;  memcpy(d + 16, &v64, 8);
        v64 = (uint64_t)hst.f_bfree;   memcpy(d + 24, &v64, 8);
        v64 = (uint64_t)hst.f_bavail;  memcpy(d + 32, &v64, 8);
        v64 = (uint64_t)hst.f_files;   memcpy(d + 40, &v64, 8);
        v64 = (uint64_t)hst.f_ffree;   memcpy(d + 48, &v64, 8);
        memcpy(d + 56, &hst.f_fsid, 8);
        v64 = (uint64_t)hst.f_namelen; memcpy(d + 64, &v64, 8);
        v64 = (uint64_t)hst.f_frsize;  memcpy(d + 72, &v64, 8);
        v64 = (uint64_t)hst.f_flags;   memcpy(d + 80, &v64, 8);
        return 0;
    }

    default: return -ENOSYS;
    }
}

/* ECALL handler (postexec hook) */

static void rv_host_postexec(struct MiniRV64IMAState *state, uint64_t *pc,
                             uint32_t ir, uint64_t *trap) {
    (void)ir;
    if (rv_stopped) return;
    if (*trap != 12) return;
    /* RV64: syscall number in a7 (x17), args in a0-a5 (x10-x15),
       result returned in a0 (x10) — single register, no hi/lo split */
    int64_t result = rv_guest_syscall(
        state->regs[17], state->regs[10], state->regs[11], state->regs[12],
        state->regs[13], state->regs[14], state->regs[15]);
    state->regs[10] = (uint64_t)result;
    *trap = 0;
    *pc += 4;
}

/* ELF64 loader */

static const char *rv_trap_name(uint64_t cause) {
    switch ((uint32_t)cause) {
    case 0:  return "instruction address misaligned";
    case 1:  return "instruction access fault";
    case 2:  return "illegal instruction";
    case 3:  return "breakpoint";
    case 5:  return "load access fault";
    case 7:  return "store access fault";
    case 8:  return "environment call from U-mode";
    case 11: return "environment call from M-mode";
    default: return "guest trap";
    }
}

static uint64_t rv_exec_hdr(const uint8_t *img, size_t len) {
    static const char hdr_name[] = ".rvhdr";
    if (len < RV_ELF64_EHDR) return 0;
    /* ELF64: e_shoff at offset 40 (8 bytes), e_shentsize at 58, e_shnum at 60, e_shstrndx at 62 */
    uint64_t shoff = rv_le64(img+40);
    uint16_t shent = rv_le16(img+58);
    uint16_t shnum = rv_le16(img+60);
    uint16_t shstrndx = rv_le16(img+62);
    if (shent < RV_ELF64_SHDR || shnum==0 || shstrndx>=shnum ||
        !rv_range_ok((size_t)shoff, (size_t)shnum*shent, len)) return 0;
    /* ELF64 shdr: sh_offset at 24 (8B), sh_size at 32 (8B) */
    const uint8_t *strsh = img + shoff + (size_t)shstrndx*shent;
    uint64_t soff = rv_le64(strsh+24), ssize = rv_le64(strsh+32);
    if (!rv_range_ok((size_t)soff, (size_t)ssize, len)) return 0;
    for (uint16_t i = 0; i < shnum; i++) {
        const uint8_t *sh = img + shoff + (size_t)i*shent;
        uint32_t name = rv_le32(sh);
        /* ELF64 shdr: sh_addr at 16 (8B), sh_size at 32 (8B) */
        uint64_t addr = rv_le64(sh+16), size = rv_le64(sh+32);
        if (name==0 || name>=(uint32_t)ssize || size<24) continue;
        const char *sname = (const char *)(img + soff + name);
        if (!rv_name_eq(sname, rv_name_len(sname, (size_t)(ssize-name)), hdr_name, sizeof(hdr_name)-1))
            continue;
        return rv_gptr(addr, 24) != NULL ? addr : 0;
    }
    return 0;
}

static int rv_elf_exec_ok(const uint8_t *img, size_t len) {
    if (len < RV_ELF64_EHDR) { rv_set_err("image too small"); return 0; }
    if (img[0]!=0x7f||img[1]!='E'||img[2]!='L'||img[3]!='F') { rv_set_err("not an ELF image"); return 0; }
    if (img[4]!=RV_ELFCLASS64||img[5]!=RV_ELFDATA2LSB||img[6]!=RV_EV_CURRENT) { rv_set_err("not a little-endian ELF64 image"); return 0; }
    if (rv_le16(img+16)!=RV_ET_EXEC) { rv_set_err("not an executable image"); return 0; }
    if (rv_le16(img+18)!=RV_EM_RISCV) { rv_set_err("not a RISC-V image"); return 0; }
    return 1;
}

static void rv_reset(void) {
    free(rv_out);
    rv_out = NULL; rv_out_len = 0; rv_out_cap = 0;
    rv_err[0] = '\0';
    rv_guest_status = 0;
    rv_stopped = 0;
    rv_bad_bus = 0;
    rv_insn_budget = RV_MAX_INSNS;
    rv_brk_min = 0;
    rv_heap_cur = 0;
    rv_memzero(rv_map_used, sizeof(rv_map_used));
    rv_guest_fds_reset();
}

static int rv_run_state(struct MiniRV64IMAState *state) {
    uint64_t remaining = rv_insn_budget;
    while (remaining > 0 && !rv_stopped && rv_err[0]=='\0') {
        uint32_t n = remaining < RV_CHUNK ? (uint32_t)remaining : RV_CHUNK;
        (void)MiniRV64IMAStep(state, rv_ram, 0, 0, (int)n);
        remaining -= n;
        if (rv_bad_bus) { rv_set_err("guest memory access out of range"); return -1; }
        if (state->pc == (uint64_t)RV_TRAP_PC) { rv_set_err_hex(rv_trap_name(state->mcause), state->mepc); return -1; }
    }
    if (rv_err[0] != '\0') return -1;
    if (remaining == 0 && !rv_stopped) { rv_set_err("instruction budget exceeded"); return -1; }
    return 0;
}

static int rv_run_exec(const uint8_t *image, size_t len,
                       const uint8_t *args, uint32_t args_len) {
    if (!rv_elf_exec_ok(image, len)) return -1;
    static struct MiniRV64IMAState state;

    /* ELF64 header fields */
    uint64_t entry = rv_le64(image+24);
    uint64_t phoff = rv_le64(image+32);
    uint16_t phent = rv_le16(image+54);
    uint16_t phnum = rv_le16(image+56);
    uint32_t phdr_addr = RV_PHDR_BASE;
    uint64_t arg_addr = 0;
    uint32_t base = RV_EXEC_STACK_TOP;

    if (phent < RV_ELF64_PHDR || phnum==0) { rv_set_err("bad program headers"); return -1; }
    if (entry < RV_RAM_BASE || entry >= RV_RAM_END) { rv_set_err("bad entry point"); return -1; }
    if (!rv_range_ok((size_t)phoff,(size_t)phnum*phent,len) ||
        !rv_range_ok(phdr_addr-RV_RAM_BASE,(size_t)phnum*phent,RV_RAM_SIZE))
        { rv_set_err("bad program headers"); return -1; }

    rv_memcpy(rv_ram+(phdr_addr-RV_RAM_BASE), image+(size_t)phoff, (size_t)phnum*phent);
    uint32_t image_end = 0;

    for (uint16_t i=0; i<phnum; i++) {
        const uint8_t *ph = image + (size_t)phoff + (size_t)i*phent;
        if (rv_le32(ph)!=RV_PT_LOAD) continue;
        /* ELF64 phdr: p_offset(8), p_vaddr(16), p_paddr(24), p_filesz(32), p_memsz(40) */
        uint64_t off64=rv_le64(ph+8), vaddr64=rv_le64(ph+16);
        uint64_t filesz64=rv_le64(ph+32), memsz64=rv_le64(ph+40);
        uint32_t off=(uint32_t)off64, vaddr=(uint32_t)vaddr64;
        uint32_t filesz=(uint32_t)filesz64, memsz=(uint32_t)memsz64;
        if (vaddr<RV_RAM_BASE || vaddr>=RV_EXEC_IMAGE_END || filesz>memsz ||
            memsz>RV_EXEC_IMAGE_END-vaddr || !rv_range_ok(off,filesz,len))
            { rv_set_err("bad segment"); return -1; }
        uint8_t *dst = rv_ram + (vaddr - RV_RAM_BASE);
        rv_memzero(dst, memsz);
        rv_memcpy(dst, image+off, filesz);
        if (vaddr+memsz > image_end) image_end = vaddr+memsz;
    }
    rv_brk_min = (image_end + 4095u) & ~4095u;
    if (rv_brk_min < RV_RAM_BASE) rv_brk_min = RV_RAM_BASE;
    if (rv_brk_min > RV_MAP_BASE) { rv_set_err("image does not fit"); return -1; }
    rv_heap_cur = rv_brk_min;

    /* Place BOF arguments in the args block */
    if (args != NULL && args_len > 0) {
        if (args_len > RV_BOF_ARGS_MAX) { rv_set_err("args too large"); return -1; }
        arg_addr = RV_EXEC_ARGS_TOP - ((args_len + 15u) & ~15u);
        if (arg_addr < RV_EXEC_ARGS_BASE) { rv_set_err("args too large"); return -1; }
        rv_memcpy(rv_ram + ((uint32_t)(arg_addr - RV_RAM_BASE)), args, args_len);
    }

    /* Fill guest .rvhdr section with arg pointer + length (24 bytes = 3 × uint64_t) */
    uint64_t hdr = rv_exec_hdr(image, len);
    if (hdr != 0) {
        uint32_t hdr_off = (uint32_t)(hdr - RV_RAM_BASE);
        rv_wr64(hdr_off,     arg_addr);
        rv_wr64(hdr_off + 8, (uint64_t)args_len);
    }

    /* Count host environment entries so the guest sees them via getenv() */
    size_t nenv = 0;
    size_t env_bytes = 0;
    if (environ != NULL) {
        for (char **e = environ; *e != NULL; e++) {
            nenv++;
            env_bytes += strlen(*e) + 1;
        }
    }
    if (env_bytes > 262144u) { nenv = 0; env_bytes = 0; } /* 256 KiB cap */

    /* Build initial Linux stack: argc, argv, envp, auxv
       RV64: all pointers are 8 bytes */
    const char execfn[] = "/bin/sh";
    /* Stack layout (8-byte pointers):
       argc (8) + argv[0] (8) + argv[1]=NULL (8) + envp[nenv] (8*nenv) + envp[]=NULL (8)
       + auxv entries (16 bytes each, 13 entries) */
    uint64_t ptr_words = 1u + 2u + ((uint64_t)nenv + 1u) + 26u;
    uint32_t str = base + (uint32_t)((ptr_words * 8u + 15u) & ~15u);
    uint32_t str_end = str + (uint32_t)sizeof(execfn) + 16u + (uint32_t)env_bytes;
    if (str < base || str_end > RV_EXEC_ARGS_BASE)
        { rv_set_err("stack overflow"); return -1; }

    rv_memcpy(rv_ram + (str - RV_RAM_BASE), execfn, sizeof(execfn));

    uint32_t rnd = str + (uint32_t)sizeof(execfn);
    if (rv_random_fill(rv_ram + (rnd - RV_RAM_BASE), 16) != 0)
        { rv_set_err("random unavailable"); return -1; }

    /* Write environment strings and build envp[] array on the stack (8-byte pointers) */
    uint32_t envp_base = base + 24u;   /* right after argv NULL terminator (8+8+8=24) */
    uint32_t env_cur = rnd + 16u;

    if (nenv > 0 && environ != NULL) {
        uint32_t ep = envp_base;
        for (size_t i = 0; i < nenv; i++) {
            size_t slen = strlen(environ[i]) + 1;
            rv_memcpy(rv_ram + (env_cur - RV_RAM_BASE), environ[i], slen);
            rv_wr64(ep - RV_RAM_BASE, (uint64_t)env_cur);
            env_cur += (uint32_t)slen;
            ep += 8u;
        }
        rv_wr64(ep - RV_RAM_BASE, 0); /* envp terminator */
    } else {
        rv_wr64(envp_base - RV_RAM_BASE, 0); /* envp terminator */
    }

    uint32_t aux = envp_base + (uint32_t)(nenv + 1u) * 8u;

    /* argc (8 bytes), argv[0] (8 bytes), argv[1]=NULL (8 bytes) */
    rv_wr64(base - RV_RAM_BASE + 0, 1);    /* argc */
    rv_wr64(base - RV_RAM_BASE + 8, (uint64_t)str);  /* argv[0] */
    rv_wr64(base - RV_RAM_BASE + 16, 0);   /* argv terminator */

    if (hdr != 0) {
        uint32_t hdr_off = (uint32_t)(hdr - RV_RAM_BASE);
        rv_wr64(hdr_off + 16, (uint64_t)envp_base);
    }

    /* Auxiliary vector entries: 16 bytes each (8-byte key + 8-byte value) */
#define RV_AUX(k, v) do { rv_wr64(aux-RV_RAM_BASE,(uint64_t)(k)); rv_wr64(aux-RV_RAM_BASE+8,(uint64_t)(v)); aux+=16; } while(0)
    RV_AUX(3, phdr_addr);  /* AT_PHDR */
    RV_AUX(4, phent);      /* AT_PHENT */
    RV_AUX(5, phnum);      /* AT_PHNUM */
    RV_AUX(6, 4096);       /* AT_PAGESZ */
    RV_AUX(7, 0);          /* AT_BASE */
    RV_AUX(9, entry);      /* AT_ENTRY */
    RV_AUX(11, getuid());  /* AT_UID */
    RV_AUX(12, geteuid()); /* AT_EUID */
    RV_AUX(13, getgid());  /* AT_GID */
    RV_AUX(14, getegid()); /* AT_EGID */
    RV_AUX(25, rnd);       /* AT_RANDOM */
    RV_AUX(31, str);       /* AT_EXECFN */
    RV_AUX(0, 0);          /* AT_NULL */
#undef RV_AUX

    rv_memzero(&state, sizeof(state));
    state.pc = entry;
    state.regs[2] = (uint64_t)base;
    state.regs[10] = 1;
    state.mtvec = (uint64_t)RV_TRAP_PC;
    state.extraflags = 3;
    return rv_run_state(&state);
}

/* public API */

void nax_rvvm_stop(void) {
    rv_stopped = 1;
}

int nax_rvvm_execute(const uint8_t *elf_data, uint32_t elf_size,
                     const uint8_t *args,     uint32_t args_size,
                     char **output, uint32_t *output_len) {
    if (output) *output = NULL;
    if (output_len) *output_len = 0;

    if (rv_ram_map() != 0) {
        if (output) { *output = strdup(rv_err); if (*output && output_len) *output_len = strlen(*output); }
        return -1;
    }
    rv_reset();

    if (elf_data == NULL || elf_size == 0) {
        rv_set_err("empty image");
        rv_ram_unmap();
        if (output) { *output = strdup(rv_err); if (*output && output_len) *output_len = strlen(*output); }
        return -1;
    }

    int rc = rv_run_exec(elf_data, elf_size, args, args_size);

    rv_guest_fds_reset();
    rv_ram_unmap();

    if (rc != 0) {
        if (output) { *output = strdup(rv_err); if (*output && output_len) *output_len = strlen(*output); }
        return -1;
    }

    /* Transfer captured output to caller */
    if (rv_out != NULL && rv_out_len > 0) {
        if (output) *output = rv_out;
        if (output_len) *output_len = (uint32_t)rv_out_len;
        rv_out = NULL; rv_out_len = 0; rv_out_cap = 0;
    } else {
        free(rv_out);
        rv_out = NULL; rv_out_len = 0; rv_out_cap = 0;
    }

    return 0;
}
