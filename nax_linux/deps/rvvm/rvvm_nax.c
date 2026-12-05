/*
 * rvvm_nax.c -- RV32IMA interpreter for NaxDarks.
 *
 * Loads a static RV32 musl executable into a 64 MiB anonymous mapping
 * (PROT_READ|PROT_WRITE, never PROT_EXEC), runs mini-rv32ima in a loop,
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

#define RV_RAM_BASE  0x80000000u
#define RV_RAM_SIZE  (64u << 20)          /* 64 MiB */
#define RV_RAM_END   (RV_RAM_BASE + RV_RAM_SIZE)
#define RV_TRAP_PC   RV_RAM_END

#define RV_UART_MMIO 0x10000000u          /* byte console */
#define RV_EXIT_MMIO 0x10001000u          /* exit register */

#define RV_EXEC_IMAGE_END  0x80480000u    /* max image top (4 MiB) */
#define RV_PHDR_BASE       RV_RAM_BASE
#define RV_MAP_BASE        0x80700000u    /* mmap arena start */
#define RV_MAP_SIZE        0x03300000u    /* 51 MiB */
#define RV_EXEC_STACK_TOP  0x83c00000u
#define RV_EXEC_ARGS_BASE  0x83e00000u
#define RV_EXEC_ARGS_TOP   (RV_RAM_END - 8u)

#define RV_CHUNK     4096u
#define RV_MAX_INSNS 0x2000000000ULL       /* instruction budget (~137 billion) */
#define RV_OUT_CAP   (4u << 20)           /* 4 MB max output (matches BOF_OUTPUT_MAX) */
#define RV_BOF_ARGS_MAX (RV_EXEC_ARGS_TOP - RV_EXEC_ARGS_BASE)

/* ELF constants */
#define RV_ELFCLASS32  1
#define RV_ELFDATA2LSB 1
#define RV_EV_CURRENT  1
#define RV_ET_EXEC     2
#define RV_EM_RISCV    243
#define RV_PT_LOAD     1
#define RV_ELF32_EHDR  52
#define RV_ELF32_PHDR  32
#define RV_ELF32_SHDR  40

/* Linux RISC-V syscall numbers */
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
#define RV_SYS_UTIMENSAT_TIME64 412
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
#define RV_SYS_PPOLL_TIME64    414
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
#define RV_SYS_MMAP2           192
#define RV_SYS_MMAP            222
#define RV_SYS_MPROTECT        226
#define RV_SYS_PRLIMIT64       261
#define RV_SYS_GETRANDOM       278
#define RV_SYS_STATX           291
#define RV_SYS_RSEQ            293
#define RV_SYS_STATFS          43
#define RV_SYS_CLOCK_GETTIME64 403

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

static void rv_set_err_hex(const char *prefix, uint32_t value) {
    static const char hex[] = "0123456789abcdef";
    char text[14] = " at 0x";
    for (size_t i = 0; i < 8; i++)
        text[6 + i] = hex[(value >> (28 - 4 * i)) & 0xfu];
    char msg[160];
    size_t p = 0;
    while (prefix[p] != '\0' && p < sizeof(msg) - 15) { msg[p] = prefix[p]; p++; }
    for (size_t i = 0; i < 14 && p < sizeof(msg) - 1; i++) msg[p++] = text[i];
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

static int rv_guest_dirfd(uint32_t raw) {
    int32_t d = (int32_t)raw;
    if (d == -100) return -100; /* AT_FDCWD */
    return rv_guest_fd_host_of(d);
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

static void rv_wr8(uint32_t off, uint8_t v)   { if (!rv_in_ram(off,1)) { rv_bad_bus=1; return; } rv_ram[off]=v; }
static void rv_wr16(uint32_t off, uint16_t v) { if (!rv_in_ram(off,2)) { rv_bad_bus=1; return; } rv_ram[off]=(uint8_t)v; rv_ram[off+1]=(uint8_t)(v>>8); }
static void rv_wr32(uint32_t off, uint32_t v) { if (!rv_in_ram(off,4)) { rv_bad_bus=1; return; } rv_ram[off]=(uint8_t)v; rv_ram[off+1]=(uint8_t)(v>>8); rv_ram[off+2]=(uint8_t)(v>>16); rv_ram[off+3]=(uint8_t)(v>>24); }

/* MMIO */

static void rv_mmio_store(uint32_t addr, uint32_t val) {
    if (rv_stopped) return;
    switch (addr) {
    case RV_UART_MMIO: { uint8_t ch = (uint8_t)val; if (rv_out_append(&ch,1)!=0) rv_stopped=1; return; }
    case RV_EXIT_MMIO: rv_guest_status = (int)val; rv_stopped = 1; return;
    default: rv_set_err("bad mmio store"); rv_stopped = 1; return;
    }
}

static uint32_t rv_mmio_load(uint32_t addr) {
    (void)addr; rv_set_err("bad mmio load"); rv_stopped = 1; return 0;
}

/* interpreter core */

#define MINI_RV32_RAM_SIZE          RV_RAM_SIZE
#define MINIRV32_RAM_IMAGE_OFFSET   RV_RAM_BASE
#define MINIRV32WARN(...)           ((void)0)
#define MINIRV32_HANDLE_MEM_STORE_CONTROL(a, v)  rv_mmio_store((uint32_t)(a), (uint32_t)(v))
#define MINIRV32_HANDLE_MEM_LOAD_CONTROL(a, v)   ((v) = rv_mmio_load((uint32_t)(a)))
#define MINIRV32_CUSTOM_MEMORY_BUS 1
#define MINIRV32_STORE1(ofs, val) rv_wr8((uint32_t)(ofs), (uint8_t)(val))
#define MINIRV32_STORE2(ofs, val) rv_wr16((uint32_t)(ofs), (uint16_t)(val))
#define MINIRV32_STORE4(ofs, val) rv_wr32((uint32_t)(ofs), (uint32_t)(val))
#define MINIRV32_LOAD1(ofs)       rv_rd8((uint32_t)(ofs))
#define MINIRV32_LOAD2(ofs)       rv_rd16((uint32_t)(ofs))
#define MINIRV32_LOAD4(ofs)       rv_rd32((uint32_t)(ofs))
#define MINIRV32_LOAD1_SIGNED(ofs) ((int8_t)rv_rd8((uint32_t)(ofs)))
#define MINIRV32_LOAD2_SIGNED(ofs) ((int16_t)rv_rd16((uint32_t)(ofs)))

struct MiniRV32IMAState;
static void rv_host_postexec(struct MiniRV32IMAState *state, uint32_t *pc,
                             uint32_t ir, uint32_t *trap);

#define MINIRV32_POSTEXEC(pc, ir, trap) rv_host_postexec(state, &(pc), (ir), &(trap))

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-parameter"
#define MINIRV32_IMPLEMENTATION
#include "mini-rv32ima.h"
#pragma GCC diagnostic pop

/* guest pointer translation */

static uint8_t *rv_gptr(uint32_t addr, uint32_t len) {
    if (addr < RV_RAM_BASE || !rv_in_ram(addr - RV_RAM_BASE, len))
        return NULL;
    return rv_ram + (addr - RV_RAM_BASE);
}

static uint16_t rv_le16(const uint8_t *p) {
    return (uint16_t)(p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t rv_le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1]<<8) | ((uint32_t)p[2]<<16) | ((uint32_t)p[3]<<24);
}

static int rv_range_ok(size_t off, size_t len, size_t total) {
    return off <= total && len <= total - off;
}

/* open flag translation (asm-generic > host) */

/*
 * RV32 uses asm-generic/fcntl.h flag values.  On x86_64 these match the host,
 * but on ARM64 four flags are swapped around:
 *
 *   Flag          asm-generic (RV32/x86_64)   ARM64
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

static int rv_translate_open_flags(uint32_t guest_flags) {
    int host = (int)(guest_flags & ~(uint32_t)(RV_O_DIRECTORY | RV_O_NOFOLLOW |
                                                RV_O_DIRECT    | RV_O_LARGEFILE));
    if (guest_flags & RV_O_DIRECTORY) host |= O_DIRECTORY;
    if (guest_flags & RV_O_NOFOLLOW)  host |= O_NOFOLLOW;
    if (guest_flags & RV_O_DIRECT)    host |= O_DIRECT;
    if (guest_flags & RV_O_LARGEFILE) host |= O_LARGEFILE;
    return host;
}

/* guest path extraction */

static int rv_guest_path(uint32_t addr, char *out, size_t cap) {
    if (cap == 0) return -1;
    for (size_t i = 0; i < cap; i++) {
        if (addr < RV_RAM_BASE || addr - RV_RAM_BASE >= RV_RAM_SIZE) return -1;
        out[i] = (char)rv_ram[addr - RV_RAM_BASE];
        if (out[i] == '\0') return 0;
        addr++;
    }
    out[cap - 1] = '\0';
    return -1;
}

/* guest mmap arena */

static uint32_t rv_guest_mmap(uint32_t len) {
    if (len == 0 || len > RV_MAP_SIZE) return 0;
    if (len > UINT32_MAX - 4095u) return 0;
    size_t pages = ((size_t)len + 4095u) >> 12;
    for (size_t i = 0; i + pages <= RV_MAP_PAGES; i++) {
        if (rv_map_used[i]) continue;
        size_t j = i;
        while (j < i + pages && !rv_map_used[j]) j++;
        if (j != i + pages) { i = j; continue; }
        for (j = i; j < i + pages; j++) rv_map_used[j] = 1;
        uint32_t addr = RV_MAP_BASE + (uint32_t)i * 4096u;
        rv_memzero(rv_ram + (addr - RV_RAM_BASE), pages * 4096u);
        return addr;
    }
    return 0;
}

static void rv_guest_munmap(uint32_t addr, uint32_t len) {
    if (len == 0 || addr < RV_MAP_BASE || addr - RV_MAP_BASE >= RV_MAP_SIZE) return;
    size_t first = (addr - RV_MAP_BASE) >> 12;
    size_t pages = ((size_t)len + 4095u) >> 12;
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

static int64_t rv_guest_ppoll(uint32_t fds_addr, uint32_t nfds,
                              uint32_t tsp_addr, uint32_t sigmask, int time64) {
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
    for (uint32_t i = 0; i < nfds; i++) {
        int host_fd = rv_guest_fd_host_of(fds[i].fd);
        if (host_fd < 0) { invalid[i] = 1; has_invalid = 1; fds[i].fd = -1; }
        else fds[i].fd = host_fd;
    }
    int timeout_ms = -1;
    if (tsp_addr != 0) {
        const uint8_t *g = rv_gptr(tsp_addr, time64 ? 16u : 8u);
        if (g == NULL) { free(fds); return -EINVAL; }
        int64_t sec = 0, nsec = 0;
        if (time64) { rv_memcpy(&sec, g, 8); rv_memcpy(&nsec, g+8, 8); }
        else { int32_t s32=0, n32=0; rv_memcpy(&s32,g,4); rv_memcpy(&n32,g+4,4); sec=s32; nsec=n32; }
        if (sec<0||nsec<0||nsec>=1000000000||sec>(INT32_MAX-1000)/1000) { free(fds); return -EINVAL; }
        timeout_ms = (int)(sec*1000 + (nsec+999999)/1000000);
    }
    if (has_invalid) timeout_ms = 0;
    int r = poll(fds, (nfds_t)nfds, timeout_ms);
    int saved = errno;
    if (r >= 0) { for (uint32_t i=0; i<nfds; i++) { if (invalid[i]) { fds[i].revents=POLLNVAL; r++; } } }
    if (r >= 0 && bytes > 0) {
        void *back = rv_gptr(fds_addr, (uint32_t)bytes);
        if (back) rv_memcpy(back, fds, bytes);
    }
    free(fds);
    return r < 0 ? -saved : r;
}

/* syscall gate */

static int64_t rv_guest_syscall(uint32_t nr, uint32_t a0, uint32_t a1,
                                uint32_t a2, uint32_t a3, uint32_t a4,
                                uint32_t a5) {
    (void)a4; (void)a5;
    switch (nr) {
    case RV_SYS_EXIT:
    case RV_SYS_EXIT_GROUP:
        rv_guest_status = (int)a0; rv_stopped = 1; return 0;
    case RV_SYS_BRK:
        if (a0 != 0) {
            uint32_t want = a0;
            if (want < rv_brk_min) want = rv_brk_min;
            if (want <= RV_MAP_BASE) rv_heap_cur = want;
        }
        return rv_heap_cur;
    case RV_SYS_MMAP:
    case RV_SYS_MMAP2: { uint32_t p = rv_guest_mmap(a1); return p==0 ? -ENOMEM : (int64_t)p; }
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
        const void *addr = rv_gptr(a1, a2);
        return addr==NULL ? -EINVAL : (bind(fd,(const struct sockaddr*)addr,a2)<0 ? -errno : 0);
    }
    case RV_SYS_CONNECT: {
        int fd = rv_guest_fd_host_of((int)a0); if (fd<0) return -EBADF;
        const void *addr = rv_gptr(a1, a2);
        if (a2 > RV_SOCKADDR_MAX || (addr==NULL && a2!=0)) return -EINVAL;
        return connect(fd,(const struct sockaddr*)addr,(socklen_t)a2)<0 ? -errno : 0;
    }
    case RV_SYS_SENDTO: {
        int fd = rv_guest_fd_host_of((int)a0); if (fd<0) return -EBADF;
        const void *buf = rv_gptr(a1, a2);
        const void *addr = rv_gptr(a4, a5);
        if (buf==NULL || (a5>0 && addr==NULL)) return -EINVAL;
        ssize_t n = sendto(fd,buf,a2,(int)a3,(const struct sockaddr*)addr,a5);
        return n<0 ? -errno : n;
    }
    case RV_SYS_RECVFROM: {
        int fd = rv_guest_fd_host_of((int)a0); if (fd<0) return -EBADF;
        struct sockaddr *addr = NULL; void *alenp = NULL; socklen_t alen = 0;
        void *buf = rv_gptr(a1, a2); if (buf==NULL) return -EINVAL;
        if (a4 != 0) {
            alenp = rv_gptr(a5, sizeof(alen)); if (alenp==NULL) return -EINVAL;
            rv_memcpy(&alen, alenp, sizeof(alen));
            addr = (struct sockaddr *)rv_gptr(a4, alen); if (addr==NULL) return -EINVAL;
        }
        ssize_t n = recvfrom(fd, buf, a2, (int)a3, addr, alenp ? &alen : NULL);
        if (n >= 0 && alenp) rv_memcpy(alenp, &alen, sizeof(alen));
        return n<0 ? -errno : n;
    }
    case RV_SYS_SETSOCKOPT: {
        int fd = rv_guest_fd_host_of((int)a0); if (fd<0) return -EBADF;
        int level = (int)a1, optname = (int)a2;
        const void *opt = rv_gptr(a3, a4);
        if (opt==NULL && a4!=0) return -EINVAL;
        /* Guest sends 32-bit timeval {int32 sec, int32 usec} = 8 bytes for
           timeout options; host struct timeval is {long,long} = 16 on 64-bit.
           Expand to avoid -EINVAL from the host kernel. */
        if (level==SOL_SOCKET && a4==8 && opt != NULL &&
            (optname==SO_RCVTIMEO || optname==SO_SNDTIMEO)) {
            int32_t v[2]; rv_memcpy(v, opt, 8);
            struct timeval tv = { .tv_sec = v[0], .tv_usec = v[1] };
            return setsockopt(fd, level, optname, &tv, sizeof(tv))<0 ? -errno : 0;
        }
        return setsockopt(fd,level,optname,opt,a4)<0 ? -errno : 0;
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
    case RV_SYS_PPOLL_TIME64:
        return rv_guest_ppoll(a0, a1, a2, a3, nr == RV_SYS_PPOLL_TIME64);

    case RV_SYS_RECVMSG: {
        int fd = rv_guest_fd_host_of((int)a0); if (fd<0) return -EBADF;
        uint8_t *g = rv_gptr(a1, 28); if (g==NULL) return -EINVAL;
        uint32_t gname=rv_le32(g+0), namelen=rv_le32(g+4);
        uint32_t giov=rv_le32(g+8), iovcnt=rv_le32(g+12);
        uint32_t gctl=rv_le32(g+16), ctllen=rv_le32(g+20);
        if (iovcnt > 16) return -EINVAL;
        uint8_t *giovp = rv_gptr(giov, iovcnt*8u);
        if (giovp==NULL && iovcnt!=0) return -EINVAL;
        struct iovec iov[16];
        for (uint32_t i=0; i<iovcnt; i++) {
            uint32_t base=rv_le32(giovp+i*8u), len=rv_le32(giovp+i*8u+4);
            void *p=rv_gptr(base,len); if(p==NULL) return -EINVAL;
            iov[i].iov_base=p; iov[i].iov_len=len;
        }
        struct msghdr msg; rv_memzero(&msg, sizeof(msg));
        msg.msg_name=rv_gptr(gname,namelen); msg.msg_namelen=namelen;
        msg.msg_iov=iov; msg.msg_iovlen=iovcnt;
        msg.msg_control=rv_gptr(gctl,ctllen); msg.msg_controllen=ctllen;
        if ((namelen!=0 && msg.msg_name==NULL)||(ctllen!=0 && msg.msg_control==NULL)) return -EFAULT;
        ssize_t n = recvmsg(fd,&msg,(int)a2);
        if (n<0) return -errno;
        rv_wr32((uint32_t)(g-rv_ram)+4,(uint32_t)msg.msg_namelen);
        rv_wr32((uint32_t)(g-rv_ram)+20,(uint32_t)msg.msg_controllen);
        rv_wr32((uint32_t)(g-rv_ram)+24,(uint32_t)msg.msg_flags);
        return n;
    }

    case RV_SYS_LSEEK: {
        int fd = rv_guest_fd_host_of((int)a0); if (fd<0) return -EBADF;
        off_t off = (off_t)(((uint64_t)a2 << 32) | a1);
        off_t r = lseek(fd, off, (int)a3);
        return r<0 ? -errno : r;
    }
    case RV_SYS_SCHED_GETAFFINITY: {
        pid_t pid = (pid_t)a0;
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
    case RV_SYS_CLOCK_GETTIME64: {
        if (rv_gptr(a1, 16)==NULL) return -EINVAL;
        struct timespec ts;
        if (clock_gettime((clockid_t)a0, &ts)!=0) return -errno;
        uint64_t sec = (uint64_t)ts.tv_sec, nsec = (uint64_t)ts.tv_nsec;
        rv_wr32(a1-RV_RAM_BASE,(uint32_t)sec);
        rv_wr32(a1-RV_RAM_BASE+4,(uint32_t)(sec>>32));
        rv_wr32(a1-RV_RAM_BASE+8,(uint32_t)nsec);
        rv_wr32(a1-RV_RAM_BASE+12,(uint32_t)(nsec>>32));
        return 0;
    }
    case RV_SYS_GETRANDOM: {
        void *dst = rv_gptr(a0, a1); if (dst==NULL) return -EFAULT;
        if (rv_random_fill(dst, a1)!=0) return -errno;
        return (int64_t)a1;
    }
    case RV_SYS_GETCWD: {
        char *dst = (char *)rv_gptr(a0, a1); if (dst==NULL) return -EINVAL;
        return getcwd(dst, a1)==NULL ? -errno : (int64_t)a1;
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
        ssize_t n = read(fd, dst, a2);
        return n<0 ? -errno : n;
    }
    case RV_SYS_WRITE: {
        const void *src = rv_gptr(a1, a2); if (src==NULL) return -EINVAL;
        if (a0==1 || a0==2) { if (rv_out_append(src, a2)!=0) return -ENOSPC; return (int64_t)a2; }
        int fd = rv_guest_fd_host_of((int)a0); if (fd<0) return -EBADF;
        ssize_t n = write(fd, src, a2);
        return n<0 ? -errno : n;
    }
    case RV_SYS_READV: {
        if (a2>64) return -EINVAL;
        int fd = rv_guest_fd_host_of((int)a0); if (fd<0) return -EBADF;
        const uint8_t *iov = rv_gptr(a1, a2*8u);
        if (iov==NULL && a2!=0) return -EINVAL;
        int64_t total = 0;
        for (uint32_t i=0; i<a2; i++) {
            uint32_t base=rv_le32(iov+i*8u), n=rv_le32(iov+i*8u+4);
            if (n==0) continue;
            void *dst = rv_gptr(base,n); if (dst==NULL) return -EINVAL;
            ssize_t got = read(fd, dst, n);
            if (got<0) return total>0 ? total : -errno;
            total += got;
            if ((uint32_t)got < n) break;
        }
        return total;
    }
    case RV_SYS_WRITEV: {
        if (a2>64) return -EINVAL;
        const uint8_t *iov = rv_gptr(a1, a2*8u);
        if (iov==NULL && a2!=0) return -EINVAL;
        int64_t total = 0;
        for (uint32_t i=0; i<a2; i++) {
            uint32_t base=rv_le32(iov+i*8u), n=rv_le32(iov+i*8u+4);
            if (n==0) continue;
            const void *src = rv_gptr(base,n); if (src==NULL) return -EINVAL;
            if (a0==1 || a0==2) { if (rv_out_append(src,n)!=0) return -ENOSPC; }
            else { int fd=rv_guest_fd_host_of((int)a0); if(fd<0) return -EBADF; if(write(fd,src,n)<0) return -errno; }
            total += n;
        }
        return total;
    }
    case RV_SYS_READLINKAT: {
        char path[1024];
        int dfd = rv_guest_dirfd(a0); if (dfd==-1) return -EBADF;
        void *dst = rv_gptr(a2, a3);
        if (dst==NULL || rv_guest_path(a1,path,sizeof(path))!=0) return -EINVAL;
        ssize_t n = readlinkat(dfd, path, (char *)dst, a3);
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
    case RV_SYS_UTIMENSAT:
    case RV_SYS_UTIMENSAT_TIME64: {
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
            /* Guest timespec (musl time64 on RV32): 16 bytes each
               [0:8] tv_sec (int64 LE), [8:12] tv_nsec (int32), [12:16] pad */
            uint8_t *gts = rv_gptr(a2, 32);
            if (gts == NULL) return -EFAULT;
            int64_t sec0, sec1; int32_t nsec0, nsec1;
            memcpy(&sec0,  gts+0,  8); memcpy(&nsec0, gts+8,  4);
            memcpy(&sec1,  gts+16, 8); memcpy(&nsec1, gts+24, 4);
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
    case RV_SYS_RENAMEAT2: {
        char oldpath[1024], newpath[1024];
        int olddfd = rv_guest_dirfd(a0); if (olddfd==-1) return -EBADF;
        if (rv_guest_path(a1,oldpath,sizeof(oldpath))!=0) return -EINVAL;
        int newdfd = rv_guest_dirfd(a2); if (newdfd==-1) return -EBADF;
        if (rv_guest_path(a3,newpath,sizeof(newpath))!=0) return -EINVAL;
        /* a4 = flags (RENAME_NOREPLACE etc.), pass through to kernel */
        long r = syscall(SYS_renameat2, olddfd, oldpath, newdfd, newpath, (unsigned int)a4);
        return r<0 ? -errno : 0;
    }
    case RV_SYS_FSTATAT: {
        char path[1024];
        int dfd = rv_guest_dirfd(a0); if (dfd==-1) return -EBADF;
        if (rv_guest_path(a1,path,sizeof(path))!=0) return -EINVAL;
        /* Guest stat struct matches host's (both riscv / new-style layout).
           Use statx and convert, as the kernel struct stat layout may differ
           between host (x86_64) and guest (riscv32).  Forward via fstatat
           which the kernel handles natively. */
        struct stat hst;
        int r = fstatat(dfd, path, &hst, (int)a2);
        if (r<0) return -errno;
        /* Write guest stat struct (riscv32 / musl layout, 128 bytes) */
        void *dst = rv_gptr(a3, 128); if (dst==NULL) return -EFAULT;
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
                                 int32_t at_n = (int32_t)hst.st_atim.tv_nsec; memcpy(d+80, &at_n, 4);
        /* st_mtim     off 88 */ int64_t mt_s = (int64_t)hst.st_mtim.tv_sec;  memcpy(d+88, &mt_s, 8);
                                 int32_t mt_n = (int32_t)hst.st_mtim.tv_nsec; memcpy(d+96, &mt_n, 4);
        /* st_ctim     off104 */ int64_t ct_s = (int64_t)hst.st_ctim.tv_sec;  memcpy(d+104, &ct_s, 8);
                                 int32_t ct_n = (int32_t)hst.st_ctim.tv_nsec; memcpy(d+112, &ct_n, 4);
        return 0;
    }
    case RV_SYS_GETGROUPS: {
        if (a0>65536u) return -EINVAL;
        gid_t *dst = (gid_t *)rv_gptr(a1, a0*(uint32_t)sizeof(gid_t));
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
        void *dst = rv_gptr(a0, 64); if (dst==NULL) return -EFAULT;
        rv_memzero(dst, 64);
        uint8_t *d = (uint8_t *)dst;
        /* Host (x86_64): mem_unit=1, values in bytes (unsigned long = 8B).
           Guest (RV32): unsigned long = 4B.  Scale memory values down and
           adjust mem_unit so that value * mem_unit = actual bytes. */
        unsigned int unit = si.mem_unit;
        while (si.totalram > 0xFFFFFFFFUL || si.totalswap > 0xFFFFFFFFUL) {
            si.totalram  >>= 1; si.freeram  >>= 1;
            si.sharedram >>= 1; si.bufferram>>= 1;
            si.totalswap >>= 1; si.freeswap >>= 1;
            si.totalhigh >>= 1; si.freehigh >>= 1;
            unit <<= 1;
        }
        /* Guest struct sysinfo (RV32, 64 bytes):
           off  0: long uptime (4)   off 4: ulong loads[3] (12)
           off 16: totalram (4)      off 20: freeram (4)
           off 24: sharedram (4)     off 28: bufferram (4)
           off 32: totalswap (4)     off 36: freeswap (4)
           off 40: u16 procs (2)     off 42: u16 pad (2)
           off 44: totalhigh (4)     off 48: freehigh (4)
           off 52: u32 mem_unit (4)  off 56: _f[8] padding */
        uint32_t v;
        v=(uint32_t)si.uptime;    memcpy(d+0,  &v, 4);
        v=(uint32_t)si.loads[0];  memcpy(d+4,  &v, 4);
        v=(uint32_t)si.loads[1];  memcpy(d+8,  &v, 4);
        v=(uint32_t)si.loads[2];  memcpy(d+12, &v, 4);
        v=(uint32_t)si.totalram;  memcpy(d+16, &v, 4);
        v=(uint32_t)si.freeram;   memcpy(d+20, &v, 4);
        v=(uint32_t)si.sharedram; memcpy(d+24, &v, 4);
        v=(uint32_t)si.bufferram; memcpy(d+28, &v, 4);
        v=(uint32_t)si.totalswap; memcpy(d+32, &v, 4);
        v=(uint32_t)si.freeswap;  memcpy(d+36, &v, 4);
        uint16_t p=si.procs;      memcpy(d+40, &p, 2);
        v=(uint32_t)si.totalhigh; memcpy(d+44, &v, 4);
        v=(uint32_t)si.freehigh;  memcpy(d+48, &v, 4);
        memcpy(d+52, &unit, 4);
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
        /* musl riscv32 defines SYS_statfs64 = 43 (same number as SYS_statfs)
           and calls: syscall(SYS_statfs64, path, sizeof *buf, buf)
           → a0 = path, a1 = sizeof(struct statfs), a2 = buf pointer.

           musl struct statfs (generic bits/statfs.h, fsblkcnt_t = u64):
           off  0: u32 f_type       off  4: u32 f_bsize
           off  8: u64 f_blocks     off 16: u64 f_bfree
           off 24: u64 f_bavail     off 32: u64 f_files
           off 40: u64 f_ffree      off 48: fsid_t (8 bytes)
           off 56: u32 f_namelen    off 60: u32 f_frsize
           off 64: u32 f_flags      off 68: u32 f_spare[4] (16 bytes)
           total = 84 bytes */
        char path[1024];
        if (rv_guest_path(a0, path, sizeof(path)) != 0) return -EINVAL;
        struct statfs hst;
        if (statfs(path, &hst) != 0) return -errno;
        uint8_t *d = rv_gptr(a2, 84);
        if (!d) return -EFAULT;
        rv_memzero(d, 84);
        uint32_t v32;
        uint64_t v64;
        v32 = (uint32_t)hst.f_type;    memcpy(d +  0, &v32, 4);
        v32 = (uint32_t)hst.f_bsize;   memcpy(d +  4, &v32, 4);
        v64 = (uint64_t)hst.f_blocks;  memcpy(d +  8, &v64, 8);
        v64 = (uint64_t)hst.f_bfree;   memcpy(d + 16, &v64, 8);
        v64 = (uint64_t)hst.f_bavail;  memcpy(d + 24, &v64, 8);
        v64 = (uint64_t)hst.f_files;   memcpy(d + 32, &v64, 8);
        v64 = (uint64_t)hst.f_ffree;   memcpy(d + 40, &v64, 8);
        memcpy(d + 48, &hst.f_fsid, 8);
        v32 = (uint32_t)hst.f_namelen; memcpy(d + 56, &v32, 4);
        v32 = (uint32_t)hst.f_frsize;  memcpy(d + 60, &v32, 4);
        v32 = (uint32_t)hst.f_flags;   memcpy(d + 64, &v32, 4);
        return 0;
    }

    default: return -ENOSYS;
    }
}

/* ECALL handler (postexec hook) */

static void rv_host_postexec(struct MiniRV32IMAState *state, uint32_t *pc,
                             uint32_t ir, uint32_t *trap) {
    (void)ir;
    if (rv_stopped) return;
    if (*trap != 12) return;
    int64_t result = rv_guest_syscall(
        state->regs[17], state->regs[10], state->regs[11], state->regs[12],
        state->regs[13], state->regs[14], state->regs[15]);
    state->regs[10] = (uint32_t)result;
    state->regs[11] = (uint32_t)(result >> 32);
    *trap = 0;
    *pc += 4;
}

/* ELF loader */

static const char *rv_trap_name(uint32_t cause) {
    switch (cause) {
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

static uint32_t rv_exec_hdr(const uint8_t *img, size_t len) {
    static const char hdr_name[] = ".rvhdr";
    if (len < RV_ELF32_EHDR) return 0;
    uint32_t shoff = rv_le32(img+32);
    uint16_t shent = rv_le16(img+46);
    uint16_t shnum = rv_le16(img+48);
    uint16_t shstrndx = rv_le16(img+50);
    if (shent < RV_ELF32_SHDR || shnum==0 || shstrndx>=shnum ||
        !rv_range_ok(shoff, (size_t)shnum*shent, len)) return 0;
    const uint8_t *strsh = img + shoff + (size_t)shstrndx*shent;
    uint32_t soff = rv_le32(strsh+16), ssize = rv_le32(strsh+20);
    if (!rv_range_ok(soff, ssize, len)) return 0;
    for (uint16_t i = 0; i < shnum; i++) {
        const uint8_t *sh = img + shoff + (size_t)i*shent;
        uint32_t name = rv_le32(sh), addr = rv_le32(sh+12), size = rv_le32(sh+20);
        if (name==0 || name>=ssize || size<12) continue;
        const char *sname = (const char *)(img + soff + name);
        if (!rv_name_eq(sname, rv_name_len(sname, ssize-name), hdr_name, sizeof(hdr_name)-1))
            continue;
        return rv_gptr(addr, 12) != NULL ? addr : 0;
    }
    return 0;
}

static int rv_elf_exec_ok(const uint8_t *img, size_t len) {
    if (len < RV_ELF32_EHDR) { rv_set_err("image too small"); return 0; }
    if (img[0]!=0x7f||img[1]!='E'||img[2]!='L'||img[3]!='F') { rv_set_err("not an ELF image"); return 0; }
    if (img[4]!=RV_ELFCLASS32||img[5]!=RV_ELFDATA2LSB||img[6]!=RV_EV_CURRENT) { rv_set_err("not a little-endian ELF32 image"); return 0; }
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

static int rv_run_state(struct MiniRV32IMAState *state) {
    uint64_t remaining = rv_insn_budget;
    while (remaining > 0 && !rv_stopped && rv_err[0]=='\0') {
        uint32_t n = remaining < RV_CHUNK ? (uint32_t)remaining : RV_CHUNK;
        (void)MiniRV32IMAStep(state, rv_ram, 0, 0, (int)n);
        remaining -= n;
        if (rv_bad_bus) { rv_set_err("guest memory access out of range"); return -1; }
        if (state->pc == RV_TRAP_PC) { rv_set_err_hex(rv_trap_name(state->mcause), state->mepc); return -1; }
    }
    if (rv_err[0] != '\0') return -1;
    if (remaining == 0 && !rv_stopped) { rv_set_err("instruction budget exceeded"); return -1; }
    return 0;
}

static int rv_run_exec(const uint8_t *image, size_t len,
                       const uint8_t *args, uint32_t args_len) {
    if (!rv_elf_exec_ok(image, len)) return -1;
    static struct MiniRV32IMAState state;
    uint32_t entry = rv_le32(image+24);
    uint32_t phoff = rv_le32(image+28);
    uint16_t phent = rv_le16(image+42);
    uint16_t phnum = rv_le16(image+44);
    uint32_t phdr_addr = RV_PHDR_BASE;
    uint32_t arg_addr = 0;
    uint32_t base = RV_EXEC_STACK_TOP;

    if (phent < RV_ELF32_PHDR || phnum==0) { rv_set_err("bad program headers"); return -1; }
    if (entry < RV_RAM_BASE || entry >= RV_RAM_END) { rv_set_err("bad entry point"); return -1; }
    if (!rv_range_ok(phoff,(size_t)phnum*phent,len) ||
        !rv_range_ok(phdr_addr-RV_RAM_BASE,(size_t)phnum*phent,RV_RAM_SIZE))
        { rv_set_err("bad program headers"); return -1; }

    rv_memcpy(rv_ram+(phdr_addr-RV_RAM_BASE), image+phoff, (size_t)phnum*phent);
    uint32_t image_end = 0;

    for (uint16_t i=0; i<phnum; i++) {
        const uint8_t *ph = image + phoff + (size_t)i*phent;
        if (rv_le32(ph)!=RV_PT_LOAD) continue;
        uint32_t off=rv_le32(ph+4), vaddr=rv_le32(ph+8);
        uint32_t filesz=rv_le32(ph+16), memsz=rv_le32(ph+20);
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
        rv_memcpy(rv_ram + (arg_addr - RV_RAM_BASE), args, args_len);
    }

    /* Fill guest .rvhdr section with arg pointer + length */
    uint32_t hdr = rv_exec_hdr(image, len);
    if (hdr != 0) {
        rv_wr32(hdr - RV_RAM_BASE,     arg_addr);
        rv_wr32(hdr - RV_RAM_BASE + 4, args_len);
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

    /* Build initial Linux stack: argc, argv, envp, auxv */
    const char execfn[] = "/bin/sh";
    uint64_t ptr_words = 1u + 2u + ((uint64_t)nenv + 1u) + 26u;
    uint32_t str = base + (uint32_t)((ptr_words * 4u + 15u) & ~15u);
    uint32_t str_end = str + (uint32_t)sizeof(execfn) + 16u + (uint32_t)env_bytes;
    if (str < base || str_end > RV_EXEC_ARGS_BASE)
        { rv_set_err("stack overflow"); return -1; }

    rv_memcpy(rv_ram + (str - RV_RAM_BASE), execfn, sizeof(execfn));

    uint32_t rnd = str + (uint32_t)sizeof(execfn);
    if (rv_random_fill(rv_ram + (rnd - RV_RAM_BASE), 16) != 0)
        { rv_set_err("random unavailable"); return -1; }

    /* Write environment strings and build envp[] array on the stack.
     * musl's _start reads envp from the initial stack, sets __environ,
     * and getenv() works from there — same as a real Linux process. */
    uint32_t envp_base = base + 12u;   /* right after argv NULL terminator */
    uint32_t env_cur = rnd + 16u;

    if (nenv > 0 && environ != NULL) {
        uint32_t ep = envp_base;
        for (size_t i = 0; i < nenv; i++) {
            size_t slen = strlen(environ[i]) + 1;
            rv_memcpy(rv_ram + (env_cur - RV_RAM_BASE), environ[i], slen);
            rv_wr32(ep - RV_RAM_BASE, env_cur);
            env_cur += (uint32_t)slen;
            ep += 4u;
        }
        rv_wr32(ep - RV_RAM_BASE, 0); /* envp terminator */
    } else {
        rv_wr32(envp_base - RV_RAM_BASE, 0); /* envp terminator */
    }

    uint32_t aux = envp_base + (uint32_t)(nenv + 1u) * 4u;

    rv_wr32(base - RV_RAM_BASE + 0, 1);   /* argc */
    rv_wr32(base - RV_RAM_BASE + 4, str); /* argv[0] */
    rv_wr32(base - RV_RAM_BASE + 8, 0);   /* argv terminator */

    if (hdr != 0)
        rv_wr32(hdr - RV_RAM_BASE + 8, envp_base);

#define RV_AUX(k, v) do { rv_wr32(aux-RV_RAM_BASE,(k)); rv_wr32(aux-RV_RAM_BASE+4,(v)); aux+=8; } while(0)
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
    state.regs[2] = base;
    state.regs[10] = 1;
    state.mtvec = RV_TRAP_PC;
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

    /* Return 0 on successful execution regardless of guest exit status.
     * BOFs use go()'s return value for entry counts, byte totals, etc.
     * — a non-zero exit is not an error.  Real failures (bad ELF, trap,
     * budget exceeded) are caught above where rv_run_exec() returns -1. */
    return 0;
}
