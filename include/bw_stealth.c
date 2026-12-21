#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "bw_stealth.h"

#include <errno.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define SYS_read 0
#define SYS_write 1
#define SYS_open 2
#define SYS_close 3
#define SYS_rt_sigaction 13
#define SYS_rt_sigprocmask 14
#define SYS_nanosleep 35
#define SYS_getpid 39
#define SYS_unlink 87
#define SYS_readlink 89
#define SYS_prctl 157
#define SYS_setrlimit 160
#define SYS_getrandom 318

#define PR_SET_NAME 15
#define PR_SET_DUMPABLE 4
#define PR_SET_NO_NEW_PRIVS 38

extern char **environ;

static inline long raw6(long n, long a, long b, long c, long d, long e, long f)
{
    register long r10 __asm__("r10") = d;
    register long r8 __asm__("r8") = e;
    register long r9 __asm__("r9") = f;
    long ret;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "a"(n), "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8), "r"(r9)
                     : "rcx", "r11", "memory");
    return ret;
}

long bw_sc0(long nr) { return raw6(nr, 0, 0, 0, 0, 0, 0); }
long bw_sc1(long nr, long a) { return raw6(nr, a, 0, 0, 0, 0, 0); }
long bw_sc2(long nr, long a, long b) { return raw6(nr, a, b, 0, 0, 0, 0); }
long bw_sc3(long nr, long a, long b, long c) { return raw6(nr, a, b, c, 0, 0, 0); }
long bw_sc4(long nr, long a, long b, long c, long d) { return raw6(nr, a, b, c, d, 0, 0); }
long bw_sc5(long nr, long a, long b, long c, long d, long e)
{
    return raw6(nr, a, b, c, d, e, 0);
}
long bw_sc6(long nr, long a, long b, long c, long d, long e, long f)
{
    return raw6(nr, a, b, c, d, e, f);
}

int bw_getrandom(void *buf, size_t len)
{
    uint8_t *p = buf;
    while (len) {
        long n = bw_sc3(SYS_getrandom, (long)p, (long)len, 0);
        if (n < 0) {
            if (-n == EINTR)
                continue;
            return -1;
        }
        if (n == 0)
            return -1;
        p += n;
        len -= (size_t)n;
    }
    return 0;
}

void bw_scrub(void *p, size_t n)
{
    volatile uint8_t *v = p;
    while (n--)
        *v++ = 0;
    __asm__ volatile("" : : "r"(p) : "memory");
}

int bw_harden_process(void)
{
    struct {
        unsigned long cur;
        unsigned long max;
    } rl = {0, 0};
    bw_sc2(SYS_prctl, PR_SET_DUMPABLE, 0);
    bw_sc3(SYS_setrlimit, 4, (long)&rl, 0);
    return 0;
}

void bw_wipe_environ(void)
{
    if (!environ)
        return;
    for (char **e = environ; *e; e++)
        bw_scrub(*e, strlen(*e));
    environ[0] = NULL;
    setenv("PATH", "/usr/bin:/bin:/usr/sbin:/sbin", 1);
}

void bw_masquerade(const char *name, char *argv0)
{
    size_t n = strlen(name);
    char buf[16];
    memset(buf, 0, sizeof(buf));
    memcpy(buf, name, n < sizeof(buf) - 1 ? n : sizeof(buf) - 1);
    bw_sc5(SYS_prctl, PR_SET_NAME, (long)buf, 0, 0, 0);
    if (argv0) {
        size_t len = strlen(argv0);
        memset(argv0, 0, len);
        memcpy(argv0, name, n < len ? n : len);
    }
    bw_scrub(buf, sizeof(buf));
}

int bw_traced(void)
{
    char buf[4096];
    size_t n = 0;
    long fd;
    const char *ld;
    fd = bw_sc3(SYS_open, (long)"/proc/self/status", 0, 0);
    if (fd >= 0) {
        long r;
        while (n < sizeof(buf) - 1 && (r = bw_sc3(SYS_read, fd, (long)(buf + n), sizeof(buf) - 1 - n)) > 0)
            n += (size_t)r;
        bw_sc1(SYS_close, fd);
        buf[n] = 0;
        {
            char *p = strstr(buf, "TracerPid:");
            if (p && strtol(p + 10, NULL, 10) != 0)
                return 1;
        }
    }
    ld = getenv("LD_PRELOAD");
    if (ld && *ld)
        return 1;
    ld = getenv("LD_AUDIT");
    if (ld && *ld)
        return 1;
    return 0;
}

void bw_self_delete(void)
{
    char path[4096];
    long n = bw_sc3(SYS_readlink, (long)"/proc/self/exe", (long)path, sizeof(path) - 1);
    if (n <= 0)
        return;
    path[n] = 0;
    if (!strncmp(path, "/memfd:", 7) || !strncmp(path, "/proc/", 6))
        return;
    bw_sc1(SYS_unlink, (long)path);
}

static uint8_t g_seal_key[32];
static int g_seal_ready;

static uint32_t rotl32(uint32_t x, int n) { return (x << n) | (x >> (32 - n)); }

#define QR(a, b, c, d)                         \
    do {                                      \
        a += b; d ^= a; d = rotl32(d, 16);     \
        c += d; b ^= c; b = rotl32(b, 12);     \
        a += b; d ^= a; d = rotl32(d, 8);      \
        c += d; b ^= c; b = rotl32(b, 7);      \
    } while (0)

static void chacha20_block(const uint8_t key[32], uint32_t counter, const uint8_t nonce[12],
                           uint32_t out[16])
{
    uint32_t st[16];
    uint32_t x[16];
    st[0] = 0x61707865;
    st[1] = 0x3320646e;
    st[2] = 0x79622d32;
    st[3] = 0x6b206574;
    for (int i = 0; i < 8; i++) {
        st[4 + i] = (uint32_t)key[i * 4] | ((uint32_t)key[i * 4 + 1] << 8) |
                    ((uint32_t)key[i * 4 + 2] << 16) | ((uint32_t)key[i * 4 + 3] << 24);
    }
    st[12] = counter;
    for (int i = 0; i < 3; i++) {
        st[13 + i] = (uint32_t)nonce[i * 4] | ((uint32_t)nonce[i * 4 + 1] << 8) |
                     ((uint32_t)nonce[i * 4 + 2] << 16) | ((uint32_t)nonce[i * 4 + 3] << 24);
    }
    memcpy(x, st, sizeof(x));
    for (int i = 0; i < 10; i++) {
        QR(x[0], x[4], x[8], x[12]);
        QR(x[1], x[5], x[9], x[13]);
        QR(x[2], x[6], x[10], x[14]);
        QR(x[3], x[7], x[11], x[15]);
        QR(x[0], x[5], x[10], x[15]);
        QR(x[1], x[6], x[11], x[12]);
        QR(x[2], x[7], x[8], x[13]);
        QR(x[3], x[4], x[9], x[14]);
    }
    for (int i = 0; i < 16; i++)
        out[i] = x[i] + st[i];
    bw_scrub(x, sizeof(x));
    bw_scrub(st, sizeof(st));
}

void bw_seal_init(void)
{
    if (g_seal_ready)
        return;
    if (bw_getrandom(g_seal_key, sizeof(g_seal_key)) == 0)
        g_seal_ready = 1;
}

void bw_seal_random_nonce(uint8_t nonce[8])
{
    if (!g_seal_ready)
        bw_seal_init();
    if (bw_getrandom(nonce, 8) != 0)
        memset(nonce, 0, 8);
}

void bw_chacha20_xor(uint8_t *p, size_t n, const uint8_t key[32], const uint8_t nonce[12])
{
    uint32_t ks[16];
    uint32_t counter = 0;
    size_t off = 0;
    while (off < n) {
        chacha20_block(key, counter++, nonce, ks);
        for (int i = 0; i < 16 && off < n; i++) {
            uint8_t kb[4] = {(uint8_t)ks[i], (uint8_t)(ks[i] >> 8), (uint8_t)(ks[i] >> 16),
                             (uint8_t)(ks[i] >> 24)};
            for (int j = 0; j < 4 && off < n; j++)
                p[off++] ^= kb[j];
        }
    }
    bw_scrub(ks, sizeof(ks));
}

void bw_seal(uint8_t *p, size_t n, const uint8_t nonce8[8])
{
    uint8_t nonce[12];
    if (!g_seal_ready) {
        bw_seal_init();
        if (!g_seal_ready)
            return;
    }
    memcpy(nonce, nonce8, 8);
    memset(nonce + 8, 0, 4);
    bw_chacha20_xor(p, n, g_seal_key, nonce);
    bw_scrub(nonce, sizeof(nonce));
}

void bw_sleep_ms(unsigned ms)
{
    while (ms) {
        unsigned slice = ms > 2000 ? 2000 : ms;
        struct timespec ts = {(time_t)(slice / 1000), (long)(slice % 1000) * 1000000L};
        while (bw_sc2(SYS_nanosleep, (long)&ts, (long)&ts) == -EINTR)
            ;
        ms -= slice;
    }
}

void bw_panic(void)
{
    bw_wipe_environ();
    _exit(0);
}
