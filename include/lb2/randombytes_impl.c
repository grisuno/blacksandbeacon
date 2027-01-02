#include "randombytes.h"
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#ifdef _WIN32
#include <windows.h>
#include <bcrypt.h>
#else
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/random.h>
#endif

int PQCLEAN_randombytes(uint8_t *output, size_t n) {
    if (n == 0) return 0;
    if (!output) return -1;
#ifdef _WIN32
    NTSTATUS st = BCryptGenRandom(NULL, output, (ULONG)n, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    return (st == 0) ? 0 : -1;
#else
    size_t got = 0;
    while (got < n) {
        ssize_t r = getrandom(output + got, n - got, 0);
        if (r < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (r == 0) break;
        got += (size_t)r;
    }
    if (got == n) return 0;
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) return -1;
    while (got < n) {
        ssize_t r = read(fd, output + got, n - got);
        if (r <= 0) {
            if (r < 0 && errno == EINTR) continue;
            close(fd);
            return -1;
        }
        got += (size_t)r;
    }
    close(fd);
    return 0;
#endif
}
