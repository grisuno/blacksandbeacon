#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "bw_io.h"

#include <errno.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

int bw_memfd_new(const char *name)
{
    return (int)syscall(SYS_memfd_create, name, MFD_CLOEXEC);
}

int bw_write_all(int fd, const void *buf, size_t len)
{
    const uint8_t *p = buf;
    while (len) {
        ssize_t n = write(fd, p, len);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        p += n;
        len -= (size_t)n;
    }
    return 0;
}

uint8_t *bw_read_fd_all(int fd, size_t *out_len)
{
    struct stat st;
    size_t cap, len = 0;
    uint8_t *buf;
    if (fstat(fd, &st) != 0)
        return NULL;
    cap = st.st_size > 0 ? (size_t)st.st_size : 4096;
    buf = malloc(cap ? cap : 1);
    if (!buf)
        return NULL;
    for (;;) {
        ssize_t n;
        if (len == cap) {
            uint8_t *nb;
            cap *= 2;
            nb = realloc(buf, cap);
            if (!nb) {
                free(buf);
                return NULL;
            }
            buf = nb;
        }
        n = pread(fd, buf + len, cap - len, (off_t)len);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            free(buf);
            return NULL;
        }
        if (n == 0)
            break;
        len += (size_t)n;
    }
    *out_len = len;
    return buf;
}

uint8_t *bw_read_file(const char *path, size_t *out_len)
{
    int fd = open(path, O_RDONLY);
    uint8_t *buf;
    if (fd < 0)
        return NULL;
    buf = bw_read_fd_all(fd, out_len);
    close(fd);
    return buf;
}
