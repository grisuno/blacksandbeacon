#ifndef BW_IO_H
#define BW_IO_H

#include <stddef.h>
#include <stdint.h>

int bw_memfd_new(const char *name);
int bw_write_all(int fd, const void *buf, size_t len);
uint8_t *bw_read_fd_all(int fd, size_t *out_len);
uint8_t *bw_read_file(const char *path, size_t *out_len);

#endif
