#ifndef BW_LOADER_H
#define BW_LOADER_H

#include <stddef.h>
#include <stdint.h>

struct bw_bof_ctx {
    size_t len;
    uint8_t *img;
    uint8_t *map;
    size_t maplen;
    size_t *sec_off;
    uintptr_t entry;
};

void bw_bof_release(struct bw_bof_ctx *ctx);
int bw_bof_load(uint8_t *img, size_t len, struct bw_bof_ctx *ctx);
int bw_bof_load_file(const char *path, struct bw_bof_ctx *ctx);
int bw_bof_invoke(struct bw_bof_ctx *ctx, int argc, char **argv);

int bw_elf_load(int fd, uintptr_t *entry_out, uintptr_t *sp_out);
const char *bw_elf_last_error(void);
void bw_elf_jump(uintptr_t entry, uintptr_t sp) __attribute__((noreturn));

#endif
