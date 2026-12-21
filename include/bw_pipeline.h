#ifndef BW_PIPELINE_H
#define BW_PIPELINE_H

#include <stddef.h>
#include <stdint.h>

struct bw_compile {
    uint8_t *src;
    size_t src_len;
    uint8_t *asm_text;
    size_t asm_len;
    uint8_t *cvm;
    size_t cvm_len;
    uint8_t *elf;
    size_t elf_len;
    char err[512];
};

int bw_pipeline_compile(const uint8_t *src, size_t srclen, struct bw_compile *out);
void bw_compile_free(struct bw_compile *c);

#endif
