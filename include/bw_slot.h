#ifndef BW_SLOT_H
#define BW_SLOT_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#define BW_MAX_SLOTS 8

struct bw_slot {
    char name[32];
    uint8_t nonce[8];
    uint8_t *sealed;
    size_t sealed_len;
    uint8_t gnonce[8];
    uint8_t *globals;
    size_t globals_size;
    int used;
};

int bw_slot_load(struct bw_slot *slots, int max, const char *name, const uint8_t *data,
                 size_t len, char *err, size_t errlen);
int bw_slot_call(struct bw_slot *slots, int max, const char *name, const char *func, int argc,
                 uint64_t *args, int64_t *ret, char *err, size_t errlen);
int bw_slot_drop(struct bw_slot *slots, int max, const char *name);
void bw_slot_destroy_all(struct bw_slot *slots, int max);
int bw_slot_list(struct bw_slot *slots, int max, FILE *out);

#endif
