#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "bw_slot.h"

#include <stdlib.h>
#include <string.h>

#include "bw_stealth.h"
#include "cvm.h"

static const char *func_name(CvmState *vm, uint32_t idx)
{
    uint32_t off;
    if (idx >= vm->num_funcs)
        return "?";
    off = vm->funcs[idx].name_off;
    if (!vm->string_pool || off >= vm->string_pool_size)
        return "?";
    return vm->string_pool + off;
}

static int resolve_func(CvmState *vm, const char *name, uint32_t *out)
{
    char *end = NULL;
    long n;
    if (!strcmp(name, "entry")) {
        *out = vm->entry_func;
        return 1;
    }
    n = strtol(name, &end, 10);
    if (end && *end == 0 && n >= 0) {
        *out = (uint32_t)n;
        return 1;
    }
    for (uint32_t i = 0; i < vm->num_funcs; i++)
        if (!strcmp(func_name(vm, i), name)) {
            *out = i;
            return 1;
        }
    return 0;
}

static uint64_t data_r64(CvmState *vm, size_t off)
{
    uint64_t v = 0;
    if (off + 8 <= vm->globals_size)
        memcpy(&v, vm->globals + off, 8);
    return v;
}

static void data_w64(CvmState *vm, size_t off, uint64_t v)
{
    if (off + 8 <= vm->globals_size)
        memcpy(vm->globals + off, &v, 8);
}

static void ensure_guest_stack(CvmState *vm)
{
    uint64_t stack_base = data_r64(vm, CVM_DATA_STACK_BASE);
    if (stack_base < CVM_MODULE_HEADER_SIZE)
        stack_base = CVM_DATA_STACK_BASE;
    if (vm->globals_size >= stack_base + 8) {
        uint64_t stack_size = data_r64(vm, CVM_DATA_STACK_SIZE);
        if (stack_size > 0 && stack_size <= vm->globals_size - stack_base) {
            uint64_t rsp = data_r64(vm, CVM_DATA_RSP);
            uint64_t top = (uint64_t)(uintptr_t)(vm->globals + stack_base) + stack_size;
            if (rsp == 0 || rsp > top || rsp + 8 < top - stack_size) {
                rsp = top - 8;
                *(uint64_t *)(uintptr_t)(top - 8) = 0;
                data_w64(vm, CVM_DATA_RSP, rsp);
                data_w64(vm, CVM_DATA_RBP, rsp);
                data_w64(vm, CVM_DATA_ARGC, 0);
                data_w64(vm, CVM_DATA_ARGV, 0);
            }
        }
    }
}

static void reset_frames(CvmState *vm)
{
    while (vm->frame_count) {
        vm->frame_count--;
        free(vm->frames[vm->frame_count].slots);
        vm->frames[vm->frame_count].slots = NULL;
    }
}

static int call_func(CvmState *vm, uint32_t idx, int argc, uint64_t *args, int64_t *ret)
{
    CvmFrame *f;
    size_t cap;
    int rc = CVM_OK;

    if (idx >= vm->num_funcs)
        return CVM_ERR_BAD_FUNC;
    reset_frames(vm);
    ensure_guest_stack(vm);
    vm->sp = 0;
    if (vm->frame_count >= vm->max_frames)
        return CVM_ERR_FRAME_OVER;
    cap = vm->funcs[idx].num_locals > 16 ? vm->funcs[idx].num_locals : 16;
    f = &vm->frames[vm->frame_count];
    f->slots = calloc(cap, sizeof(uint64_t));
    if (!f->slots)
        return CVM_ERR_HEAP_OVER;
    f->capacity = cap;
    f->return_ip = 0;
    f->func_idx = idx;
    vm->frame_count++;
    for (int i = 0; i < argc && (size_t)i < cap; i++)
        f->slots[i] = args[i];
    vm->ip = vm->funcs[idx].code_off;
    vm->running = 1;
    vm->exit_code = 0;
    while (vm->running) {
        rc = cvm_step(vm);
        if (rc)
            break;
    }
    *ret = vm->exit_code;
    reset_frames(vm);
    return rc;
}

static struct bw_slot *find_slot(struct bw_slot *slots, int max, const char *name)
{
    for (int i = 0; i < max; i++)
        if (slots[i].used && strcmp(slots[i].name, name) == 0)
            return &slots[i];
    return NULL;
}

static struct bw_slot *free_slot(struct bw_slot *slots, int max)
{
    for (int i = 0; i < max; i++)
        if (!slots[i].used)
            return &slots[i];
    return NULL;
}

static void slot_release(struct bw_slot *s)
{
    if (s->sealed) {
        bw_scrub(s->sealed, s->sealed_len);
        free(s->sealed);
    }
    if (s->globals) {
        bw_scrub(s->globals, s->globals_size);
        free(s->globals);
    }
    memset(s, 0, sizeof(*s));
}

int bw_slot_load(struct bw_slot *slots, int max, const char *name, const uint8_t *data,
                 size_t len, char *err, size_t errlen)
{
    struct bw_slot *s = find_slot(slots, max, name);
    CvmState *vm;
    CvmConfig cfg = cvm_config_default();
    int rc;

    vm = cvm_create(&cfg);
    if (!vm) {
        snprintf(err, errlen, "cvm_create failed");
        return -1;
    }
    rc = cvm_load_module(vm, data, len);
    cvm_destroy(vm);
    if (rc != CVM_OK) {
        snprintf(err, errlen, "load rc=%d (%s)", rc, cvm_strerror(rc));
        return -1;
    }
    if (!s)
        s = free_slot(slots, max);
    if (!s) {
        snprintf(err, errlen, "no free slot");
        return -1;
    }
    slot_release(s);
    s->sealed = malloc(len);
    if (!s->sealed) {
        snprintf(err, errlen, "alloc failed");
        return -1;
    }
    memcpy(s->sealed, data, len);
    s->sealed_len = len;
    bw_seal_random_nonce(s->nonce);
    bw_seal(s->sealed, s->sealed_len, s->nonce);
    snprintf(s->name, sizeof(s->name), "%s", name);
    s->used = 1;
    return 0;
}

static int slot_save_globals(struct bw_slot *s, CvmState *vm)
{
    uint8_t *copy = malloc(vm->globals_size ? vm->globals_size : 1);
    if (!copy)
        return -1;
    memcpy(copy, vm->globals, vm->globals_size);
    if (s->globals) {
        bw_scrub(s->globals, s->globals_size);
        free(s->globals);
    }
    s->globals_size = vm->globals_size;
    bw_seal_random_nonce(s->gnonce);
    bw_seal(copy, s->globals_size, s->gnonce);
    s->globals = copy;
    return 0;
}

int bw_slot_call(struct bw_slot *slots, int max, const char *name, const char *func, int argc,
                 uint64_t *args, int64_t *ret, char *err, size_t errlen)
{
    struct bw_slot *s = find_slot(slots, max, name);
    CvmState *vm;
    CvmConfig cfg = cvm_config_default();
    uint8_t *mod = NULL;
    uint32_t idx;
    int rc;

    if (!s) {
        snprintf(err, errlen, "no such slot %s", name);
        return -1;
    }
    mod = malloc(s->sealed_len);
    if (!mod) {
        snprintf(err, errlen, "alloc failed");
        return -1;
    }
    memcpy(mod, s->sealed, s->sealed_len);
    bw_seal(mod, s->sealed_len, s->nonce);
    vm = cvm_create(&cfg);
    if (!vm) {
        bw_scrub(mod, s->sealed_len);
        free(mod);
        snprintf(err, errlen, "cvm_create failed");
        return -1;
    }
    rc = cvm_load_module(vm, mod, s->sealed_len);
    bw_scrub(mod, s->sealed_len);
    free(mod);
    if (rc != CVM_OK) {
        cvm_destroy(vm);
        snprintf(err, errlen, "load rc=%d (%s)", rc, cvm_strerror(rc));
        return -1;
    }
    if (s->globals && s->globals_size == vm->globals_size) {
        memcpy(vm->globals, s->globals, s->globals_size);
        bw_seal(vm->globals, s->globals_size, s->gnonce);
    }
    if (!resolve_func(vm, func, &idx)) {
        slot_save_globals(s, vm);
        cvm_destroy(vm);
        snprintf(err, errlen, "unknown function %s", func);
        return -1;
    }
    if (idx == vm->entry_func) {
        char *argv[64];
        int nargs = 0;
        for (int i = 0; i < argc && nargs < 63; i++)
            argv[nargs++] = (char *)(uintptr_t)args[i];
        argv[nargs] = NULL;
        rc = cvm_set_args(vm, nargs, argv);
        if (rc != CVM_OK) {
            slot_save_globals(s, vm);
            cvm_destroy(vm);
            snprintf(err, errlen, "args rc=%d", rc);
            return -1;
        }
        rc = cvm_run(vm);
        *ret = vm->exit_code;
    } else {
        rc = call_func(vm, idx, argc, args, ret);
    }
    slot_save_globals(s, vm);
    cvm_destroy(vm);
    if (rc != CVM_OK) {
        snprintf(err, errlen, "call rc=%d (%s)", rc, cvm_strerror(rc));
        return -1;
    }
    return 0;
}

int bw_slot_drop(struct bw_slot *slots, int max, const char *name)
{
    struct bw_slot *s = find_slot(slots, max, name);
    if (!s)
        return -1;
    slot_release(s);
    return 0;
}

void bw_slot_destroy_all(struct bw_slot *slots, int max)
{
    for (int i = 0; i < max; i++)
        if (slots[i].used)
            slot_release(&slots[i]);
}

int bw_slot_list(struct bw_slot *slots, int max, FILE *out)
{
    int count = 0;
    for (int i = 0; i < max; i++) {
        if (!slots[i].used)
            continue;
        count++;
        fprintf(out, "slot %s image=%zu globals=%zu sealed=1\n", slots[i].name,
                slots[i].sealed_len, slots[i].globals_size);
    }
    return count;
}
