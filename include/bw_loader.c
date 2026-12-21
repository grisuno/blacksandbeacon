#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "bw_loader.h"

#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

static unsigned long bw_now_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (unsigned long)ts.tv_sec * 1000000000ul + (unsigned long)ts.tv_nsec;
}

static int range_ok(size_t off, size_t size, size_t len)
{
    return off <= len && size <= len - off;
}

static uint8_t *read_fd_all(int fd, size_t *out_len)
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
            cap *= 2;
            buf = realloc(buf, cap);
            if (!buf)
                return NULL;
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

static void bw_print(const char *s, int len)
{
    size_t off = 0;

    if (len < 0)
        len = (int)strlen(s);
    while (off < (size_t)len) {
        ssize_t n = write(1, s + off, (size_t)len - off);
        if (n <= 0)
            break;
        off += (size_t)n;
    }
}

static int bw_read(char *buf, int len)
{
    return (int)read(0, buf, (size_t)len);
}

static void bw_exit(int code)
{
    _exit(code);
}

static unsigned long bw_now_ns_export(void)
{
    return (unsigned long)bw_now_ns();
}

struct bw_bof_sym {
    const char *name;
    void *addr;
};

static const struct bw_bof_sym g_bof_syms[] = {
    {"bw_print", (void *)bw_print},
    {"bw_read", (void *)bw_read},
    {"bw_exit", (void *)bw_exit},
    {"bw_now_ns", (void *)bw_now_ns_export},
    {NULL, NULL},
};

static uintptr_t bw_bof_sym_lookup(const char *name)
{
    for (const struct bw_bof_sym *b = g_bof_syms; b->name; b++)
        if (strcmp(b->name, name) == 0)
            return (uintptr_t)b->addr;
    return 0;
}

void bw_bof_release(struct bw_bof_ctx *ctx)
{
    if (ctx->map)
        munmap(ctx->map, ctx->maplen);
    if (ctx->img) {
        memset(ctx->img, 0, ctx->len);
        free(ctx->img);
    }
    free(ctx->sec_off);
    memset(ctx, 0, sizeof(*ctx));
}

int bw_bof_load(uint8_t *img, size_t len, struct bw_bof_ctx *ctx)
{
    Elf64_Ehdr *eh = (Elf64_Ehdr *)img;
    Elf64_Shdr *sh;
    size_t off = 0, tramp_off;
    int tramp_used = 0;
    int symtab_sec = -1;
    const char *strtab;
    size_t strsz = 0;
    uintptr_t entry = 0, entry_go = 0, entry_main = 0;

    memset(ctx, 0, sizeof(*ctx));
    ctx->img = img;
    ctx->len = len;
    if (len < sizeof(*eh) || memcmp(img, "\x7f" "ELF", 4) != 0 ||
        eh->e_ident[EI_CLASS] != ELFCLASS64 || eh->e_machine != EM_X86_64 ||
        eh->e_type != ET_REL || eh->e_shoff == 0 || eh->e_shnum == 0 ||
        eh->e_shentsize < sizeof(Elf64_Shdr) ||
        !range_ok(eh->e_shoff, (size_t)eh->e_shnum * eh->e_shentsize, len))
        return -10;
    sh = (Elf64_Shdr *)(img + eh->e_shoff);
    ctx->sec_off = calloc(eh->e_shnum, sizeof(size_t));
    if (!ctx->sec_off)
        return -11;
    for (int i = 0; i < eh->e_shnum; i++) {
        size_t a;
        if (!(sh[i].sh_flags & SHF_ALLOC))
            continue;
        if (sh[i].sh_flags & SHF_EXECINSTR)
            off = (off + 0xfff) & ~(size_t)0xfff;
        a = sh[i].sh_addralign ? sh[i].sh_addralign : 1;
        if (a & (a - 1))
            return -13;
        off = (off + a - 1) & ~(a - 1);
        ctx->sec_off[i] = off;
        if (sh[i].sh_size > SIZE_MAX - off)
            return -13;
        off += sh[i].sh_size;
        if (sh[i].sh_flags & SHF_EXECINSTR)
            off = (off + 0xfff) & ~(size_t)0xfff;
        if (off > SIZE_MAX / 2)
            return -13;
    }
    tramp_off = (off + 0xfff) & ~(size_t)0xfff;
    off = tramp_off + 16 * 16;
    ctx->maplen = (off + 0xfff) & ~(size_t)0xfff;
    if (!ctx->maplen)
        ctx->maplen = 0x1000;
    ctx->map = mmap(NULL, ctx->maplen, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (ctx->map == MAP_FAILED) {
        ctx->map = NULL;
        return -12;
    }
    for (int i = 0; i < eh->e_shnum; i++) {
        if (!(sh[i].sh_flags & SHF_ALLOC) || sh[i].sh_type == SHT_NOBITS || !sh[i].sh_size)
            continue;
        if (!range_ok(sh[i].sh_offset, sh[i].sh_size, len))
            return -13;
        memcpy(ctx->map + ctx->sec_off[i], img + sh[i].sh_offset, sh[i].sh_size);
    }
    for (int i = 0; i < eh->e_shnum; i++)
        if (sh[i].sh_type == SHT_SYMTAB) {
            symtab_sec = i;
            break;
        }
    if (symtab_sec < 0 || sh[symtab_sec].sh_link >= eh->e_shnum)
        return -14;
    if (!range_ok(sh[symtab_sec].sh_offset, sh[symtab_sec].sh_size, len) ||
        !range_ok(sh[sh[symtab_sec].sh_link].sh_offset, sh[sh[symtab_sec].sh_link].sh_size, len))
        return -14;
    strtab = (const char *)img + sh[sh[symtab_sec].sh_link].sh_offset;
    strsz = sh[sh[symtab_sec].sh_link].sh_size;
    {
        Elf64_Sym *sym = (Elf64_Sym *)(img + sh[symtab_sec].sh_offset);
        size_t nsym = sh[symtab_sec].sh_size / sizeof(Elf64_Sym);
        for (size_t k = 0; k < nsym; k++) {
            const char *name;
            uintptr_t addr;
            if (sym[k].st_name >= strsz || sym[k].st_shndx == SHN_UNDEF ||
                sym[k].st_shndx >= eh->e_shnum || ELF64_ST_TYPE(sym[k].st_info) != STT_FUNC)
                continue;
            if (!(sh[sym[k].st_shndx].sh_flags & SHF_ALLOC) ||
                sym[k].st_value >= sh[sym[k].st_shndx].sh_size)
                continue;
            name = strtab + sym[k].st_name;
            addr = (uintptr_t)(ctx->map + ctx->sec_off[sym[k].st_shndx] + sym[k].st_value);
            if (!strcmp(name, "bw_bof_main") && !entry)
                entry = addr;
            else if (!strcmp(name, "go"))
                entry_go = addr;
            else if (!strcmp(name, "main"))
                entry_main = addr;
        }
    }
    if (!entry)
        entry = entry_go ? entry_go : entry_main;
    if (!entry)
        return -15;
    ctx->entry = entry;
    for (int i = 0; i < eh->e_shnum; i++) {
        Elf64_Rela *rel;
        size_t nrel, nsym;
        Elf64_Sym *sym;
        const char *rel_strtab;
        size_t rel_strsz;
        if (sh[i].sh_type != SHT_RELA || sh[i].sh_info >= eh->e_shnum ||
            sh[i].sh_link >= eh->e_shnum || !range_ok(sh[i].sh_offset, sh[i].sh_size, len))
            continue;
        if (!range_ok(sh[sh[i].sh_link].sh_offset, sh[sh[i].sh_link].sh_size, len) ||
            sh[sh[i].sh_link].sh_link >= eh->e_shnum ||
            !range_ok(sh[sh[sh[i].sh_link].sh_link].sh_offset,
                      sh[sh[sh[i].sh_link].sh_link].sh_size, len))
            continue;
        rel = (Elf64_Rela *)(img + sh[i].sh_offset);
        nrel = sh[i].sh_size / sizeof(Elf64_Rela);
        sym = (Elf64_Sym *)(img + sh[sh[i].sh_link].sh_offset);
        nsym = sh[sh[i].sh_link].sh_size / sizeof(Elf64_Sym);
        rel_strtab = (const char *)img + sh[sh[sh[i].sh_link].sh_link].sh_offset;
        rel_strsz = sh[sh[sh[i].sh_link].sh_link].sh_size;
        for (size_t k = 0; k < nrel; k++) {
            uint32_t si = (uint32_t)(rel[k].r_info >> 32);
            uint32_t rt = ELF64_R_TYPE(rel[k].r_info);
            uintptr_t place;
            uintptr_t symaddr = 0;
            size_t width = rt == R_X86_64_64 ? 8 : 4;
            if (si >= nsym || rel[k].r_offset > sh[sh[i].sh_info].sh_size ||
                width > sh[sh[i].sh_info].sh_size - rel[k].r_offset)
                return -17;
            if (!(sh[sh[i].sh_info].sh_flags & SHF_ALLOC))
                return -17;
            place = (uintptr_t)(ctx->map + ctx->sec_off[sh[i].sh_info] + rel[k].r_offset);
            if (si) {
                if (sym[si].st_name >= rel_strsz)
                    return -17;
                if (sym[si].st_shndx == SHN_UNDEF) {
                    symaddr = bw_bof_sym_lookup(rel_strtab + sym[si].st_name);
                    if (!symaddr) {
                        fprintf(stderr, "bw_launch: bof unresolved symbol %s\n",
                                rel_strtab + sym[si].st_name);
                        return -16;
                    }
                } else if (sym[si].st_shndx < eh->e_shnum) {
                    if (!(sh[sym[si].st_shndx].sh_flags & SHF_ALLOC) ||
                        sym[si].st_value > sh[sym[si].st_shndx].sh_size)
                        return -17;
                    symaddr = (uintptr_t)(ctx->map + ctx->sec_off[sym[si].st_shndx] + sym[si].st_value);
                } else if (sym[si].st_shndx < SHN_LORESERVE) {
                    return -17;
                } else {
                    symaddr = (uintptr_t)sym[si].st_value;
                }
            }
            switch (rt) {
            case R_X86_64_64:
                *(uint64_t *)place = (uint64_t)(symaddr + (uintptr_t)rel[k].r_addend);
                break;
            case R_X86_64_PC32:
            case R_X86_64_PLT32: {
                int64_t disp = (int64_t)symaddr + rel[k].r_addend - (int64_t)place;
                if (disp < INT32_MIN || disp > INT32_MAX) {
                    uint8_t *tr;
                    if (tramp_used >= 16) {
                        fprintf(stderr, "bw_launch: bof trampoline pool exhausted\n");
                        return -16;
                    }
                    tr = ctx->map + tramp_off + (size_t)tramp_used * 16;
                    tramp_used++;
                    tr[0] = 0x48;
                    tr[1] = 0xB8;
                    memcpy(tr + 2, &symaddr, 8);
                    tr[10] = 0xFF;
                    tr[11] = 0xE0;
                    disp = (int64_t)(uintptr_t)tr + rel[k].r_addend - (int64_t)place;
                }
                *(uint32_t *)place = (uint32_t)(int32_t)disp;
                break;
            }
            case R_X86_64_32: {
                int64_t v = (int64_t)symaddr + rel[k].r_addend;
                if (v < 0 || v > (int64_t)UINT32_MAX) {
                    fprintf(stderr, "bw_launch: bof R_X86_64_32 out of range "
                                    "(build the BOF with -fPIC)\n");
                    return -16;
                }
                *(uint32_t *)place = (uint32_t)v;
                break;
            }
            case R_X86_64_32S: {
                int64_t v = (int64_t)symaddr + rel[k].r_addend;
                if (v < INT32_MIN || v > INT32_MAX) {
                    fprintf(stderr, "bw_launch: bof R_X86_64_32S out of range "
                                    "(build the BOF with -fPIC)\n");
                    return -16;
                }
                *(int32_t *)place = (int32_t)v;
                break;
            }
            default:
                fprintf(stderr, "bw_launch: bof unsupported reloc type %u\n", rt);
                return -16;
            }
        }
    }
    for (int i = 0; i < eh->e_shnum; i++) {
        uintptr_t start, end;
        if (!(sh[i].sh_flags & SHF_ALLOC) || !(sh[i].sh_flags & SHF_EXECINSTR) || !sh[i].sh_size)
            continue;
        start = (uintptr_t)(ctx->map + ctx->sec_off[i]) & ~(uintptr_t)0xfff;
        end = ((uintptr_t)(ctx->map + ctx->sec_off[i] + sh[i].sh_size) + 0xfff) & ~(uintptr_t)0xfff;
        if (mprotect((void *)start, end - start, PROT_READ | PROT_EXEC) != 0) {
            fprintf(stderr, "bw_launch: bof mprotect failed: %s\n", strerror(errno));
            return -16;
        }
    }
    if (tramp_used) {
        uintptr_t start = (uintptr_t)(ctx->map + tramp_off) & ~(uintptr_t)0xfff;
        uintptr_t end = ((uintptr_t)(ctx->map + tramp_off + (size_t)tramp_used * 16) + 0xfff) &
                        ~(uintptr_t)0xfff;
        if (mprotect((void *)start, end - start, PROT_READ | PROT_EXEC) != 0) {
            fprintf(stderr, "bw_launch: bof trampoline mprotect failed: %s\n", strerror(errno));
            return -16;
        }
    }
    return 0;
}

int bw_bof_load_file(const char *path, struct bw_bof_ctx *ctx)
{
    int fd = open(path, O_RDONLY);
    size_t len = 0;
    uint8_t *buf;
    int rc;
    if (fd < 0)
        return -1;
    buf = read_fd_all(fd, &len);
    close(fd);
    rc = bw_bof_load(buf, len, ctx);
    if (rc < 0)
        bw_bof_release(ctx);
    return rc;
}

int bw_bof_invoke(struct bw_bof_ctx *ctx, int argc, char **argv)
{
    int (*fn)(int, char **) = (void *)ctx->entry;
    return fn(argc, argv);
}


static char g_elf_error[96];

static void bw_elf_set_error(const char *why)
{
    snprintf(g_elf_error, sizeof(g_elf_error), "%s", why);
}

const char *bw_elf_last_error(void)
{
    return g_elf_error;
}

#define ELF_FAIL(why) do { bw_elf_set_error(why); return -1; } while (0)

int bw_elf_load(int fd, uintptr_t *entry_out, uintptr_t *sp_out)
{
    size_t len = 0;
    uint8_t *img = read_fd_all(fd, &len);
    Elf64_Ehdr *eh;
    uintptr_t base = 0, span = 0;
    int is_exec;
    int i;
    uint8_t *stack;
    uintptr_t sp, top, load_base;

    if (!img)
        ELF_FAIL("alloc-failed");
    if (len < sizeof(Elf64_Ehdr) || memcmp(img, "\x7f" "ELF", 4) != 0) {
        fprintf(stderr, "bw_launch: reflect: not ELF\n");
        ELF_FAIL("not-elf");
    }
    eh = (Elf64_Ehdr *)img;
    if (eh->e_ident[EI_CLASS] != ELFCLASS64 || eh->e_machine != EM_X86_64)
        ELF_FAIL("bad-elf-class");
    if (eh->e_phentsize < sizeof(Elf64_Phdr) ||
        !range_ok(eh->e_phoff, (size_t)eh->e_phnum * eh->e_phentsize, len))
        ELF_FAIL("phdr-bounds");
    is_exec = eh->e_type == ET_EXEC;
    if (!is_exec) {
        for (i = 0; i < eh->e_phnum; i++) {
            Elf64_Phdr *ph = (Elf64_Phdr *)(img + eh->e_phoff + (size_t)i * eh->e_phentsize);
            if (ph->p_type != PT_LOAD)
                continue;
            if (ph->p_filesz > ph->p_memsz)
                ELF_FAIL("segment-bounds");
            if (ph->p_memsz > UINTPTR_MAX - ph->p_vaddr)
                ELF_FAIL("segment-bounds");
            if (ph->p_vaddr + ph->p_memsz > span)
                span = ph->p_vaddr + ph->p_memsz;
        }
        if (span > UINTPTR_MAX - 0xfff)
            ELF_FAIL("segment-bounds");
        span = (span + 0xfff) & ~(uintptr_t)0xfff;
        if (!span)
            ELF_FAIL("load-failed");
        base = (uintptr_t)mmap(NULL, span, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (base == (uintptr_t)MAP_FAILED)
            ELF_FAIL("reserve-failed");
    }
    for (i = 0; i < eh->e_phnum; i++) {
        Elf64_Phdr *ph = (Elf64_Phdr *)(img + eh->e_phoff + (size_t)i * eh->e_phentsize);
        uintptr_t seg, seglen;
        int flags;
        if (ph->p_type != PT_LOAD || !ph->p_memsz)
            continue;
        if (ph->p_filesz > ph->p_memsz || ph->p_vaddr > UINTPTR_MAX - (is_exec ? 0 : base) ||
            ph->p_memsz > UINTPTR_MAX - (ph->p_vaddr & 0xfff) - 0xfff)
            ELF_FAIL("segment-bounds");
        seg = (is_exec ? 0 : base) + (ph->p_vaddr & ~(uintptr_t)0xfff);
        seglen = (ph->p_memsz + (ph->p_vaddr & 0xfff) + 0xfff) & ~(uintptr_t)0xfff;
        flags = MAP_PRIVATE | MAP_ANONYMOUS | (is_exec ? MAP_FIXED_NOREPLACE : MAP_FIXED);
        if (mmap((void *)seg, seglen, PROT_READ | PROT_WRITE, flags, -1, 0) == MAP_FAILED)
            ELF_FAIL("segment-map-conflict");
    }
    for (i = 0; i < eh->e_phnum; i++) {
        Elf64_Phdr *ph = (Elf64_Phdr *)(img + eh->e_phoff + (size_t)i * eh->e_phentsize);
        uintptr_t seg, seglen;
        int prot = 0;
        if (ph->p_type != PT_LOAD || !ph->p_memsz)
            continue;
        seg = (is_exec ? 0 : base) + (ph->p_vaddr & ~(uintptr_t)0xfff);
        seglen = (ph->p_memsz + (ph->p_vaddr & 0xfff) + 0xfff) & ~(uintptr_t)0xfff;
        if (ph->p_filesz > ph->p_memsz)
            ELF_FAIL("segment-bounds");
        if (ph->p_filesz) {
            if (!range_ok(ph->p_offset, ph->p_filesz, len))
                ELF_FAIL("segment-bounds");
            memcpy((void *)((is_exec ? 0 : base) + ph->p_vaddr), img + ph->p_offset, ph->p_filesz);
        }
        if (ph->p_flags & PF_R)
            prot |= PROT_READ;
        if (ph->p_flags & PF_W)
            prot |= PROT_WRITE;
        if (ph->p_flags & PF_X)
            prot |= PROT_EXEC;
        if (mprotect((void *)seg, seglen, prot) != 0)
            ELF_FAIL("segment-mprotect");
    }
    load_base = is_exec ? 0 : base;
    uintptr_t phdr_addr = 0;
    {
        for (i = 0; i < eh->e_phnum; i++) {
            Elf64_Phdr *ph = (Elf64_Phdr *)(img + eh->e_phoff + (size_t)i * eh->e_phentsize);
            if (ph->p_type == PT_LOAD && (uint64_t)eh->e_phoff >= ph->p_offset &&
                (uint64_t)eh->e_phoff - ph->p_offset < ph->p_filesz) {
                phdr_addr = load_base + ph->p_vaddr + (uintptr_t)(eh->e_phoff - ph->p_offset);
                break;
            }
        }
    }
    if (!is_exec) {
        for (i = 0; i < eh->e_phnum; i++) {
            Elf64_Phdr *ph = (Elf64_Phdr *)(img + eh->e_phoff + (size_t)i * eh->e_phentsize);
            if (ph->p_type != PT_DYNAMIC || ph->p_filesz > ph->p_memsz ||
                !range_ok(ph->p_offset, ph->p_filesz, len))
                continue;
            Elf64_Dyn *dyn = (Elf64_Dyn *)(load_base + ph->p_vaddr);
            Elf64_Rela *rela = NULL;
            size_t relasz = 0, relaent = sizeof(Elf64_Rela);
            size_t maxdyn = ph->p_memsz / sizeof(Elf64_Dyn);
            int terminated = 0;
            for (size_t di = 0; di < maxdyn; di++) {
                Elf64_Dyn *d = &dyn[di];
                if (d->d_tag == DT_NULL) {
                    terminated = 1;
                    break;
                }
                if (d->d_tag == DT_RELA)
                    rela = (Elf64_Rela *)(load_base + d->d_un.d_ptr);
                else if (d->d_tag == DT_RELASZ)
                    relasz = (size_t)d->d_un.d_val;
                else if (d->d_tag == DT_RELAENT && d->d_un.d_val)
                    relaent = (size_t)d->d_un.d_val;
            }
            if (!terminated)
                ELF_FAIL("dynamic-unbounded");
            if (rela && relaent == sizeof(Elf64_Rela) &&
                (uintptr_t)rela >= base && (uintptr_t)rela - base <= span &&
                relasz <= span - ((uintptr_t)rela - base))
                for (size_t o = 0; o + relaent <= relasz; o += relaent) {
                    Elf64_Rela *r = (Elf64_Rela *)((uint8_t *)rela + o);
                    if (ELF64_R_TYPE(r->r_info) == R_X86_64_RELATIVE && r->r_offset < span)
                        *(uint64_t *)(load_base + r->r_offset) = (uint64_t)(load_base + r->r_addend);
                }
        }
    }
    if (!is_exec && eh->e_entry >= span)
        ELF_FAIL("entry-bounds");
    *entry_out = load_base + eh->e_entry;
    {
        uint16_t phentsize = eh->e_phentsize;
        uint16_t phnum = eh->e_phnum;
        memset(img, 0, len);
        free(img);
        stack = mmap(NULL, 1 << 20, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (stack == MAP_FAILED)
            ELF_FAIL("stack-mmap");
        top = (uintptr_t)(stack + (1 << 20));
        sp = ((top - 512) & ~(uintptr_t)0xf) - 8;
        {
            uint64_t *w = (uint64_t *)sp;
            char *name = (char *)(top - 32);
            static const char nm[] = "bw";
            memcpy(name, nm, sizeof(nm));
            w[0] = 1;
            w[1] = (uint64_t)(uintptr_t)name;
            w[2] = 0;
            w[3] = 0;
            w[4] = AT_PAGESZ;
            w[5] = 4096;
            w[6] = AT_ENTRY;
            w[7] = (uint64_t)*entry_out;
            w[8] = AT_PHDR;
            w[9] = (uint64_t)phdr_addr;
            w[10] = AT_PHENT;
            w[11] = phentsize;
            w[12] = AT_PHNUM;
            w[13] = phnum;
            w[14] = AT_RANDOM;
            w[15] = (uint64_t)(uintptr_t)(top - 64);
            w[16] = AT_EXECFN;
            w[17] = (uint64_t)(uintptr_t)name;
            w[18] = AT_PLATFORM;
            w[19] = (uint64_t)(uintptr_t)(top - 48);
            w[20] = AT_NULL;
            w[21] = 0;
            memcpy((char *)(top - 48), "x86_64", 7);
            for (int k = 0; k < 16; k++)
                ((uint8_t *)(top - 64))[k] = (uint8_t)(bw_now_ns() >> (k & 7));
        }
    }
    *sp_out = sp;
    return 0;
}

