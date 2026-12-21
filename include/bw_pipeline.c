#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "bw_pipeline.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include "bw_io.h"

int minigcc_main(int argc, char **argv);
int ld_main(int argc, char **argv);

static int wait_child(pid_t pid, int *status)
{
    int st;
    while (waitpid(pid, &st, 0) < 0) {
        if (errno != EINTR)
            return -1;
    }
    *status = st;
    return 0;
}

static int run_tool(int (*fn)(int, char **), int argc, char **argv, int out_fd, int err_fd)
{
    pid_t pid = fork();
    int st = 0;
    if (pid < 0)
        return -1;
    if (pid == 0) {
        if (out_fd >= 0)
            dup2(out_fd, 1);
        if (err_fd >= 0)
            dup2(err_fd, 2);
        else if (err_fd == -2) {
            int nfd = open("/dev/null", O_WRONLY);
            if (nfd >= 0) {
                dup2(nfd, 1);
                dup2(nfd, 2);
                close(nfd);
            }
        }
        {
            int rc = fn(argc, argv);
            fflush(NULL);
            _exit(rc & 0xff);
        }
    }
    if (wait_child(pid, &st) < 0)
        return -1;
    if (WIFEXITED(st))
        return WEXITSTATUS(st);
    return 128 + WTERMSIG(st);
}

static int run_ld(int in_fd, int out_fd, const char *fmt, int err_fd)
{
    char in[64], out[64];
    char *argv[8];
    int k = 0;
    snprintf(in, sizeof(in), "/proc/self/fd/%d", in_fd);
    snprintf(out, sizeof(out), "/proc/self/fd/%d", out_fd);
    argv[k++] = (char *)"ld";
    argv[k++] = (char *)"-f";
    argv[k++] = (char *)fmt;
    argv[k++] = (char *)"-o";
    argv[k++] = out;
    argv[k++] = in;
    argv[k++] = NULL;
    return run_tool(ld_main, k - 1, argv, -1, err_fd);
}

int bw_pipeline_compile(const uint8_t *src, size_t srclen, struct bw_compile *out)
{
    int src_fd = -1, asm_fd = -1, cvm_fd = -1, elf_fd = -1, err_fd = -1;
    int rc = -1;

    memset(out, 0, sizeof(*out));
    src_fd = bw_memfd_new("data");
    asm_fd = bw_memfd_new("data");
    cvm_fd = bw_memfd_new("data");
    elf_fd = bw_memfd_new("data");
    err_fd = bw_memfd_new("data");
    if (src_fd < 0 || asm_fd < 0 || cvm_fd < 0 || elf_fd < 0 || err_fd < 0)
        goto done;
    if (bw_write_all(src_fd, src, srclen) != 0)
        goto done;
    {
        char path[64];
        char *argv[3];
        snprintf(path, sizeof(path), "/proc/self/fd/%d", src_fd);
        argv[0] = (char *)"minigcc";
        argv[1] = path;
        argv[2] = NULL;
        rc = run_tool(minigcc_main, 2, argv, asm_fd, err_fd);
        if (rc)
            goto done;
    }
    rc = run_ld(asm_fd, cvm_fd, "cvm", err_fd);
    if (rc)
        goto done;
    run_ld(asm_fd, elf_fd, "elf", -2);
    out->src = bw_read_fd_all(src_fd, &out->src_len);
    out->asm_text = bw_read_fd_all(asm_fd, &out->asm_len);
    out->cvm = bw_read_fd_all(cvm_fd, &out->cvm_len);
    out->elf = bw_read_fd_all(elf_fd, &out->elf_len);
    rc = (out->src && out->asm_text && out->cvm) ? 0 : -1;

done:
    if (rc && err_fd >= 0) {
        size_t err_len = 0;
        uint8_t *msg = bw_read_fd_all(err_fd, &err_len);
        if (msg) {
            size_t n = err_len < sizeof(out->err) - 1 ? err_len : sizeof(out->err) - 1;
            memcpy(out->err, msg, n);
            out->err[n] = 0;
            for (size_t i = 0; i < n; i++)
                if (out->err[i] == '\n' || out->err[i] == '\r')
                    out->err[i] = ' ';
            free(msg);
        }
    }
    if (src_fd >= 0)
        close(src_fd);
    if (asm_fd >= 0)
        close(asm_fd);
    if (cvm_fd >= 0)
        close(cvm_fd);
    if (elf_fd >= 0)
        close(elf_fd);
    if (err_fd >= 0)
        close(err_fd);
    if (rc)
        bw_compile_free(out);
    return rc;
}

void bw_compile_free(struct bw_compile *c)
{
    char err[sizeof(c->err)];
    memcpy(err, c->err, sizeof(err));
    if (c->src) {
        memset(c->src, 0, c->src_len);
        free(c->src);
    }
    if (c->asm_text) {
        memset(c->asm_text, 0, c->asm_len);
        free(c->asm_text);
    }
    if (c->cvm) {
        memset(c->cvm, 0, c->cvm_len);
        free(c->cvm);
    }
    if (c->elf) {
        memset(c->elf, 0, c->elf_len);
        free(c->elf);
    }
    memset(c, 0, sizeof(*c));
    memcpy(c->err, err, sizeof(err));
}
