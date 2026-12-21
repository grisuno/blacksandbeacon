#ifndef BW_STEALTH_H
#define BW_STEALTH_H

#include <stddef.h>
#include <stdint.h>

long bw_sc0(long nr);
long bw_sc1(long nr, long a);
long bw_sc2(long nr, long a, long b);
long bw_sc3(long nr, long a, long b, long c);
long bw_sc4(long nr, long a, long b, long c, long d);
long bw_sc5(long nr, long a, long b, long c, long d, long e);
long bw_sc6(long nr, long a, long b, long c, long d, long e, long f);

int bw_getrandom(void *buf, size_t len);
void bw_scrub(void *p, size_t n);

int bw_harden_process(void);
void bw_wipe_environ(void);
void bw_masquerade(const char *name, char *argv0);
int bw_traced(void);
void bw_self_delete(void);
void bw_panic(void) __attribute__((noreturn));

void bw_seal_init(void);
void bw_chacha20_xor(uint8_t *p, size_t n, const uint8_t key[32], const uint8_t nonce[12]);
void bw_seal(uint8_t *p, size_t n, const uint8_t nonce[8]);
void bw_seal_random_nonce(uint8_t nonce[8]);
void bw_sleep_ms(unsigned ms);

#endif
