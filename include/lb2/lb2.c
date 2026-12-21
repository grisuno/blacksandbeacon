#include "lb2.h"
#include "api.h"
#include "sha2.h"
#include "randombytes.h"
#include "aes.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern int curve25519_donna(uint8_t *mypublic, const uint8_t *secret, const uint8_t *basepoint);

static const uint8_t LB2_X25519_BASE[32] = {9};

static uint64_t put_be64(uint8_t *p, uint64_t v) {
    for (int i = 7; i >= 0; --i) { p[i] = (uint8_t)(v & 0xffu); v >>= 8; }
    return 0;
}
static uint64_t get_be64(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v = (v << 8) | p[i];
    return v;
}
static uint32_t get_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}
static void put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v;
}

static const char B64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
static size_t base64_encode(const uint8_t *in, size_t len, char *out, size_t out_cap) {
    size_t need = ((len + 2) / 3) * 4;
    if (!out || out_cap < need + 1) return 0;
    size_t oi = 0, i = 0;
    while (i + 3 <= len) {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8) | in[i + 2];
        out[oi++] = B64[(v >> 18) & 63];
        out[oi++] = B64[(v >> 12) & 63];
        out[oi++] = B64[(v >> 6) & 63];
        out[oi++] = B64[v & 63];
        i += 3;
    }
    if (len - i == 1) {
        uint32_t v = ((uint32_t)in[i] << 16);
        out[oi++] = B64[(v >> 18) & 63]; out[oi++] = B64[(v >> 12) & 63];
        out[oi++] = '='; out[oi++] = '=';
    } else if (len - i == 2) {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8);
        out[oi++] = B64[(v >> 18) & 63]; out[oi++] = B64[(v >> 12) & 63];
        out[oi++] = B64[(v >> 6) & 63]; out[oi++] = '=';
    }
    out[oi] = '\0';
    return oi;
}
static int b64_val(int c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}
static int base64_decode(const char *in, size_t len, uint8_t *out, size_t out_cap, size_t *out_len) {
    uint32_t acc = 0; int bits = 0; size_t oi = 0;
    for (size_t i = 0; i < len; ++i) {
        int c = (unsigned char)in[i];
        if (c == '=' || c == '\r' || c == '\n' || c == ' ' || c == '\t') continue;
        int v = b64_val(c);
        if (v < 0) return -1;
        acc = (acc << 6) | (uint32_t)v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            if (oi >= out_cap) return -1;
            out[oi++] = (uint8_t)((acc >> bits) & 0xffu);
        }
    }
    *out_len = oi;
    return 0;
}

static int json_string_field(const char *json, size_t len, const char *key, const char **val, size_t *val_len) {
    size_t klen = strlen(key);
    char pat[128];
    if (klen + 3 >= sizeof(pat)) return -1;
    pat[0] = '"'; memcpy(pat + 1, key, klen); pat[klen + 1] = '"'; pat[klen + 2] = '\0';
    for (size_t i = 0; i + klen + 2 <= len; ++i) {
        if (memcmp(json + i, pat, klen + 2) != 0) continue;
        size_t p = i + klen + 2;
        while (p < len && (json[p] == ' ' || json[p] == '\t' || json[p] == '\r' || json[p] == '\n')) ++p;
        if (p >= len || json[p] != ':') continue;
        ++p;
        while (p < len && (json[p] == ' ' || json[p] == '\t' || json[p] == '\r' || json[p] == '\n')) ++p;
        if (p >= len || json[p] != '"') return -1;
        ++p;
        size_t start = p;
        while (p < len && json[p] != '"') {
            if (json[p] == '\\') return -1;
            ++p;
        }
        if (p >= len) return -1;
        *val = json + start; *val_len = p - start;
        return 0;
    }
    return -1;
}

int lb2_json_field(const char *json, size_t len, const char *key, const char **val, size_t *val_len) {
    return json_string_field(json, len, key, val, val_len);
}

static int json_field_equals(const char *json, size_t len, const char *key, const char *expected) {
    const char *v; size_t vl;
    if (json_string_field(json, len, key, &v, &vl) != 0) return 0;
    return vl == strlen(expected) && memcmp(v, expected, vl) == 0;
}

/* --- AES-256-GCM using tiny-AES-c block primitive --- */
static void ghash_mul(uint8_t *x, const uint8_t *y) {
    uint8_t z[16] = {0};
    uint8_t v[16];
    memcpy(v, y, 16);
    for (int i = 0; i < 128; ++i) {
        if ((x[i >> 3] & (1u << (7 - (i & 7)))) != 0) {
            for (int j = 0; j < 16; ++j) z[j] ^= v[j];
        }
        int lsb = v[15] & 1;
        for (int j = 15; j > 0; --j) v[j] = (uint8_t)((v[j] >> 1) | ((v[j - 1] & 1) << 7));
        v[0] >>= 1;
        if (lsb) v[0] ^= 0xe1;
    }
    memcpy(x, z, 16);
}
static void ghash_chunk(uint8_t *y, const uint8_t *h, const uint8_t *data, size_t len) {
    uint8_t block[16];
    while (len > 0) {
        size_t take = len < 16 ? len : 16;
        memset(block, 0, 16);
        memcpy(block, data, take);
        for (int i = 0; i < 16; ++i) y[i] ^= block[i];
        ghash_mul(y, h);
        data += take; len -= take;
    }
}
static void aes_block(const struct AES_ctx *ctx, const uint8_t in[16], uint8_t out[16]) {
    memcpy(out, in, 16);
    AES_ECB_encrypt(ctx, out);
}
static void aes_gcm_tag(const uint8_t key[32], const uint8_t nonce[12],
                        const uint8_t *aad, size_t aad_len,
                        const uint8_t *ct, size_t ct_len, uint8_t tag[16]) {
    struct AES_ctx ctx;
    AES_init_ctx(&ctx, key);
    uint8_t h[16] = {0}, ej0[16], y[16] = {0}, j0[16];
    aes_block(&ctx, h, h);
    memcpy(j0, nonce, 12); j0[12] = 0; j0[13] = 0; j0[14] = 0; j0[15] = 1;
    aes_block(&ctx, j0, ej0);
    if (aad_len) ghash_chunk(y, h, aad, aad_len);
    if (ct_len) ghash_chunk(y, h, ct, ct_len);
    uint8_t lens[16];
    put_be64(lens, (uint64_t)aad_len * 8);
    put_be64(lens + 8, (uint64_t)ct_len * 8);
    for (int i = 0; i < 16; ++i) y[i] ^= lens[i];
    ghash_mul(y, h);
    for (int i = 0; i < 16; ++i) tag[i] = (uint8_t)(ej0[i] ^ y[i]);
}
static void aes_gcm_ctr(const uint8_t key[32], const uint8_t nonce[12],
                        const uint8_t *in, uint8_t *out, size_t len) {
    struct AES_ctx ctx;
    AES_init_ctx(&ctx, key);
    uint8_t ctr[16], ks[16];
    memcpy(ctr, nonce, 12);
    uint32_t c = 2;
    size_t off = 0;
    while (off < len) {
        put_be32(ctr + 12, c++);
        aes_block(&ctx, ctr, ks);
        size_t take = len - off < 16 ? len - off : 16;
        for (size_t i = 0; i < take; ++i) out[off + i] = (uint8_t)(in[off + i] ^ ks[i]);
        off += take;
    }
}
static int aes_gcm_encrypt(const uint8_t key[32], const uint8_t nonce[12],
                           const uint8_t *aad, size_t aad_len,
                           const uint8_t *pt, size_t pt_len,
                           uint8_t *ct, uint8_t tag[16]) {
    aes_gcm_ctr(key, nonce, pt, ct, pt_len);
    aes_gcm_tag(key, nonce, aad, aad_len, ct, pt_len, tag);
    return 0;
}
static int ct_equal(const uint8_t *a, const uint8_t *b, size_t n) {
    uint8_t d = 0;
    for (size_t i = 0; i < n; ++i) d |= (uint8_t)(a[i] ^ b[i]);
    return d == 0;
}
static int aes_gcm_decrypt(const uint8_t key[32], const uint8_t nonce[12],
                           const uint8_t *aad, size_t aad_len,
                           const uint8_t *ct, size_t ct_len,
                           const uint8_t tag[16], uint8_t *pt) {
    uint8_t expected[16];
    aes_gcm_tag(key, nonce, aad, aad_len, ct, ct_len, expected);
    if (!ct_equal(tag, expected, 16)) return -1;
    aes_gcm_ctr(key, nonce, ct, pt, ct_len);
    return 0;
}

static void hmac_sha256(const uint8_t *key, size_t key_len,
                        const uint8_t *msg, size_t msg_len, uint8_t out[32]) {
    uint8_t k[64];
    memset(k, 0, sizeof(k));
    if (key_len > 64) sha256(k, key, key_len);
    else if (key_len) memcpy(k, key, key_len);
    size_t inner_len = 64 + msg_len;
    uint8_t *inner = (uint8_t *)malloc(inner_len ? inner_len : 1);
    if (!inner) return;
    for (int i = 0; i < 64; ++i) inner[i] = (uint8_t)(k[i] ^ 0x36);
    if (msg_len) memcpy(inner + 64, msg, msg_len);
    uint8_t inner_hash[32];
    sha256(inner_hash, inner, inner_len);
    free(inner);
    uint8_t outer[64 + 32];
    for (int i = 0; i < 64; ++i) outer[i] = (uint8_t)(k[i] ^ 0x5c);
    memcpy(outer + 64, inner_hash, 32);
    sha256(out, outer, sizeof(outer));
}

static int derive_session_keys(const uint8_t shared_x[32], const uint8_t shared_m[32],
                               const char *hello, size_t hello_len,
                               const char *reply, size_t reply_len,
                               lb2_session_keys_t *keys) {
    static const char *HELLO_DOMAIN = "lazybeacon/2 hello";
    static const char *REPLY_DOMAIN = "lazybeacon/2 reply";
    static const char *KEY_INFO = "lazybeacon/2 session keys";
    size_t td_h_len = strlen(HELLO_DOMAIN), td_r_len = strlen(REPLY_DOMAIN), ki_len = strlen(KEY_INFO);
    size_t th_len = td_h_len + 1 + hello_len + 1 + td_r_len + 1 + reply_len;
    uint8_t *tb = (uint8_t *)malloc(th_len);
    if (!tb) return -1;
    size_t o = 0;
    memcpy(tb + o, HELLO_DOMAIN, td_h_len); o += td_h_len;
    tb[o++] = 0;
    memcpy(tb + o, hello, hello_len); o += hello_len;
    tb[o++] = 0;
    memcpy(tb + o, REPLY_DOMAIN, td_r_len); o += td_r_len;
    tb[o++] = 0;
    memcpy(tb + o, reply, reply_len); o += reply_len;
    sha256(keys->transcript_hash, tb, th_len);
    free(tb);

    uint8_t ikm[64];
    memcpy(ikm, shared_x, 32);
    memcpy(ikm + 32, shared_m, 32);
    uint8_t prk[32];
    hmac_sha256(keys->transcript_hash, 32, ikm, 64, prk);

    size_t info_len = ki_len + 1 + hello_len + reply_len;
    uint8_t *info = (uint8_t *)malloc(info_len + 64);
    if (!info) return -1;
    size_t io = 0;
    memcpy(info + io, KEY_INFO, ki_len); io += ki_len;
    info[io++] = 0;
    memcpy(info + io, hello, hello_len); io += hello_len;
    memcpy(info + io, reply, reply_len); io += reply_len;

    uint8_t t[32];
    uint8_t *msg = (uint8_t *)malloc(info_len + 64);
    if (!msg) { free(info); return -1; }
    memcpy(msg, info, info_len);
    msg[info_len] = 0x01;
    hmac_sha256(prk, 32, msg, info_len + 1, t);
    memcpy(keys->beacon_to_c2, t, 32);
    memcpy(msg, t, 32);
    memcpy(msg + 32, info, info_len);
    msg[32 + info_len] = 0x02;
    hmac_sha256(prk, 32, msg, 32 + info_len + 1, t);
    memcpy(keys->c2_to_beacon, t, 32);
    free(msg);
    free(info);
    return 0;
}

void lb2_replay_init(lb2_replay_t *r) {
    if (!r) return;
    memset(r, 0, sizeof(*r));
}
static int replay_accepts(const lb2_replay_t *r, uint64_t counter) {
    if (!r || !r->initialized) return 1;
    if (counter > r->highest) return 1;
    if (r->highest - counter >= LB2_REPLAY_WINDOW) return 0;
    return r->seen[counter % LB2_REPLAY_WINDOW] == 0;
}
static void replay_remember(lb2_replay_t *r, uint64_t counter) {
    if (!r) return;
    if (!r->initialized) {
        r->initialized = 1;
        r->highest = counter;
        memset(r->seen, 0, sizeof(r->seen));
        r->seen[counter % LB2_REPLAY_WINDOW] = 1;
        return;
    }
    if (counter > r->highest) {
        uint64_t gap = counter - r->highest;
        if (gap >= LB2_REPLAY_WINDOW) {
            memset(r->seen, 0, sizeof(r->seen));
        } else {
            for (uint64_t c = r->highest + 1; c < counter; ++c)
                r->seen[c % LB2_REPLAY_WINDOW] = 0;
        }
        r->highest = counter;
    }
    if (r->highest - counter < LB2_REPLAY_WINDOW)
        r->seen[counter % LB2_REPLAY_WINDOW] = 1;
}

int lb2_client_init(lb2_client_t *c) {
    if (!c) return -1;
    memset(c, 0, sizeof(*c));
    if (randombytes(c->x_priv, 32) != 0) return -1;
    curve25519_donna(c->x_pub, c->x_priv, LB2_X25519_BASE);
    if (PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair(c->mlkem_pk, c->mlkem_sk) != 0) return -1;
    return 0;
}

int lb2_client_hello(lb2_client_t *c, const char **out, size_t *out_len) {
    if (!c) return -1;
    if (!c->have_hello) {
        char bx[64], bm[2048];
        if (!base64_encode(c->x_pub, 32, bx, sizeof(bx))) return -1;
        if (!base64_encode(c->mlkem_pk, LB2_MLKEM_PK_BYTES, bm, sizeof(bm))) return -1;
        int n = snprintf(c->hello, sizeof(c->hello),
                         "{\"protocol\":\"%s\",\"kem\":\"%s\",\"x25519\":\"%s\",\"mlkem768\":\"%s\"}",
                         LB2_PROTOCOL_ID, LB2_KEM_SUITE, bx, bm);
        if (n <= 0 || (size_t)n >= sizeof(c->hello)) return -1;
        c->hello_len = (size_t)n;
        c->have_hello = 1;
    }
    if (out) *out = c->hello;
    if (out_len) *out_len = c->hello_len;
    return 0;
}

int lb2_client_finish(lb2_client_t *c, const char *reply, size_t reply_len, lb2_session_keys_t *keys) {
    if (!c || !reply || !keys || c->finished) return -1;
    if (!c->have_hello) {
        const char *h; size_t hl;
        if (lb2_client_hello(c, &h, &hl) != 0) return -1;
    }
    if (!json_field_equals(reply, reply_len, "protocol", LB2_PROTOCOL_ID)) return -1;
    if (!json_field_equals(reply, reply_len, "kem", LB2_KEM_SUITE)) return -1;
    const char *vx, *vm; size_t lx, lm;
    if (json_string_field(reply, reply_len, "x25519", &vx, &lx) != 0) return -1;
    if (json_string_field(reply, reply_len, "mlkem768", &vm, &lm) != 0) return -1;
    uint8_t peer_x[32], ct[LB2_MLKEM_CT_BYTES];
    size_t n = 0;
    if (base64_decode(vx, lx, peer_x, sizeof(peer_x), &n) != 0 || n != 32) return -1;
    if (base64_decode(vm, lm, ct, sizeof(ct), &n) != 0 || n != LB2_MLKEM_CT_BYTES) return -1;
    uint8_t shared_x[32], shared_m[32];
    curve25519_donna(shared_x, c->x_priv, peer_x);
    if (PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec(shared_m, ct, c->mlkem_sk) != 0) return -1;
    if (derive_session_keys(shared_x, shared_m, c->hello, c->hello_len, reply, reply_len, keys) != 0) return -1;
    c->finished = 1;
    return 0;
}

int lb2_seal(const lb2_session_keys_t *keys, int direction, uint64_t counter,
             const uint8_t *plaintext, size_t plaintext_len,
             const uint8_t *aad, size_t aad_len,
             uint8_t *out, size_t out_cap, size_t *out_len) {
    if (!keys || !out || !out_len || (direction != 0 && direction != 1)) return -1;
    if (plaintext_len > LB2_MAX_FRAME || counter > ((1ULL << 63) - 1)) return -1;
    if (out_cap < LB2_HEADER_BYTES + plaintext_len + LB2_TAG_BYTES) return -1;
    const uint8_t *key = direction == 0 ? keys->beacon_to_c2 : keys->c2_to_beacon;
    uint8_t *header = out;
    memcpy(header, LB2_MAGIC, 4);
    header[4] = LB2_VERSION;
    header[5] = (uint8_t)direction;
    put_be64(header + 6, counter);
    uint8_t nonce[12] = {0};
    put_be64(nonce + 4, counter);
    size_t aad_total = LB2_HEADER_BYTES + aad_len;
    uint8_t *aad_buf = (uint8_t *)malloc(aad_total ? aad_total : 1);
    if (!aad_buf) return -1;
    memcpy(aad_buf, header, LB2_HEADER_BYTES);
    if (aad_len) memcpy(aad_buf + LB2_HEADER_BYTES, aad, aad_len);
    uint8_t *ct = out + LB2_HEADER_BYTES;
    uint8_t tag[16];
    aes_gcm_encrypt(key, nonce, aad_buf, aad_total, plaintext, plaintext_len, ct, tag);
    memcpy(ct + plaintext_len, tag, 16);
    free(aad_buf);
    *out_len = LB2_HEADER_BYTES + plaintext_len + LB2_TAG_BYTES;
    return 0;
}

int lb2_open(const lb2_session_keys_t *keys, int direction,
             const uint8_t *frame, size_t frame_len,
             const uint8_t *aad, size_t aad_len,
             lb2_replay_t *replay,
             uint8_t *out, size_t out_cap, size_t *out_len) {
    if (!keys || !frame || !out || !out_len || (direction != 0 && direction != 1)) return -1;
    if (frame_len < LB2_HEADER_BYTES + LB2_TAG_BYTES) return -1;
    if (memcmp(frame, LB2_MAGIC, 4) != 0 || frame[4] != LB2_VERSION || frame[5] != (uint8_t)direction) return -1;
    size_t ct_len = frame_len - LB2_HEADER_BYTES - LB2_TAG_BYTES;
    if (ct_len > LB2_MAX_FRAME || out_cap < ct_len) return -1;
    uint64_t counter = get_be64(frame + 6);
    if (counter > ((1ULL << 63) - 1)) return -1;
    if (!replay_accepts(replay, counter)) return -1;
    const uint8_t *key = direction == 0 ? keys->beacon_to_c2 : keys->c2_to_beacon;
    uint8_t nonce[12] = {0};
    put_be64(nonce + 4, counter);
    size_t aad_total = LB2_HEADER_BYTES + aad_len;
    uint8_t *aad_buf = (uint8_t *)malloc(aad_total ? aad_total : 1);
    if (!aad_buf) return -1;
    memcpy(aad_buf, frame, LB2_HEADER_BYTES);
    if (aad_len) memcpy(aad_buf + LB2_HEADER_BYTES, aad, aad_len);
    const uint8_t *ct = frame + LB2_HEADER_BYTES;
    const uint8_t *tag = ct + ct_len;
    int rc = aes_gcm_decrypt(key, nonce, aad_buf, aad_total, ct, ct_len, tag, out);
    free(aad_buf);
    if (rc != 0) return -1;
    replay_remember(replay, counter);
    *out_len = ct_len;
    return 0;
}

uint64_t lb2_random_counter(void) {
    uint8_t b[8];
    if (randombytes(b, 8) != 0) return 1;
    uint64_t v = get_be64(b) & ((1ULL << 62) - 1);
    return v + 1;
}
