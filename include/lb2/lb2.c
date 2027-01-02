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

static void lb2_wipe(void *ptr, size_t len) {
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (p && len-- > 0) *p++ = 0;
}

static int lb2_all_zero(const uint8_t *buf, size_t len) {
    for (size_t i = 0; i < len; ++i) if (buf[i] != 0) return 0;
    return 1;
}

static int lb2_counter_valid(uint64_t v) {
    return v <= ((1ULL << 63) - 1);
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
    uint32_t acc = 0;
    int bits = 0;
    size_t oi = 0;
    size_t data_chars = 0;
    size_t pad = 0;
    for (size_t i = 0; i < len; ++i) {
        int c = (unsigned char)in[i];
        if (c == '\r' || c == '\n' || c == ' ' || c == '\t') continue;
        if (c == '=') {
            if (pad >= 2 || data_chars == 0) return -1;
            pad++;
            continue;
        }
        if (pad) return -1;
        int v = b64_val(c);
        if (v < 0) return -1;
        data_chars++;
        acc = (acc << 6) | (uint32_t)v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            if (oi >= out_cap) return -1;
            out[oi++] = (uint8_t)((acc >> bits) & 0xffu);
        }
    }
    if (!data_chars || data_chars % 4 == 1) return -1;
    size_t expected_pad = (4 - (data_chars % 4)) % 4;
    if (pad != expected_pad) return -1;
    if (bits > 0 && (acc & ((1u << bits) - 1u)) != 0) return -1;
    *out_len = oi;
    return 0;
}

int lb2_session_id_valid(const char *id, size_t len) {
    if (!id || len == 0 || len >= 256) return 0;
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = (unsigned char)id[i];
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
            (c >= '0' && c <= '9') || c == '-' || c == '_') continue;
        return 0;
    }
    return 1;
}

static int json_string_field(const char *json, size_t len, const char *key, const char **val, size_t *val_len) {
    if (!json || !key || !val || !val_len || len == 0 || len > LB2_MAX_FRAME) return -1;
    size_t first = 0;
    while (first < len && (json[first] == ' ' || json[first] == '\t' || json[first] == '\r' || json[first] == '\n')) ++first;
    size_t last = len;
    while (last > first && (json[last - 1] == ' ' || json[last - 1] == '\t' || json[last - 1] == '\r' || json[last - 1] == '\n')) --last;
    if (first >= last || json[first] != '{' || json[last - 1] != '}') return -1;
    size_t klen = strlen(key);
    char pat[128];
    if (klen + 3 >= sizeof(pat)) return -1;
    pat[0] = '"'; memcpy(pat + 1, key, klen); pat[klen + 1] = '"'; pat[klen + 2] = '\0';
    int found = 0;
    const char *found_val = NULL;
    size_t found_len = 0;
    for (size_t i = first + 1; i + klen + 2 <= last - 1; ++i) {
        if (memcmp(json + i, pat, klen + 2) != 0) continue;
        size_t p = i + klen + 2;
        while (p < last && (json[p] == ' ' || json[p] == '\t' || json[p] == '\r' || json[p] == '\n')) ++p;
        if (p >= last || json[p] != ':') continue;
        ++p;
        while (p < last && (json[p] == ' ' || json[p] == '\t' || json[p] == '\r' || json[p] == '\n')) ++p;
        if (p >= last || json[p] != '"') return -1;
        ++p;
        size_t start = p;
        while (p < last && json[p] != '"') {
            if (json[p] == '\\' || (unsigned char)json[p] < 0x20) return -1;
            ++p;
        }
        if (p >= last) return -1;
        if (found) return -1; /* duplicate key: fail closed */
        found = 1;
        found_val = json + start;
        found_len = p - start;
        i = p;
    }
    if (!found) return -1;
    *val = found_val;
    *val_len = found_len;
    return 0;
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

static int hmac_sha256(const uint8_t *key, size_t key_len,
                       const uint8_t *msg, size_t msg_len, uint8_t out[32]) {
    uint8_t k[64];
    memset(k, 0, sizeof(k));
    if (key_len > 64) sha256(k, key, key_len);
    else if (key_len) memcpy(k, key, key_len);
    size_t inner_len = 64 + msg_len;
    uint8_t *inner = (uint8_t *)malloc(inner_len ? inner_len : 1);
    if (!inner) return -1;
    for (int i = 0; i < 64; ++i) inner[i] = (uint8_t)(k[i] ^ 0x36);
    if (msg_len) memcpy(inner + 64, msg, msg_len);
    uint8_t inner_hash[32];
    sha256(inner_hash, inner, inner_len);
    free(inner);
    uint8_t outer[64 + 32];
    for (int i = 0; i < 64; ++i) outer[i] = (uint8_t)(k[i] ^ 0x5c);
    memcpy(outer + 64, inner_hash, 32);
    sha256(out, outer, sizeof(outer));
    return 0;
}

static int hkdf_sha256(const uint8_t *ikm, size_t ikm_len,
                       const uint8_t *salt, size_t salt_len,
                       const uint8_t *info, size_t info_len,
                       uint8_t *out, size_t out_len) {
    if (!ikm || !out || out_len == 0 || out_len > 255u * 32u || info_len > (1u << 20)) return -1;
    uint8_t zero_salt[32] = {0};
    uint8_t prk[32];
    if (!salt || salt_len == 0) {
        salt = zero_salt;
        salt_len = sizeof(zero_salt);
    }
    if (hmac_sha256(salt, salt_len, ikm, ikm_len, prk) != 0) return -1;
    uint8_t t[32];
    size_t t_len = 0;
    size_t off = 0;
    uint32_t counter = 1;
    uint8_t *msg = (uint8_t *)malloc(32 + info_len + 1);
    if (!msg) return -1;
    while (off < out_len) {
        size_t msg_len = t_len + info_len + 1;
        if (t_len) memcpy(msg, t, t_len);
        if (info_len) memcpy(msg + t_len, info, info_len);
        msg[msg_len - 1] = (uint8_t)counter;
        if (hmac_sha256(prk, sizeof(prk), msg, msg_len, t) != 0) {
            free(msg);
            return -1;
        }
        t_len = sizeof(t);
        size_t take = out_len - off < sizeof(t) ? out_len - off : sizeof(t);
        memcpy(out + off, t, take);
        off += take;
        counter++;
    }
    free(msg);
    return 0;
}

static const char LB2_SERVER_AUTH_DOMAIN[] = "lazybeacon/2 server auth";
#define LB2_SERVER_AUTH_DOMAIN_LEN (sizeof(LB2_SERVER_AUTH_DOMAIN))

static int server_auth_transcript(const char *hello, size_t hello_len,
                                  const uint8_t server_x_pub[32],
                                  const uint8_t mlkem_ct[LB2_MLKEM_CT_BYTES],
                                  uint8_t **out, size_t *out_len) {
    static const char PROTO[] = LB2_PROTOCOL_ID;
    static const char KEM[] = LB2_KEM_SUITE;
    size_t proto_len = sizeof(PROTO) - 1;
    size_t kem_len = sizeof(KEM) - 1;
    /* domain includes trailing NUL, then protocol, NUL, kem, NUL, hello, NUL, xpub, ct */
    size_t total = LB2_SERVER_AUTH_DOMAIN_LEN + proto_len + 1 + kem_len + 1 +
                   hello_len + 1 + 32 + LB2_MLKEM_CT_BYTES;
    uint8_t *buf = (uint8_t *)malloc(total);
    if (!buf) return -1;
    size_t o = 0;
    memcpy(buf + o, LB2_SERVER_AUTH_DOMAIN, LB2_SERVER_AUTH_DOMAIN_LEN); o += LB2_SERVER_AUTH_DOMAIN_LEN;
    memcpy(buf + o, PROTO, proto_len); o += proto_len;
    buf[o++] = 0;
    memcpy(buf + o, KEM, kem_len); o += kem_len;
    buf[o++] = 0;
    memcpy(buf + o, hello, hello_len); o += hello_len;
    buf[o++] = 0;
    memcpy(buf + o, server_x_pub, 32); o += 32;
    memcpy(buf + o, mlkem_ct, LB2_MLKEM_CT_BYTES); o += LB2_MLKEM_CT_BYTES;
    *out = buf; *out_len = o;
    return 0;
}

static int server_auth_tag(const uint8_t shared_static[32],
                           const uint8_t *transcript, size_t transcript_len,
                           uint8_t tag[32]) {
    if (!shared_static || lb2_all_zero(shared_static, 32)) return -1;
    uint8_t salt[32];
    sha256(salt, (const uint8_t *)LB2_SERVER_AUTH_DOMAIN, LB2_SERVER_AUTH_DOMAIN_LEN);
    uint8_t key[32];
    if (hkdf_sha256(shared_static, 32, salt, sizeof(salt),
                    transcript, transcript_len, key, 32) != 0) return -1;
    if (hmac_sha256(key, 32, transcript, transcript_len, tag) != 0) {
        lb2_wipe(key, sizeof(key));
        return -1;
    }
    lb2_wipe(key, sizeof(key));
    return 0;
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
    if (hmac_sha256(keys->transcript_hash, 32, ikm, 64, prk) != 0) return -1;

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
    if (hmac_sha256(prk, 32, msg, info_len + 1, t) != 0) { free(msg); free(info); return -1; }
    memcpy(keys->beacon_to_c2, t, 32);
    memcpy(msg, t, 32);
    memcpy(msg + 32, info, info_len);
    msg[32 + info_len] = 0x02;
    if (hmac_sha256(prk, 32, msg, 32 + info_len + 1, t) != 0) { free(msg); free(info); return -1; }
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
    if (!lb2_counter_valid(counter)) return 0;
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

int lb2_server_identity_from_private(lb2_server_identity_t *identity, const uint8_t sk[32]) {
    if (!identity || !sk || lb2_all_zero(sk, 32)) return -1;
    memset(identity, 0, sizeof(*identity));
    memcpy(identity->sk, sk, 32);
    if (curve25519_donna(identity->pub, identity->sk, LB2_X25519_BASE) != 0) {
        lb2_wipe(identity, sizeof(*identity));
        return -1;
    }
    if (lb2_all_zero(identity->pub, 32)) {
        lb2_wipe(identity, sizeof(*identity));
        return -1;
    }
    return 0;
}

int lb2_server_identity_generate(lb2_server_identity_t *identity) {
    if (!identity) return -1;
    uint8_t sk[32];
    if (randombytes(sk, 32) != 0) return -1;
    int rc = lb2_server_identity_from_private(identity, sk);
    lb2_wipe(sk, sizeof(sk));
    return rc;
}

int lb2_client_init(lb2_client_t *c) {
    if (!c) return -1;
    memset(c, 0, sizeof(*c));
    if (randombytes(c->x_priv, 32) != 0) return -1;
    if (curve25519_donna(c->x_pub, c->x_priv, LB2_X25519_BASE) != 0 ||
        lb2_all_zero(c->x_pub, 32)) {
        lb2_wipe(c, sizeof(*c));
        return -1;
    }
    if (PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair(c->mlkem_pk, c->mlkem_sk) != 0) {
        lb2_wipe(c, sizeof(*c));
        return -1;
    }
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

int lb2_client_finish(lb2_client_t *c, const char *reply, size_t reply_len,
                      const uint8_t pinned_server_pub[32], lb2_session_keys_t *keys) {
    if (!c || !reply || !keys || !pinned_server_pub || c->finished) return -1;
    if (reply_len == 0 || reply_len > 32768) return -1;
    if (lb2_all_zero(pinned_server_pub, 32)) return -1;
    if (!c->have_hello) {
        const char *h; size_t hl;
        if (lb2_client_hello(c, &h, &hl) != 0) return -1;
    }
    if (!json_field_equals(reply, reply_len, "protocol", LB2_PROTOCOL_ID)) return -1;
    if (!json_field_equals(reply, reply_len, "kem", LB2_KEM_SUITE)) return -1;
    const char *vx, *vm, *va; size_t lx, lm, la;
    if (json_string_field(reply, reply_len, "x25519", &vx, &lx) != 0) return -1;
    if (json_string_field(reply, reply_len, "mlkem768", &vm, &lm) != 0) return -1;
    if (json_string_field(reply, reply_len, "auth", &va, &la) != 0) return -1;
    uint8_t peer_x[32], ct[LB2_MLKEM_CT_BYTES], auth[32];
    size_t n = 0;
    if (base64_decode(vx, lx, peer_x, sizeof(peer_x), &n) != 0 || n != 32) return -1;
    if (base64_decode(vm, lm, ct, sizeof(ct), &n) != 0 || n != LB2_MLKEM_CT_BYTES) return -1;
    if (base64_decode(va, la, auth, sizeof(auth), &n) != 0 || n != 32) return -1;
    uint8_t shared_x[32], shared_static[32], expected[32];
    if (curve25519_donna(shared_x, c->x_priv, peer_x) != 0) return -1;
    if (lb2_all_zero(shared_x, 32)) {
        lb2_wipe(shared_x, sizeof(shared_x));
        return -1;
    }
    if (curve25519_donna(shared_static, c->x_priv, pinned_server_pub) != 0) {
        lb2_wipe(shared_x, sizeof(shared_x));
        return -1;
    }
    if (lb2_all_zero(shared_static, 32)) {
        lb2_wipe(shared_x, sizeof(shared_x));
        lb2_wipe(shared_static, sizeof(shared_static));
        return -1;
    }
    uint8_t *transcript = NULL; size_t transcript_len = 0;
    if (server_auth_transcript(c->hello, c->hello_len, peer_x, ct,
                               &transcript, &transcript_len) != 0) {
        lb2_wipe(shared_x, sizeof(shared_x));
        lb2_wipe(shared_static, sizeof(shared_static));
        return -1;
    }
    int tag_rc = server_auth_tag(shared_static, transcript, transcript_len, expected);
    free(transcript);
    lb2_wipe(shared_static, sizeof(shared_static));
    if (tag_rc != 0 || !ct_equal(auth, expected, 32)) {
        lb2_wipe(shared_x, sizeof(shared_x));
        lb2_wipe(expected, sizeof(expected));
        return -1;
    }
    lb2_wipe(expected, sizeof(expected));
    uint8_t shared_m[32];
    if (PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec(shared_m, ct, c->mlkem_sk) != 0) {
        lb2_wipe(shared_x, sizeof(shared_x));
        return -1;
    }
    if (derive_session_keys(shared_x, shared_m, c->hello, c->hello_len, reply, reply_len, keys) != 0) {
        lb2_wipe(shared_x, sizeof(shared_x));
        lb2_wipe(shared_m, sizeof(shared_m));
        return -1;
    }
    lb2_wipe(shared_x, sizeof(shared_x));
    lb2_wipe(shared_m, sizeof(shared_m));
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
    if (frame_len > LB2_HEADER_BYTES + LB2_MAX_FRAME + LB2_TAG_BYTES) return -1;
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


static int ratchet_derive_key(const uint8_t secret[32], const uint8_t *info,
                              size_t info_len, uint8_t out[32]) {
    static const uint8_t SALT[] = "lazyown-ratchet-v1";
    return hkdf_sha256(secret, 32, SALT, sizeof(SALT) - 1, info, info_len, out, 32);
}

static int ratchet_message_key(const uint8_t chain[32], uint64_t counter, uint8_t out[32]) {
    uint8_t info[8];
    put_be64(info, counter);
    return ratchet_derive_key(chain, info, sizeof(info), out);
}

static int ratchet_next_chain(const uint8_t chain[32], uint8_t out[32]) {
    static const uint8_t INFO[] = "-next";
    return ratchet_derive_key(chain, INFO, sizeof(INFO) - 1, out);
}

static int ratchet_epoch_chain(const uint8_t root[32], const char *label,
                               uint64_t epoch, uint8_t out[32]) {
    uint8_t info[64];
    size_t label_len = strlen(label);
    if (label_len + 8 > sizeof(info)) return -1;
    memcpy(info, label, label_len);
    put_be64(info + label_len, epoch);
    return ratchet_derive_key(root, info, label_len + 8, out);
}

static int ratchet_build_aad(int direction, uint64_t epoch, uint64_t counter,
                             const uint8_t *aad, size_t aad_len,
                             uint8_t **out, size_t *out_len) {
    static const char DOMAIN[] = "lazyown-ratchet-v1";
    size_t domain_len = sizeof(DOMAIN); /* includes trailing NUL */
    size_t total = domain_len + 1 + 8 + 8 + aad_len;
    uint8_t *buf = (uint8_t *)malloc(total ? total : 1);
    if (!buf) return -1;
    size_t o = 0;
    memcpy(buf + o, DOMAIN, domain_len); o += domain_len;
    buf[o++] = (uint8_t)(direction & 0xff);
    put_be64(buf + o, epoch); o += 8;
    put_be64(buf + o, counter); o += 8;
    if (aad_len && aad) memcpy(buf + o, aad, aad_len);
    *out = buf; *out_len = total;
    return 0;
}

static void ratchet_wipe(lb2_ratchet_t *r) {
    if (!r) return;
    lb2_wipe(r->root_key, sizeof(r->root_key));
    lb2_wipe(r->send_chain, sizeof(r->send_chain));
    lb2_wipe(r->recv_chain, sizeof(r->recv_chain));
    lb2_wipe(r->skipped, sizeof(r->skipped));
    r->skipped_count = 0;
}

static void ratchet_skipped_compact(lb2_ratchet_t *r) {
    int n = r->skipped_count;
    if (n < 0) n = 0;
    if (n > LB2_RATCHET_MAX_SKIPPED) n = LB2_RATCHET_MAX_SKIPPED;
    for (int i = 0; i < n; ++i) {
        if (!r->skipped[i].used) {
            for (int j = i; j + 1 < n; ++j) r->skipped[j] = r->skipped[j + 1];
            memset(&r->skipped[n - 1], 0, sizeof(r->skipped[0]));
            n--;
            i--;
        }
    }
    r->skipped_count = n;
}

static int ratchet_skipped_add(lb2_ratchet_t *r, uint64_t counter, const uint8_t key[32]) {
    if (r->skipped_count >= LB2_RATCHET_MAX_SKIPPED) {
        lb2_wipe(&r->skipped[0], sizeof(r->skipped[0]));
        memmove(&r->skipped[0], &r->skipped[1],
                sizeof(r->skipped[0]) * (LB2_RATCHET_MAX_SKIPPED - 1));
        memset(&r->skipped[LB2_RATCHET_MAX_SKIPPED - 1], 0, sizeof(r->skipped[0]));
        r->skipped_count = LB2_RATCHET_MAX_SKIPPED - 1;
    }
    int slot = r->skipped_count;
    r->skipped[slot].counter = counter;
    memcpy(r->skipped[slot].key, key, 32);
    r->skipped[slot].used = 1;
    r->skipped_count = slot + 1;
    return 0;
}

static int ratchet_skipped_take(lb2_ratchet_t *r, uint64_t counter, uint8_t out[32]) {
    ratchet_skipped_compact(r);
    for (int i = 0; i < r->skipped_count; ++i) {
        if (r->skipped[i].used && r->skipped[i].counter == counter) {
            memcpy(out, r->skipped[i].key, 32);
            lb2_wipe(&r->skipped[i], sizeof(r->skipped[i]));
            for (int j = i; j + 1 < r->skipped_count; ++j) r->skipped[j] = r->skipped[j + 1];
            memset(&r->skipped[r->skipped_count - 1], 0, sizeof(r->skipped[0]));
            r->skipped_count--;
            return 1;
        }
    }
    return 0;
}

static int ratchet_advance_into(const lb2_ratchet_t *src, lb2_ratchet_t *next) {
    uint8_t next_root[32], send_chain[32], recv_chain[32];
    if (ratchet_epoch_chain(src->root_key, "lazyown-ratchet-root", src->epoch, next_root) != 0) return -1;
    uint64_t next_epoch = src->epoch + 1;
    const char *send_label = src->is_responder ? "lazyown-ratchet-recv" : "lazyown-ratchet-send";
    const char *recv_label = src->is_responder ? "lazyown-ratchet-send" : "lazyown-ratchet-recv";
    if (ratchet_epoch_chain(next_root, send_label, next_epoch, send_chain) != 0) return -1;
    if (ratchet_epoch_chain(next_root, recv_label, next_epoch, recv_chain) != 0) return -1;
    *next = *src;
    memcpy(next->root_key, next_root, 32);
    memcpy(next->send_chain, send_chain, 32);
    memcpy(next->recv_chain, recv_chain, 32);
    next->epoch = next_epoch;
    next->send_counter = 0;
    next->recv_counter = 0;
    memset(next->skipped, 0, sizeof(next->skipped));
    next->skipped_count = 0;
    lb2_wipe(next_root, sizeof(next_root));
    lb2_wipe(send_chain, sizeof(send_chain));
    lb2_wipe(recv_chain, sizeof(recv_chain));
    return 0;
}

int lb2_ratchet_for_session(lb2_ratchet_t *r, const lb2_session_keys_t *keys, int role) {
    if (!r || !keys) return -1;
    memset(r, 0, sizeof(*r));
    r->is_responder = role ? 1 : 0;
    uint8_t material[64];
    memcpy(material, keys->beacon_to_c2, 32);
    memcpy(material + 32, keys->c2_to_beacon, 32);
    static const uint8_t ROOT_INFO[] = "lazybeacon/2 session keys\x00ratchet-root";
    if (hkdf_sha256(material, 64, keys->transcript_hash, 32,
                    ROOT_INFO, sizeof(ROOT_INFO) - 1, r->root_key, 32) != 0) {
        lb2_wipe(material, sizeof(material));
        return -1;
    }
    lb2_wipe(material, sizeof(material));
    const char *send_label = r->is_responder ? "lazyown-ratchet-recv" : "lazyown-ratchet-send";
    const char *recv_label = r->is_responder ? "lazyown-ratchet-send" : "lazyown-ratchet-recv";
    if (ratchet_epoch_chain(r->root_key, send_label, 0, r->send_chain) != 0) return -1;
    if (ratchet_epoch_chain(r->root_key, recv_label, 0, r->recv_chain) != 0) return -1;
    return 0;
}

int lb2_ratchet_init(lb2_ratchet_t *r, const lb2_session_keys_t *keys, int role) {
    return lb2_ratchet_for_session(r, keys, role);
}

int lb2_ratchet_advance(lb2_ratchet_t *r) {
    if (!r) return -1;
    if (!lb2_counter_valid(r->epoch) || r->epoch >= ((1ULL << 63) - 1)) return -1;
    lb2_ratchet_t next;
    if (ratchet_advance_into(r, &next) != 0) return -1;
    ratchet_wipe(r);
    *r = next;
    lb2_wipe(&next, sizeof(next));
    return 0;
}

int lb2_ratchet_seal(lb2_ratchet_t *r, const uint8_t *plaintext, size_t plaintext_len,
                     const uint8_t *aad, size_t aad_len,
                     uint8_t *out, size_t out_cap, size_t *out_len,
                     uint64_t *epoch_out, uint64_t *counter_out) {
    if (!r || !out || !out_len || (!plaintext && plaintext_len)) return -1;
    if (plaintext_len > LB2_MAX_FRAME) return -1;
    if (!lb2_counter_valid(r->epoch) || !lb2_counter_valid(r->send_counter)) return -1;
    size_t need = 12 + plaintext_len + 16;
    if (out_cap < need) return -1;
    uint64_t msg_epoch = r->epoch;
    uint64_t counter = r->send_counter;
    uint8_t key[32], next[32];
    if (ratchet_message_key(r->send_chain, counter, key) != 0) return -1;
    if (ratchet_next_chain(r->send_chain, next) != 0) {
        lb2_wipe(key, sizeof(key));
        return -1;
    }
    memcpy(r->send_chain, next, 32);
    r->send_counter++;
    uint8_t nonce[12] = {0};
    put_be64(nonce + 4, counter);
    int direction = r->is_responder ? 1 : 0;
    uint8_t *full_aad = NULL; size_t full_aad_len = 0;
    if (ratchet_build_aad(direction, msg_epoch, counter, aad, aad_len,
                          &full_aad, &full_aad_len) != 0) {
        lb2_wipe(key, sizeof(key));
        lb2_wipe(next, sizeof(next));
        return -1;
    }
    uint8_t tag[16];
    aes_gcm_encrypt(key, nonce, full_aad, full_aad_len, plaintext, plaintext_len, out + 12, tag);
    free(full_aad);
    lb2_wipe(key, sizeof(key));
    lb2_wipe(next, sizeof(next));
    memcpy(out, nonce, 12);
    memcpy(out + 12 + plaintext_len, tag, 16);
    *out_len = need;
    if (epoch_out) *epoch_out = msg_epoch;
    if (counter_out) *counter_out = counter;
    if (r->send_counter >= LB2_RATCHET_ADVANCE_MESSAGES) {
        if (r->epoch < ((1ULL << 63) - 1)) {
            if (lb2_ratchet_advance(r) != 0) return -1;
        }
    }
    return 0;
}

int lb2_ratchet_open(lb2_ratchet_t *r, uint64_t epoch, uint64_t counter,
                     const uint8_t *blob, size_t blob_len,
                     const uint8_t *aad, size_t aad_len,
                     uint8_t *out, size_t out_cap, size_t *out_len) {
    if (!r || !blob || !out || !out_len || blob_len < 12 + 16) return -1;
    size_t ct_len = blob_len - 12 - 16;
    if (ct_len > LB2_MAX_FRAME || out_cap < ct_len) return -1;
    if (!lb2_counter_valid(epoch) || !lb2_counter_valid(counter)) return -1;
    uint8_t expected_nonce[12] = {0};
    put_be64(expected_nonce + 4, counter);
    if (!ct_equal(blob, expected_nonce, 12)) return -1;
    if (epoch != r->epoch && epoch != r->epoch + 1) return -1;
    if (epoch > r->epoch && r->epoch >= ((1ULL << 63) - 1)) return -1;

    lb2_ratchet_t next = *r;
    int advanced = 0;
    if (epoch == r->epoch + 1) {
        if (ratchet_advance_into(r, &next) != 0) return -1;
        advanced = 1;
    }
    uint8_t key[32];
    int have_key = 0;
    if (ratchet_skipped_take(&next, counter, key)) {
        have_key = 1;
    } else {
        if (counter < next.recv_counter) goto fail;
        if (counter - next.recv_counter > LB2_RATCHET_MAX_SKIPPED) goto fail;
        while (next.recv_counter < counter) {
            uint8_t skipped_key[32], next_chain[32];
            if (ratchet_message_key(next.recv_chain, next.recv_counter, skipped_key) != 0) goto fail;
            ratchet_skipped_add(&next, next.recv_counter, skipped_key);
            lb2_wipe(skipped_key, sizeof(skipped_key));
            if (ratchet_next_chain(next.recv_chain, next_chain) != 0) goto fail;
            memcpy(next.recv_chain, next_chain, 32);
            lb2_wipe(next_chain, sizeof(next_chain));
            next.recv_counter++;
        }
        if (ratchet_message_key(next.recv_chain, next.recv_counter, key) != 0) goto fail;
        uint8_t next_chain[32];
        if (ratchet_next_chain(next.recv_chain, next_chain) != 0) goto fail;
        memcpy(next.recv_chain, next_chain, 32);
        lb2_wipe(next_chain, sizeof(next_chain));
        next.recv_counter++;
        have_key = 1;
    }
    if (!have_key) goto fail;
    int direction = r->is_responder ? 0 : 1;
    uint8_t *full_aad = NULL; size_t full_aad_len = 0;
    if (ratchet_build_aad(direction, epoch, counter, aad, aad_len,
                          &full_aad, &full_aad_len) != 0) goto fail;
    const uint8_t *nonce = blob;
    const uint8_t *ct = blob + 12;
    const uint8_t *tag = ct + ct_len;
    int rc = aes_gcm_decrypt(key, nonce, full_aad, full_aad_len, ct, ct_len, tag, out);
    free(full_aad);
    lb2_wipe(key, sizeof(key));
    if (rc != 0) goto fail;
    /* commit after successful authentication */
    ratchet_wipe(r);
    *r = next;
    lb2_wipe(&next, sizeof(next));
    *out_len = ct_len;
    (void)advanced;
    return 0;

fail:
    if (have_key) lb2_wipe(key, sizeof(key));
    lb2_wipe(&next, sizeof(next));
    return -1;
}

int lb2_ratchet_seal_frame(lb2_ratchet_t *r, int direction,
                           const uint8_t *plaintext, size_t plaintext_len,
                           const uint8_t *aad, size_t aad_len,
                           uint8_t *out, size_t out_cap, size_t *out_len,
                           uint64_t *epoch_out, uint64_t *counter_out) {
    if (!r || !out || !out_len || (direction != 0 && direction != 1)) return -1;
    int expected = r->is_responder ? 1 : 0;
    if (direction != expected) return -1;
    if (!lb2_counter_valid(r->epoch) || !lb2_counter_valid(r->send_counter)) return -1;
    if (out_cap < LB2_RATCHET_FRAME_HEADER_BYTES + 12 + 16) return -1;
    if (plaintext_len > LB2_MAX_FRAME) return -1;
    if (out_cap < LB2_RATCHET_FRAME_HEADER_BYTES + 12 + plaintext_len + 16) return -1;
    uint8_t header[LB2_RATCHET_FRAME_HEADER_BYTES];
    memcpy(header, LB2_RATCHET_FRAME_MAGIC, 5);
    header[5] = LB2_RATCHET_FRAME_VERSION;
    header[6] = (uint8_t)direction;
    put_be64(header + 7, r->epoch);
    put_be64(header + 15, r->send_counter);
    uint8_t *full_aad = NULL;
    if (aad_len) {
        full_aad = (uint8_t *)malloc(sizeof(header) + aad_len);
        if (!full_aad) return -1;
        memcpy(full_aad, header, sizeof(header));
        memcpy(full_aad + sizeof(header), aad, aad_len);
    } else {
        full_aad = (uint8_t *)malloc(sizeof(header));
        if (!full_aad) return -1;
        memcpy(full_aad, header, sizeof(header));
    }
    size_t inner_len = 0;
    uint64_t epoch = 0, counter = 0;
    int rc = lb2_ratchet_seal(r, plaintext, plaintext_len,
                              full_aad, sizeof(header) + aad_len,
                              out + sizeof(header), out_cap - sizeof(header), &inner_len,
                              &epoch, &counter);
    free(full_aad);
    if (rc != 0) return -1;
    memcpy(out, header, sizeof(header));
    *out_len = sizeof(header) + inner_len;
    if (epoch_out) *epoch_out = epoch;
    if (counter_out) *counter_out = counter;
    return 0;
}

int lb2_ratchet_open_frame(lb2_ratchet_t *r, int expected_direction,
                           const uint8_t *frame, size_t frame_len,
                           const uint8_t *aad, size_t aad_len,
                           uint8_t *out, size_t out_cap, size_t *out_len) {
    if (!r || !frame || !out || !out_len) return -1;
    if (expected_direction != 0 && expected_direction != 1) return -1;
    if (frame_len < LB2_RATCHET_FRAME_HEADER_BYTES + 12 + 16) return -1;
    if (frame_len > LB2_RATCHET_FRAME_HEADER_BYTES + LB2_MAX_FRAME + 12 + 16) return -1;
    if (memcmp(frame, LB2_RATCHET_FRAME_MAGIC, 5) != 0) return -1;
    if (frame[5] != LB2_RATCHET_FRAME_VERSION) return -1;
    if (frame[6] != (uint8_t)expected_direction) return -1;
    int expected = r->is_responder ? 0 : 1;
    if (expected_direction != expected) return -1;
    uint64_t epoch = get_be64(frame + 7);
    uint64_t counter = get_be64(frame + 15);
    if (!lb2_counter_valid(epoch) || !lb2_counter_valid(counter)) return -1;
    const uint8_t *blob = frame + LB2_RATCHET_FRAME_HEADER_BYTES;
    size_t blob_len = frame_len - LB2_RATCHET_FRAME_HEADER_BYTES;
    size_t full_aad_len = LB2_RATCHET_FRAME_HEADER_BYTES + aad_len;
    uint8_t *full_aad = (uint8_t *)malloc(full_aad_len);
    if (!full_aad) return -1;
    memcpy(full_aad, frame, LB2_RATCHET_FRAME_HEADER_BYTES);
    if (aad_len) memcpy(full_aad + LB2_RATCHET_FRAME_HEADER_BYTES, aad, aad_len);
    int rc = lb2_ratchet_open(r, epoch, counter, blob, blob_len,
                              full_aad, full_aad_len, out, out_cap, out_len);
    free(full_aad);
    return rc;
}

uint64_t lb2_random_counter(void) {
    uint8_t b[8];
    if (randombytes(b, 8) != 0) return 1;
    uint64_t v = get_be64(b) & ((1ULL << 62) - 1);
    return v + 1;
}
