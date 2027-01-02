#ifndef LB2_H
#define LB2_H
#include <stddef.h>
#include <stdint.h>
#define LB2_PROTOCOL_ID "lazybeacon/2"
#define LB2_KEM_SUITE "X25519+ML-KEM-768"
#define LB2_VERSION 2
#define LB2_MAGIC "LZB2"
#define LB2_HEADER_BYTES 14
#define LB2_TAG_BYTES 16
#define LB2_KEY_BYTES 32
#define LB2_MLKEM_PK_BYTES 1184
#define LB2_MLKEM_SK_BYTES 2400
#define LB2_MLKEM_CT_BYTES 1088
#define LB2_REPLAY_WINDOW 1024
#define LB2_MAX_FRAME (16 * 1024 * 1024)
#define LB2_RATCHET_MAX_SKIPPED 64
#define LB2_RATCHET_ADVANCE_MESSAGES 256
#define LB2_RATCHET_FRAME_MAGIC "LZB2R"
#define LB2_RATCHET_FRAME_VERSION 1
#define LB2_RATCHET_FRAME_HEADER_BYTES 23

typedef struct {
    uint8_t beacon_to_c2[32];
    uint8_t c2_to_beacon[32];
    uint8_t transcript_hash[32];
} lb2_session_keys_t;

typedef struct {
    uint8_t sk[32];
    uint8_t pub[32];
} lb2_server_identity_t;

typedef struct {
    uint8_t x_priv[32];
    uint8_t x_pub[32];
    uint8_t mlkem_pk[LB2_MLKEM_PK_BYTES];
    uint8_t mlkem_sk[LB2_MLKEM_SK_BYTES];
    char hello[4096];
    size_t hello_len;
    int have_hello;
    int finished;
} lb2_client_t;

typedef struct {
    int initialized;
    uint64_t highest;
    uint8_t seen[LB2_REPLAY_WINDOW];
} lb2_replay_t;

int lb2_client_init(lb2_client_t *client);
int lb2_client_hello(lb2_client_t *client, const char **out, size_t *out_len);
int lb2_client_finish(lb2_client_t *client, const char *reply, size_t reply_len,
                      const uint8_t pinned_server_pub[32], lb2_session_keys_t *keys);
int lb2_seal(const lb2_session_keys_t *keys, int direction, uint64_t counter,
             const uint8_t *plaintext, size_t plaintext_len,
             const uint8_t *aad, size_t aad_len,
             uint8_t *out, size_t out_cap, size_t *out_len);
int lb2_open(const lb2_session_keys_t *keys, int direction,
             const uint8_t *frame, size_t frame_len,
             const uint8_t *aad, size_t aad_len,
             lb2_replay_t *replay,
             uint8_t *out, size_t out_cap, size_t *out_len);
void lb2_replay_init(lb2_replay_t *replay);
uint64_t lb2_random_counter(void);
int lb2_json_field(const char *json, size_t len, const char *key, const char **val, size_t *val_len);
int lb2_session_id_valid(const char *id, size_t len);

typedef struct {
    uint64_t counter;
    uint8_t key[32];
    int used;
} lb2_ratchet_skipped_t;

typedef struct {
    uint8_t root_key[32];
    uint8_t send_chain[32];
    uint8_t recv_chain[32];
    uint64_t epoch;
    uint64_t send_counter;
    uint64_t recv_counter;
    int is_responder;
    int skipped_count;
    lb2_ratchet_skipped_t skipped[LB2_RATCHET_MAX_SKIPPED];
} lb2_ratchet_t;

int lb2_ratchet_for_session(lb2_ratchet_t *ratchet, const lb2_session_keys_t *keys, int role);
int lb2_ratchet_init(lb2_ratchet_t *ratchet, const lb2_session_keys_t *keys, int role);
int lb2_ratchet_advance(lb2_ratchet_t *ratchet);
int lb2_ratchet_seal(lb2_ratchet_t *ratchet, const uint8_t *plaintext, size_t plaintext_len,
                     const uint8_t *aad, size_t aad_len,
                     uint8_t *out, size_t out_cap, size_t *out_len,
                     uint64_t *epoch_out, uint64_t *counter_out);
int lb2_ratchet_open(lb2_ratchet_t *ratchet, uint64_t epoch, uint64_t counter,
                     const uint8_t *blob, size_t blob_len,
                     const uint8_t *aad, size_t aad_len,
                     uint8_t *out, size_t out_cap, size_t *out_len);
int lb2_ratchet_seal_frame(lb2_ratchet_t *ratchet, int direction,
                           const uint8_t *plaintext, size_t plaintext_len,
                           const uint8_t *aad, size_t aad_len,
                           uint8_t *out, size_t out_cap, size_t *out_len,
                           uint64_t *epoch_out, uint64_t *counter_out);
int lb2_ratchet_open_frame(lb2_ratchet_t *ratchet, int expected_direction,
                           const uint8_t *frame, size_t frame_len,
                           const uint8_t *aad, size_t aad_len,
                           uint8_t *out, size_t out_cap, size_t *out_len);
int lb2_server_identity_from_private(lb2_server_identity_t *identity, const uint8_t sk[32]);
int lb2_server_identity_generate(lb2_server_identity_t *identity);
#endif
