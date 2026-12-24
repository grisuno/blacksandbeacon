# LazyBeacon/2 portable C protocol

Self-contained C implementation of the unified LazyBeacon/2 wire contract:
hybrid X25519 + ML-KEM-768 handshake, HKDF-SHA256 directional keys and
AES-256-GCM frames with header/AAD and replay window.

Vendored components: PQClean ML-KEM-768 clean + fips202/sha2 (MIT/CC0,
see LICENSE.PQClean and mlkem/LICENSE), curve25519-donna (BSD, Google Inc.).
The beacon supplies the tiny-AES-c block primitive via ``aes.h`` and a
platform ``randombytes`` implementation.

## Epoch ratchet

`lb2_ratchet_for_session()` derives a per-direction message-key ratchet from
the established LazyBeacon/2 session keys and transcript hash. It mirrors the
Python (`modules.key_ratchet.RatchetSession`) and Go (`BeaconRatchetSession`)
implementations byte-for-byte: HKDF-SHA256 chains, one-time AES-256-GCM keys,
epoch advancement, skipped-key window and replay rejection. `lb2_ratchet_seal()`
returns `(epoch, counter, nonce || ciphertext || tag)`; `lb2_ratchet_open()`
requires the exact epoch/counter and fails closed on stale epochs, replayed
counters, oversized gaps or authentication failure. Use `role=0` on the
beacon initiator and `role=1` on the C2 responder.
