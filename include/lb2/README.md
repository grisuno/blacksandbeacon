# LazyBeacon/2 portable C protocol

Self-contained C implementation of the unified LazyBeacon/2 wire contract:
hybrid X25519 + ML-KEM-768 handshake, HKDF-SHA256 directional keys and
AES-256-GCM frames with header/AAD and replay window.

Vendored components: PQClean ML-KEM-768 clean + fips202/sha2 (MIT/CC0,
see LICENSE.PQClean and mlkem/LICENSE), curve25519-donna (BSD, Google Inc.,
pinned single-scalar copy reviewed for LazyBeacon/2: callers reject all-zero
shared secrets produced by low-order points). The beacon supplies the
tiny-AES-c block primitive via ``aes.h`` and a platform ``randombytes``
implementation that fails closed when both getrandom and /dev/urandom fail.

Vendored `curve25519-donna.c` sha256: `c46fedb444c2989a9f69cb501b8f1ac9831f170c665ca9a9cf4dbea1ea87314c`.

Server reply authentication uses a static X25519 server identity: the
handshake reply carries an HMAC-SHA256 tag over the exact hello/server-ephemeral/
ML-KEM transcript, keyed through HKDF from the client-ephemeral/static-server
X25519 secret. Clients pin the server public key and fail closed when it is
missing, wrong or the tag does not verify. Transport frames after the
handshake use the versioned `LZB2R` ratchet envelope.

## Epoch ratchet

`lb2_ratchet_for_session()` derives a per-direction message-key ratchet from
the established LazyBeacon/2 session keys and transcript hash. It mirrors the
Python (`modules.key_ratchet.RatchetSession`) and Go (`BeaconRatchetSession`)
implementations byte-for-byte: HKDF-SHA256 chains, one-time AES-256-GCM keys,
epoch advancement, skipped-key window and replay rejection. `lb2_ratchet_seal()`
returns `(epoch, counter, nonce || ciphertext || tag)`; `lb2_ratchet_open()`
requires the exact epoch/counter and fails closed on stale epochs, replayed
counters, oversized gaps or authentication failure. Use `role=0` on the
beacon initiator and `role=1` on the C2 responder. The ratchet provides
symmetric-chain forward secrecy (old epochs are wiped on advance); it does
not perform a DH ratchet and therefore claims no post-compromise healing.
