# LazyBeacon/2 portable C protocol

Self-contained C implementation of the unified LazyBeacon/2 wire contract:
hybrid X25519 + ML-KEM-768 handshake, HKDF-SHA256 directional keys and
AES-256-GCM frames with header/AAD and replay window.

Vendored components: PQClean ML-KEM-768 clean + fips202/sha2 (MIT/CC0,
see LICENSE.PQClean and mlkem/LICENSE), curve25519-donna (BSD, Google Inc.).
The beacon supplies the tiny-AES-c block primitive via ``aes.h`` and a
platform ``randombytes`` implementation.
