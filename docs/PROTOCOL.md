# C2 wire protocol

The beacon talks to the C2 over a single line-oriented HTTP(S) channel.
Every request is one line; every response is one line terminated by CRLF.
The C2 is a small Python server (`c2/server.py`) with an HTTP-compatible
request parser; the defaults below come from `config/config.example.json`
and can be overridden in `config.json` or by `BSB_*` environment variables.

## Endpoints

| Request | Response | Purpose |
|---------|----------|---------|
| `GET <c2.uri>/<client_id>` | base64 command envelope or empty envelope | Poll for one queued command. |
| `POST <c2.report_uri><base64 envelope>` | `OK` or `ERROR` | Submit one result report. |
| `GET /bof/<name>.x64.o` | base64 object or `BOF_NOT_FOUND` | Fetch a BOF for in-memory loading. |
| `GET /stage/beacon` | encrypted ELF or `STAGE_UNAVAILABLE` | Diskless staging of the beacon binary. |
| `GET /stage/config` | encrypted JSON or `STAGE_UNAVAILABLE` | Diskless staging of the runtime config. |

Default `c2.uri` is `/api/poll/`, default `c2.report_uri` is `/report/`,
default listen address is `0.0.0.0:7070`. An unknown selector answers
`iUNKNOWN_SELECTOR\terror.host\t1` followed by the Gopher-style terminator.

## Poll

The C2 marks the client connected, pops the queued command for that
`client_id`, and encrypts it. An empty command encrypts as a single NUL
byte, which the beacon reads as "sleep and poll again". The queue is
popped on read, so a beacon that crashes before reporting loses that
command.

## Report

The report is a JSON object with `client`, `pid`, `hostname`, `ips`,
`user`, `command` and `output`, plus optional `discovered_ips`,
`result_portscan` and `result_pwd`. The C2 verifies HMAC (when enabled),
checks the monotonic counter and timestamp window, then appends the
decrypted row to `sessions/logs/<client_id>.log` in CSV form.

## BOF delivery

`/bof/<name>.x64.o` resolves `name` to its basename and searches the
configured upload directory plus known project locations. Path traversal
is rejected through `os.path.basename`, `realpath` and `commonpath`. The
C2 base64-encodes the object; the beacon base64-decodes it before handing
the bytes to `RunELF()`. A miss answers `BOF_NOT_FOUND`.

## Encryption envelope

- Cipher: AES-256-CFB, 16-byte random IV prepended to the ciphertext.
- Keys: `crypto.master_key_hex` is expanded with HKDF-SHA256 (salt
  `blacksandbeacon-v2`, info `enc` and `hmac`) into `encryption_key` and
  `hmac_key`. A legacy `crypto.aes_key_hex` is accepted as a fallback.
  Command decryption in beacons v1, v2 and v3 uses `encryption_key`.
- Optional authentication: `crypto.hmac_enabled` appends
  `:<hmac_sha256_hex>` to the base64 payload; verification uses
  `hmac.compare_digest`. Without it, CFB is unauthenticated.
- Replay protection for reports: plaintext `counter (8 bytes LE)` and
  `timestamp (8 bytes LE)` are placed before the JSON inside the
  encrypted envelope. The C2 rejects a non-increasing counter, a
  timestamp more than 60 seconds in the future, or one older than
  `crypto.replay_window_seconds` (default 300).
- TLS: `network.verify_tls` enables CA verification.
  `network.cert_fingerprint_sha256` (64 hex chars) is converted to
  `sha256//<base64>` and passed to `CURLOPT_PINNEDPUBLICKEY`. A malformed
  pin fails closed in curl.

## Staging

`/stage/beacon` and `/stage/config` require `Authorization: Bearer
<server.stage_token>`. Both blobs are encrypted with keys derived from
that token through HKDF-SHA256 (salt `blacksandbeacon-stage-v2`, info
`stage-enc` and `stage-hmac`). The stager in `c2/stage_payload.py`
fetches both endpoints, verifies the tag, and executes the ELF from a
`memfd`. Details: [STAGING.md](STAGING.md).

## LazyBeacon/2 hybrid transport

New builds use the `lazybeacon/2` envelope: hybrid X25519 + ML-KEM-768
handshake, HKDF-SHA256 directional keys and AES-256-GCM frames with explicit
direction, monotonic counter and AAD. The portable protocol lives in
`include/lb2/`; `beacons/v4/beacon.c` negotiates `/api/beacon/handshake` and
uses `/api/lazybeacon/poll/<client_id>` + `/api/lazybeacon/report/<client_id>`.

Long-dwell sessions can advance through the epoch ratchet provided by
`lb2_ratchet_for_session()`, `lb2_ratchet_advance()`, `lb2_ratchet_seal()` and
`lb2_ratchet_open()`. The ratchet is shared with the Go and Python
implementations, so stale epochs, replayed message counters, oversized skipped
windows and bad tags fail closed identically across beacon families.

## Related

- [BOF_AUTHORING.md](BOF_AUTHORING.md)
- [DESKTOP_VNC.md](DESKTOP_VNC.md)
- [RECENT_CHANGES.md](RECENT_CHANGES.md)
