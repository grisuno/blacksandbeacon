# Recent changes

Commit-level summary of the current line of development, newest first.
Dependency bumps and generated knowledge-base rebuilds are omitted.

| Commit | Change |
|--------|--------|
| `42d4b04` | Added the desktop capture BOF: X11 grayscale snap and detached view-only RFB 3.8 server. Added `make bof-desktop_vnc`. |
| `dfd1db7` | Guarded libcurl options that do not exist on older builds and split the BOF call assembly per architecture. |
| `12da869` | Extended the C2 stage endpoints and the fileless stager; refreshed generated indexes. |
| `ad6093f` | Beacon base64-decodes BOF objects; W^X trampolines and forced stack alignment in the BOF call; hex to `sha256//` pin conversion; TLS pinning and round-trip integration tests enabled; legacy beacon snapshots moved to `legacy/`. |
| `a1d17f5` | Documentation pass. |
| `069cd0c` | BOF loader improvements across v1, v2 and v3; C2 BOF handling and integration tests updated. |
| `b25ce92` | Restored tiny-AES-c CFB for Python interoperability and added a cross-language replay test. |
| `ae7645b` | All beacon variants decrypt commands with the HKDF-derived `encryption_key`. |
| `a7645a5` | Hardening pass: clang-format, pre-commit, formatter and lint targets, config and BOF API contracts. |
| `2e53f80` | v1 beacon line established. |

## What changed operationally

- Beacon objects are delivered base64-encoded and decoded in the beacon
  before `RunELF()`; trampolines are mapped RW and flipped to RX, never
  RWX, and the stack is 16-byte aligned before calling `go`.
- Certificate fingerprints are configured as 64 hex characters and
  converted to curl's `sha256//<base64>` pin format; malformed pins fail
  closed.
- Reports carry a monotonic counter and timestamp inside the encrypted
  envelope; the C2 rejects replays and stale timestamps.
- Diskless staging serves the ELF and config under a bearer token;
  see [STAGING.md](STAGING.md).
- Desktop capture and VNC are documented in [DESKTOP_VNC.md](DESKTOP_VNC.md);
  the wire contract is in [PROTOCOL.md](PROTOCOL.md).
