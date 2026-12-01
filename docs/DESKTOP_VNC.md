# Desktop capture and RFB VNC BOF

`bof/desktop_vnc/bof.c` is one Linux ELF BOF with one `go(args, alen)`
entry point and three modes. It is loaded in memory by `RunELF()` and
uses only public X11 entry points plus direct syscalls; no new process is
spawned and no CRT is linked. MITRE: T1113 (screen capture) and
T1021.005 (VNC).

## Modes

| Command | Behaviour |
|---------|-----------|
| `bof:desktop_vnc snap [scale] [:display]` | One X11 root-window capture. Downscale to 8-bit grayscale, RLE-compress, base64-stream one `LZDESKTOP1` block through `BeaconOutput`. Default scale 50. |
| `bof:desktop_vnc serve [port] [view|full]` | Detached RFB 3.8 server (grandchild process) on the beacon host. Default port 5900. `view` is read-only; `full` adds XTest mouse/keyboard injection. |
| `bof:desktop_vnc stop` | Read `/tmp/.lzdskvnc.pid` and SIGTERM the detached server. |

Display resolution order: the explicit `:display` argument, `$DISPLAY`,
then `:0`. Every libc and X11 symbol is resolved at runtime with
`dlsym(RTLD_DEFAULT, ...)`; no X11 struct layout is assumed.

## Build and stage

```sh
make bof-desktop_vnc
cp build/bof/desktop_vnc.x64.o sessions/uploads/
```

Queue `bof:desktop_vnc snap` on a live beacon. The C2 serves
base64(object) at `/bof/desktop_vnc.x64.o`; the beacon decodes it before
loading. Operator-side tooling decodes `LZDESKTOP1` blocks into
`sessions/screenshots/<client>_<timestamp>_<w>x<h>.bmp`.

## Wire budget

The BOF emits base64 in 2048-byte chunks with a 180 KiB cap. The beacon
accumulates callback output up to `bof.output_buffer_size` (default
65536 bytes in the example config; raise it for full-resolution snaps)
and sends one encrypted tasking response.

## Detection notes

The `serve` mode binds a listener on the target and leaves a pid file at
`/tmp/.lzdskvnc.pid`. `view` never injects input. The RFB server is
intentional lab functionality, not a persistence mechanism.

Related: [PROTOCOL.md](PROTOCOL.md), [BOF_AUTHORING.md](BOF_AUTHORING.md),
[RECENT_CHANGES.md](RECENT_CHANGES.md).
