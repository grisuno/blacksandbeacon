# bof/include

*Community 2 | 8 files | cohesion 1.00*

## Definition

This community groups 8 file(s) rooted at `bof/include` with dominant language c (cohesion 1.00). Central symbols: `AT_FDCWD`, `BSB_BOF_BEACON_API_H`, `BSB_BOF_SYSCALLS_H`, `BeaconDataExtract`, `BeaconDataInt`, `BeaconDataLength`, `BeaconDataParse`, `BeaconDataPtr`. Core file: `bof/desktop_vnc/bof.c` (49 symbols).

## Files

| File | Language | Layer | Symbols | Doc |
|------|----------|-------|---------|-----|
| `bof/cat/bof.c` | c | utility | 1 | no |
| `bof/desktop_vnc/bof.c` | c | utility | 49 | no |
| `bof/include/beacon_api.h` | h | presentation | 14 | no |
| `bof/include/syscalls.h` | h | utility | 39 | no |
| `bof/is_sudo/bof.c` | c | utility | 2 | no |
| `bof/suid_enum/bof.c` | c | utility | 15 | no |
| `bof/userenum/bof.c` | c | utility | 2 | no |
| `bof/whoami/bof.c` | c | utility | 1 | no |

## Key Symbols

- `go` (function, `bof/cat/bof.c:15`) `void go(char *args, int alen)`
- `DVNC_DEFAULT_SCALE` (macro, `bof/desktop_vnc/bof.c:36`) `#define DVNC_DEFAULT_SCALE`
- `DVNC_DEFAULT_PORT` (macro, `bof/desktop_vnc/bof.c:37`) `#define DVNC_DEFAULT_PORT`
- `DVNC_MAX_B64` (macro, `bof/desktop_vnc/bof.c:38`) `#define DVNC_MAX_B64`
- `DVNC_CHUNK` (macro, `bof/desktop_vnc/bof.c:39`) `#define DVNC_CHUNK`
- `DVNC_PID_FILE` (macro, `bof/desktop_vnc/bof.c:40`) `#define DVNC_PID_FILE`
- `MSG_NOSIGNAL_FLAG` (macro, `bof/desktop_vnc/bof.c:41`) `#define MSG_NOSIGNAL_FLAG`
- `RTLD_NOW_GLOBAL` (macro, `bof/desktop_vnc/bof.c:42`) `#define RTLD_NOW_GLOBAL`
- `XZ_PIXMAP` (macro, `bof/desktop_vnc/bof.c:43`) `#define XZ_PIXMAP`
- `XALL_PLANES` (macro, `bof/desktop_vnc/bof.c:44`) `#define XALL_PLANES`
- `u32` (type_alias, `bof/desktop_vnc/bof.c:45`) `typedef unsigned int u32;` - define DVNC_DEFAULT_SCALE 50 define DVNC_DEFAULT_PORT 5900 define DVNC_MAX_B64 (180 * 1024) define D
- `u16` (type_alias, `bof/desktop_vnc/bof.c:47`) `typedef unsigned short u16;`
- `dlsym` (function, `bof/desktop_vnc/bof.c:49`) `extern void *dlsym(void *, const char *);`
- `BeaconOutput` (function, `bof/desktop_vnc/bof.c:50`) `extern void BeaconOutput(int type, const char *data, int len);`
- `BeaconPrintf` (function, `bof/desktop_vnc/bof.c:51`) `extern void BeaconPrintf(int type, const char *fmt, ...);`
- `long` (function, `bof/desktop_vnc/bof.c:66`) `typedef unsigned long (*str_len_t)(const char *);`
- `sockaddr_bsb` (struct, `bof/desktop_vnc/bof.c:69`)
- `sym` (function, `bof/desktop_vnc/bof.c:93`) `static void *sym(const char *name)`
- `resolve_libc` (function, `bof/desktop_vnc/bof.c:98`) `static void resolve_libc(void)`
- `X11Api` (struct, `bof/desktop_vnc/bof.c:117`)
- `XWA_WIDTH_OFF` (macro, `bof/desktop_vnc/bof.c:136`) `#define XWA_WIDTH_OFF`
- `XWA_HEIGHT_OFF` (macro, `bof/desktop_vnc/bof.c:137`) `#define XWA_HEIGHT_OFF`
- `x11_load` (function, `bof/desktop_vnc/bof.c:141`) `static void x11_load(void)`
- `b64_encode` (function, `bof/desktop_vnc/bof.c:164`) `static void b64_encode(const unsigned char *src, int len, char *dst, int *out_le`
- `emit_b64` (function, `bof/desktop_vnc/bof.c:194`) `static void emit_b64(const unsigned char *data, int len, const char *header)`
- `rle_gray` (function, `bof/desktop_vnc/bof.c:224`) `static int rle_gray(unsigned char *dst, int dst_max, const unsigned char *gray,`
- `parse_tokens` (function, `bof/desktop_vnc/bof.c:241`) `static void parse_tokens(const char *args, char tokens[8][48], int *token_count)`
- `token_int` (function, `bof/desktop_vnc/bof.c:260`) `static int token_int(const char *token, int fallback)`
- `token_display` (function, `bof/desktop_vnc/bof.c:277`) `static const char *token_display(const char tokens[8][48], int token_count)`
- `pick_display` (function, `bof/desktop_vnc/bof.c:287`) `static void pick_display(char *display_spec, int size, const char *display_arg)`

## Internal vs External Edges

- Internal resolved imports (EXTRACTED): 12
- Cross-boundary resolved imports (EXTRACTED): 0

## Connections

- [INFERRED] shares_context community 0 <-> 2 (strength 0.5): Inferred shared context (language c and layer utility) with no import path between community 0 (include: cJSON) and community 2 (bof/include).

## Risks

- [dataflow DEAD_STORE] `bof/desktop_vnc/bof.c:742` `rfb_pointer_event` `x`: `x` assigned at line 742 but never read afterwards.
- [dataflow DEAD_STORE] `bof/desktop_vnc/bof.c:744` `rfb_pointer_event` `y`: `y` assigned at line 744 but never read afterwards.

## Open Questions

- Why do 8 file(s) lack file-level docs (e.g. `bof/cat/bof.c`)? What purpose do they serve?
- What would break if the most connected file in bof/include changed?
- Should bof/include be split, given cohesion 1.00?

## Sources

- `bof/cat/bof.c`
- `bof/desktop_vnc/bof.c`
- `bof/include/beacon_api.h`
- `bof/include/syscalls.h`
- `bof/is_sudo/bof.c`
- `bof/suid_enum/bof.c`
- `bof/userenum/bof.c`
- `bof/whoami/bof.c`
