# Subsystem: misc

## beacons/v1/beacon.c
- Layer: utility
- Language: c
- Symbols:
  - `report_result` (function, line 24) `static void report_result(const bsb_config_t *cfg, const char *command, const char *output,
     ...`
  - `execute_command` (function, line 106) `static char *execute_command(const bsb_config_t *cfg, const char *command)`
  - `main` (function, line 169) `int main(void)`
  - `_GNU_SOURCE` (macro, line 13) `#define _GNU_SOURCE`
- Depends on: `include/beacon_common.h`

## beacons/v2/beacon.c
- Layer: utility
- Language: c
- Symbols:
  - `peer_t` (struct, line 33)
  - `mesh_msg_t` (struct, line 41)
  - `report_result` (function, line 69) `static void report_result(const bsb_config_t *cfg, const char *command, const char *output,
     ...`
  - `execute_command` (function, line 151) `static char *execute_command(const bsb_config_t *cfg, const char *command)`
  - `main` (function, line 214) `int main(void)`
  - `_GNU_SOURCE` (macro, line 12) `#define _GNU_SOURCE`
  - `MAX_PEERS` (macro, line 27) `#define MAX_PEERS`
  - `DISCOVERY_PORT` (macro, line 28) `#define DISCOVERY_PORT`
  - `DISCOVERY_INTERVAL` (macro, line 29) `#define DISCOVERY_INTERVAL`
  - `MAX_TTL` (macro, line 30) `#define MAX_TTL`
  - `MESH_MSG_SIZE` (macro, line 31) `#define MESH_MSG_SIZE`
- Depends on: `include/beacon_common.h`

## beacons/v3/beacon.c
- Layer: utility
- Language: c
- Symbols:
  - `infrastructure` (function, line 8) `*
 * All shared infrastructure (HTTP client, crypto, BOF loader)
 * lives in beacon_common.c. Thi...`
  - `compute_primes` (function, line 42) `static int compute_primes(int count)`
  - `evasive_sleep` (function, line 55) `static void evasive_sleep(int seconds)`
  - `report_result` (function, line 62) `static void report_result(const bsb_config_t *cfg, const char *command, const char *output,
     ...`
  - `execute_command` (function, line 144) `static char *execute_command(const bsb_config_t *cfg, const char *command)`
  - `main` (function, line 207) `int main(void)`
  - `_GNU_SOURCE` (macro, line 12) `#define _GNU_SOURCE`
- Depends on: `include/beacon_common.h`

## beacons/v4/beacon.c
- Layer: utility
- Language: c
- Symbols:
  - `elf_job` (struct, line 304)
  - `on_signal` (function, line 52) `static void on_signal(int sig)`
  - `cfg_seal` (function, line 58) `static void cfg_seal(bsb_config_t *cfg)`
  - `cfg_unseal` (function, line 67) `static void cfg_unseal(bsb_config_t *cfg)`
  - `sleep_sealed` (function, line 76) `static void sleep_sealed(bsb_config_t *cfg, int seconds)`
  - `wipe_state` (function, line 84) `static void wipe_state(bsb_config_t *cfg)`
  - `bsb_hex_decode` (function, line 90) `static int bsb_hex_decode(const char *hex, uint8_t **out, size_t *out_len)`
  - `report_result` (function, line 130) `static void report_result(const bsb_config_t *cfg, const char *command, const char *output,
     ...`
  - `compile_message` (function, line 204) `static char *compile_message(const char *fmt, ...)`
  - `cvm_execute` (function, line 214) `static char *cvm_execute(const bsb_config_t *cfg, const uint8_t *src, size_t len)`
  - `cvm_load` (function, line 243) `static char *cvm_load(const bsb_config_t *cfg, const char *slot, const uint8_t *src, size_t len)`
  - `cvm_call` (function, line 267) `static char *cvm_call(const char *slot, const char *func, char *args_text)`
  - `cvm_list` (function, line 284) `static char *cvm_list(void)`
  - `elf_child` (function, line 309) `static int elf_child(void *arg)`
  - `run_elf_payload` (function, line 321) `static char *run_elf_payload(const uint8_t *data, size_t len)`
  - `recon_output` (function, line 371) `static char *recon_output(const bsb_config_t *cfg)`
  - `execute_bof` (function, line 395) `static char *execute_bof(const bsb_config_t *cfg, const char *command)`
  - `execute_command` (function, line 440) `static char *execute_command(const bsb_config_t *cfg, const char *command)`
  - `main` (function, line 534) `int main(int argc, char **argv)`
  - `_GNU_SOURCE` (macro, line 10) `#define _GNU_SOURCE`
  - `BSB_BUILD_NONCE` (macro, line 39) `#define BSB_BUILD_NONCE`
  - `BSB_OUTPUT_MAX` (macro, line 43) `#define BSB_OUTPUT_MAX`
  - `BSB_MAX_ARGS` (macro, line 44) `#define BSB_MAX_ARGS`
- Depends on: `include/beacon_common.h`, `include/bw_io.h`, `include/bw_loader.h`, `include/bw_pipeline.h`, `include/bw_slot.h`, `include/bw_stealth.h`

## bof/desktop_vnc/bof.c
- Doc: u32: define DVNC_DEFAULT_SCALE 50 define DVNC_DEFAULT_PORT 5900 define DVNC_MAX_B64 (180 * 1024)...
- Layer: utility
- Language: c
- Symbols:
  - `sockaddr_bsb` (struct, line 69)
  - `X11Api` (struct, line 117)
  - `vnc_state_t` (struct, line 321)
  - `u32` (type_alias, line 45) `typedef unsigned int u32;`
  - `u16` (type_alias, line 47) `typedef unsigned short u16;`
  - `sym` (function, line 93) `static void *sym(const char *name)`
  - `resolve_libc` (function, line 98) `static void resolve_libc(void)`
  - `x11_load` (function, line 141) `static void x11_load(void)`
  - `b64_encode` (function, line 164) `static void b64_encode(const unsigned char *src, int len, char *dst, int *out_len)`
  - `emit_b64` (function, line 194) `static void emit_b64(const unsigned char *data, int len, const char *header)`
  - `rle_gray` (function, line 224) `static int rle_gray(unsigned char *dst, int dst_max, const unsigned char *gray, int count)`
  - `parse_tokens` (function, line 241) `static void parse_tokens(const char *args, char tokens[8][48], int *token_count)`
  - `token_int` (function, line 260) `static int token_int(const char *token, int fallback)`
  - `token_display` (function, line 277) `static const char *token_display(const char tokens[8][48], int token_count)`
  - `pick_display` (function, line 287) `static void pick_display(char *display_spec, int size, const char *display_arg)`
  - `root_geometry` (function, line 343) `static int root_geometry(vnc_state_t *st)`
  - `gray_from_pixel` (function, line 359) `static void gray_from_pixel(unsigned long pixel, int depth, int *r, int *g, int *b)`
  - `build_header` (function, line 385) `static void build_header(char *header, int size, int out_w, int out_h, int scale)`
  - `go_snap` (function, line 442) `static void go_snap(const char *args)`
  - `sock_send_all` (function, line 555) `static int sock_send_all(int sock, const char *data, int len)`
  - `sock_recv_fill` (function, line 568) `static int sock_recv_fill(int sock, char *buffer, int len)`
  - `put_u16` (function, line 581) `static void put_u16(char *dst, int value)`
  - `put_u32` (function, line 587) `static void put_u32(char *dst, int value)`
  - `rfb_handshake` (function, line 595) `static void rfb_handshake(int client, int frame_w, int frame_h)`
  - `rgb565_capture` (function, line 640) `static int rgb565_capture(vnc_state_t *st)`
  - `rows_differ` (function, line 668) `static int rows_differ(const unsigned short *a, const unsigned short *b, int words)`
  - `send_framebuffer_update` (function, line 678) `static void send_framebuffer_update(int client, vnc_state_t *st, int incremental)`
  - `rfb_pointer_event` (function, line 729) `static void rfb_pointer_event(vnc_state_t *st, const char *msg, unsigned char *prev_mask)`
  - `rfb_key_event` (function, line 761) `static void rfb_key_event(vnc_state_t *st, const char *msg)`
  - `serve_client` (function, line 800) `static void serve_client(int client, vnc_state_t *st)`
  - `vnc_server_loop` (function, line 862) `static void vnc_server_loop(vnc_state_t *st)`
  - `go_serve` (function, line 876) `static void go_serve(const char *args)`
  - `go_stop` (function, line 1051) `static void go_stop(void)`
  - `go` (function, line 1090) `void go(char *args, int alen)`
  - `dlsym` (function, line 49) `extern void *dlsym(void *, const char *);`
  - `BeaconOutput` (function, line 50) `extern void BeaconOutput(int type, const char *data, int len);`
  - `BeaconPrintf` (function, line 51) `extern void BeaconPrintf(int type, const char *fmt, ...);`
  - `long` (function, line 66) `typedef unsigned long (*str_len_t)(const char *);`
  - `DVNC_DEFAULT_SCALE` (macro, line 36) `#define DVNC_DEFAULT_SCALE`
  - `DVNC_DEFAULT_PORT` (macro, line 37) `#define DVNC_DEFAULT_PORT`
  - `DVNC_MAX_B64` (macro, line 38) `#define DVNC_MAX_B64`
  - `DVNC_CHUNK` (macro, line 39) `#define DVNC_CHUNK`
  - `DVNC_PID_FILE` (macro, line 40) `#define DVNC_PID_FILE`
  - `MSG_NOSIGNAL_FLAG` (macro, line 41) `#define MSG_NOSIGNAL_FLAG`
  - `RTLD_NOW_GLOBAL` (macro, line 42) `#define RTLD_NOW_GLOBAL`
  - `XZ_PIXMAP` (macro, line 43) `#define XZ_PIXMAP`
  - `XALL_PLANES` (macro, line 44) `#define XALL_PLANES`
  - `XWA_WIDTH_OFF` (macro, line 136) `#define XWA_WIDTH_OFF`
  - `XWA_HEIGHT_OFF` (macro, line 137) `#define XWA_HEIGHT_OFF`
- Depends on: `bof/include/beacon_api.h`, `bof/include/syscalls.h`

## bof/suid_enum/bof.c
- Doc: linux_stat: #include "beacon_api.h" #include "syscalls.h" /* getdents64 syscall number (x86_64)...
- Layer: utility
- Language: c
- Symbols:
  - `linux_stat` (struct, line 35)
  - `linux_dirent64` (struct, line 59)
  - `flush_output` (function, line 78) `static void flush_output(void)`
  - `emit` (function, line 87) `static void emit(const char *s)`
  - `format_mode` (function, line 114) `static void format_mode(unsigned int mode, char *out)`
  - `path_reset` (function, line 137) `static void path_reset(const char *root)`
  - `path_append` (function, line 148) `static void path_append(const char *name)`
  - `path_trim_to` (function, line 166) `static void path_trim_to(int len)`
  - `walk` (function, line 178) `static void walk(int depth)`
  - `go` (function, line 298) `void go(char *args, int alen)`
  - `SYS_getdents64` (macro, line 26) `#define SYS_getdents64`
  - `SYS_lstat` (macro, line 27) `#define SYS_lstat`
  - `DT_UNKNOWN` (macro, line 30) `#define DT_UNKNOWN`
  - `DT_DIR` (macro, line 31) `#define DT_DIR`
  - `DT_LNK` (macro, line 32) `#define DT_LNK`
- Depends on: `bof/include/beacon_api.h`, `bof/include/syscalls.h`

## config/generate_parsers.py
- Doc: Config Parser Generator for Black Sand Beacon  Reads config/schema.json (JSON Schema Draft 7)...
- Layer: infrastructure
- Language: py
- Symbols:
  - `load_schema` (function, line 25) `def load_schema()`
  - `c_type_from_schema` (function, line 30) `def c_type_from_schema(prop, required)`
  - `c_field_name` (function, line 48) `def c_field_name(json_name)`
  - `generate_c_structs` (function, line 53) `def generate_c_structs(schema)`
  - `generate_c_parser` (function, line 136) `def generate_c_parser(schema)`
  - `generate_python_loader` (function, line 465) `def generate_python_loader(schema)`
  - `main` (function, line 615) `def main()`

## scripts/mutation_test_c.py
- Doc: C Mutation Testing Script  This script performs mutation testing on C code by: 1.
- Layer: testing
- Language: py
- Symbols:
  - `should_mutate` (function, line 73) `def should_mutate(filepath)`
  - `find_mutable_lines` (function, line 82) `def find_mutable_lines(content)`
  - `apply_mutation` (function, line 103) `def apply_mutation(content, line_num, mutated_line)`
  - `compile_and_test` (function, line 111) `def compile_and_test(mutant_dir, test_name)`
  - `run_mutation_test` (function, line 136) `def run_mutation_test()`
  - `main` (function, line 222) `def main()`
