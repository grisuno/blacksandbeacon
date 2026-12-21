# API (page 2 of 3)
Previous: [API.md](API.md)

## include/beacon_common.c
Depends on: `include/aes.h`, `include/beacon_common.h`, `include/cJSON.h`
- `bsb_output_init` (function) `include/beacon_common.c:110` `int bsb_output_init(size_t capacity)` -- {"BeaconPrintf", &g_BeaconPrintf_ptr}, {"BeaconOutput", &g_BeaconOutput_ptr}, {"socket", &g_socket_ptr}, {"connect"...
- `bsb_output_cleanup` (function) `include/beacon_common.c:136` `void bsb_output_cleanup(void)`
- `bsb_output_reset` (function) `include/beacon_common.c:150` `void bsb_output_reset(void)`
- `BeaconPrintf` (function) `include/beacon_common.c:160` `void BeaconPrintf(int type, const char *fmt, ...)` -- g_beacon_output = NULL; g_out_meta = NULL; } void bsb_output_reset(void) { if (g_beacon_output && g_out_meta) {...
- `BeaconOutput` (function) `include/beacon_common.c:176` `void BeaconOutput(int type, const char *data, int len)`
- `mmap_near` (function) `include/beacon_common.c:194` `static void *mmap_near(void *near_hint, size_t len, int prot)` -- mmap a code page near `near_hint` so PC32 relocations stay within the * +-2GB displacement range; falls back to an...
- `create_trampoline` (function) `include/beacon_common.c:212` `void *create_trampoline(void *target, void *near_hint)`
- `cleanup_trampolines` (function) `include/beacon_common.c:250` `void cleanup_trampolines(void)`
- `get_or_create_trampoline` (function) `include/beacon_common.c:267` `void *get_or_create_trampoline(void *target, void *near_hint)`
- `WriteMemoryCallback` (function) `include/beacon_common.c:304` `static size_t WriteMemoryCallback(void *contents, size_t size, size_t nmemb, void *userp)`
- `bsb_curl_pin_format` (function) `include/beacon_common.c:331` `static void bsb_curl_pin_format(const char *in, char *out, size_t outsz)`
- `https_request` (function) `include/beacon_common.c:368` `http_response_t https_request(const bsb_config_t *cfg, const char *url, const char *method,
     ...`
- `rand` (function) `include/beacon_common.c:379` `* rand() % 0 raise SIGFPE and kill the beacon. Fall back to a * neutral default instead. */ if (cfg->network.count >...`
- `base64_encode` (function) `include/beacon_common.c:459` `char *base64_encode(const unsigned char *input, int len)` -- curl_easy_cleanup(curl); return resp; } long http_code = 0; curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE...
- `base64_decode` (function) `include/beacon_common.c:476` `unsigned char *base64_decode(const char *input, int *len)`
- `bsb_generate_secure_iv` (function) `include/beacon_common.c:506` `int bsb_generate_secure_iv(unsigned char *iv_out)` -- Generates a cryptographically secure 16-byte IV.
- `url_encode` (function) `include/beacon_common.c:537` `char *url_encode(const char *in, size_t in_len, size_t *out_len)`
- `parse_cmd_to_argv` (function) `include/beacon_common.c:569` `static char **parse_cmd_to_argv(const char *cmd, int *out_argc)` -- Parse command string into argv array.
- `free_argv` (function) `include/beacon_common.c:645` `static void free_argv(char **argv)`
- `exec_cmd` (function) `include/beacon_common.c:656` `char *exec_cmd(const char *cmd, int *out_len)` -- Execute command via execve (no shell) and capture stdout+stderr.
- `bsb_backoff_init` (function) `include/beacon_common.c:797` `void bsb_backoff_init(bsb_backoff_t *bo, int base, int max)` -- if (total == 0) { free(buffer); out_len = 0; return strdup(""); } buffer[total] = '\0'; out_len = (int)total; return...
- `bsb_backoff_next` (function) `include/beacon_common.c:804` `int bsb_backoff_next(bsb_backoff_t *bo)`
- `bsb_backoff_reset` (function) `include/beacon_common.c:815` `void bsb_backoff_reset(bsb_backoff_t *bo)`
- `get_local_ips` (function) `include/beacon_common.c:821` `char *get_local_ips(void)` -- bo->current_seconds *= 2; if (bo->current_seconds > bo->max_seconds) { bo->current_seconds = bo->max_seconds; }...
- `download_bof` (function) `include/beacon_common.c:856` `unsigned char *download_bof(const bsb_config_t *cfg, const char *url, size_t *out_size)` -- if (addr->sin_family == AF_INET && strcmp(ifr[i].ifr_name, "lo") != 0) { char ip[INET_ADDRSTRLEN]...
- `init_function_pointers` (function) `include/beacon_common.c:888` `static void init_function_pointers(void)` -- int decoded_len = 0; unsigned char *decoded = base64_decode(resp.data, &decoded_len); free(resp.data); if (!decoded...
- `page_align` (function) `include/beacon_common.c:938` `static size_t page_align(size_t size)`
- `bof_crash_exit` (function) `include/beacon_common.c:946` `static void bof_crash_exit(int sig)`
- `fault` (function) `include/beacon_common.c:957` `* fault (SIGSEGV inside BeaconPrintf). We save the original %rsp in * a scratch slot we own below the current stack...`
- `RunELF` (function) `include/beacon_common.c:994` `int RunELF(const char *functionname, unsigned char *elf_data, uint32_t filesize,
           unsig...`
- `run_bof_and_capture` (function) `include/beacon_common.c:1301` `char *run_bof_and_capture(unsigned char *elf_data, uint32_t filesize, char *args, int arglen,
   ...`
- `bsb_command_unwrap` (function) `include/beacon_common.c:1338` `char *bsb_command_unwrap(const char *plaintext, char **cmd_id)`
- `bsb_command_id_seen` (function) `include/beacon_common.c:1360` `int bsb_command_id_seen(const char *cmd_id)`
- `bsb_command_id_remember` (function) `include/beacon_common.c:1370` `void bsb_command_id_remember(const char *cmd_id)`

## include/beacon_common.h
Depends on: `include/config.h`
Imported by: `beacons/v1/beacon.c`, `beacons/v2/beacon.c`, `beacons/v3/beacon.c`, `beacons/v4/beacon.c`, `include/beacon_common.c`, `tests/test_iv_generation_c.c`
- `bsb_output_init` (function) `include/beacon_common.h:96` `int bsb_output_init(size_t capacity);` -- Initialize the output buffer.
- `bsb_output_cleanup` (function) `include/beacon_common.h:99` `void bsb_output_cleanup(void);` -- Initialize the output buffer.
- `bsb_output_reset` (function) `include/beacon_common.h:102` `void bsb_output_reset(void);` -- Initialize the output buffer.
- `BeaconPrintf` (function) `include/beacon_common.h:105` `void BeaconPrintf(int type, const char *fmt, ...);` -- Initialize the output buffer.
- `BeaconOutput` (function) `include/beacon_common.h:108` `void BeaconOutput(int type, const char *data, int len);` -- Initialize the output buffer.
- `create_trampoline` (function) `include/beacon_common.h:111` `void *create_trampoline(void *target, void *near_hint);` -- /* Free the output buffer.
- `cleanup_trampolines` (function) `include/beacon_common.h:112` `void cleanup_trampolines(void);`
- `get_or_create_trampoline` (function) `include/beacon_common.h:113` `void *get_or_create_trampoline(void *target, void *near_hint);`
- `https_request` (function) `include/beacon_common.h:119` `http_response_t https_request(const bsb_config_t *cfg, const char *url, const char *method, const char *post_data);` -- HTTP client: performs GET or POST request.
- `base64_encode` (function) `include/beacon_common.h:123` `char *base64_encode(const unsigned char *input, int len);` -- HTTP client: performs GET or POST request.
- `base64_decode` (function) `include/beacon_common.h:124` `unsigned char *base64_decode(const char *input, int *len);`
- `url_encode` (function) `include/beacon_common.h:127` `char *url_encode(const char *in, size_t in_len, size_t *out_len);` -- HTTP client: performs GET or POST request.
- `bsb_generate_secure_iv` (function) `include/beacon_common.h:131` `int bsb_generate_secure_iv(unsigned char *iv_out);` -- Secure IV generation: tries RAND_bytes, falls back to getrandom(2). * Returns 1 on success, 0 on failure (fail-closed).
- `aes256_cfb_encrypt` (function) `include/beacon_common.h:134` `unsigned char *aes256_cfb_encrypt(const unsigned char *key, const unsigned char *iv, const unsigned char *plaintext...` -- Secure IV generation: tries RAND_bytes, falls back to getrandom(2). * Returns 1 on success, 0 on failure...
- `aes256_cfb_decrypt` (function) `include/beacon_common.h:136` `unsigned char *aes256_cfb_decrypt(const unsigned char *key, const unsigned char *iv, const unsigned char...`
- `aes256_cfb_encrypt_replay` (function) `include/beacon_common.h:142` `unsigned char *aes256_cfb_encrypt_replay(const unsigned char *key, const unsigned char *iv, const unsigned char...` -- Replay-protected encryption: prepends counter (8 bytes LE) and timestamp (8 bytes LE) to plaintext before AES-CFB...
- `aes256_cfb_decrypt_replay` (function) `include/beacon_common.h:150` `unsigned char *aes256_cfb_decrypt_replay(const unsigned char *key, const unsigned char *iv, const unsigned char...` -- Replay-protected decryption: decrypts ciphertext, extracts counter and timestamp.
- `buffer` (function) `include/beacon_common.h:156` `* buffer (caller frees). On error, returns NULL. */ char *exec_cmd(const char *cmd, int *out_len);`
- `RunELF` (function) `include/beacon_common.h:164` `int RunELF(const char *functionname, unsigned char *elf_data, uint32_t filesize, unsigned char *argumentdata, int...` -- ELF BOF loader.
- `download_bof` (function) `include/beacon_common.h:169` `unsigned char *download_bof(const bsb_config_t *cfg, const char *url, size_t *out_size);` -- Download a BOF from the C2 server.
- `run_bof_and_capture` (function) `include/beacon_common.h:173` `char *run_bof_and_capture(unsigned char *elf_data, uint32_t filesize, char *args, int arglen, int *out_len);` -- Execute a BOF and capture its output.
- `get_local_ips` (function) `include/beacon_common.h:178` `char *get_local_ips(void);` -- Get local IP addresses as a comma-separated string.
- `bsb_backoff_init` (function) `include/beacon_common.h:189` `void bsb_backoff_init(bsb_backoff_t *bo, int base, int max);`
- `bsb_backoff_next` (function) `include/beacon_common.h:190` `int bsb_backoff_next(bsb_backoff_t *bo);`
- `id` (function) `include/beacon_common.h:200` `* envelope id (newly allocated) or NULL. */ char *bsb_command_unwrap(const char *plaintext, char **cmd_id);`
- `bsb_command_id_seen` (function) `include/beacon_common.h:204` `int bsb_command_id_seen(const char *cmd_id);` -- Return the command to execute as a newly allocated string: the inner text of an envelope, or a copy of plaintext....
- `bsb_command_id_remember` (function) `include/beacon_common.h:207` `void bsb_command_id_remember(const char *cmd_id);` -- Return the command to execute as a newly allocated string: the inner text of an envelope, or a copy of plaintext....
- `bsb_backoff_reset` (function) `include/beacon_common.h:208` `void bsb_backoff_reset(bsb_backoff_t *bo);`

## include/beacon_heartbeat___health_endpoint.h
Imported by: `mutants/src/beacon_heartbeat___health_endpoint.c`, `src/beacon_heartbeat___health_endpoint.c`
- `beacon_heartbeat___health_endpoint_process` (function) `include/beacon_heartbeat___health_endpoint.h:4` `bool beacon_heartbeat___health_endpoint_process(void);`

## include/bof_api_versioning.h
Imported by: `mutants/src/bof_api_versioning.c`, `src/bof_api_versioning.c`
- `bof_api_versioning_process` (function) `include/bof_api_versioning.h:4` `bool bof_api_versioning_process(void);`

## include/bof_path_traversal_hardening.h
Imported by: `mutants/src/bof_path_traversal_hardening.c`, `src/bof_path_traversal_hardening.c`
- `bof_path_traversal_hardening_process` (function) `include/bof_path_traversal_hardening.h:4` `bool bof_path_traversal_hardening_process(void);`

## include/bof_streaming_(large_outputs).h
Imported by: `mutants/src/bof_streaming_(large_outputs).c`, `src/bof_streaming_(large_outputs).c`
- `bof_streaming_` (function) `include/bof_streaming_(large_outputs).h:4` `bool bof_streaming_(large_outputs)_process(void);`

## include/bw_io.c
Depends on: `include/bw_io.h`
- `bw_memfd_new` (function) `include/bw_io.c:15` `int bw_memfd_new(const char *name)`
- `bw_write_all` (function) `include/bw_io.c:20` `int bw_write_all(int fd, const void *buf, size_t len)`
- `bw_read_fd_all` (function) `include/bw_io.c:36` `uint8_t *bw_read_fd_all(int fd, size_t *out_len)`
- `bw_read_file` (function) `include/bw_io.c:74` `uint8_t *bw_read_file(const char *path, size_t *out_len)`

## include/bw_io.h
Imported by: `beacons/v4/beacon.c`, `include/bw_io.c`, `include/bw_pipeline.c`
- `bw_memfd_new` (function) `include/bw_io.h:7` `int bw_memfd_new(const char *name);`
- `bw_write_all` (function) `include/bw_io.h:8` `int bw_write_all(int fd, const void *buf, size_t len);`
- `bw_read_fd_all` (function) `include/bw_io.h:9` `uint8_t *bw_read_fd_all(int fd, size_t *out_len);`
- `bw_read_file` (function) `include/bw_io.h:10` `uint8_t *bw_read_file(const char *path, size_t *out_len);`

## include/bw_jump.S
- `bw_elf_jump` (function) `include/bw_jump.S:4`

## include/bw_loader.c
Depends on: `include/bw_loader.h`
- `bw_now_ns` (function) `include/bw_loader.c:20` `static unsigned long bw_now_ns(void)`
- `range_ok` (function) `include/bw_loader.c:27` `static int range_ok(size_t off, size_t size, size_t len)`
- `read_fd_all` (function) `include/bw_loader.c:32` `static uint8_t *read_fd_all(int fd, size_t *out_len)`
- `bw_print` (function) `include/bw_loader.c:66` `static void bw_print(const char *s, int len)`
- `bw_read` (function) `include/bw_loader.c:80` `static int bw_read(char *buf, int len)`
- `bw_exit` (function) `include/bw_loader.c:85` `static void bw_exit(int code)`
- `bw_now_ns_export` (function) `include/bw_loader.c:90` `static unsigned long bw_now_ns_export(void)`
- `bw_bof_sym_lookup` (function) `include/bw_loader.c:108` `static uintptr_t bw_bof_sym_lookup(const char *name)`
- `bw_bof_release` (function) `include/bw_loader.c:116` `void bw_bof_release(struct bw_bof_ctx *ctx)`
- `bw_bof_load` (function) `include/bw_loader.c:128` `int bw_bof_load(uint8_t *img, size_t len, struct bw_bof_ctx *ctx)`
- `bw_bof_load_file` (function) `include/bw_loader.c:354` `int bw_bof_load_file(const char *path, struct bw_bof_ctx *ctx)`
- `bw_bof_invoke` (function) `include/bw_loader.c:370` `int bw_bof_invoke(struct bw_bof_ctx *ctx, int argc, char **argv)`
- `bw_elf_set_error` (function) `include/bw_loader.c:379` `static void bw_elf_set_error(const char *why)`
- `bw_elf_last_error` (function) `include/bw_loader.c:384` `const char *bw_elf_last_error(void)`
- `bw_elf_load` (function) `include/bw_loader.c:391` `int bw_elf_load(int fd, uintptr_t *entry_out, uintptr_t *sp_out)`

## include/bw_loader.h
Imported by: `beacons/v4/beacon.c`, `include/bw_loader.c`
- `bw_bof_release` (function) `include/bw_loader.h:16` `void bw_bof_release(struct bw_bof_ctx *ctx);`
- `bw_bof_load` (function) `include/bw_loader.h:17` `int bw_bof_load(uint8_t *img, size_t len, struct bw_bof_ctx *ctx);`
- `bw_bof_load_file` (function) `include/bw_loader.h:18` `int bw_bof_load_file(const char *path, struct bw_bof_ctx *ctx);`
- `bw_bof_invoke` (function) `include/bw_loader.h:19` `int bw_bof_invoke(struct bw_bof_ctx *ctx, int argc, char **argv);`
- `bw_elf_load` (function) `include/bw_loader.h:21` `int bw_elf_load(int fd, uintptr_t *entry_out, uintptr_t *sp_out);`
- `bw_elf_last_error` (function) `include/bw_loader.h:22` `const char *bw_elf_last_error(void);`
- `bw_elf_jump` (function) `include/bw_loader.h:23` `void bw_elf_jump(uintptr_t entry, uintptr_t sp) __attribute__((noreturn));`

## include/bw_pipeline.c
Depends on: `include/bw_io.h`, `include/bw_pipeline.h`
- `minigcc_main` (function) `include/bw_pipeline.c:18` `int minigcc_main(int argc, char **argv);`
- `ld_main` (function) `include/bw_pipeline.c:19` `int ld_main(int argc, char **argv);`
- `wait_child` (function) `include/bw_pipeline.c:21` `static int wait_child(pid_t pid, int *status)`
- `run_tool` (function) `include/bw_pipeline.c:32` `static int run_tool(int (*fn)(int, char **), int argc, char **argv, int out_fd, int err_fd)`
- `run_ld` (function) `include/bw_pipeline.c:64` `static int run_ld(int in_fd, int out_fd, const char *fmt, int err_fd)`
- `bw_pipeline_compile` (function) `include/bw_pipeline.c:81` `int bw_pipeline_compile(const uint8_t *src, size_t srclen, struct bw_compile *out)`
- `bw_compile_free` (function) `include/bw_pipeline.c:146` `void bw_compile_free(struct bw_compile *c)`

## include/bw_pipeline.h
Imported by: `beacons/v4/beacon.c`, `include/bw_pipeline.c`
- `bw_pipeline_compile` (function) `include/bw_pipeline.h:19` `int bw_pipeline_compile(const uint8_t *src, size_t srclen, struct bw_compile *out);`
- `bw_compile_free` (function) `include/bw_pipeline.h:20` `void bw_compile_free(struct bw_compile *c);`

## include/bw_slot.c
Depends on: `include/bw_slot.h`, `include/bw_stealth.h`
- `func_name` (function) `include/bw_slot.c:13` `static const char *func_name(CvmState *vm, uint32_t idx)`
- `resolve_func` (function) `include/bw_slot.c:24` `static int resolve_func(CvmState *vm, const char *name, uint32_t *out)`
- `data_r64` (function) `include/bw_slot.c:45` `static uint64_t data_r64(CvmState *vm, size_t off)`
- `data_w64` (function) `include/bw_slot.c:53` `static void data_w64(CvmState *vm, size_t off, uint64_t v)`
- `ensure_guest_stack` (function) `include/bw_slot.c:59` `static void ensure_guest_stack(CvmState *vm)`
- `reset_frames` (function) `include/bw_slot.c:81` `static void reset_frames(CvmState *vm)`
- `call_func` (function) `include/bw_slot.c:90` `static int call_func(CvmState *vm, uint32_t idx, int argc, uint64_t *args, int64_t *ret)`
- `find_slot` (function) `include/bw_slot.c:127` `static struct bw_slot *find_slot(struct bw_slot *slots, int max, const char *name)`
- `free_slot` (function) `include/bw_slot.c:135` `static struct bw_slot *free_slot(struct bw_slot *slots, int max)`
- `slot_release` (function) `include/bw_slot.c:143` `static void slot_release(struct bw_slot *s)`
- `bw_slot_load` (function) `include/bw_slot.c:156` `int bw_slot_load(struct bw_slot *slots, int max, const char *name, const uint8_t *data,
         ...`
- `slot_save_globals` (function) `include/bw_slot.c:196` `static int slot_save_globals(struct bw_slot *s, CvmState *vm)`
- `bw_slot_call` (function) `include/bw_slot.c:213` `int bw_slot_call(struct bw_slot *slots, int max, const char *name, const char *func, int argc,
  ...`
- `bw_slot_drop` (function) `include/bw_slot.c:286` `int bw_slot_drop(struct bw_slot *slots, int max, const char *name)`
- `bw_slot_destroy_all` (function) `include/bw_slot.c:295` `void bw_slot_destroy_all(struct bw_slot *slots, int max)`
- `bw_slot_list` (function) `include/bw_slot.c:302` `int bw_slot_list(struct bw_slot *slots, int max, FILE *out)`

## include/bw_slot.h
Imported by: `beacons/v4/beacon.c`, `include/bw_slot.c`
- `bw_slot_load` (function) `include/bw_slot.h:21` `int bw_slot_load(struct bw_slot *slots, int max, const char *name, const uint8_t *data, size_t len, char *err...`
- `bw_slot_call` (function) `include/bw_slot.h:23` `int bw_slot_call(struct bw_slot *slots, int max, const char *name, const char *func, int argc, uint64_t *args...`
- `bw_slot_drop` (function) `include/bw_slot.h:25` `int bw_slot_drop(struct bw_slot *slots, int max, const char *name);`
- `bw_slot_destroy_all` (function) `include/bw_slot.h:26` `void bw_slot_destroy_all(struct bw_slot *slots, int max);`
- `bw_slot_list` (function) `include/bw_slot.h:27` `int bw_slot_list(struct bw_slot *slots, int max, FILE *out);`

## include/bw_stealth.c
Depends on: `include/bw_stealth.h`
- `raw6` (function) `include/bw_stealth.c:36` `static inline long raw6(long n, long a, long b, long c, long d, long e, long f)`
- `bw_sc0` (function) `include/bw_stealth.c:49` `long bw_sc0(long nr)`
- `bw_sc1` (function) `include/bw_stealth.c:50` `long bw_sc1(long nr, long a)`
- `bw_sc2` (function) `include/bw_stealth.c:51` `long bw_sc2(long nr, long a, long b)`
- `bw_sc3` (function) `include/bw_stealth.c:52` `long bw_sc3(long nr, long a, long b, long c)`
- `bw_sc4` (function) `include/bw_stealth.c:53` `long bw_sc4(long nr, long a, long b, long c, long d)`
- `bw_sc5` (function) `include/bw_stealth.c:54` `long bw_sc5(long nr, long a, long b, long c, long d, long e)`
- `bw_sc6` (function) `include/bw_stealth.c:58` `long bw_sc6(long nr, long a, long b, long c, long d, long e, long f)`
- `bw_getrandom` (function) `include/bw_stealth.c:63` `int bw_getrandom(void *buf, size_t len)`
- `bw_scrub` (function) `include/bw_stealth.c:81` `void bw_scrub(void *p, size_t n)`
- `bw_harden_process` (function) `include/bw_stealth.c:89` `int bw_harden_process(void)`
- `bw_wipe_environ` (function) `include/bw_stealth.c:100` `void bw_wipe_environ(void)`
- `bw_masquerade` (function) `include/bw_stealth.c:110` `void bw_masquerade(const char *name, char *argv0)`
- `bw_traced` (function) `include/bw_stealth.c:125` `int bw_traced(void)`
- `bw_self_delete` (function) `include/bw_stealth.c:153` `void bw_self_delete(void)`
- `rotl32` (function) `include/bw_stealth.c:168` `static uint32_t rotl32(uint32_t x, int n)`
- `chacha20_block` (function) `include/bw_stealth.c:178` `static void chacha20_block(const uint8_t key[32], uint32_t counter, const uint8_t nonce[12],
    ...`
- `bw_seal_init` (function) `include/bw_stealth.c:213` `void bw_seal_init(void)`
- `bw_seal_random_nonce` (function) `include/bw_stealth.c:221` `void bw_seal_random_nonce(uint8_t nonce[8])`
- `bw_chacha20_xor` (function) `include/bw_stealth.c:229` `void bw_chacha20_xor(uint8_t *p, size_t n, const uint8_t key[32], const uint8_t nonce[12])`
- `bw_seal` (function) `include/bw_stealth.c:246` `void bw_seal(uint8_t *p, size_t n, const uint8_t nonce8[8])`
- `bw_sleep_ms` (function) `include/bw_stealth.c:260` `void bw_sleep_ms(unsigned ms)`
- `bw_panic` (function) `include/bw_stealth.c:271` `void bw_panic(void)`

## include/bw_stealth.h
Imported by: `beacons/v4/beacon.c`, `include/bw_slot.c`, `include/bw_stealth.c`
- `bw_sc0` (function) `include/bw_stealth.h:7` `long bw_sc0(long nr);`
- `bw_sc1` (function) `include/bw_stealth.h:8` `long bw_sc1(long nr, long a);`
- `bw_sc2` (function) `include/bw_stealth.h:9` `long bw_sc2(long nr, long a, long b);`
- `bw_sc3` (function) `include/bw_stealth.h:10` `long bw_sc3(long nr, long a, long b, long c);`
- `bw_sc4` (function) `include/bw_stealth.h:11` `long bw_sc4(long nr, long a, long b, long c, long d);`
- `bw_sc5` (function) `include/bw_stealth.h:12` `long bw_sc5(long nr, long a, long b, long c, long d, long e);`
- `bw_sc6` (function) `include/bw_stealth.h:13` `long bw_sc6(long nr, long a, long b, long c, long d, long e, long f);`
- `bw_getrandom` (function) `include/bw_stealth.h:15` `int bw_getrandom(void *buf, size_t len);`
- `bw_scrub` (function) `include/bw_stealth.h:16` `void bw_scrub(void *p, size_t n);`
- `bw_harden_process` (function) `include/bw_stealth.h:18` `int bw_harden_process(void);`
- `bw_wipe_environ` (function) `include/bw_stealth.h:19` `void bw_wipe_environ(void);`
- `bw_masquerade` (function) `include/bw_stealth.h:20` `void bw_masquerade(const char *name, char *argv0);`
- `bw_traced` (function) `include/bw_stealth.h:21` `int bw_traced(void);`
- `bw_self_delete` (function) `include/bw_stealth.h:22` `void bw_self_delete(void);`
- `bw_panic` (function) `include/bw_stealth.h:23` `void bw_panic(void) __attribute__((noreturn));`
- `bw_seal_init` (function) `include/bw_stealth.h:25` `void bw_seal_init(void);`
- `bw_chacha20_xor` (function) `include/bw_stealth.h:26` `void bw_chacha20_xor(uint8_t *p, size_t n, const uint8_t key[32], const uint8_t nonce[12]);`
- `bw_seal` (function) `include/bw_stealth.h:27` `void bw_seal(uint8_t *p, size_t n, const uint8_t nonce[8]);`
- `bw_seal_random_nonce` (function) `include/bw_stealth.h:28` `void bw_seal_random_nonce(uint8_t nonce[8]);`
- `bw_sleep_ms` (function) `include/bw_stealth.h:29` `void bw_sleep_ms(unsigned ms);`

## include/c2_rest_api.h
Imported by: `mutants/src/c2_rest_api.c`, `src/c2_rest_api.c`
- `c2_rest_api_process` (function) `include/c2_rest_api.h:4` `bool c2_rest_api_process(void);`

## include/cJSON.c
Depends on: `include/cJSON.h`
- `CJSON_PUBLIC` (function) `include/cJSON.c:96` `CJSON_PUBLIC(const char *) cJSON_GetErrorPtr(void)`
- `CJSON_PUBLIC` (function) `include/cJSON.c:101` `CJSON_PUBLIC(char *) cJSON_GetStringValue(const cJSON *const item)`
- `CJSON_PUBLIC` (function) `include/cJSON.c:111` `CJSON_PUBLIC(double) cJSON_GetNumberValue(const cJSON *const item)`
- `CJSON_PUBLIC` (function) `include/cJSON.c:126` `CJSON_PUBLIC(const char *) cJSON_Version(void)`
- `case_insensitive_strcmp` (function) `include/cJSON.c:135` `static int case_insensitive_strcmp(const unsigned char *string1, const unsigned char *string2)` -- /* This is a safeguard to prevent copy-pasters from using incompatible C and header files #if (CJSON_VERSION_MAJOR...
- `internal_malloc` (function) `include/cJSON.c:167` `static void *CJSON_CDECL internal_malloc(size_t size)` -- } return tolower(*string1) - tolower(*string2); } typedef struct internal_hooks { void *(CJSON_CDECL...
- `internal_free` (function) `include/cJSON.c:171` `static void CJSON_CDECL internal_free(void *pointer)`
- `internal_realloc` (function) `include/cJSON.c:175` `static void *CJSON_CDECL internal_realloc(void *pointer, size_t size)`
- `cJSON_strdup` (function) `include/cJSON.c:190` `static unsigned char *cJSON_strdup(const unsigned char *string, const internal_hooks *const hooks)`
- `CJSON_PUBLIC` (function) `include/cJSON.c:211` `CJSON_PUBLIC(void) cJSON_InitHooks(cJSON_Hooks *hooks)`
- `cJSON_New_Item` (function) `include/cJSON.c:243` `static cJSON *cJSON_New_Item(const internal_hooks *const hooks)` -- if (hooks->free_fn != NULL) { global_hooks.deallocate = hooks->free_fn; } /* use realloc only if both free and...
- `get_decimal_point` (function) `include/cJSON.c:282` `static unsigned char get_decimal_point(void)` -- item->valuestring = NULL; } if (!(item->type & cJSON_StringIsConst) && (item->string != NULL)) {...
- `parse_number` (function) `include/cJSON.c:311` `static cJSON_bool parse_number(cJSON *const item, parse_buffer *const input_buffer)` -- size_t depth; /* How deeply nested (in arrays/objects) is the input at the current offset. internal_hooks hooks; }...
- `ensure` (function) `include/cJSON.c:497` `static unsigned char *ensure(printbuffer *const p, size_t needed)` -- } typedef struct { unsigned char *buffer; size_t length; size_t offset; size_t depth; /* current nesting depth (for...
- `update_offset` (function) `include/cJSON.c:583` `static void update_offset(printbuffer *const buffer)` -- p->buffer = NULL; return NULL; } memcpy(newbuffer, p->buffer, p->offset + 1); p->hooks.deallocate(p->buffer); }...
- `compare_double` (function) `include/cJSON.c:596` `static cJSON_bool compare_double(double a, double b)` -- /* calculate the new length of the string in a printbuffer and update the offset static void...
- `print_number` (function) `include/cJSON.c:603` `static cJSON_bool print_number(const cJSON *const item, printbuffer *const output_buffer)` -- } buffer_pointer = buffer->buffer + buffer->offset; buffer->offset += strlen((const char *)buffer_pointer); } /*...
- `parse_hex4` (function) `include/cJSON.c:673` `static unsigned parse_hex4(const unsigned char *const input)` -- output_pointer[i] = '.'; continue; } output_pointer[i] = number_buffer[i]; } output_pointer[i] = '\0'...
- `utf16_literal_to_utf8` (function) `include/cJSON.c:710` `static unsigned char utf16_literal_to_utf8(const unsigned char *const input_pointer,
            ...` -- converts a UTF-16 literal to UTF-8 * A literal can be one or two sequences of the form \uXXXX
- `parse_string` (function) `include/cJSON.c:832` `static cJSON_bool parse_string(cJSON *const item, parse_buffer *const input_buffer)` -- else { (*output_pointer)[0] = (unsigned char)(codepoint & 0x7F); } output_pointer += utf8_length; return...
- `print_string_ptr` (function) `include/cJSON.c:964` `static cJSON_bool print_string_ptr(const unsigned char *const input,
                            ...` -- { input_buffer->hooks.deallocate(output); output = NULL; } if (input_pointer != NULL) { input_buffer->offset =...
- `print_string` (function) `include/cJSON.c:1087` `static cJSON_bool print_string(const cJSON *const item, printbuffer *const p)` -- /* escape and print as unicode codepoint sprintf((char *)output_pointer, "u%04x", *input_pointer); output_pointer +=...
- `buffer_skip_whitespace` (function) `include/cJSON.c:1101` `static parse_buffer *buffer_skip_whitespace(parse_buffer *const buffer)` -- static cJSON_bool print_string(const cJSON *const item, printbuffer *const p) { return print_string_ptr((unsigned...
- `skip_utf8_bom` (function) `include/cJSON.c:1127` `static parse_buffer *skip_utf8_bom(parse_buffer *const buffer)` -- while (can_access_at_index(buffer, 0) && (buffer_at_offset(buffer)[0] <= 32)) { buffer->offset++; } if...
- `CJSON_PUBLIC` (function) `include/cJSON.c:1143` `CJSON_PUBLIC(cJSON *)
cJSON_ParseWithOpts(const char *value, const char **return_parse_end,
     ...`
- `CJSON_PUBLIC` (function) `include/cJSON.c:1251` `CJSON_PUBLIC(cJSON *) cJSON_ParseWithLength(const char *value, size_t buffer_length)`
- `print` (function) `include/cJSON.c:1258` `static unsigned char *print(const cJSON *const item, cJSON_bool format,
                         ...`
- `CJSON_PUBLIC` (function) `include/cJSON.c:1333` `CJSON_PUBLIC(char *) cJSON_PrintUnformatted(const cJSON *item)`
- `CJSON_PUBLIC` (function) `include/cJSON.c:1338` `CJSON_PUBLIC(char *) cJSON_PrintBuffered(const cJSON *item, int prebuffer, cJSON_bool fmt)`
- `CJSON_PUBLIC` (function) `include/cJSON.c:1369` `CJSON_PUBLIC(cJSON_bool)
cJSON_PrintPreallocated(cJSON *item, char *buffer, const int length, con...`
- `parse_value` (function) `include/cJSON.c:1390` `static cJSON_bool parse_value(cJSON *const item, parse_buffer *const input_buffer)` -- return false; } p.buffer = (unsigned char *)buffer; p.length = (size_t)length; p.offset = 0; p.noalloc = true...
- `print_value` (function) `include/cJSON.c:1450` `static cJSON_bool print_value(const cJSON *const item, printbuffer *const output_buffer)` -- if (can_access_at_index(input_buffer, 0) && (buffer_at_offset(input_buffer)[0] == '[')) { return parse_array(item...
- `parse_array` (function) `include/cJSON.c:1524` `static cJSON_bool parse_array(cJSON *const item, parse_buffer *const input_buffer)` -- return print_string(item, output_buffer); case cJSON_Array: return print_array(item, output_buffer); case...
- `print_array` (function) `include/cJSON.c:1621` `static cJSON_bool print_array(const cJSON *const item, printbuffer *const output_buffer)` -- input_buffer->offset++; return true; fail: if (head != NULL) { cJSON_Delete(head); } return false; } /* Render an...
- `parse_object` (function) `include/cJSON.c:1683` `static cJSON_bool parse_object(cJSON *const item, parse_buffer *const input_buffer)` -- output_pointer = ensure(output_buffer, 2); if (output_pointer == NULL) { return false; } output_pointer++ = ']'...
- `print_object` (function) `include/cJSON.c:1801` `static cJSON_bool print_object(const cJSON *const item, printbuffer *const output_buffer)` -- input_buffer->offset++; return true; fail: if (head != NULL) { cJSON_Delete(head); } return false; } /* Render an...
- `get_array_item` (function) `include/cJSON.c:1937` `static cJSON *get_array_item(const cJSON *array, size_t index)`
- `CJSON_PUBLIC` (function) `include/cJSON.c:1956` `CJSON_PUBLIC(cJSON *) cJSON_GetArrayItem(const cJSON *array, int index)`
- `get_object_item` (function) `include/cJSON.c:1966` `static cJSON *get_object_item(const cJSON *const object, const char *const name,
                ...`
- `CJSON_PUBLIC` (function) `include/cJSON.c:2003` `CJSON_PUBLIC(cJSON *) cJSON_GetObjectItem(const cJSON *const object, const char *const string)`
- `CJSON_PUBLIC` (function) `include/cJSON.c:2008` `CJSON_PUBLIC(cJSON *)
cJSON_GetObjectItemCaseSensitive(const cJSON *const object, const char *con...`
- `CJSON_PUBLIC` (function) `include/cJSON.c:2014` `CJSON_PUBLIC(cJSON_bool) cJSON_HasObjectItem(const cJSON *object, const char *string)`
- `suffix_object` (function) `include/cJSON.c:2020` `static void suffix_object(cJSON *prev, cJSON *item)` -- } CJSON_PUBLIC(cJSON *) cJSON_GetObjectItemCaseSensitive(const cJSON *const object, const char *const string) {...
- `create_reference` (function) `include/cJSON.c:2027` `static cJSON *create_reference(const cJSON *item, const internal_hooks *const hooks)` -- CJSON_PUBLIC(cJSON_bool) cJSON_HasObjectItem(const cJSON *object, const char *string) { return...
- `add_item_to_array` (function) `include/cJSON.c:2048` `static cJSON_bool add_item_to_array(cJSON *array, cJSON *item)`
- `cast_away_const` (function) `include/cJSON.c:2095` `static void *cast_away_const(const void *string)` -- /* Add item to array/object.
- `add_item_to_object` (function) `include/cJSON.c:2104` `static cJSON_bool add_item_to_object(cJSON *const object, const char *const string,
             ...`
- `CJSON_PUBLIC` (function) `include/cJSON.c:2143` `CJSON_PUBLIC(cJSON_bool) cJSON_AddItemToObject(cJSON *object, const char *string, cJSON *item)`
- `CJSON_PUBLIC` (function) `include/cJSON.c:2154` `CJSON_PUBLIC(cJSON_bool) cJSON_AddItemReferenceToArray(cJSON *array, cJSON *item)`
- `CJSON_PUBLIC` (function) `include/cJSON.c:2164` `CJSON_PUBLIC(cJSON_bool)
cJSON_AddItemReferenceToObject(cJSON *object, const char *string, cJSON ...`
- `CJSON_PUBLIC` (function) `include/cJSON.c:2176` `CJSON_PUBLIC(cJSON *) cJSON_AddNullToObject(cJSON *const object, const char *const name)`
- `CJSON_PUBLIC` (function) `include/cJSON.c:2188` `CJSON_PUBLIC(cJSON *) cJSON_AddTrueToObject(cJSON *const object, const char *const name)`
- `CJSON_PUBLIC` (function) `include/cJSON.c:2200` `CJSON_PUBLIC(cJSON *) cJSON_AddFalseToObject(cJSON *const object, const char *const name)`
- `CJSON_PUBLIC` (function) `include/cJSON.c:2212` `CJSON_PUBLIC(cJSON *)
cJSON_AddBoolToObject(cJSON *const object, const char *const name, const cJ...`
- `CJSON_PUBLIC` (function) `include/cJSON.c:2225` `CJSON_PUBLIC(cJSON *)
cJSON_AddNumberToObject(cJSON *const object, const char *const name, const ...`
- `CJSON_PUBLIC` (function) `include/cJSON.c:2238` `CJSON_PUBLIC(cJSON *)
cJSON_AddStringToObject(cJSON *const object, const char *const name, const ...`
- `CJSON_PUBLIC` (function) `include/cJSON.c:2251` `CJSON_PUBLIC(cJSON *)
cJSON_AddRawToObject(cJSON *const object, const char *const name, const cha...`
- `CJSON_PUBLIC` (function) `include/cJSON.c:2264` `CJSON_PUBLIC(cJSON *) cJSON_AddObjectToObject(cJSON *const object, const char *const name)`
- `CJSON_PUBLIC` (function) `include/cJSON.c:2276` `CJSON_PUBLIC(cJSON *) cJSON_AddArrayToObject(cJSON *const object, const char *const name)`
- `CJSON_PUBLIC` (function) `include/cJSON.c:2288` `CJSON_PUBLIC(cJSON *) cJSON_DetachItemViaPointer(cJSON *parent, cJSON *const item)`
- `CJSON_PUBLIC` (function) `include/cJSON.c:2324` `CJSON_PUBLIC(cJSON *) cJSON_DetachItemFromArray(cJSON *array, int which)`
- `CJSON_PUBLIC` (function) `include/cJSON.c:2334` `CJSON_PUBLIC(void) cJSON_DeleteItemFromArray(cJSON *array, int which)`
- `CJSON_PUBLIC` (function) `include/cJSON.c:2339` `CJSON_PUBLIC(cJSON *) cJSON_DetachItemFromObject(cJSON *object, const char *string)`
- `CJSON_PUBLIC` (function) `include/cJSON.c:2346` `CJSON_PUBLIC(cJSON *) cJSON_DetachItemFromObjectCaseSensitive(cJSON *object, const char *string)`
- `CJSON_PUBLIC` (function) `include/cJSON.c:2353` `CJSON_PUBLIC(void) cJSON_DeleteItemFromObject(cJSON *object, const char *string)`
- `CJSON_PUBLIC` (function) `include/cJSON.c:2358` `CJSON_PUBLIC(void) cJSON_DeleteItemFromObjectCaseSensitive(cJSON *object, const char *string)`
- `CJSON_PUBLIC` (function) `include/cJSON.c:2400` `CJSON_PUBLIC(cJSON_bool)
cJSON_ReplaceItemViaPointer(cJSON *const parent, cJSON *const item, cJSO...`
- `CJSON_PUBLIC` (function) `include/cJSON.c:2451` `CJSON_PUBLIC(cJSON_bool) cJSON_ReplaceItemInArray(cJSON *array, int which, cJSON *newitem)`
- `replace_item_in_object` (function) `include/cJSON.c:2461` `static cJSON_bool replace_item_in_object(cJSON *object, const char *string, cJSON *replacement,
 ...`
- `CJSON_PUBLIC` (function) `include/cJSON.c:2486` `CJSON_PUBLIC(cJSON_bool)
cJSON_ReplaceItemInObject(cJSON *object, const char *string, cJSON *newi...`
- `CJSON_PUBLIC` (function) `include/cJSON.c:2492` `CJSON_PUBLIC(cJSON_bool)
cJSON_ReplaceItemInObjectCaseSensitive(cJSON *object, const char *string...`
- `CJSON_PUBLIC` (function) `include/cJSON.c:2510` `CJSON_PUBLIC(cJSON *) cJSON_CreateTrue(void)`
- `CJSON_PUBLIC` (function) `include/cJSON.c:2521` `CJSON_PUBLIC(cJSON *) cJSON_CreateFalse(void)`
- `CJSON_PUBLIC` (function) `include/cJSON.c:2532` `CJSON_PUBLIC(cJSON *) cJSON_CreateBool(cJSON_bool boolean)`
- `CJSON_PUBLIC` (function) `include/cJSON.c:2543` `CJSON_PUBLIC(cJSON *) cJSON_CreateNumber(double num)`
- `CJSON_PUBLIC` (function) `include/cJSON.c:2568` `CJSON_PUBLIC(cJSON *) cJSON_CreateString(const char *string)`
- `CJSON_PUBLIC` (function) `include/cJSON.c:2585` `CJSON_PUBLIC(cJSON *) cJSON_CreateStringReference(const char *string)`
- `CJSON_PUBLIC` (function) `include/cJSON.c:2597` `CJSON_PUBLIC(cJSON *) cJSON_CreateObjectReference(const cJSON *child)`
- `CJSON_PUBLIC` (function) `include/cJSON.c:2609` `CJSON_PUBLIC(cJSON *) cJSON_CreateArrayReference(const cJSON *child)`
- `CJSON_PUBLIC` (function) `include/cJSON.c:2621` `CJSON_PUBLIC(cJSON *) cJSON_CreateRaw(const char *raw)`
- `CJSON_PUBLIC` (function) `include/cJSON.c:2638` `CJSON_PUBLIC(cJSON *) cJSON_CreateArray(void)`
- `CJSON_PUBLIC` (function) `include/cJSON.c:2649` `CJSON_PUBLIC(cJSON *) cJSON_CreateObject(void)`
- `CJSON_PUBLIC` (function) `include/cJSON.c:2702` `CJSON_PUBLIC(cJSON *) cJSON_CreateFloatArray(const float *numbers, int count)`
- `CJSON_PUBLIC` (function) `include/cJSON.c:2743` `CJSON_PUBLIC(cJSON *) cJSON_CreateDoubleArray(const double *numbers, int count)`
- `CJSON_PUBLIC` (function) `include/cJSON.c:2784` `CJSON_PUBLIC(cJSON *) cJSON_CreateStringArray(const char *const *strings, int count)`
- `cJSON_Duplicate_rec` (function) `include/cJSON.c:2832` `cJSON *cJSON_Duplicate_rec(const cJSON *item, size_t depth, cJSON_bool recurse)`
- `skip_oneline_comment` (function) `include/cJSON.c:2923` `static void skip_oneline_comment(char **input)`
- `skip_multiline_comment` (function) `include/cJSON.c:2937` `static void skip_multiline_comment(char **input)`
- `minify_string` (function) `include/cJSON.c:2951` `static void minify_string(char **input, char **output)`
- `CJSON_PUBLIC` (function) `include/cJSON.c:2977` `CJSON_PUBLIC(void) cJSON_Minify(char *json)`
- `CJSON_PUBLIC` (function) `include/cJSON.c:3027` `CJSON_PUBLIC(cJSON_bool) cJSON_IsInvalid(const cJSON *const item)`
- `CJSON_PUBLIC` (function) `include/cJSON.c:3037` `CJSON_PUBLIC(cJSON_bool) cJSON_IsFalse(const cJSON *const item)`
- `CJSON_PUBLIC` (function) `include/cJSON.c:3047` `CJSON_PUBLIC(cJSON_bool) cJSON_IsTrue(const cJSON *const item)`
- `CJSON_PUBLIC` (function) `include/cJSON.c:3057` `CJSON_PUBLIC(cJSON_bool) cJSON_IsBool(const cJSON *const item)`
- `CJSON_PUBLIC` (function) `include/cJSON.c:3067` `CJSON_PUBLIC(cJSON_bool) cJSON_IsNull(const cJSON *const item)`
- `CJSON_PUBLIC` (function) `include/cJSON.c:3077` `CJSON_PUBLIC(cJSON_bool) cJSON_IsNumber(const cJSON *const item)`
- `CJSON_PUBLIC` (function) `include/cJSON.c:3087` `CJSON_PUBLIC(cJSON_bool) cJSON_IsString(const cJSON *const item)`
- `CJSON_PUBLIC` (function) `include/cJSON.c:3097` `CJSON_PUBLIC(cJSON_bool) cJSON_IsArray(const cJSON *const item)`
- `CJSON_PUBLIC` (function) `include/cJSON.c:3107` `CJSON_PUBLIC(cJSON_bool) cJSON_IsObject(const cJSON *const item)`
- `CJSON_PUBLIC` (function) `include/cJSON.c:3117` `CJSON_PUBLIC(cJSON_bool) cJSON_IsRaw(const cJSON *const item)`
- `CJSON_PUBLIC` (function) `include/cJSON.c:3127` `CJSON_PUBLIC(cJSON_bool)
cJSON_Compare(const cJSON *const a, const cJSON *const b, const cJSON_bo...`
- `cJSON_ArrayForEach` (function) `include/cJSON.c:3214` `cJSON_ArrayForEach(a_element, a)`
- `cJSON_ArrayForEach` (function) `include/cJSON.c:3230` `cJSON_ArrayForEach(b_element, b)` -- doing this twice, once on a and b to prevent true comparison if a subset of b * TODO: Do this the proper way, this...
- `CJSON_PUBLIC` (function) `include/cJSON.c:3251` `CJSON_PUBLIC(void *) cJSON_malloc(size_t size)`
- `CJSON_PUBLIC` (function) `include/cJSON.c:3256` `CJSON_PUBLIC(void) cJSON_free(void *object)`

## include/cJSON.h
Imported by: `include/beacon_common.c`, `include/cJSON.c`
- `cJSON_Parse` (function) `include/cJSON.h:152` `* cJSON_Parse (with cJSON_Delete) and cJSON_Print (with stdlib free, cJSON_Hooks.free_fn, or * cJSON_free as...`
- `cJSON_GetErrorPtr` (function) `include/cJSON.h:161` `* a pointer to the error so will match cJSON_GetErrorPtr(). */ CJSON_PUBLIC(cJSON *) cJSON_ParseWithOpts(const char...`
- `that` (function) `include/cJSON.h:247` `* that (item->type & cJSON_StringIsConst) is zero before writing to `item->string` */ CJSON_PUBLIC(cJSON_bool)...`
- `sensitive` (function) `include/cJSON.h:286` `* sensitive (1) or case insensitive (0) */ CJSON_PUBLIC(cJSON_bool) cJSON_Compare(const cJSON *const a, const cJSON...`

## include/certificate_pinning___tofu.h
Imported by: `mutants/src/certificate_pinning___tofu.c`, `src/certificate_pinning___tofu.c`
- `certificate_pinning___tofu_process` (function) `include/certificate_pinning___tofu.h:4` `bool certificate_pinning___tofu_process(void);`

## include/command_execution_via_execve.h
Imported by: `mutants/src/command_execution_via_execve.c`, `src/command_execution_via_execve.c`
- `command_execution_via_execve_process` (function) `include/command_execution_via_execve.h:4` `bool command_execution_via_execve_process(void);`

## include/config.c
Depends on: `include/config.h`
- `slurp` (function) `include/config.c:24` `static char *slurp(const char *path, size_t *out_len)` -- declared in the schema.
- `skip_ws` (function) `include/config.c:56` `static const char *skip_ws(const char *p, const char *end)` -- } if (fread(buf, 1, (size_t)n, f) != (size_t)n) { fclose(f); free(buf); return NULL; } buf[n] = '\0'; fclose(f)...
- `read_string` (function) `include/config.c:66` `static int read_string(const char **pp, const char *end, char *out, size_t outsz)` -- Read a JSON string starting at *pp (which must point at ").
- `read_int` (function) `include/config.c:113` `static int read_int(const char **pp, const char *end, int *out)`
- `read_bool` (function) `include/config.c:137` `static int read_bool(const char **pp, const char *end, int *out)`
- `expect` (function) `include/config.c:156` `static int expect(const char **pp, const char *end, char c)` -- out = 1; pp = p + 4; return 1; } if ((end - p) >= 5 && !memcmp(p, "false", 5)) { out = 0; pp = p + 5; return 1; }...
- `find_matching_brace` (function) `include/config.c:167` `static const char *find_matching_brace(const char *p, const char *end)` -- Find the byte position of the matching closing brace for the * opening { at *pp.
- `skip_value` (function) `include/config.c:203` `static const char *skip_value(const char *p, const char *end)` -- Skip the next value at p (string, number, bool, null, object, array). * Returns the position just past the value, or...
- `hex_to_bytes` (function) `include/config.c:269` `static int hex_to_bytes(const char *hex, uint8_t *out, size_t outlen)` -- if (c == 't') return p + 4; if (c == 'f') return p + 5; if (c == 'n') return p + 4; /* number while (p < end && (*p...
- `hmac_sha256` (function) `include/config.c:292` `static void hmac_sha256(const uint8_t *key, size_t key_len, const uint8_t *data, size_t data_len,...`
- `hkdf_extract` (function) `include/config.c:299` `static void hkdf_extract(const uint8_t *salt, size_t salt_len, const uint8_t *ikm, size_t ikm_len...`
- `hkdf_expand` (function) `include/config.c:305` `static void hkdf_expand(const uint8_t *prk, size_t prk_len, const uint8_t *info, size_t info_len,...`
- `hkdf_sha256` (function) `include/config.c:337` `static void hkdf_sha256(const uint8_t *ikm, size_t ikm_len, const uint8_t *salt, size_t salt_len,...`
- `derive_keys_from_master` (function) `include/config.c:345` `static void derive_keys_from_master(bsb_config_t *cfg)`
- `parse_c2` (function) `include/config.c:375` `static void parse_c2(const char *p, const char *end, bsb_config_t *cfg)` -- } uint8_t salt[] = HKDF_SALT; uint8_t info_enc[] = HKDF_INFO_ENC; uint8_t info_hmac[] = HKDF_INFO_HMAC...
- `parse_crypto` (function) `include/config.c:419` `static void parse_crypto(const char *p, const char *end, bsb_config_t *cfg)`
- `parse_timing` (function) `include/config.c:474` `static void parse_timing(const char *p, const char *end, bsb_config_t *cfg)`
- `parse_network` (function) `include/config.c:518` `static void parse_network(const char *p, const char *end, bsb_config_t *cfg)`
- `parse_bof` (function) `include/config.c:586` `static void parse_bof(const char *p, const char *end, bsb_config_t *cfg)`
- `parse_stealth` (function) `include/config.c:620` `static void parse_stealth(const char *p, const char *end, bsb_config_t *cfg)`
- `parse_backoff` (function) `include/config.c:674` `static void parse_backoff(const char *p, const char *end, bsb_config_t *cfg)`
- `bsb_config_load` (function) `include/config.c:709` `int bsb_config_load(const char *path, bsb_config_t *cfg, char *err, size_t errlen)` -- } else { p = skip_value(p, end); if (!p) return; } p = skip_ws(p, end); if (p < end && *p == ',') p++; } } /*...
- `binary_dir` (function) `include/config.c:860` `static const char *binary_dir(char *out, size_t outsz)` -- Return the directory the running binary lives in, or NULL if we cannot resolve it (e.g. on platforms without...
- `bsb_config_load_default` (function) `include/config.c:882` `int bsb_config_load_default(bsb_config_t *cfg, char *err, size_t errlen)`
- `bsb_config_sleep_seconds` (function) `include/config.c:915` `int bsb_config_sleep_seconds(const bsb_config_t *cfg)`

## include/config.h
Imported by: `include/beacon_common.h`, `include/config.c`, `mutants/tests/config_harness.c`, `tests/config_harness.c`, `tests/test_certificate_pinning_c.c`, `tests/test_hkdf_key_derivation_c.c`
- `bsb_config_load` (function) `include/config.h:100` `int bsb_config_load(const char *path, bsb_config_t *cfg, char *err, size_t errlen);` -- Load config from path.
- `bsb_config_load_default` (function) `include/config.h:103` `int bsb_config_load_default(bsb_config_t *cfg, char *err, size_t errlen);` -- Load config from path.
- `bsb_config_sleep_seconds` (function) `include/config.h:106` `int bsb_config_sleep_seconds(const bsb_config_t *cfg);` -- Load config from path.

## include/config_autogen.c
Depends on: `include/config_autogen.h`
- `slurp` (function) `include/config_autogen.c:16` `static char *slurp(const char *path, size_t *out_len)` -- Auto-generated C config parser from config/schema.json DO NOT EDIT MANUALLY - run config/generate_parsers.py to...
- `skip_ws` (function) `include/config_autogen.c:34` `static const char *skip_ws(const char *p, const char *end)` -- fseek(f, 0, SEEK_END); long n = ftell(f); fseek(f, 0, SEEK_SET); if (n < 0) { fclose(f); return NULL; } char *buf =...
- `read_string` (function) `include/config_autogen.c:40` `static int read_string(const char **pp, const char *end, char *out, size_t outsz)`
- `read_int` (function) `include/config_autogen.c:68` `static int read_int(const char **pp, const char *end, int *out)`
- `read_bool` (function) `include/config_autogen.c:85` `static int read_bool(const char **pp, const char *end, int *out)`
- `expect` (function) `include/config_autogen.c:93` `static int expect(const char **pp, const char *end, char c)`
- `find_matching_brace` (function) `include/config_autogen.c:101` `static const char *find_matching_brace(const char *p, const char *end)`
- `skip_value` (function) `include/config_autogen.c:123` `static const char *skip_value(const char *p, const char *end)`
- `hex_to_bytes` (function) `include/config_autogen.c:165` `static int hex_to_bytes(const char *hex, uint8_t *out, size_t outlen)` -- if (ch == '[') depth++; else if (ch == ']') { depth--; if (depth == 0) return p + 1; } p++; } return NULL; } if (c...
- `parse_c2` (function) `include/config_autogen.c:177` `static void parse_c2(const char *p, const char *end, bsb_config_t *cfg)`
- `parse_crypto` (function) `include/config_autogen.c:206` `static void parse_crypto(const char *p, const char *end, bsb_config_t *cfg)`
- `parse_timing` (function) `include/config_autogen.c:227` `static void parse_timing(const char *p, const char *end, bsb_config_t *cfg)`
- `parse_network` (function) `include/config_autogen.c:260` `static void parse_network(const char *p, const char *end, bsb_config_t *cfg)`
- `parse_bof` (function) `include/config_autogen.c:300` `static void parse_bof(const char *p, const char *end, bsb_config_t *cfg)`
- `parse_backoff` (function) `include/config_autogen.c:325` `static void parse_backoff(const char *p, const char *end, bsb_config_t *cfg)`
- `parse_server` (function) `include/config_autogen.c:350` `static void parse_server(const char *p, const char *end, bsb_config_t *cfg)`
- `bsb_config_load` (function) `include/config_autogen.c:375` `int bsb_config_load(const char *path, bsb_config_t *cfg, char *err, size_t errlen)`

## include/config_autogen.h
Imported by: `include/config_autogen.c`
- `bsb_config_load` (function) `include/config_autogen.h:69` `int bsb_config_load(const char *path, bsb_config_t *cfg, char *err, size_t errlen);` -- } bsb_server_t; typedef struct { bsb_c2_t c2; bsb_crypto_t crypto; bsb_timing_t timing; bsb_network_t network...
- `bsb_config_load_default` (function) `include/config_autogen.h:72` `int bsb_config_load_default(bsb_config_t *cfg, char *err, size_t errlen);` -- bsb_c2_t c2; bsb_crypto_t crypto; bsb_timing_t timing; bsb_network_t network; bsb_bof_t bof; bsb_backoff_t backoff...
- `bsb_config_sleep_seconds` (function) `include/config_autogen.h:75` `int bsb_config_sleep_seconds(const bsb_config_t *cfg);` -- bsb_network_t network; bsb_bof_t bof; bsb_backoff_t backoff; bsb_server_t server; char path[512]; } bsb_config_t; /*...

## include/config_py.py
Imported by: `c2/server.py`, `mutants/tests/test_certificate_pinning.py`, `tests/test_c2_beacon_bof_integration.py`, `tests/test_certificate_pinning.py`, `tests/test_hkdf_key_derivation.py`, `tests/test_iv_generation.py`, `tests/test_replay_protection.py`, `tests/test_runtime_random.py`
- `load_config` (function) `include/config_py.py:102` `def load_config(path)` -- Load and validate a BSB config file.

## include/config_py_autogen.py
- `load_config` (function) `include/config_py_autogen.py:89` `def load_config(path)` -- Load and validate a BSB config file.

## include/hkdf_key_derivation.h
Imported by: `mutants/src/hkdf_key_derivation.c`, `src/hkdf_key_derivation.c`
- `hkdf_key_derivation_process` (function) `include/hkdf_key_derivation.h:4` `bool hkdf_key_derivation_process(void);`

## include/iv_generation_with_entropy_verification.h
Imported by: `mutants/src/iv_generation_with_entropy_verification.c`, `src/iv_generation_with_entropy_verification.c`
- `iv_generation_with_entropy_verification_process` (function) `include/iv_generation_with_entropy_verification.h:4` `bool iv_generation_with_entropy_verification_process(void);`

## include/replay_protection.h
Imported by: `mutants/src/replay_protection.c`, `src/replay_protection.c`
- `replay_protection_process` (function) `include/replay_protection.h:4` `bool replay_protection_process(void);`

## include/socks5___http_proxy_support.h
Imported by: `mutants/src/socks5___http_proxy_support.c`, `src/socks5___http_proxy_support.c`
- `socks5___http_proxy_support_process` (function) `include/socks5___http_proxy_support.h:4` `bool socks5___http_proxy_support_process(void);`

## include/structured_jsonl_logging.h
Imported by: `mutants/src/structured_jsonl_logging.c`, `src/structured_jsonl_logging.c`
- `structured_jsonl_logging_process` (function) `include/structured_jsonl_logging.h:4` `bool structured_jsonl_logging_process(void);`

## include/tls_client_certificate_authentication.h
Imported by: `mutants/src/tls_client_certificate_authentication.c`, `src/tls_client_certificate_authentication.c`
- `tls_client_certificate_authentication_process` (function) `include/tls_client_certificate_authentication.h:4` `bool tls_client_certificate_authentication_process(void);`

## include/unified_config_schema.h
Imported by: `mutants/src/unified_config_schema.c`, `src/unified_config_schema.c`
- `unified_config_schema_process` (function) `include/unified_config_schema.h:4` `bool unified_config_schema_process(void);`

## issudo.c
- `BeaconPrintf` (function) `issudo.c:10` `extern void BeaconPrintf(int, const char *, ...);` -- Símbolos del beacon
- `BeaconOutput` (function) `issudo.c:11` `extern void BeaconOutput(int, const char *, int);`
- `syscall3` (function) `issudo.c:22` `static inline long syscall3(long n, long a1, long a2, long a3)` -- Wrappers
- `syscall1` (function) `issudo.c:32` `static inline long syscall1(long n, long a1)`
- `strcmp` (function) `issudo.c:40` `static int strcmp(const char *s1, const char *s2)` -- strcmp mínimo (necesario para comparar strings)
- `get_username_from_uid` (function) `issudo.c:51` `static int get_username_from_uid(long uid, char *buf, int buf_size)` -- Obtener username desde /etc/passwd (sin libc)
- `go` (function) `issudo.c:121` `void go(char *args, int alen)`


Next: [API_p3.md](API_p3.md)
