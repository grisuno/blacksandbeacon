# Subsystem: include (page 1 of 2)
Pages: [KB_include.md](KB_include.md), [KB_include_p2.md](KB_include_p2.md)

## include/aes.c
- Doc: tiny-AES-c (https://github.com/kokke/tiny-AES-c)
- Layer: utility
- Language: c
- Symbols:
  - `__attribute__` (function, line 11) `static __attribute__((unused)) uint8_t getSBoxValue(uint8_t num)`
  - `__attribute__` (function, line 35) `static __attribute__((unused)) uint8_t getSBoxInvert(uint8_t num)`
  - `__attribute__` (function, line 59) `static __attribute__((unused)) uint8_t Td0(int x)`
  - `__attribute__` (function, line 63) `static __attribute__((unused)) uint8_t Td1(int x)`
  - `__attribute__` (function, line 67) `static __attribute__((unused)) uint8_t Td2(int x)`
  - `__attribute__` (function, line 71) `static __attribute__((unused)) uint8_t Td3(int x)`
  - `__attribute__` (function, line 75) `static __attribute__((unused)) uint8_t Td4(int x)`
  - `KeyExpansion` (function, line 181) `static void KeyExpansion(uint8_t *RoundKey, const uint8_t *Key)`
  - `AES_init_ctx` (function, line 254) `void AES_init_ctx(struct AES_ctx *ctx, const uint8_t *key)`
  - `AES_init_ctx_iv` (function, line 259) `void AES_init_ctx_iv(struct AES_ctx *ctx, const uint8_t *key, const uint8_t *iv)`
  - `AES_ctx_set_iv` (function, line 264) `void AES_ctx_set_iv(struct AES_ctx *ctx, const uint8_t *iv)`
  - `AddRoundKey` (function, line 272) `static void AddRoundKey(uint8_t round, state_t *state, const uint8_t *RoundKey)`
  - `SubBytes` (function, line 286) `static void SubBytes(state_t *state)`
  - `ShiftRows` (function, line 301) `static void ShiftRows(state_t *state)`
  - `xtime` (function, line 329) `static uint8_t xtime(uint8_t x)`
  - `MixColumns` (function, line 335) `static void MixColumns(state_t *state)`
  - `Multiply` (function, line 363) `static uint8_t Multiply(uint8_t x, uint8_t y)`
  - `InvMixColumns` (function, line 389) `static void InvMixColumns(state_t *state)`
  - `InvSubBytes` (function, line 413) `static void InvSubBytes(state_t *state)`
  - `InvShiftRows` (function, line 425) `static void InvShiftRows(state_t *state)`
  - `Cipher` (function, line 455) `static void Cipher(state_t *state, const uint8_t *RoundKey)`
  - `InvCipher` (function, line 482) `static void InvCipher(state_t *state, const uint8_t *RoundKey)`
  - `AES_ECB_encrypt` (function, line 512) `void AES_ECB_encrypt(const struct AES_ctx *ctx, uint8_t *buf)`
  - `AES_ECB_decrypt` (function, line 518) `void AES_ECB_decrypt(const struct AES_ctx *ctx, uint8_t *buf)`
  - `XorWithIv` (function, line 528) `static void XorWithIv(uint8_t *buf, const uint8_t *Iv)`
  - `AES_CBC_encrypt_buffer` (function, line 537) `void AES_CBC_encrypt_buffer(struct AES_ctx *ctx, uint8_t *buf, size_t length)`
  - `AES_CBC_decrypt_buffer` (function, line 552) `void AES_CBC_decrypt_buffer(struct AES_ctx *ctx, uint8_t *buf, size_t length)`
  - `AES_CTR_xcrypt_buffer` (function, line 572) `void AES_CTR_xcrypt_buffer(struct AES_ctx *ctx, uint8_t *buf, size_t length)`
  - `Nb` (macro, line 5) `#define Nb`
  - `KEYLEN_256` (macro, line 7) `#define KEYLEN_256`
  - `RKLENGTH` (macro, line 8) `#define RKLENGTH`
  - `BLOCKLEN` (macro, line 9) `#define BLOCKLEN`
  - `Nb` (macro, line 84) `#define Nb`
  - `Nk` (macro, line 87) `#define Nk`
  - `Nr` (macro, line 88) `#define Nr`
  - `Nk` (macro, line 90) `#define Nk`
  - `Nr` (macro, line 91) `#define Nr`
  - `Nk` (macro, line 93) `#define Nk`
  - `Nr` (macro, line 94) `#define Nr`
  - `MULTIPLY_AS_A_FUNCTION` (macro, line 101) `#define MULTIPLY_AS_A_FUNCTION`
  - `getSBoxValue` (macro, line 177) `#define getSBoxValue(num)`
  - `Multiply` (macro, line 371) `#define Multiply(x, y)`
  - `getSBoxInvert` (macro, line 384) `#define getSBoxInvert(num)`
- Depends on: `include/aes.h`

## include/aes.h
- Doc: #define the macros below to 1/0 to enable/disable the mode of operation.
- Layer: utility
- Language: h
- Symbols:
  - `AES_ctx` (struct, line 33)
  - `AES_init_ctx` (function, line 41) `void AES_init_ctx(struct AES_ctx *ctx, const uint8_t *key);`
  - `AES_init_ctx_iv` (function, line 43) `void AES_init_ctx_iv(struct AES_ctx *ctx, const uint8_t *key, const uint8_t *iv);`
  - `AES_ctx_set_iv` (function, line 44) `void AES_ctx_set_iv(struct AES_ctx *ctx, const uint8_t *iv);`
  - `AES_ECB_encrypt` (function, line 48) `void AES_ECB_encrypt(const struct AES_ctx *ctx, uint8_t *buf);`
  - `AES_ECB_decrypt` (function, line 49) `void AES_ECB_decrypt(const struct AES_ctx *ctx, uint8_t *buf);`
  - `AES_CBC_encrypt_buffer` (function, line 53) `void AES_CBC_encrypt_buffer(struct AES_ctx *ctx, uint8_t *buf, size_t length);`
  - `AES_CBC_decrypt_buffer` (function, line 54) `void AES_CBC_decrypt_buffer(struct AES_ctx *ctx, uint8_t *buf, size_t length);`
  - `AES_CTR_xcrypt_buffer` (function, line 58) `void AES_CTR_xcrypt_buffer(struct AES_ctx *ctx, uint8_t *buf, size_t length);`
  - `_AES_H_` (macro, line 2) `#define _AES_H_`
  - `CBC` (macro, line 9) `#define CBC`
  - `ECB` (macro, line 12) `#define ECB`
  - `CTR` (macro, line 15) `#define CTR`
  - `AES256` (macro, line 18) `#define AES256`
  - `AES_BLOCKLEN` (macro, line 20) `#define AES_BLOCKLEN`
  - `AES_KEYLEN` (macro, line 23) `#define AES_KEYLEN`
  - `AES_keyExpSize` (macro, line 24) `#define AES_keyExpSize`
  - `AES_KEYLEN` (macro, line 26) `#define AES_KEYLEN`
  - `AES_keyExpSize` (macro, line 27) `#define AES_keyExpSize`
  - `AES_KEYLEN` (macro, line 29) `#define AES_KEYLEN`
  - `AES_keyExpSize` (macro, line 30) `#define AES_keyExpSize`
- Imported by: `include/aes.c`, `include/aes_cfb.c`, `include/beacon_common.c`

## include/aes_cfb.c
- Doc: aes256_cfb_encrypt_replay: Encrypt with replay protection: prepends counter (8 bytes LE) and...
- Layer: utility
- Language: c
- Symbols:
  - `aes256_cfb_encrypt` (function, line 21) `unsigned char *aes256_cfb_encrypt(const unsigned char *key, const unsigned char *iv,
            ...`
  - `aes256_cfb_decrypt` (function, line 55) `unsigned char *aes256_cfb_decrypt(const unsigned char *key, const unsigned char *iv,
            ...`
  - `aes256_cfb_encrypt_replay` (function, line 94) `unsigned char *aes256_cfb_encrypt_replay(const unsigned char *key, const unsigned char *iv,
     ...`
  - `aes256_cfb_decrypt_replay` (function, line 126) `unsigned char *aes256_cfb_decrypt_replay(const unsigned char *key, const unsigned char *iv,
     ...`
- Depends on: `include/aes.h`, `include/aes_cfb.h`

## include/aes_cfb.h
- Layer: utility
- Language: h
- Symbols:
  - `aes256_cfb_encrypt` (function, line 9) `unsigned char *aes256_cfb_encrypt(const unsigned char *key, const unsigned char *iv, const unsigned char *plaintext...`
  - `aes256_cfb_decrypt` (function, line 11) `unsigned char *aes256_cfb_decrypt(const unsigned char *key, const unsigned char *iv, const unsigned char...`
  - `BSB_AES_CFB_H` (macro, line 5) `#define BSB_AES_CFB_H`
- Imported by: `include/aes_cfb.c`, `mutants/tests/crypto_harness.c`, `tests/crypto_harness.c`

## include/async_i_o_for_beacon.h
- Layer: utility
- Language: h
- Symbols:
  - `async_i_o_for_beacon_process` (function, line 4) `bool async_i_o_for_beacon_process(void);`
  - `ASYNC_I_O_FOR_BEACON_H` (macro, line 2) `#define ASYNC_I_O_FOR_BEACON_H`
- Imported by: `mutants/src/async_i_o_for_beacon.c`, `src/async_i_o_for_beacon.c`

## include/beacon.h
- Doc: Tipos de callback  Estructura para parsing de datos (opcional, para comandos complejos)
- Layer: utility
- Language: h
- Symbols:
  - `datap` (struct, line 14)
  - `BeaconDataParse` (function, line 22) `void BeaconDataParse(datap *parser, char *buffer, int size);`
  - `BeaconDataPtr` (function, line 23) `char *BeaconDataPtr(datap *parser, int size);`
  - `BeaconDataInt` (function, line 24) `int BeaconDataInt(datap *parser);`
  - `BeaconDataShort` (function, line 25) `short BeaconDataShort(datap *parser);`
  - `BeaconDataLength` (function, line 26) `int BeaconDataLength(datap *parser);`
  - `BeaconDataExtract` (function, line 27) `char *BeaconDataExtract(datap *parser, int *size);`
  - `BeaconPrintf` (function, line 28) `void BeaconPrintf(int type, const char *fmt, ...);`
  - `BeaconOutput` (function, line 29) `void BeaconOutput(int type, const char *data, int len);`
  - `BEACON_API_H` (macro, line 3) `#define BEACON_API_H`
  - `CALLBACK_OUTPUT` (macro, line 9) `#define CALLBACK_OUTPUT`
  - `CALLBACK_ERROR` (macro, line 10) `#define CALLBACK_ERROR`
  - `CALLBACK_OUTPUT_OEM` (macro, line 11) `#define CALLBACK_OUTPUT_OEM`

## include/beacon_common.c
- Doc: BSB_OLD_LIBCURL_COMPAT: old-toolchain guards applied by bof_delivery.
- Layer: utility
- Language: c
- Symbols:
  - `MemoryStruct` (struct, line 298)
  - `bsb_output_meta_t` (struct, line 44)
  - `bsb_output_init` (function, line 110) `int bsb_output_init(size_t capacity)`
  - `bsb_output_cleanup` (function, line 136) `void bsb_output_cleanup(void)`
  - `bsb_output_reset` (function, line 150) `void bsb_output_reset(void)`
  - `BeaconPrintf` (function, line 160) `void BeaconPrintf(int type, const char *fmt, ...)`
  - `BeaconOutput` (function, line 176) `void BeaconOutput(int type, const char *data, int len)`
  - `mmap_near` (function, line 194) `static void *mmap_near(void *near_hint, size_t len, int prot)`
  - `create_trampoline` (function, line 212) `void *create_trampoline(void *target, void *near_hint)`
  - `cleanup_trampolines` (function, line 250) `void cleanup_trampolines(void)`
  - `get_or_create_trampoline` (function, line 267) `void *get_or_create_trampoline(void *target, void *near_hint)`
  - `WriteMemoryCallback` (function, line 304) `static size_t WriteMemoryCallback(void *contents, size_t size, size_t nmemb, void *userp)`
  - `bsb_curl_pin_format` (function, line 331) `static void bsb_curl_pin_format(const char *in, char *out, size_t outsz)`
  - `https_request` (function, line 368) `http_response_t https_request(const bsb_config_t *cfg, const char *url, const char *method,
     ...`
  - `base64_encode` (function, line 459) `char *base64_encode(const unsigned char *input, int len)`
  - `base64_decode` (function, line 476) `unsigned char *base64_decode(const char *input, int *len)`
  - `bsb_generate_secure_iv` (function, line 506) `int bsb_generate_secure_iv(unsigned char *iv_out)`
  - `_is_unreserved` (function, line 531) `static int _is_unreserved(unsigned char c)`
  - `url_encode` (function, line 537) `char *url_encode(const char *in, size_t in_len, size_t *out_len)`
  - `parse_cmd_to_argv` (function, line 569) `static char **parse_cmd_to_argv(const char *cmd, int *out_argc)`
  - `free_argv` (function, line 645) `static void free_argv(char **argv)`
  - `exec_cmd` (function, line 656) `char *exec_cmd(const char *cmd, int *out_len)`
  - `bsb_backoff_init` (function, line 797) `void bsb_backoff_init(bsb_backoff_t *bo, int base, int max)`
  - `bsb_backoff_next` (function, line 804) `int bsb_backoff_next(bsb_backoff_t *bo)`
  - `bsb_backoff_reset` (function, line 815) `void bsb_backoff_reset(bsb_backoff_t *bo)`
  - `get_local_ips` (function, line 821) `char *get_local_ips(void)`
  - `download_bof` (function, line 856) `unsigned char *download_bof(const bsb_config_t *cfg, const char *url, size_t *out_size)`
  - `init_function_pointers` (function, line 888) `static void init_function_pointers(void)`
  - `page_align` (function, line 938) `static size_t page_align(size_t size)`
  - `bof_crash_exit` (function, line 946) `static void bof_crash_exit(int sig)`
  - `__attribute__` (function, line 951) `static void __attribute__((noinline)) call_bof_isolated(bof_func_t func, char *args,
            ...`
  - `RunELF` (function, line 994) `int RunELF(const char *functionname, unsigned char *elf_data, uint32_t filesize,
           unsig...`
  - `run_bof_and_capture` (function, line 1301) `char *run_bof_and_capture(unsigned char *elf_data, uint32_t filesize, char *args, int arglen,
   ...`
  - `bsb_command_unwrap` (function, line 1338) `char *bsb_command_unwrap(const char *plaintext, char **cmd_id)`
  - `bsb_command_id_seen` (function, line 1360) `int bsb_command_id_seen(const char *cmd_id)`
  - `bsb_command_id_remember` (function, line 1370) `void bsb_command_id_remember(const char *cmd_id)`
  - `rand` (function, line 379) `* rand() % 0 raise SIGFPE and kill the beacon. Fall back to a * neutral default instead. */ if (cfg->network.count >...`
  - `fault` (function, line 957) `* fault (SIGSEGV inside BeaconPrintf). We save the original %rsp in * a scratch slot we own below the current stack...`
  - `_GNU_SOURCE` (macro, line 10) `#define _GNU_SOURCE`
- Depends on: `include/aes.h`, `include/beacon_common.h`, `include/cJSON.h`

## include/beacon_common.c_extraction.h
- Layer: utility
- Language: h
- Symbols:
  - `BEACON_COMMON` (macro, line 2) `#define BEACON_COMMON`
- Imported by: `mutants/src/beacon_common.c_extraction.c`, `src/beacon_common.c_extraction.c`

## include/beacon_common.h
- Doc: http_response_t: -- HTTP response wrapper --- https_request now returns a proper struct instead...
- Layer: utility
- Language: h
- Symbols:
  - `http_response_t` (struct, line 33)
  - `Trampoline` (struct, line 41)
  - `SymbolResolver` (struct, line 51)
  - `TrampolineCache` (struct, line 58)
  - `bsb_backoff_t` (struct, line 182)
  - `bsb_output_init` (function, line 96) `int bsb_output_init(size_t capacity);`
  - `bsb_output_cleanup` (function, line 99) `void bsb_output_cleanup(void);`
  - `bsb_output_reset` (function, line 102) `void bsb_output_reset(void);`
  - `BeaconPrintf` (function, line 105) `void BeaconPrintf(int type, const char *fmt, ...);`
  - `BeaconOutput` (function, line 108) `void BeaconOutput(int type, const char *data, int len);`
  - `create_trampoline` (function, line 111) `void *create_trampoline(void *target, void *near_hint);`
  - `cleanup_trampolines` (function, line 112) `void cleanup_trampolines(void);`
  - `get_or_create_trampoline` (function, line 113) `void *get_or_create_trampoline(void *target, void *near_hint);`
  - `https_request` (function, line 119) `http_response_t https_request(const bsb_config_t *cfg, const char *url, const char *method, const char *post_data);`
  - `base64_encode` (function, line 123) `char *base64_encode(const unsigned char *input, int len);`
  - `base64_decode` (function, line 124) `unsigned char *base64_decode(const char *input, int *len);`
  - `url_encode` (function, line 127) `char *url_encode(const char *in, size_t in_len, size_t *out_len);`
  - `bsb_generate_secure_iv` (function, line 131) `int bsb_generate_secure_iv(unsigned char *iv_out);`
  - `aes256_cfb_encrypt` (function, line 134) `unsigned char *aes256_cfb_encrypt(const unsigned char *key, const unsigned char *iv, const unsigned char *plaintext...`
  - `aes256_cfb_decrypt` (function, line 136) `unsigned char *aes256_cfb_decrypt(const unsigned char *key, const unsigned char *iv, const unsigned char...`
  - `aes256_cfb_encrypt_replay` (function, line 142) `unsigned char *aes256_cfb_encrypt_replay(const unsigned char *key, const unsigned char *iv, const unsigned char...`
  - `aes256_cfb_decrypt_replay` (function, line 150) `unsigned char *aes256_cfb_decrypt_replay(const unsigned char *key, const unsigned char *iv, const unsigned char...`
  - `buffer` (function, line 156) `* buffer (caller frees). On error, returns NULL. */ char *exec_cmd(const char *cmd, int *out_len);`
  - `RunELF` (function, line 164) `int RunELF(const char *functionname, unsigned char *elf_data, uint32_t filesize, unsigned char *argumentdata, int...`
  - `download_bof` (function, line 169) `unsigned char *download_bof(const bsb_config_t *cfg, const char *url, size_t *out_size);`
  - `run_bof_and_capture` (function, line 173) `char *run_bof_and_capture(unsigned char *elf_data, uint32_t filesize, char *args, int arglen, int *out_len);`
  - `get_local_ips` (function, line 178) `char *get_local_ips(void);`
  - `bsb_backoff_init` (function, line 189) `void bsb_backoff_init(bsb_backoff_t *bo, int base, int max);`
  - `bsb_backoff_next` (function, line 190) `int bsb_backoff_next(bsb_backoff_t *bo);`
  - `id` (function, line 200) `* envelope id (newly allocated) or NULL. */ char *bsb_command_unwrap(const char *plaintext, char **cmd_id);`
  - `bsb_command_id_seen` (function, line 204) `int bsb_command_id_seen(const char *cmd_id);`
  - `bsb_command_id_remember` (function, line 207) `void bsb_command_id_remember(const char *cmd_id);`
  - `bsb_backoff_reset` (function, line 208) `void bsb_backoff_reset(bsb_backoff_t *bo);`
  - `g_beacon_output` (variable, line 65) `extern char *g_beacon_output;`
  - `g_printf_ptr` (variable, line 68) `extern void *g_printf_ptr;`
  - `g_strlen_ptr` (variable, line 69) `extern void *g_strlen_ptr;`
  - `g_memcpy_ptr` (variable, line 70) `extern void *g_memcpy_ptr;`
  - `g_memset_ptr` (variable, line 71) `extern void *g_memset_ptr;`
  - `g_exit_ptr` (variable, line 72) `extern void *g_exit_ptr;`
  - `g_dlsym_ptr` (variable, line 73) `extern void *g_dlsym_ptr;`
  - `g_dlerror_ptr` (variable, line 74) `extern void *g_dlerror_ptr;`
  - `g_dlopen_ptr` (variable, line 75) `extern void *g_dlopen_ptr;`
  - `g_dlclose_ptr` (variable, line 76) `extern void *g_dlclose_ptr;`
  - `g_write_ptr` (variable, line 77) `extern void *g_write_ptr;`
  - `g_mmap_ptr` (variable, line 78) `extern void *g_mmap_ptr;`
  - `g_munmap_ptr` (variable, line 79) `extern void *g_munmap_ptr;`
  - `g_BeaconPrintf_ptr` (variable, line 80) `extern void *g_BeaconPrintf_ptr;`
  - `g_BeaconOutput_ptr` (variable, line 81) `extern void *g_BeaconOutput_ptr;`
  - `g_socket_ptr` (variable, line 82) `extern void *g_socket_ptr;`
  - `g_connect_ptr` (variable, line 83) `extern void *g_connect_ptr;`
  - `g_inet_addr_ptr` (variable, line 84) `extern void *g_inet_addr_ptr;`
  - `g_htons_ptr` (variable, line 85) `extern void *g_htons_ptr;`
  - `g_send_ptr` (variable, line 86) `extern void *g_send_ptr;`
  - `g_recv_ptr` (variable, line 87) `extern void *g_recv_ptr;`
  - `g_close_ptr` (variable, line 88) `extern void *g_close_ptr;`
  - `g_getaddrinfo_ptr` (variable, line 89) `extern void *g_getaddrinfo_ptr;`
  - `g_freeaddrinfo_ptr` (variable, line 90) `extern void *g_freeaddrinfo_ptr;`
  - `BEACON_COMMON_H` (macro, line 13) `#define BEACON_COMMON_H`
  - `_GNU_SOURCE` (macro, line 15) `#define _GNU_SOURCE`
  - `BSB_OUTPUT_BUFFER_DEFAULT` (macro, line 26) `#define BSB_OUTPUT_BUFFER_DEFAULT`
  - `BSB_OUTPUT_TRUNCATION_MARKER` (macro, line 27) `#define BSB_OUTPUT_TRUNCATION_MARKER`
  - `BSB_CMD_ID_MAX` (macro, line 195) `#define BSB_CMD_ID_MAX`
  - `BSB_CMD_ID_MEMORY` (macro, line 196) `#define BSB_CMD_ID_MEMORY`
- Depends on: `include/config.h`
- Imported by: `beacons/v1/beacon.c`, `beacons/v2/beacon.c`, `beacons/v3/beacon.c`, `beacons/v4/beacon.c`, `include/beacon_common.c`, `tests/test_iv_generation_c.c`

## include/beacon_heartbeat___health_endpoint.h
- Layer: presentation
- Language: h
- Symbols:
  - `beacon_heartbeat___health_endpoint_process` (function, line 4) `bool beacon_heartbeat___health_endpoint_process(void);`
  - `BEACON_HEARTBEAT___HEALTH_ENDPOINT_H` (macro, line 2) `#define BEACON_HEARTBEAT___HEALTH_ENDPOINT_H`
- Imported by: `mutants/src/beacon_heartbeat___health_endpoint.c`, `src/beacon_heartbeat___health_endpoint.c`

## include/bof_api_versioning.h
- Layer: presentation
- Language: h
- Symbols:
  - `bof_api_versioning_process` (function, line 4) `bool bof_api_versioning_process(void);`
  - `BOF_API_VERSIONING_H` (macro, line 2) `#define BOF_API_VERSIONING_H`
- Imported by: `mutants/src/bof_api_versioning.c`, `src/bof_api_versioning.c`

## include/bof_path_traversal_hardening.h
- Layer: utility
- Language: h
- Symbols:
  - `bof_path_traversal_hardening_process` (function, line 4) `bool bof_path_traversal_hardening_process(void);`
  - `BOF_PATH_TRAVERSAL_HARDENING_H` (macro, line 2) `#define BOF_PATH_TRAVERSAL_HARDENING_H`
- Imported by: `mutants/src/bof_path_traversal_hardening.c`, `src/bof_path_traversal_hardening.c`

## include/bof_streaming_(large_outputs).h
- Layer: utility
- Language: h
- Symbols:
  - `bof_streaming_` (function, line 4) `bool bof_streaming_(large_outputs)_process(void);`
  - `BOF_STREAMING_` (macro, line 2) `#define BOF_STREAMING_(LARGE_OUTPUTS)`
- Imported by: `mutants/src/bof_streaming_(large_outputs).c`, `src/bof_streaming_(large_outputs).c`

## include/bw_io.c
- Layer: utility
- Language: c
- Symbols:
  - `bw_memfd_new` (function, line 15) `int bw_memfd_new(const char *name)`
  - `bw_write_all` (function, line 20) `int bw_write_all(int fd, const void *buf, size_t len)`
  - `bw_read_fd_all` (function, line 36) `uint8_t *bw_read_fd_all(int fd, size_t *out_len)`
  - `bw_read_file` (function, line 74) `uint8_t *bw_read_file(const char *path, size_t *out_len)`
  - `_GNU_SOURCE` (macro, line 2) `#define _GNU_SOURCE`
- Depends on: `include/bw_io.h`

## include/bw_io.h
- Layer: utility
- Language: h
- Symbols:
  - `bw_memfd_new` (function, line 7) `int bw_memfd_new(const char *name);`
  - `bw_write_all` (function, line 8) `int bw_write_all(int fd, const void *buf, size_t len);`
  - `bw_read_fd_all` (function, line 9) `uint8_t *bw_read_fd_all(int fd, size_t *out_len);`
  - `bw_read_file` (function, line 10) `uint8_t *bw_read_file(const char *path, size_t *out_len);`
  - `BW_IO_H` (macro, line 2) `#define BW_IO_H`
- Imported by: `beacons/v4/beacon.c`, `include/bw_io.c`, `include/bw_pipeline.c`

## include/bw_jump.S
- Layer: utility
- Language: S
- Symbols:
  - `bw_elf_jump` (function, line 4)

## include/bw_loader.c
- Layer: utility
- Language: c
- Symbols:
  - `bw_bof_sym` (struct, line 95)
  - `bw_now_ns` (function, line 20) `static unsigned long bw_now_ns(void)`
  - `range_ok` (function, line 27) `static int range_ok(size_t off, size_t size, size_t len)`
  - `read_fd_all` (function, line 32) `static uint8_t *read_fd_all(int fd, size_t *out_len)`
  - `bw_print` (function, line 66) `static void bw_print(const char *s, int len)`
  - `bw_read` (function, line 80) `static int bw_read(char *buf, int len)`
  - `bw_exit` (function, line 85) `static void bw_exit(int code)`
  - `bw_now_ns_export` (function, line 90) `static unsigned long bw_now_ns_export(void)`
  - `bw_bof_sym_lookup` (function, line 108) `static uintptr_t bw_bof_sym_lookup(const char *name)`
  - `bw_bof_release` (function, line 116) `void bw_bof_release(struct bw_bof_ctx *ctx)`
  - `bw_bof_load` (function, line 128) `int bw_bof_load(uint8_t *img, size_t len, struct bw_bof_ctx *ctx)`
  - `bw_bof_load_file` (function, line 354) `int bw_bof_load_file(const char *path, struct bw_bof_ctx *ctx)`
  - `bw_bof_invoke` (function, line 370) `int bw_bof_invoke(struct bw_bof_ctx *ctx, int argc, char **argv)`
  - `bw_elf_set_error` (function, line 379) `static void bw_elf_set_error(const char *why)`
  - `bw_elf_last_error` (function, line 384) `const char *bw_elf_last_error(void)`
  - `bw_elf_load` (function, line 391) `int bw_elf_load(int fd, uintptr_t *entry_out, uintptr_t *sp_out)`
  - `_GNU_SOURCE` (macro, line 2) `#define _GNU_SOURCE`
  - `ELF_FAIL` (macro, line 389) `#define ELF_FAIL(why)`
- Depends on: `include/bw_loader.h`

## include/bw_loader.h
- Layer: utility
- Language: h
- Symbols:
  - `bw_bof_ctx` (struct, line 7)
  - `bw_bof_release` (function, line 16) `void bw_bof_release(struct bw_bof_ctx *ctx);`
  - `bw_bof_load` (function, line 17) `int bw_bof_load(uint8_t *img, size_t len, struct bw_bof_ctx *ctx);`
  - `bw_bof_load_file` (function, line 18) `int bw_bof_load_file(const char *path, struct bw_bof_ctx *ctx);`
  - `bw_bof_invoke` (function, line 19) `int bw_bof_invoke(struct bw_bof_ctx *ctx, int argc, char **argv);`
  - `bw_elf_load` (function, line 21) `int bw_elf_load(int fd, uintptr_t *entry_out, uintptr_t *sp_out);`
  - `bw_elf_last_error` (function, line 22) `const char *bw_elf_last_error(void);`
  - `bw_elf_jump` (function, line 23) `void bw_elf_jump(uintptr_t entry, uintptr_t sp) __attribute__((noreturn));`
  - `BW_LOADER_H` (macro, line 2) `#define BW_LOADER_H`
- Imported by: `beacons/v4/beacon.c`, `include/bw_loader.c`

## include/bw_pipeline.c
- Layer: utility
- Language: c
- Symbols:
  - `wait_child` (function, line 21) `static int wait_child(pid_t pid, int *status)`
  - `run_tool` (function, line 32) `static int run_tool(int (*fn)(int, char **), int argc, char **argv, int out_fd, int err_fd)`
  - `run_ld` (function, line 64) `static int run_ld(int in_fd, int out_fd, const char *fmt, int err_fd)`
  - `bw_pipeline_compile` (function, line 81) `int bw_pipeline_compile(const uint8_t *src, size_t srclen, struct bw_compile *out)`
  - `bw_compile_free` (function, line 146) `void bw_compile_free(struct bw_compile *c)`
  - `minigcc_main` (function, line 18) `int minigcc_main(int argc, char **argv);`
  - `ld_main` (function, line 19) `int ld_main(int argc, char **argv);`
  - `_GNU_SOURCE` (macro, line 2) `#define _GNU_SOURCE`
- Depends on: `include/bw_io.h`, `include/bw_pipeline.h`

## include/bw_pipeline.h
- Layer: utility
- Language: h
- Symbols:
  - `bw_compile` (struct, line 7)
  - `bw_pipeline_compile` (function, line 19) `int bw_pipeline_compile(const uint8_t *src, size_t srclen, struct bw_compile *out);`
  - `bw_compile_free` (function, line 20) `void bw_compile_free(struct bw_compile *c);`
  - `BW_PIPELINE_H` (macro, line 2) `#define BW_PIPELINE_H`
- Imported by: `beacons/v4/beacon.c`, `include/bw_pipeline.c`

## include/bw_slot.c
- Layer: utility
- Language: c
- Symbols:
  - `func_name` (function, line 13) `static const char *func_name(CvmState *vm, uint32_t idx)`
  - `resolve_func` (function, line 24) `static int resolve_func(CvmState *vm, const char *name, uint32_t *out)`
  - `data_r64` (function, line 45) `static uint64_t data_r64(CvmState *vm, size_t off)`
  - `data_w64` (function, line 53) `static void data_w64(CvmState *vm, size_t off, uint64_t v)`
  - `ensure_guest_stack` (function, line 59) `static void ensure_guest_stack(CvmState *vm)`
  - `reset_frames` (function, line 81) `static void reset_frames(CvmState *vm)`
  - `call_func` (function, line 90) `static int call_func(CvmState *vm, uint32_t idx, int argc, uint64_t *args, int64_t *ret)`
  - `find_slot` (function, line 127) `static struct bw_slot *find_slot(struct bw_slot *slots, int max, const char *name)`
  - `free_slot` (function, line 135) `static struct bw_slot *free_slot(struct bw_slot *slots, int max)`
  - `slot_release` (function, line 143) `static void slot_release(struct bw_slot *s)`
  - `bw_slot_load` (function, line 156) `int bw_slot_load(struct bw_slot *slots, int max, const char *name, const uint8_t *data,
         ...`
  - `slot_save_globals` (function, line 196) `static int slot_save_globals(struct bw_slot *s, CvmState *vm)`
  - `bw_slot_call` (function, line 213) `int bw_slot_call(struct bw_slot *slots, int max, const char *name, const char *func, int argc,
  ...`
  - `bw_slot_drop` (function, line 286) `int bw_slot_drop(struct bw_slot *slots, int max, const char *name)`
  - `bw_slot_destroy_all` (function, line 295) `void bw_slot_destroy_all(struct bw_slot *slots, int max)`
  - `bw_slot_list` (function, line 302) `int bw_slot_list(struct bw_slot *slots, int max, FILE *out)`
  - `_GNU_SOURCE` (macro, line 2) `#define _GNU_SOURCE`
- Depends on: `include/bw_slot.h`, `include/bw_stealth.h`

## include/bw_slot.h
- Layer: utility
- Language: h
- Symbols:
  - `bw_slot` (struct, line 10)
  - `bw_slot_load` (function, line 21) `int bw_slot_load(struct bw_slot *slots, int max, const char *name, const uint8_t *data, size_t len, char *err...`
  - `bw_slot_call` (function, line 23) `int bw_slot_call(struct bw_slot *slots, int max, const char *name, const char *func, int argc, uint64_t *args...`
  - `bw_slot_drop` (function, line 25) `int bw_slot_drop(struct bw_slot *slots, int max, const char *name);`
  - `bw_slot_destroy_all` (function, line 26) `void bw_slot_destroy_all(struct bw_slot *slots, int max);`
  - `bw_slot_list` (function, line 27) `int bw_slot_list(struct bw_slot *slots, int max, FILE *out);`
  - `BW_SLOT_H` (macro, line 2) `#define BW_SLOT_H`
  - `BW_MAX_SLOTS` (macro, line 8) `#define BW_MAX_SLOTS`
- Imported by: `beacons/v4/beacon.c`, `include/bw_slot.c`

## include/bw_stealth.c
- Layer: utility
- Language: c
- Symbols:
  - `raw6` (function, line 36) `static inline long raw6(long n, long a, long b, long c, long d, long e, long f)`
  - `bw_sc0` (function, line 49) `long bw_sc0(long nr)`
  - `bw_sc1` (function, line 50) `long bw_sc1(long nr, long a)`
  - `bw_sc2` (function, line 51) `long bw_sc2(long nr, long a, long b)`
  - `bw_sc3` (function, line 52) `long bw_sc3(long nr, long a, long b, long c)`
  - `bw_sc4` (function, line 53) `long bw_sc4(long nr, long a, long b, long c, long d)`
  - `bw_sc5` (function, line 54) `long bw_sc5(long nr, long a, long b, long c, long d, long e)`
  - `bw_sc6` (function, line 58) `long bw_sc6(long nr, long a, long b, long c, long d, long e, long f)`
  - `bw_getrandom` (function, line 63) `int bw_getrandom(void *buf, size_t len)`
  - `bw_scrub` (function, line 81) `void bw_scrub(void *p, size_t n)`
  - `bw_harden_process` (function, line 89) `int bw_harden_process(void)`
  - `bw_wipe_environ` (function, line 100) `void bw_wipe_environ(void)`
  - `bw_masquerade` (function, line 110) `void bw_masquerade(const char *name, char *argv0)`
  - `bw_traced` (function, line 125) `int bw_traced(void)`
  - `bw_self_delete` (function, line 153) `void bw_self_delete(void)`
  - `rotl32` (function, line 168) `static uint32_t rotl32(uint32_t x, int n)`
  - `chacha20_block` (function, line 178) `static void chacha20_block(const uint8_t key[32], uint32_t counter, const uint8_t nonce[12],
    ...`
  - `bw_seal_init` (function, line 213) `void bw_seal_init(void)`
  - `bw_seal_random_nonce` (function, line 221) `void bw_seal_random_nonce(uint8_t nonce[8])`
  - `bw_chacha20_xor` (function, line 229) `void bw_chacha20_xor(uint8_t *p, size_t n, const uint8_t key[32], const uint8_t nonce[12])`
  - `bw_seal` (function, line 246) `void bw_seal(uint8_t *p, size_t n, const uint8_t nonce8[8])`
  - `bw_sleep_ms` (function, line 260) `void bw_sleep_ms(unsigned ms)`
  - `bw_panic` (function, line 271) `void bw_panic(void)`
  - `environ` (variable, line 34) `extern char **environ;`
  - `_GNU_SOURCE` (macro, line 2) `#define _GNU_SOURCE`
  - `SYS_read` (macro, line 16) `#define SYS_read`
  - `SYS_write` (macro, line 17) `#define SYS_write`
  - `SYS_open` (macro, line 18) `#define SYS_open`
  - `SYS_close` (macro, line 19) `#define SYS_close`
  - `SYS_rt_sigaction` (macro, line 20) `#define SYS_rt_sigaction`
  - `SYS_rt_sigprocmask` (macro, line 21) `#define SYS_rt_sigprocmask`
  - `SYS_nanosleep` (macro, line 22) `#define SYS_nanosleep`
  - `SYS_getpid` (macro, line 23) `#define SYS_getpid`
  - `SYS_unlink` (macro, line 24) `#define SYS_unlink`
  - `SYS_readlink` (macro, line 25) `#define SYS_readlink`
  - `SYS_prctl` (macro, line 26) `#define SYS_prctl`
  - `SYS_setrlimit` (macro, line 27) `#define SYS_setrlimit`
  - `SYS_getrandom` (macro, line 28) `#define SYS_getrandom`
  - `PR_SET_NAME` (macro, line 30) `#define PR_SET_NAME`
  - `PR_SET_DUMPABLE` (macro, line 31) `#define PR_SET_DUMPABLE`
  - `PR_SET_NO_NEW_PRIVS` (macro, line 32) `#define PR_SET_NO_NEW_PRIVS`
  - `QR` (macro, line 170) `#define QR(a, b, c, d)`
- Depends on: `include/bw_stealth.h`

## include/bw_stealth.h
- Layer: utility
- Language: h
- Symbols:
  - `bw_sc0` (function, line 7) `long bw_sc0(long nr);`
  - `bw_sc1` (function, line 8) `long bw_sc1(long nr, long a);`
  - `bw_sc2` (function, line 9) `long bw_sc2(long nr, long a, long b);`
  - `bw_sc3` (function, line 10) `long bw_sc3(long nr, long a, long b, long c);`
  - `bw_sc4` (function, line 11) `long bw_sc4(long nr, long a, long b, long c, long d);`
  - `bw_sc5` (function, line 12) `long bw_sc5(long nr, long a, long b, long c, long d, long e);`
  - `bw_sc6` (function, line 13) `long bw_sc6(long nr, long a, long b, long c, long d, long e, long f);`
  - `bw_getrandom` (function, line 15) `int bw_getrandom(void *buf, size_t len);`
  - `bw_scrub` (function, line 16) `void bw_scrub(void *p, size_t n);`
  - `bw_harden_process` (function, line 18) `int bw_harden_process(void);`
  - `bw_wipe_environ` (function, line 19) `void bw_wipe_environ(void);`
  - `bw_masquerade` (function, line 20) `void bw_masquerade(const char *name, char *argv0);`
  - `bw_traced` (function, line 21) `int bw_traced(void);`
  - `bw_self_delete` (function, line 22) `void bw_self_delete(void);`
  - `bw_panic` (function, line 23) `void bw_panic(void) __attribute__((noreturn));`
  - `bw_seal_init` (function, line 25) `void bw_seal_init(void);`
  - `bw_chacha20_xor` (function, line 26) `void bw_chacha20_xor(uint8_t *p, size_t n, const uint8_t key[32], const uint8_t nonce[12]);`
  - `bw_seal` (function, line 27) `void bw_seal(uint8_t *p, size_t n, const uint8_t nonce[8]);`
  - `bw_seal_random_nonce` (function, line 28) `void bw_seal_random_nonce(uint8_t nonce[8]);`
  - `bw_sleep_ms` (function, line 29) `void bw_sleep_ms(unsigned ms);`
  - `BW_STEALTH_H` (macro, line 2) `#define BW_STEALTH_H`
- Imported by: `beacons/v4/beacon.c`, `include/bw_slot.c`, `include/bw_stealth.c`


Next: [KB_include_p2.md](KB_include_p2.md)
