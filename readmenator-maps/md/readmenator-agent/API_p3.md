# API (page 3 of 3)
Previous: [API_p2.md](API_p2.md)

## legacy/v1_gopher_beacon.c
- `BeaconPrintf` (function) `legacy/v1_gopher_beacon.c:193` `void BeaconPrintf(int type, const char *fmt, ...)` -- === BEACON API ===
- `BeaconOutput` (function) `legacy/v1_gopher_beacon.c:210` `void BeaconOutput(int type, const char *data, int len)`
- `create_trampoline` (function) `legacy/v1_gopher_beacon.c:224` `static void *create_trampoline(void *target)` -- === CRATE TRAPOLINE ===
- `cleanup_trampolines` (function) `legacy/v1_gopher_beacon.c:265` `static void cleanup_trampolines(void)` -- === CLEAN TRAMPOLINE ===
- `get_or_create_trampoline` (function) `legacy/v1_gopher_beacon.c:283` `static void *get_or_create_trampoline(void *target)`
- `WriteMemoryCallback` (function) `legacy/v1_gopher_beacon.c:321` `static size_t WriteMemoryCallback(void *contents, size_t size, size_t nmemb, void *userp)` -- === CURL WRITE CALLBACK ===
- `gopher_request` (function) `legacy/v1_gopher_beacon.c:339` `char *gopher_request(const char *host, int port, const char *selector, const char *method,
      ...` -- === GOPHER REQUEST () ===
- `base64_encode` (function) `legacy/v1_gopher_beacon.c:422` `char *base64_encode(const unsigned char *input, int len)` -- === BASE64 ===
- `base64_decode` (function) `legacy/v1_gopher_beacon.c:440` `unsigned char *base64_decode(const char *input, int *len)`
- `aes256_cfb_encrypt` (function) `legacy/v1_gopher_beacon.c:466` `unsigned char *aes256_cfb_encrypt(const unsigned char *key, const unsigned char *iv,
            ...` -- === AES CFB ===
- `aes256_cfb_decrypt` (function) `legacy/v1_gopher_beacon.c:500` `unsigned char *aes256_cfb_decrypt(const unsigned char *key, const unsigned char *iv,
            ...`
- `exec_cmd` (function) `legacy/v1_gopher_beacon.c:536` `char *exec_cmd(const char *cmd, int *out_len)` -- === EXEC CMD ===
- `page_align` (function) `legacy/v1_gopher_beacon.c:573` `static size_t page_align(size_t size)` -- === Función auxiliar: alinear al tamaño de página ===
- `RunELF` (function) `legacy/v1_gopher_beacon.c:581` `int RunELF(const char *functionname, unsigned char *elf_data, uint32_t filesize,
           unsig...`
- `get_local_ips` (function) `legacy/v1_gopher_beacon.c:1080` `char *get_local_ips()` -- === GET LOCAL IPs ===
- `download_bof` (function) `legacy/v1_gopher_beacon.c:1115` `unsigned char *download_bof(const char *bof_selector, size_t *out_size)` -- === DOWNLOAD BOF ===
- `run_bof_and_capture` (function) `legacy/v1_gopher_beacon.c:1147` `char *run_bof_and_capture(unsigned char *elf_data, uint32_t filesize, char *args, int arglen,
   ...` -- === RUN BOF AND CAPTURE ===
- `main` (function) `legacy/v1_gopher_beacon.c:1193` `int main()` -- === MAIN ===

## mutants/src/async_i_o_for_beacon.c
Depends on: `include/async_i_o_for_beacon.h`
- `async_i_o_for_beacon_process` (function) `mutants/src/async_i_o_for_beacon.c:6` `bool async_i_o_for_beacon_process(void)`

## mutants/src/beacon_heartbeat___health_endpoint.c
Depends on: `include/beacon_heartbeat___health_endpoint.h`
- `beacon_heartbeat___health_endpoint_process` (function) `mutants/src/beacon_heartbeat___health_endpoint.c:6` `bool beacon_heartbeat___health_endpoint_process(void)`

## mutants/src/bof_api_versioning.c
Depends on: `include/bof_api_versioning.h`
- `bof_api_versioning_process` (function) `mutants/src/bof_api_versioning.c:6` `bool bof_api_versioning_process(void)`

## mutants/src/bof_path_traversal_hardening.c
Depends on: `include/bof_path_traversal_hardening.h`
- `bof_path_traversal_hardening_process` (function) `mutants/src/bof_path_traversal_hardening.c:6` `bool bof_path_traversal_hardening_process(void)`

## mutants/src/bof_streaming_(large_outputs).c
Depends on: `include/bof_streaming_(large_outputs).h`
- `bof_streaming_` (function) `mutants/src/bof_streaming_(large_outputs).c:6` `bool bof_streaming_(large_outputs)_process(void)`

## mutants/src/c2_rest_api.c
Depends on: `include/c2_rest_api.h`
- `c2_rest_api_process` (function) `mutants/src/c2_rest_api.c:6` `bool c2_rest_api_process(void)`

## mutants/src/certificate_pinning___tofu.c
Depends on: `include/certificate_pinning___tofu.h`
- `certificate_pinning___tofu_process` (function) `mutants/src/certificate_pinning___tofu.c:6` `bool certificate_pinning___tofu_process(void)`

## mutants/src/command_execution_via_execve.c
Depends on: `include/command_execution_via_execve.h`
- `command_execution_via_execve_process` (function) `mutants/src/command_execution_via_execve.c:6` `bool command_execution_via_execve_process(void)`

## mutants/src/hkdf_key_derivation.c
Depends on: `include/hkdf_key_derivation.h`
- `hkdf_key_derivation_process` (function) `mutants/src/hkdf_key_derivation.c:6` `bool hkdf_key_derivation_process(void)`

## mutants/src/iv_generation_with_entropy_verification.c
Depends on: `include/iv_generation_with_entropy_verification.h`
- `iv_generation_with_entropy_verification_process` (function) `mutants/src/iv_generation_with_entropy_verification.c:6` `bool iv_generation_with_entropy_verification_process(void)`

## mutants/src/replay_protection.c
Depends on: `include/replay_protection.h`
- `replay_protection_process` (function) `mutants/src/replay_protection.c:6` `bool replay_protection_process(void)`

## mutants/src/socks5___http_proxy_support.c
Depends on: `include/socks5___http_proxy_support.h`
- `socks5___http_proxy_support_process` (function) `mutants/src/socks5___http_proxy_support.c:6` `bool socks5___http_proxy_support_process(void)`

## mutants/src/structured_jsonl_logging.c
Depends on: `include/structured_jsonl_logging.h`
- `structured_jsonl_logging_process` (function) `mutants/src/structured_jsonl_logging.c:6` `bool structured_jsonl_logging_process(void)`

## mutants/src/tls_client_certificate_authentication.c
Depends on: `include/tls_client_certificate_authentication.h`
- `tls_client_certificate_authentication_process` (function) `mutants/src/tls_client_certificate_authentication.c:6` `bool tls_client_certificate_authentication_process(void)`

## mutants/src/unified_config_schema.c
Depends on: `include/unified_config_schema.h`
- `unified_config_schema_process` (function) `mutants/src/unified_config_schema.c:6` `bool unified_config_schema_process(void)`

## mutants/tests/config_harness.c
Depends on: `include/config.h`
- `main` (function) `mutants/tests/config_harness.c:22` `int main(void)`

## src/async_i_o_for_beacon.c
Depends on: `include/async_i_o_for_beacon.h`
- `async_i_o_for_beacon_process` (function) `src/async_i_o_for_beacon.c:6` `bool async_i_o_for_beacon_process(void)`

## src/beacon_heartbeat___health_endpoint.c
Depends on: `include/beacon_heartbeat___health_endpoint.h`
- `beacon_heartbeat___health_endpoint_process` (function) `src/beacon_heartbeat___health_endpoint.c:6` `bool beacon_heartbeat___health_endpoint_process(void)`

## src/bof_api_versioning.c
Depends on: `include/bof_api_versioning.h`
- `bof_api_versioning_process` (function) `src/bof_api_versioning.c:6` `bool bof_api_versioning_process(void)`

## src/bof_path_traversal_hardening.c
Depends on: `include/bof_path_traversal_hardening.h`
- `bof_path_traversal_hardening_process` (function) `src/bof_path_traversal_hardening.c:6` `bool bof_path_traversal_hardening_process(void)`

## src/bof_streaming_(large_outputs).c
Depends on: `include/bof_streaming_(large_outputs).h`
- `bof_streaming_` (function) `src/bof_streaming_(large_outputs).c:6` `bool bof_streaming_(large_outputs)_process(void)`

## src/c2_rest_api.c
Depends on: `include/c2_rest_api.h`
- `c2_rest_api_process` (function) `src/c2_rest_api.c:6` `bool c2_rest_api_process(void)`

## src/certificate_pinning___tofu.c
Depends on: `include/certificate_pinning___tofu.h`
- `certificate_pinning___tofu_process` (function) `src/certificate_pinning___tofu.c:6` `bool certificate_pinning___tofu_process(void)`

## src/command_execution_via_execve.c
Depends on: `include/command_execution_via_execve.h`
- `command_execution_via_execve_process` (function) `src/command_execution_via_execve.c:6` `bool command_execution_via_execve_process(void)`

## src/hkdf_key_derivation.c
Depends on: `include/hkdf_key_derivation.h`
- `hkdf_key_derivation_process` (function) `src/hkdf_key_derivation.c:6` `bool hkdf_key_derivation_process(void)`

## src/iv_generation_with_entropy_verification.c
Depends on: `include/iv_generation_with_entropy_verification.h`
- `iv_generation_with_entropy_verification_process` (function) `src/iv_generation_with_entropy_verification.c:6` `bool iv_generation_with_entropy_verification_process(void)`

## src/replay_protection.c
Depends on: `include/replay_protection.h`
- `replay_protection_process` (function) `src/replay_protection.c:6` `bool replay_protection_process(void)`

## src/socks5___http_proxy_support.c
Depends on: `include/socks5___http_proxy_support.h`
- `socks5___http_proxy_support_process` (function) `src/socks5___http_proxy_support.c:6` `bool socks5___http_proxy_support_process(void)`

## src/structured_jsonl_logging.c
Depends on: `include/structured_jsonl_logging.h`
- `structured_jsonl_logging_process` (function) `src/structured_jsonl_logging.c:6` `bool structured_jsonl_logging_process(void)`

## src/tls_client_certificate_authentication.c
Depends on: `include/tls_client_certificate_authentication.h`
- `tls_client_certificate_authentication_process` (function) `src/tls_client_certificate_authentication.c:6` `bool tls_client_certificate_authentication_process(void)`

## src/unified_config_schema.c
Depends on: `include/unified_config_schema.h`
- `unified_config_schema_process` (function) `src/unified_config_schema.c:6` `bool unified_config_schema_process(void)`

## tests/config_harness.c
Depends on: `include/config.h`
- `main` (function) `tests/config_harness.c:24` `int main(void)`

