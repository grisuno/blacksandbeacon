# API (page 3 of 3)
Previous: [API_p2.md](API_p2.md)

## legacy/beacon3.c
- `BeaconPrintf` (function) `legacy/beacon3.c:196` `void BeaconPrintf(int type, const char *fmt, ...)` -- === BEACON API ===
- `BeaconOutput` (function) `legacy/beacon3.c:213` `void BeaconOutput(int type, const char *data, int len)`
- `create_trampoline` (function) `legacy/beacon3.c:227` `static void *create_trampoline(void *target)` -- === CRATE TRAPOLINE ===
- `cleanup_trampolines` (function) `legacy/beacon3.c:268` `static void cleanup_trampolines(void)` -- === CLEAN TRAMPOLINE ===
- `get_or_create_trampoline` (function) `legacy/beacon3.c:286` `static void *get_or_create_trampoline(void *target)`
- `WriteMemoryCallback` (function) `legacy/beacon3.c:324` `static size_t WriteMemoryCallback(void *contents, size_t size, size_t nmemb, void *userp)` -- === CURL WRITE CALLBACK ===
- `https_request` (function) `legacy/beacon3.c:342` `char *https_request(const char *url, const char *method, const char *post_data)` -- === HTTPS REQUEST ===
- `base64_encode` (function) `legacy/beacon3.c:436` `char *base64_encode(const unsigned char *input, int len)` -- === BASE64 ===
- `base64_decode` (function) `legacy/beacon3.c:454` `unsigned char *base64_decode(const char *input, int *len)`
- `aes256_cfb_encrypt` (function) `legacy/beacon3.c:480` `unsigned char *aes256_cfb_encrypt(const unsigned char *key, const unsigned char *iv,
            ...` -- === AES CFB ===
- `aes256_cfb_decrypt` (function) `legacy/beacon3.c:514` `unsigned char *aes256_cfb_decrypt(const unsigned char *key, const unsigned char *iv,
            ...`
- `exec_cmd` (function) `legacy/beacon3.c:550` `char *exec_cmd(const char *cmd, int *out_len)` -- === EXEC CMD ===
- `page_align` (function) `legacy/beacon3.c:576` `static size_t page_align(size_t size)` -- === Función auxiliar: alinear al tamaño de página ===
- `RunELF` (function) `legacy/beacon3.c:584` `int RunELF(const char *functionname, unsigned char *elf_data, uint32_t filesize,
           unsig...`
- `get_local_ips` (function) `legacy/beacon3.c:1083` `char *get_local_ips()` -- === GET LOCAL IPs ===
- `download_bof` (function) `legacy/beacon3.c:1118` `unsigned char *download_bof(const char *url, size_t *out_size)` -- === DOWNLOAD BOF ===
- `run_bof_and_capture` (function) `legacy/beacon3.c:1141` `char *run_bof_and_capture(unsigned char *elf_data, uint32_t filesize, char *args, int arglen,
   ...` -- === RUN BOF AND CAPTURE ===
- `main` (function) `legacy/beacon3.c:1187` `int main()` -- === MAIN ===

## legacy/beacon5.c
- `BeaconPrintf` (function) `legacy/beacon5.c:239` `void BeaconPrintf(int type, const char *fmt, ...)` -- === BEACON API ===
- `BeaconOutput` (function) `legacy/beacon5.c:256` `void BeaconOutput(int type, const char *data, int len)`
- `create_trampoline` (function) `legacy/beacon5.c:270` `static void *create_trampoline(void *target)` -- === CRATE TRAPOLINE ===
- `cleanup_trampolines` (function) `legacy/beacon5.c:311` `static void cleanup_trampolines(void)` -- === CLEAN TRAMPOLINE ===
- `get_or_create_trampoline` (function) `legacy/beacon5.c:329` `static void *get_or_create_trampoline(void *target)`
- `WriteMemoryCallback` (function) `legacy/beacon5.c:367` `static size_t WriteMemoryCallback(void *contents, size_t size, size_t nmemb, void *userp)` -- === CURL WRITE CALLBACK ===
- `https_request` (function) `legacy/beacon5.c:385` `char *https_request(const char *url, const char *method, const char *post_data)` -- === HTTPS REQUEST ===
- `base64_encode` (function) `legacy/beacon5.c:479` `char *base64_encode(const unsigned char *input, int len)` -- === BASE64 ===
- `base64_decode` (function) `legacy/beacon5.c:497` `unsigned char *base64_decode(const char *input, int *len)`
- `aes256_cfb_encrypt` (function) `legacy/beacon5.c:523` `unsigned char *aes256_cfb_encrypt(const unsigned char *key, const unsigned char *iv,
            ...` -- === AES CFB ===
- `aes256_cfb_decrypt` (function) `legacy/beacon5.c:557` `unsigned char *aes256_cfb_decrypt(const unsigned char *key, const unsigned char *iv,
            ...`
- `exec_cmd` (function) `legacy/beacon5.c:593` `char *exec_cmd(const char *cmd, int *out_len)` -- === EXEC CMD ===
- `page_align` (function) `legacy/beacon5.c:619` `static size_t page_align(size_t size)` -- === Función auxiliar: alinear al tamaño de página ===
- `RunELF` (function) `legacy/beacon5.c:627` `int RunELF(const char *functionname, unsigned char *elf_data, uint32_t filesize,
           unsig...`
- `get_local_ips` (function) `legacy/beacon5.c:1126` `char *get_local_ips()` -- === GET LOCAL IPs ===
- `download_bof` (function) `legacy/beacon5.c:1161` `unsigned char *download_bof(const char *url, size_t *out_size)` -- === DOWNLOAD BOF ===
- `run_bof_and_capture` (function) `legacy/beacon5.c:1184` `char *run_bof_and_capture(unsigned char *elf_data, uint32_t filesize, char *args, int arglen,
   ...` -- === RUN BOF AND CAPTURE ===
- `mesh_mark_seen` (function) `legacy/beacon5.c:1231` `void mesh_mark_seen(const char *msg_id)`
- `mesh_is_seen` (function) `legacy/beacon5.c:1240` `int mesh_is_seen(const char *msg_id)`
- `mesh_add_peer` (function) `legacy/beacon5.c:1255` `void mesh_add_peer(const char *ip, int port)`
- `mesh_cleanup_peers` (function) `legacy/beacon5.c:1283` `void mesh_cleanup_peers()`
- `mesh_send_to_peer` (function) `legacy/beacon5.c:1300` `int mesh_send_to_peer(const char *ip, int port, const mesh_msg_t *msg)`
- `mesh_propagate` (function) `legacy/beacon5.c:1324` `void mesh_propagate(const char *command)`
- `mesh_discovery_thread` (function) `legacy/beacon5.c:1356` `void *mesh_discovery_thread(void *arg)`
- `mesh_listener_thread` (function) `legacy/beacon5.c:1447` `void *mesh_listener_thread(void *arg)`
- `mesh_send_message` (function) `legacy/beacon5.c:1667` `void mesh_send_message(int type, const char *target, const char *payload)`
- `main` (function) `legacy/beacon5.c:1702` `int main(int argc, char **argv)` -- === MAIN ===

## legacy/beacon6.c
- `delay_ms` (function) `legacy/beacon6.c:197` `static void delay_ms(int ms)` -- sleep ofuscated using poll
- `is_prime` (function) `legacy/beacon6.c:204` `static unsigned int is_prime(unsigned int x)` -- -- Lógica de números primos (sin cambios esenciales) ---
- `get_nth_prime_limited` (function) `legacy/beacon6.c:224` `static unsigned int get_nth_prime_limited(unsigned int n)` -- if ((x & 1) == 0) return 0; /* even > 2 unsigned int d = 3; while (d * d <= x) { if (x % d == 0) return 0; d += 2; }...
- `portable_rand_19k_29k` (function) `legacy/beacon6.c:253` `static unsigned int portable_rand_19k_29k(void)`
- `BeaconPrintf` (function) `legacy/beacon6.c:266` `void BeaconPrintf(int type, const char *fmt, ...)` -- === BEACON API ===
- `BeaconOutput` (function) `legacy/beacon6.c:283` `void BeaconOutput(int type, const char *data, int len)`
- `create_trampoline` (function) `legacy/beacon6.c:297` `static void *create_trampoline(void *target)` -- === CRATE TRAPOLINE ===
- `cleanup_trampolines` (function) `legacy/beacon6.c:338` `static void cleanup_trampolines(void)` -- === CLEAN TRAMPOLINE ===
- `get_or_create_trampoline` (function) `legacy/beacon6.c:356` `static void *get_or_create_trampoline(void *target)`
- `WriteMemoryCallback` (function) `legacy/beacon6.c:394` `static size_t WriteMemoryCallback(void *contents, size_t size, size_t nmemb, void *userp)` -- === CURL WRITE CALLBACK ===
- `https_request` (function) `legacy/beacon6.c:412` `char *https_request(const char *url, const char *method, const char *post_data)` -- === HTTPS REQUEST ===
- `base64_encode` (function) `legacy/beacon6.c:506` `char *base64_encode(const unsigned char *input, int len)` -- === BASE64 ===
- `base64_decode` (function) `legacy/beacon6.c:524` `unsigned char *base64_decode(const char *input, int *len)`
- `aes256_cfb_encrypt` (function) `legacy/beacon6.c:550` `unsigned char *aes256_cfb_encrypt(const unsigned char *key, const unsigned char *iv,
            ...` -- === AES CFB ===
- `aes256_cfb_decrypt` (function) `legacy/beacon6.c:584` `unsigned char *aes256_cfb_decrypt(const unsigned char *key, const unsigned char *iv,
            ...`
- `exec_cmd` (function) `legacy/beacon6.c:620` `char *exec_cmd(const char *cmd, int *out_len)` -- === EXEC CMD ===
- `page_align` (function) `legacy/beacon6.c:646` `static size_t page_align(size_t size)` -- === Función auxiliar: alinear al tamaño de página ===
- `RunELF` (function) `legacy/beacon6.c:654` `int RunELF(const char *functionname, unsigned char *elf_data, uint32_t filesize,
           unsig...`
- `get_local_ips` (function) `legacy/beacon6.c:1153` `char *get_local_ips()` -- === GET LOCAL IPs ===
- `download_bof` (function) `legacy/beacon6.c:1188` `unsigned char *download_bof(const char *url, size_t *out_size)` -- === DOWNLOAD BOF ===
- `run_bof_and_capture` (function) `legacy/beacon6.c:1211` `char *run_bof_and_capture(unsigned char *elf_data, uint32_t filesize, char *args, int arglen,
   ...` -- === RUN BOF AND CAPTURE ===
- `main` (function) `legacy/beacon6.c:1257` `int main()` -- === MAIN ===

## legacy/beacon_p2p.c
- `BeaconDataParse` (function) `legacy/beacon_p2p.c:93` `void BeaconDataParse(datap *parser, char *buffer, int size)`
- `BeaconDataPtr` (function) `legacy/beacon_p2p.c:100` `char *BeaconDataPtr(datap *parser, int size)`
- `BeaconDataInt` (function) `legacy/beacon_p2p.c:110` `int BeaconDataInt(datap *parser)`
- `BeaconDataShort` (function) `legacy/beacon_p2p.c:118` `short BeaconDataShort(datap *parser)`
- `BeaconDataLength` (function) `legacy/beacon_p2p.c:126` `int BeaconDataLength(datap *parser)`
- `BeaconDataExtract` (function) `legacy/beacon_p2p.c:131` `char *BeaconDataExtract(datap *parser, int *size)`
- `BeaconPrintf` (function) `legacy/beacon_p2p.c:142` `void BeaconPrintf(int type, const char *fmt, ...)`
- `BeaconOutput` (function) `legacy/beacon_p2p.c:159` `void BeaconOutput(int type, const char *data, int len)`
- `create_trampoline` (function) `legacy/beacon_p2p.c:278` `static void *create_trampoline(void *target)`
- `cleanup_trampolines` (function) `legacy/beacon_p2p.c:309` `static void cleanup_trampolines(void)`
- `get_or_create_trampoline` (function) `legacy/beacon_p2p.c:323` `static void *get_or_create_trampoline(void *target)`
- `page_align` (function) `legacy/beacon_p2p.c:350` `static size_t page_align(size_t size)`
- `RunELF` (function) `legacy/beacon_p2p.c:358` `int RunELF(const char *functionname, unsigned char *elf_data, uint32_t filesize,
           unsig...`
- `WriteMemoryCallback` (function) `legacy/beacon_p2p.c:683` `static size_t WriteMemoryCallback(void *contents, size_t size, size_t nmemb, void *userp)`
- `https_request` (function) `legacy/beacon_p2p.c:707` `char *https_request(const char *url, const char *method, const char *post_data)`
- `base64_encode` (function) `legacy/beacon_p2p.c:763` `char *base64_encode(const unsigned char *input, int len)`
- `base64_decode` (function) `legacy/beacon_p2p.c:780` `unsigned char *base64_decode(const char *input, int *len)`
- `aes256_cfb_encrypt` (function) `legacy/beacon_p2p.c:802` `unsigned char *aes256_cfb_encrypt(const unsigned char *key, const unsigned char *iv,
            ...`
- `aes256_cfb_decrypt` (function) `legacy/beacon_p2p.c:832` `unsigned char *aes256_cfb_decrypt(const unsigned char *key, const unsigned char *iv,
            ...`
- `exec_cmd` (function) `legacy/beacon_p2p.c:866` `char *exec_cmd(const char *cmd, int *out_len)`
- `get_local_ips` (function) `legacy/beacon_p2p.c:891` `char *get_local_ips()`
- `download_bof` (function) `legacy/beacon_p2p.c:925` `unsigned char *download_bof(const char *url, size_t *out_size)`
- `run_bof_and_capture` (function) `legacy/beacon_p2p.c:939` `char *run_bof_and_capture(unsigned char *elf_data, uint32_t filesize, char *args, int arglen,
   ...`
- `add_peer` (function) `legacy/beacon_p2p.c:965` `void add_peer(struct in_addr ip, int port, const char *id)`
- `peer_discovery_thread` (function) `legacy/beacon_p2p.c:992` `void *peer_discovery_thread(void *arg)`
- `handle_peer_connection` (function) `legacy/beacon_p2p.c:1032` `void *handle_peer_connection(void *arg)`
- `peer_server_thread` (function) `legacy/beacon_p2p.c:1130` `void *peer_server_thread(void *arg)`
- `send_to_peer` (function) `legacy/beacon_p2p.c:1153` `char *send_to_peer(peer_t *peer, const char *data, int *out_len)`
- `send_to_c2_or_peer` (function) `legacy/beacon_p2p.c:1197` `char *send_to_c2_or_peer(const char *url, const char *method, const char *data, int *out_len)`
- `execute_generic_command` (function) `legacy/beacon_p2p.c:1231` `char *execute_generic_command(const char *cmd, int *out_len)`
- `main` (function) `legacy/beacon_p2p.c:1276` `int main()`

## legacy/gopher_beacon.c
- `BeaconPrintf` (function) `legacy/gopher_beacon.c:193` `void BeaconPrintf(int type, const char *fmt, ...)` -- === BEACON API ===
- `BeaconOutput` (function) `legacy/gopher_beacon.c:210` `void BeaconOutput(int type, const char *data, int len)`
- `create_trampoline` (function) `legacy/gopher_beacon.c:224` `static void *create_trampoline(void *target)` -- === CRATE TRAPOLINE ===
- `cleanup_trampolines` (function) `legacy/gopher_beacon.c:265` `static void cleanup_trampolines(void)` -- === CLEAN TRAMPOLINE ===
- `get_or_create_trampoline` (function) `legacy/gopher_beacon.c:283` `static void *get_or_create_trampoline(void *target)`
- `WriteMemoryCallback` (function) `legacy/gopher_beacon.c:321` `static size_t WriteMemoryCallback(void *contents, size_t size, size_t nmemb, void *userp)` -- === CURL WRITE CALLBACK ===
- `gopher_request` (function) `legacy/gopher_beacon.c:339` `char *gopher_request(const char *host, int port, const char *selector, const char *method,
      ...` -- === GOPHER REQUEST () ===
- `base64_encode` (function) `legacy/gopher_beacon.c:422` `char *base64_encode(const unsigned char *input, int len)` -- === BASE64 ===
- `base64_decode` (function) `legacy/gopher_beacon.c:440` `unsigned char *base64_decode(const char *input, int *len)`
- `aes256_cfb_encrypt` (function) `legacy/gopher_beacon.c:466` `unsigned char *aes256_cfb_encrypt(const unsigned char *key, const unsigned char *iv,
            ...` -- === AES CFB ===
- `aes256_cfb_decrypt` (function) `legacy/gopher_beacon.c:500` `unsigned char *aes256_cfb_decrypt(const unsigned char *key, const unsigned char *iv,
            ...`
- `exec_cmd` (function) `legacy/gopher_beacon.c:536` `char *exec_cmd(const char *cmd, int *out_len)` -- === EXEC CMD ===
- `page_align` (function) `legacy/gopher_beacon.c:573` `static size_t page_align(size_t size)` -- === Función auxiliar: alinear al tamaño de página ===
- `RunELF` (function) `legacy/gopher_beacon.c:581` `int RunELF(const char *functionname, unsigned char *elf_data, uint32_t filesize,
           unsig...`
- `get_local_ips` (function) `legacy/gopher_beacon.c:1080` `char *get_local_ips()` -- === GET LOCAL IPs ===
- `download_bof` (function) `legacy/gopher_beacon.c:1115` `unsigned char *download_bof(const char *bof_selector, size_t *out_size)` -- === DOWNLOAD BOF ===
- `run_bof_and_capture` (function) `legacy/gopher_beacon.c:1147` `char *run_bof_and_capture(unsigned char *elf_data, uint32_t filesize, char *args, int arglen,
   ...` -- === RUN BOF AND CAPTURE ===
- `main` (function) `legacy/gopher_beacon.c:1193` `int main()` -- === MAIN ===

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

