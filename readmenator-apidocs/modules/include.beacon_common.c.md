# `include/beacon_common.c`

> Source: [include/beacon_common.c:1](../../include/beacon_common.c#L1) | language `c` | coverage 73.3% | [API index](../index.md)

BSB_OLD_LIBCURL_COMPAT: old-toolchain guards applied by bof_delivery.

## Contents

- **Structs:** [`bsb_output_meta_t`](#bsb_output_meta_t), [`MemoryStruct`](#memorystruct)
- **Functions:** [`bsb_output_init`](#bsb_output_init), [`bsb_output_cleanup`](#bsb_output_cleanup), [`bsb_output_reset`](#bsb_output_reset), [`BeaconPrintf`](#beaconprintf), [`BeaconOutput`](#beaconoutput), [`create_trampoline`](#create_trampoline), [`cleanup_trampolines`](#cleanup_trampolines), [`get_or_create_trampoline`](#get_or_create_trampoline), [`https_request`](#https_request), [`rand`](#rand), [`base64_encode`](#base64_encode), [`base64_decode`](#base64_decode), [`bsb_generate_secure_iv`](#bsb_generate_secure_iv), [`url_encode`](#url_encode), [`exec_cmd`](#exec_cmd), [`bsb_backoff_init`](#bsb_backoff_init), [`bsb_backoff_next`](#bsb_backoff_next), [`bsb_backoff_reset`](#bsb_backoff_reset), [`get_local_ips`](#get_local_ips), [`download_bof`](#download_bof), [`fault`](#fault), [`RunELF`](#runelf), [`run_bof_and_capture`](#run_bof_and_capture), [`bsb_command_unwrap`](#bsb_command_unwrap), [`bsb_command_id_seen`](#bsb_command_id_seen), [`bsb_command_id_remember`](#bsb_command_id_remember)
- **Macros:** [`_GNU_SOURCE`](#_gnu_source)

## Type Diagram

```mermaid
classDiagram
    direction LR
    class bsb_output_meta_t
    <<struct>> bsb_output_meta_t
    class MemoryStruct
    <<struct>> MemoryStruct
```

## Call Graph

Solid arrows stay in this module, dashed arrows leave it.

```mermaid
flowchart LR
    n_include_beacon_common_c__get_or_create_trampoline(["get_or_create_trampoline"])
    n_include_beacon_common_c__create_trampoline(["create_trampoline"])
    n_include_beacon_common_c__https_request(["https_request"])
    n_include_beacon_common_c__rand(["rand"])
    n_include_beacon_common_c__download_bof(["download_bof"])
    n_include_beacon_common_c__base64_decode(["base64_decode"])
    n_include_beacon_common_c__RunELF(["RunELF"])
    n_include_beacon_common_c__BeaconOutput(["BeaconOutput"])
    n_include_beacon_common_c__bsb_output_reset(["bsb_output_reset"])
    n_include_beacon_common_c__cleanup_trampolines(["cleanup_trampolines"])
    n_include_beacon_common_c__run_bof_and_capture(["run_bof_and_capture"])
    n_bof_desktop_vnc_bof_c__dlsym["bof.dlsym"]
    n_include_beacon_common_c__get_or_create_trampoline --> n_include_beacon_common_c__create_trampoline
    n_include_beacon_common_c__https_request --> n_include_beacon_common_c__rand
    n_include_beacon_common_c__download_bof --> n_include_beacon_common_c__base64_decode
    n_include_beacon_common_c__download_bof --> n_include_beacon_common_c__https_request
    n_include_beacon_common_c__RunELF --> n_include_beacon_common_c__BeaconOutput
    n_include_beacon_common_c__RunELF --> n_include_beacon_common_c__bsb_output_reset
    n_include_beacon_common_c__RunELF --> n_include_beacon_common_c__cleanup_trampolines
    n_include_beacon_common_c__RunELF --> n_include_beacon_common_c__get_or_create_trampoline
    n_include_beacon_common_c__run_bof_and_capture --> n_include_beacon_common_c__RunELF
    n_include_beacon_common_c__run_bof_and_capture --> n_include_beacon_common_c__bsb_output_reset
    n_include_beacon_common_c__RunELF -.-> n_bof_desktop_vnc_bof_c__dlsym
```

## Structs

<a id="bsb_output_meta_t"></a>

### `bsb_output_meta_t`

`struct` | [include/beacon_common.c:44](../../include/beacon_common.c#L44)

```c
typedef struct
```

BOFs run forked: buffer and length live in MAP_SHARED memory so the parent can read whatever the child's BeaconOutput calls produced.

---

<a id="memorystruct"></a>

### `MemoryStruct`

`struct` | [include/beacon_common.c:298](../../include/beacon_common.c#L298)

```c
struct MemoryStruct
```

--- HTTP client ---

---

## Functions

<a id="bsb_output_init"></a>

### `bsb_output_init`

`function` | [include/beacon_common.c:110](../../include/beacon_common.c#L110)

```c
int bsb_output_init(size_t capacity)
```

--- Output buffer management ---

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `capacity` | `size_t` |  |  |

**Returns:** `int`

---

<a id="bsb_output_cleanup"></a>

### `bsb_output_cleanup`

`function` | [include/beacon_common.c:136](../../include/beacon_common.c#L136)

```c
void bsb_output_cleanup(void)
```

Free the output buffer.

Call at beacon shutdown.

> **Inherited:** Documentation from [`bsb_output_cleanup`](#bsb_output_cleanup) (include/beacon_common.h:99).

---

<a id="bsb_output_reset"></a>

### `bsb_output_reset`

`function` | [include/beacon_common.c:150](../../include/beacon_common.c#L150)

```c
void bsb_output_reset(void)
```

Reset the output buffer for a new BOF execution.

> **Inherited:** Documentation from [`bsb_output_reset`](#bsb_output_reset) (include/beacon_common.h:102).

*Called by:* [`RunELF`](#runelf), [`run_bof_and_capture`](#run_bof_and_capture)

---

<a id="beaconprintf"></a>

### `BeaconPrintf`

`function` | [include/beacon_common.c:160](../../include/beacon_common.c#L160)

```c
void BeaconPrintf(int type, const char *fmt, ...)
```

--- Beacon API (called by BOFs) ---

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `type` | `int` |  |  |
| `fmt` | `char *` |  |  |
| `...` |  |  |  |

---

<a id="beaconoutput"></a>

### `BeaconOutput`

`function` | [include/beacon_common.c:176](../../include/beacon_common.c#L176)

```c
void BeaconOutput(int type, const char *data, int len)
```

Beacon API: raw output capture (called by BOFs).

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `type` | `int` |  |  |
| `data` | `char *` |  |  |
| `len` | `int` |  |  |

> **Inherited:** Documentation from [`BeaconOutput`](#beaconoutput) (include/beacon_common.h:108).

*Called by:* [`RunELF`](#runelf)

---

<a id="create_trampoline"></a>

### `create_trampoline`

`function` | [include/beacon_common.c:212](../../include/beacon_common.c#L212)

```c
void *create_trampoline(void *target, void *near_hint)
```

Trampoline management

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `target` | `void *` |  |  |
| `near_hint` | `void *` |  |  |

**Returns:** `void *`

> **Inherited:** Documentation from [`create_trampoline`](#create_trampoline) (include/beacon_common.h:111).

*Called by:* [`get_or_create_trampoline`](#get_or_create_trampoline)

---

<a id="cleanup_trampolines"></a>

### `cleanup_trampolines`

`function` | [include/beacon_common.c:250](../../include/beacon_common.c#L250)

```c
void cleanup_trampolines(void)
```

*Called by:* [`RunELF`](#runelf)

---

<a id="get_or_create_trampoline"></a>

### `get_or_create_trampoline`

`function` | [include/beacon_common.c:267](../../include/beacon_common.c#L267)

```c
void *get_or_create_trampoline(void *target, void *near_hint)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `target` | `void *` |  |  |
| `near_hint` | `void *` |  |  |

**Returns:** `void *`

*Calls:* [`create_trampoline`](#create_trampoline)

*Called by:* [`RunELF`](#runelf)

---

<a id="https_request"></a>

### `https_request`

`function` | [include/beacon_common.c:368](../../include/beacon_common.c#L368)

```c
http_response_t https_request(const bsb_config_t *cfg, const char *url, const char *method, const char *post_data)
```

HTTP client: performs GET or POST request.

Returns a struct with the response body, length, and status code. On error, data is NULL and len is 0. The caller must free(data). Uses config for timeouts, TLS verification, and user-agent.

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `cfg` | `bsb_config_t *` |  |  |
| `url` | `char *` |  |  |
| `method` | `char *` |  |  |
| `post_data` | `char *` |  |  |

**Returns:** `http_response_t`

> **Inherited:** Documentation from [`https_request`](#https_request) (include/beacon_common.h:119).

*Calls:* [`rand`](#rand)

*Called by:* [`download_bof`](#download_bof)

---

<a id="rand"></a>

### `rand`

`function` | [include/beacon_common.c:379](../../include/beacon_common.c#L379)

```c
* rand() % 0 raise SIGFPE and kill the beacon. Fall back to a * neutral default instead. */ if (cfg->network.count > 0 && cfg->network.user_agents[0][0] != '\0') curl_easy_setopt(curl, CURLOPT_USERAGE
```

**Returns:** `*`

*Called by:* [`https_request`](#https_request), [`bsb_config_sleep_seconds`](include.config.c.md#bsb_config_sleep_seconds), [`https_request`](legacy.beacon3.c.md#https_request), [`https_request`](legacy.beacon5.c.md#https_request), [`mesh_listener_thread`](legacy.beacon5.c.md#mesh_listener_thread), [`mesh_propagate`](legacy.beacon5.c.md#mesh_propagate), [`mesh_send_message`](legacy.beacon5.c.md#mesh_send_message), [`https_request`](legacy.beacon6.c.md#https_request), [`https_request`](legacy.beacon_p2p.c.md#https_request)

---

<a id="base64_encode"></a>

### `base64_encode`

`function` | [include/beacon_common.c:459](../../include/beacon_common.c#L459)

```c
char *base64_encode(const unsigned char *input, int len)
```

--- Base64 ---

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `input` | `unsigned char *` |  |  |
| `len` | `int` |  |  |

**Returns:** `char *`

---

<a id="base64_decode"></a>

### `base64_decode`

`function` | [include/beacon_common.c:476](../../include/beacon_common.c#L476)

```c
unsigned char *base64_decode(const char *input, int *len)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `input` | `char *` |  |  |
| `len` | `int *` |  |  |

**Returns:** `unsigned char *`

*Called by:* [`download_bof`](#download_bof)

---

<a id="bsb_generate_secure_iv"></a>

### `bsb_generate_secure_iv`

`function` | [include/beacon_common.c:506](../../include/beacon_common.c#L506)

```c
int bsb_generate_secure_iv(unsigned char *iv_out)
```

Generates a cryptographically secure 16-byte IV.

Tries OpenSSL RAND_bytes first, falls back to getrandom(2). Returns 1 on success, 0 on failure (fail-closed).

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `iv_out` | `unsigned char *` |  |  |

**Returns:** `int`

---

<a id="url_encode"></a>

### `url_encode`

`function` | [include/beacon_common.c:537](../../include/beacon_common.c#L537)

```c
char *url_encode(const char *in, size_t in_len, size_t *out_len)
```

URL percent-encoding (RFC 3986 unreserved set)

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `in` | `char *` |  |  |
| `in_len` | `size_t` |  |  |
| `out_len` | `size_t *` |  |  |

**Returns:** `char *`

> **Inherited:** Documentation from [`url_encode`](#url_encode) (include/beacon_common.h:127).

---

<a id="exec_cmd"></a>

### `exec_cmd`

`function` | [include/beacon_common.c:656](../../include/beacon_common.c#L656)

```c
char *exec_cmd(const char *cmd, int *out_len)
```

Execute command via execve (no shell) and capture stdout+stderr.

Returns malloc'd buffer with combined output (caller frees). On error, returns NULL.

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `cmd` | `char *` |  |  |
| `out_len` | `int *` |  |  |

**Returns:** `char *`

---

<a id="bsb_backoff_init"></a>

### `bsb_backoff_init`

`function` | [include/beacon_common.c:797](../../include/beacon_common.c#L797)

```c
void bsb_backoff_init(bsb_backoff_t *bo, int base, int max)
```

--- Backoff state ---

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `bo` | `bsb_backoff_t *` |  |  |
| `base` | `int` |  |  |
| `max` | `int` |  |  |

---

<a id="bsb_backoff_next"></a>

### `bsb_backoff_next`

`function` | [include/beacon_common.c:804](../../include/beacon_common.c#L804)

```c
int bsb_backoff_next(bsb_backoff_t *bo)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `bo` | `bsb_backoff_t *` |  |  |

**Returns:** `int`

---

<a id="bsb_backoff_reset"></a>

### `bsb_backoff_reset`

`function` | [include/beacon_common.c:815](../../include/beacon_common.c#L815)

```c
void bsb_backoff_reset(bsb_backoff_t *bo)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `bo` | `bsb_backoff_t *` |  |  |

---

<a id="get_local_ips"></a>

### `get_local_ips`

`function` | [include/beacon_common.c:821](../../include/beacon_common.c#L821)

```c
char *get_local_ips(void)
```

--- IP discovery ---

**Returns:** `char *`

---

<a id="download_bof"></a>

### `download_bof`

`function` | [include/beacon_common.c:856](../../include/beacon_common.c#L856)

```c
unsigned char *download_bof(const bsb_config_t *cfg, const char *url, size_t *out_size)
```

--- BOF download ---

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `cfg` | `bsb_config_t *` |  |  |
| `url` | `char *` |  |  |
| `out_size` | `size_t *` |  |  |

**Returns:** `unsigned char *`

*Calls:* [`base64_decode`](#base64_decode), [`https_request`](#https_request)

---

<a id="fault"></a>

### `fault`

`function` | [include/beacon_common.c:957](../../include/beacon_common.c#L957)

```c
* fault (SIGSEGV inside BeaconPrintf). We save the original %rsp in * a scratch slot we own below the current stack pointer, align, call, * then restore. Callee-saved registers are restored by the BOF
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `BeaconPrintf` | `SIGSEGV inside` |  |  |

**Returns:** `*`

---

<a id="runelf"></a>

### `RunELF`

`function` | [include/beacon_common.c:994](../../include/beacon_common.c#L994)

```c
int RunELF(const char *functionname, unsigned char *elf_data, uint32_t filesize, unsigned char *argumentdata, int argumentSize)
```

ELF BOF loader.

Loads a position-independent ELF object into memory, resolves symbols, applies relocations, and calls the entry function in a forked child process for crash isolation. Returns 0 on success, -1 on error. BOF output is captured into g_beacon_output.

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `functionname` | `char *` |  |  |
| `elf_data` | `unsigned char *` |  |  |
| `filesize` | `uint32_t` |  |  |
| `argumentdata` | `unsigned char *` |  |  |
| `argumentSize` | `int` |  |  |

**Returns:** `int`

> **Inherited:** Documentation from [`RunELF`](#runelf) (include/beacon_common.h:164).

*Calls:* [`dlsym`](bof.desktop_vnc.bof.c.md#dlsym), [`BeaconOutput`](#beaconoutput), [`bsb_output_reset`](#bsb_output_reset), [`cleanup_trampolines`](#cleanup_trampolines), [`get_or_create_trampoline`](#get_or_create_trampoline)

*Called by:* [`run_bof_and_capture`](#run_bof_and_capture)

---

<a id="run_bof_and_capture"></a>

### `run_bof_and_capture`

`function` | [include/beacon_common.c:1301](../../include/beacon_common.c#L1301)

```c
char *run_bof_and_capture(unsigned char *elf_data, uint32_t filesize, char *args, int arglen, int *out_len)
```

Execute a BOF and capture its output.

Returns malloc'd string (caller frees). On error or empty output, returns strdup("").

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `elf_data` | `unsigned char *` |  |  |
| `filesize` | `uint32_t` |  |  |
| `args` | `char *` |  |  |
| `arglen` | `int` |  |  |
| `out_len` | `int *` |  |  |

**Returns:** `char *`

> **Inherited:** Documentation from [`run_bof_and_capture`](#run_bof_and_capture) (include/beacon_common.h:173).

*Calls:* [`RunELF`](#runelf), [`bsb_output_reset`](#bsb_output_reset)

---

<a id="bsb_command_unwrap"></a>

### `bsb_command_unwrap`

`function` | [include/beacon_common.c:1338](../../include/beacon_common.c#L1338)

```c
char *bsb_command_unwrap(const char *plaintext, char **cmd_id)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `plaintext` | `char *` |  |  |
| `cmd_id` | `char **` |  |  |

**Returns:** `char *`

*Called by:* [`main`](beacons.v1.beacon.c.md#main), [`main`](beacons.v2.beacon.c.md#main), [`main`](beacons.v3.beacon.c.md#main), [`main`](beacons.v4.beacon.c.md#main)

---

<a id="bsb_command_id_seen"></a>

### `bsb_command_id_seen`

`function` | [include/beacon_common.c:1360](../../include/beacon_common.c#L1360)

```c
int bsb_command_id_seen(const char *cmd_id)
```

Whether this id was already executed by this process.

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `cmd_id` | `char *` |  |  |

**Returns:** `int`

> **Inherited:** Documentation from [`bsb_command_id_seen`](#bsb_command_id_seen) (include/beacon_common.h:204).

---

<a id="bsb_command_id_remember"></a>

### `bsb_command_id_remember`

`function` | [include/beacon_common.c:1370](../../include/beacon_common.c#L1370)

```c
void bsb_command_id_remember(const char *cmd_id)
```

Remember one executed id (ring buffer of BSB_CMD_ID_MEMORY).

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `cmd_id` | `char *` |  |  |

> **Inherited:** Documentation from [`bsb_command_id_remember`](#bsb_command_id_remember) (include/beacon_common.h:207).

---

## Macros

<a id="_gnu_source"></a>

### `_GNU_SOURCE`

`macro` | [include/beacon_common.c:10](../../include/beacon_common.c#L10)

```c
#define _GNU_SOURCE
```

beacon_common.c - Shared beacon infrastructure implementation.

This file contains the BOF loader, HTTP client, crypto wrappers,
output capture, and utility functions used by all beacon variants.
Centralizing this code eliminates duplication and ensures consistent
behavior across v1, v2, and v3 beacons.

---
