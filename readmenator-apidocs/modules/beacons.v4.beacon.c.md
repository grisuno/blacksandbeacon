# `beacons/v4/beacon.c`

> Source: [beacons/v4/beacon.c:1](../../beacons/v4/beacon.c#L1) | language `c` | coverage 14.3% | [API index](../index.md)

## Contents

- **Structs:** [`elf_job`](#elf_job)
- **Functions:** [`main`](#main)
- **Macros:** [`_GNU_SOURCE`](#_gnu_source), [`BSB_BUILD_NONCE`](#bsb_build_nonce), [`BSB_OUTPUT_MAX`](#bsb_output_max), [`BSB_MAX_ARGS`](#bsb_max_args)

## Call Graph

Solid arrows stay in this module, dashed arrows leave it.

```mermaid
flowchart LR
    n_beacons_v4_beacon_c__main(["main"])
    n_include_beacon_common_c__bsb_command_unwrap["beacon_common.bsb_command_unwrap"]
    n_include_beacon_common_h__aes256_cfb_decrypt["beacon_common.aes256_cfb_decrypt"]
    n_include_beacon_common_h__base64_decode["beacon_common.base64_decode"]
    n_include_beacon_common_h__bsb_backoff_init["beacon_common.bsb_backoff_init"]
    n_include_beacon_common_h__bsb_backoff_next["beacon_common.bsb_backoff_next"]
    n_include_beacon_common_h__bsb_backoff_reset["beacon_common.bsb_backoff_reset"]
    n_include_beacon_common_h__bsb_command_id_remember["beacon_common.bsb_command_id_remember"]
    n_include_beacon_common_h__bsb_command_id_seen["beacon_common.bsb_command_id_seen"]
    n_include_beacon_common_h__bsb_output_cleanup["beacon_common.bsb_output_cleanup"]
    n_include_beacon_common_h__bsb_output_init["beacon_common.bsb_output_init"]
    n_include_beacon_common_h__https_request["beacon_common.https_request"]
    n_include_bw_stealth_h__bw_harden_process["bw_stealth.bw_harden_process"]
    n_include_bw_stealth_h__bw_masquerade["bw_stealth.bw_masquerade"]
    n_include_bw_stealth_h__bw_seal_init["bw_stealth.bw_seal_init"]
    n_include_bw_stealth_h__bw_self_delete["bw_stealth.bw_self_delete"]
    n_include_bw_stealth_h__bw_traced["bw_stealth.bw_traced"]
    n_include_bw_stealth_h__bw_wipe_environ["bw_stealth.bw_wipe_environ"]
    n_beacons_v4_beacon_c__main -.-> n_include_beacon_common_c__bsb_command_unwrap
    n_beacons_v4_beacon_c__main -.-> n_include_beacon_common_h__aes256_cfb_decrypt
    n_beacons_v4_beacon_c__main -.-> n_include_beacon_common_h__base64_decode
    n_beacons_v4_beacon_c__main -.-> n_include_beacon_common_h__bsb_backoff_init
    n_beacons_v4_beacon_c__main -.-> n_include_beacon_common_h__bsb_backoff_next
    n_beacons_v4_beacon_c__main -.-> n_include_beacon_common_h__bsb_backoff_reset
    n_beacons_v4_beacon_c__main -.-> n_include_beacon_common_h__bsb_command_id_remember
    n_beacons_v4_beacon_c__main -.-> n_include_beacon_common_h__bsb_command_id_seen
    n_beacons_v4_beacon_c__main -.-> n_include_beacon_common_h__bsb_output_cleanup
    n_beacons_v4_beacon_c__main -.-> n_include_beacon_common_h__bsb_output_init
    n_beacons_v4_beacon_c__main -.-> n_include_beacon_common_h__https_request
    n_beacons_v4_beacon_c__main -.-> n_include_bw_stealth_h__bw_harden_process
    n_beacons_v4_beacon_c__main -.-> n_include_bw_stealth_h__bw_masquerade
    n_beacons_v4_beacon_c__main -.-> n_include_bw_stealth_h__bw_seal_init
    n_beacons_v4_beacon_c__main -.-> n_include_bw_stealth_h__bw_self_delete
    n_beacons_v4_beacon_c__main -.-> n_include_bw_stealth_h__bw_traced
    n_beacons_v4_beacon_c__main -.-> n_include_bw_stealth_h__bw_wipe_environ
```

## Structs

<a id="elf_job"></a>

### `elf_job`

`struct` | [beacons/v4/beacon.c:304](../../beacons/v4/beacon.c#L304)

```c
struct elf_job
```

---

## Functions

<a id="main"></a>

### `main`

`function` | [beacons/v4/beacon.c:534](../../beacons/v4/beacon.c#L534)

```c
int main(int argc, char **argv)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `argc` | `int` |  |  |
| `argv` | `char **` |  |  |

**Returns:** `int`

*Calls:* [`bsb_command_unwrap`](include.beacon_common.c.md#bsb_command_unwrap), [`aes256_cfb_decrypt`](include.beacon_common.h.md#aes256_cfb_decrypt), [`base64_decode`](include.beacon_common.h.md#base64_decode), [`bsb_backoff_init`](include.beacon_common.h.md#bsb_backoff_init), [`bsb_backoff_next`](include.beacon_common.h.md#bsb_backoff_next), [`bsb_backoff_reset`](include.beacon_common.h.md#bsb_backoff_reset), [`bsb_command_id_remember`](include.beacon_common.h.md#bsb_command_id_remember), [`bsb_command_id_seen`](include.beacon_common.h.md#bsb_command_id_seen), [`bsb_output_cleanup`](include.beacon_common.h.md#bsb_output_cleanup), [`bsb_output_init`](include.beacon_common.h.md#bsb_output_init), [`https_request`](include.beacon_common.h.md#https_request), [`bw_harden_process`](include.bw_stealth.h.md#bw_harden_process) and 5 more

---

## Macros

<a id="_gnu_source"></a>

### `_GNU_SOURCE`

`macro` | [beacons/v4/beacon.c:10](../../beacons/v4/beacon.c#L10)

```c
#define _GNU_SOURCE
```

beacon v4 - BlackWraith hardened variant.

Keeps the BlackSandBeacon wire protocol, JSON config and ELF BOF loader, and
adds the BlackWraith execution substrate: in-process miniGCC/ld compilation
into sealed CVM resident slots, direct-syscall stealth primitives, W^X
reflective ELF loading, process hardening, optional masquerade/self-delete
and idle-state config sealing.

---

<a id="bsb_build_nonce"></a>

### `BSB_BUILD_NONCE`

`macro` | [beacons/v4/beacon.c:39](../../beacons/v4/beacon.c#L39)

```c
#define BSB_BUILD_NONCE
```

---

<a id="bsb_output_max"></a>

### `BSB_OUTPUT_MAX`

`macro` | [beacons/v4/beacon.c:43](../../beacons/v4/beacon.c#L43)

```c
#define BSB_OUTPUT_MAX
```

---

<a id="bsb_max_args"></a>

### `BSB_MAX_ARGS`

`macro` | [beacons/v4/beacon.c:44](../../beacons/v4/beacon.c#L44)

```c
#define BSB_MAX_ARGS
```

---
