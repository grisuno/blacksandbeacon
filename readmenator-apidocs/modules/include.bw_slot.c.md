# `include/bw_slot.c`

> Source: [include/bw_slot.c:1](../../include/bw_slot.c#L1) | language `c` | coverage 0.0% | [API index](../index.md)

## Contents

- **Functions:** [`bw_slot_load`](#bw_slot_load), [`bw_slot_call`](#bw_slot_call), [`bw_slot_drop`](#bw_slot_drop), [`bw_slot_destroy_all`](#bw_slot_destroy_all), [`bw_slot_list`](#bw_slot_list)
- **Macros:** [`_GNU_SOURCE`](#_gnu_source)

## Call Graph

Solid arrows stay in this module, dashed arrows leave it.

```mermaid
flowchart LR
    n_include_bw_slot_c__bw_slot_load(["bw_slot_load"])
    n_include_bw_stealth_h__bw_seal["bw_stealth.bw_seal"]
    n_include_bw_stealth_h__bw_seal_random_nonce["bw_stealth.bw_seal_random_nonce"]
    n_include_bw_slot_c__bw_slot_call(["bw_slot_call"])
    n_include_bw_stealth_h__bw_scrub["bw_stealth.bw_scrub"]
    n_include_bw_slot_c__bw_slot_load -.-> n_include_bw_stealth_h__bw_seal
    n_include_bw_slot_c__bw_slot_load -.-> n_include_bw_stealth_h__bw_seal_random_nonce
    n_include_bw_slot_c__bw_slot_call -.-> n_include_bw_stealth_h__bw_scrub
    n_include_bw_slot_c__bw_slot_call -.-> n_include_bw_stealth_h__bw_seal
```

## Functions

<a id="bw_slot_load"></a>

### `bw_slot_load`

`function` | [include/bw_slot.c:156](../../include/bw_slot.c#L156)

```c
int bw_slot_load(struct bw_slot *slots, int max, const char *name, const uint8_t *data, size_t len, char *err, size_t errlen)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `slots` | `struct bw_slot *` |  |  |
| `max` | `int` |  |  |
| `name` | `char *` |  |  |
| `data` | `uint8_t *` |  |  |
| `len` | `size_t` |  |  |
| `err` | `char *` |  |  |
| `errlen` | `size_t` |  |  |

**Returns:** `int`

*Calls:* [`bw_seal`](include.bw_stealth.h.md#bw_seal), [`bw_seal_random_nonce`](include.bw_stealth.h.md#bw_seal_random_nonce)

---

<a id="bw_slot_call"></a>

### `bw_slot_call`

`function` | [include/bw_slot.c:213](../../include/bw_slot.c#L213)

```c
int bw_slot_call(struct bw_slot *slots, int max, const char *name, const char *func, int argc, uint64_t *args, int64_t *ret, char *err, size_t errlen)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `slots` | `struct bw_slot *` |  |  |
| `max` | `int` |  |  |
| `name` | `char *` |  |  |
| `func` | `char *` |  |  |
| `argc` | `int` |  |  |
| `args` | `uint64_t *` |  |  |
| `ret` | `int64_t *` |  |  |
| `err` | `char *` |  |  |
| `errlen` | `size_t` |  |  |

**Returns:** `int`

*Calls:* [`bw_scrub`](include.bw_stealth.h.md#bw_scrub), [`bw_seal`](include.bw_stealth.h.md#bw_seal)

---

<a id="bw_slot_drop"></a>

### `bw_slot_drop`

`function` | [include/bw_slot.c:286](../../include/bw_slot.c#L286)

```c
int bw_slot_drop(struct bw_slot *slots, int max, const char *name)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `slots` | `struct bw_slot *` |  |  |
| `max` | `int` |  |  |
| `name` | `char *` |  |  |

**Returns:** `int`

---

<a id="bw_slot_destroy_all"></a>

### `bw_slot_destroy_all`

`function` | [include/bw_slot.c:295](../../include/bw_slot.c#L295)

```c
void bw_slot_destroy_all(struct bw_slot *slots, int max)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `slots` | `struct bw_slot *` |  |  |
| `max` | `int` |  |  |

---

<a id="bw_slot_list"></a>

### `bw_slot_list`

`function` | [include/bw_slot.c:302](../../include/bw_slot.c#L302)

```c
int bw_slot_list(struct bw_slot *slots, int max, FILE *out)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `slots` | `struct bw_slot *` |  |  |
| `max` | `int` |  |  |
| `out` | `FILE *` |  |  |

**Returns:** `int`

---

## Macros

<a id="_gnu_source"></a>

### `_GNU_SOURCE`

`macro` | [include/bw_slot.c:2](../../include/bw_slot.c#L2)

```c
#define _GNU_SOURCE
```

---
