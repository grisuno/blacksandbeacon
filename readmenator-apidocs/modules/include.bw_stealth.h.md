# `include/bw_stealth.h`

> Source: [include/bw_stealth.h:1](../../include/bw_stealth.h#L1) | language `h` | coverage 0.0% | [API index](../index.md)

## Contents

- **Functions:** [`bw_sc0`](#bw_sc0), [`bw_sc1`](#bw_sc1), [`bw_sc2`](#bw_sc2), [`bw_sc3`](#bw_sc3), [`bw_sc4`](#bw_sc4), [`bw_sc5`](#bw_sc5), [`bw_sc6`](#bw_sc6), [`bw_getrandom`](#bw_getrandom), [`bw_scrub`](#bw_scrub), [`bw_harden_process`](#bw_harden_process), [`bw_wipe_environ`](#bw_wipe_environ), [`bw_masquerade`](#bw_masquerade), [`bw_traced`](#bw_traced), [`bw_self_delete`](#bw_self_delete), [`bw_panic`](#bw_panic), [`bw_seal_init`](#bw_seal_init), [`bw_chacha20_xor`](#bw_chacha20_xor), [`bw_seal`](#bw_seal), [`bw_seal_random_nonce`](#bw_seal_random_nonce), [`bw_sleep_ms`](#bw_sleep_ms)

## Call Graph

Solid arrows stay in this module, dashed arrows leave it.

```mermaid
flowchart LR
    n_include_bw_stealth_h__bw_panic(["bw_panic"])
    n_bof_c____attribute__["bof.__attribute__"]
    n_include_bw_stealth_h__bw_panic -.-> n_bof_c____attribute__
```

## Functions

<a id="bw_sc0"></a>

### `bw_sc0`

`function` | [include/bw_stealth.h:7](../../include/bw_stealth.h#L7)

```c
long bw_sc0(long nr);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `nr` | `long` |  |  |

**Returns:** `long`

---

<a id="bw_sc1"></a>

### `bw_sc1`

`function` | [include/bw_stealth.h:8](../../include/bw_stealth.h#L8)

```c
long bw_sc1(long nr, long a);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `nr` | `long` |  |  |
| `a` | `long` |  |  |

**Returns:** `long`

---

<a id="bw_sc2"></a>

### `bw_sc2`

`function` | [include/bw_stealth.h:9](../../include/bw_stealth.h#L9)

```c
long bw_sc2(long nr, long a, long b);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `nr` | `long` |  |  |
| `a` | `long` |  |  |
| `b` | `long` |  |  |

**Returns:** `long`

---

<a id="bw_sc3"></a>

### `bw_sc3`

`function` | [include/bw_stealth.h:10](../../include/bw_stealth.h#L10)

```c
long bw_sc3(long nr, long a, long b, long c);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `nr` | `long` |  |  |
| `a` | `long` |  |  |
| `b` | `long` |  |  |
| `c` | `long` |  |  |

**Returns:** `long`

---

<a id="bw_sc4"></a>

### `bw_sc4`

`function` | [include/bw_stealth.h:11](../../include/bw_stealth.h#L11)

```c
long bw_sc4(long nr, long a, long b, long c, long d);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `nr` | `long` |  |  |
| `a` | `long` |  |  |
| `b` | `long` |  |  |
| `c` | `long` |  |  |
| `d` | `long` |  |  |

**Returns:** `long`

---

<a id="bw_sc5"></a>

### `bw_sc5`

`function` | [include/bw_stealth.h:12](../../include/bw_stealth.h#L12)

```c
long bw_sc5(long nr, long a, long b, long c, long d, long e);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `nr` | `long` |  |  |
| `a` | `long` |  |  |
| `b` | `long` |  |  |
| `c` | `long` |  |  |
| `d` | `long` |  |  |
| `e` | `long` |  |  |

**Returns:** `long`

---

<a id="bw_sc6"></a>

### `bw_sc6`

`function` | [include/bw_stealth.h:13](../../include/bw_stealth.h#L13)

```c
long bw_sc6(long nr, long a, long b, long c, long d, long e, long f);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `nr` | `long` |  |  |
| `a` | `long` |  |  |
| `b` | `long` |  |  |
| `c` | `long` |  |  |
| `d` | `long` |  |  |
| `e` | `long` |  |  |
| `f` | `long` |  |  |

**Returns:** `long`

---

<a id="bw_getrandom"></a>

### `bw_getrandom`

`function` | [include/bw_stealth.h:15](../../include/bw_stealth.h#L15)

```c
int bw_getrandom(void *buf, size_t len);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `buf` | `void *` |  |  |
| `len` | `size_t` |  |  |

**Returns:** `int`

---

<a id="bw_scrub"></a>

### `bw_scrub`

`function` | [include/bw_stealth.h:16](../../include/bw_stealth.h#L16)

```c
void bw_scrub(void *p, size_t n);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `p` | `void *` |  |  |
| `n` | `size_t` |  |  |

*Called by:* [`bw_slot_call`](include.bw_slot.c.md#bw_slot_call)

---

<a id="bw_harden_process"></a>

### `bw_harden_process`

`function` | [include/bw_stealth.h:18](../../include/bw_stealth.h#L18)

```c
int bw_harden_process(void);
```

**Returns:** `int`

*Called by:* [`main`](beacons.v4.beacon.c.md#main)

---

<a id="bw_wipe_environ"></a>

### `bw_wipe_environ`

`function` | [include/bw_stealth.h:19](../../include/bw_stealth.h#L19)

```c
void bw_wipe_environ(void);
```

*Called by:* [`main`](beacons.v4.beacon.c.md#main)

---

<a id="bw_masquerade"></a>

### `bw_masquerade`

`function` | [include/bw_stealth.h:20](../../include/bw_stealth.h#L20)

```c
void bw_masquerade(const char *name, char *argv0);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `name` | `char *` |  |  |
| `argv0` | `char *` |  |  |

*Called by:* [`main`](beacons.v4.beacon.c.md#main)

---

<a id="bw_traced"></a>

### `bw_traced`

`function` | [include/bw_stealth.h:21](../../include/bw_stealth.h#L21)

```c
int bw_traced(void);
```

**Returns:** `int`

*Called by:* [`main`](beacons.v4.beacon.c.md#main)

---

<a id="bw_self_delete"></a>

### `bw_self_delete`

`function` | [include/bw_stealth.h:22](../../include/bw_stealth.h#L22)

```c
void bw_self_delete(void);
```

*Called by:* [`main`](beacons.v4.beacon.c.md#main)

---

<a id="bw_panic"></a>

### `bw_panic`

`function` | [include/bw_stealth.h:23](../../include/bw_stealth.h#L23)

```c
void bw_panic(void) __attribute__((noreturn));
```

*Calls:* [`__attribute__`](bof.c.md#__attribute__)

---

<a id="bw_seal_init"></a>

### `bw_seal_init`

`function` | [include/bw_stealth.h:25](../../include/bw_stealth.h#L25)

```c
void bw_seal_init(void);
```

*Called by:* [`main`](beacons.v4.beacon.c.md#main)

---

<a id="bw_chacha20_xor"></a>

### `bw_chacha20_xor`

`function` | [include/bw_stealth.h:26](../../include/bw_stealth.h#L26)

```c
void bw_chacha20_xor(uint8_t *p, size_t n, const uint8_t key[32], const uint8_t nonce[12]);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `p` | `uint8_t *` |  |  |
| `n` | `size_t` |  |  |
| `key` | `uint8_t [32]` |  |  |
| `nonce` | `uint8_t [12]` |  |  |

---

<a id="bw_seal"></a>

### `bw_seal`

`function` | [include/bw_stealth.h:27](../../include/bw_stealth.h#L27)

```c
void bw_seal(uint8_t *p, size_t n, const uint8_t nonce[8]);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `p` | `uint8_t *` |  |  |
| `n` | `size_t` |  |  |
| `nonce` | `uint8_t [8]` |  |  |

*Called by:* [`bw_slot_call`](include.bw_slot.c.md#bw_slot_call), [`bw_slot_load`](include.bw_slot.c.md#bw_slot_load)

---

<a id="bw_seal_random_nonce"></a>

### `bw_seal_random_nonce`

`function` | [include/bw_stealth.h:28](../../include/bw_stealth.h#L28)

```c
void bw_seal_random_nonce(uint8_t nonce[8]);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `nonce` | `uint8_t [8]` |  |  |

*Called by:* [`bw_slot_load`](include.bw_slot.c.md#bw_slot_load)

---

<a id="bw_sleep_ms"></a>

### `bw_sleep_ms`

`function` | [include/bw_stealth.h:29](../../include/bw_stealth.h#L29)

```c
void bw_sleep_ms(unsigned ms);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `ms` | `unsigned` |  |  |

---
