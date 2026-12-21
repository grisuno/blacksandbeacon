# `include/bw_stealth.c`

> Source: [include/bw_stealth.c:1](../../include/bw_stealth.c#L1) | language `c` | coverage 2.6% | [API index](../index.md)

## Contents

- **Functions:** [`bw_sc0`](#bw_sc0), [`bw_sc1`](#bw_sc1), [`bw_sc2`](#bw_sc2), [`bw_sc3`](#bw_sc3), [`bw_sc4`](#bw_sc4), [`bw_sc5`](#bw_sc5), [`bw_sc6`](#bw_sc6), [`bw_getrandom`](#bw_getrandom), [`bw_scrub`](#bw_scrub), [`bw_harden_process`](#bw_harden_process), [`bw_wipe_environ`](#bw_wipe_environ), [`bw_masquerade`](#bw_masquerade), [`bw_traced`](#bw_traced), [`bw_self_delete`](#bw_self_delete), [`bw_seal_init`](#bw_seal_init), [`bw_seal_random_nonce`](#bw_seal_random_nonce), [`bw_chacha20_xor`](#bw_chacha20_xor), [`bw_seal`](#bw_seal), [`bw_sleep_ms`](#bw_sleep_ms), [`bw_panic`](#bw_panic)
- **Macros:** [`_GNU_SOURCE`](#_gnu_source), [`SYS_read`](#sys_read), [`SYS_write`](#sys_write), [`SYS_open`](#sys_open), [`SYS_close`](#sys_close), [`SYS_rt_sigaction`](#sys_rt_sigaction), [`SYS_rt_sigprocmask`](#sys_rt_sigprocmask), [`SYS_nanosleep`](#sys_nanosleep), [`SYS_getpid`](#sys_getpid), [`SYS_unlink`](#sys_unlink), [`SYS_readlink`](#sys_readlink), [`SYS_prctl`](#sys_prctl), [`SYS_setrlimit`](#sys_setrlimit), [`SYS_getrandom`](#sys_getrandom), [`PR_SET_NAME`](#pr_set_name), [`PR_SET_DUMPABLE`](#pr_set_dumpable), [`PR_SET_NO_NEW_PRIVS`](#pr_set_no_new_privs), [`QR`](#qr)
- **Variables:** [`environ`](#environ)

## Call Graph

Solid arrows stay in this module, dashed arrows leave it.

```mermaid
flowchart LR
    n_include_bw_stealth_c__bw_getrandom(["bw_getrandom"])
    n_include_bw_stealth_c__bw_sc3(["bw_sc3"])
    n_include_bw_stealth_c__bw_harden_process(["bw_harden_process"])
    n_include_bw_stealth_c__bw_sc2(["bw_sc2"])
    n_include_bw_stealth_c__bw_wipe_environ(["bw_wipe_environ"])
    n_include_bw_stealth_c__bw_scrub(["bw_scrub"])
    n_include_bw_stealth_c__bw_masquerade(["bw_masquerade"])
    n_include_bw_stealth_c__bw_sc5(["bw_sc5"])
    n_include_bw_stealth_c__bw_traced(["bw_traced"])
    n_include_bw_stealth_c__bw_sc1(["bw_sc1"])
    n_include_bw_stealth_c__bw_self_delete(["bw_self_delete"])
    n_include_bw_stealth_c__bw_seal_init(["bw_seal_init"])
    n_include_bw_stealth_c__bw_seal_random_nonce(["bw_seal_random_nonce"])
    n_include_bw_stealth_c__bw_chacha20_xor(["bw_chacha20_xor"])
    n_include_bw_stealth_c__bw_seal(["bw_seal"])
    n_include_bw_stealth_c__bw_sleep_ms(["bw_sleep_ms"])
    n_include_bw_stealth_c__bw_panic(["bw_panic"])
    n_include_bw_stealth_c__bw_getrandom --> n_include_bw_stealth_c__bw_sc3
    n_include_bw_stealth_c__bw_harden_process --> n_include_bw_stealth_c__bw_sc2
    n_include_bw_stealth_c__bw_harden_process --> n_include_bw_stealth_c__bw_sc3
    n_include_bw_stealth_c__bw_wipe_environ --> n_include_bw_stealth_c__bw_scrub
    n_include_bw_stealth_c__bw_masquerade --> n_include_bw_stealth_c__bw_sc5
    n_include_bw_stealth_c__bw_masquerade --> n_include_bw_stealth_c__bw_scrub
    n_include_bw_stealth_c__bw_traced --> n_include_bw_stealth_c__bw_sc1
    n_include_bw_stealth_c__bw_traced --> n_include_bw_stealth_c__bw_sc3
    n_include_bw_stealth_c__bw_self_delete --> n_include_bw_stealth_c__bw_sc1
    n_include_bw_stealth_c__bw_self_delete --> n_include_bw_stealth_c__bw_sc3
    n_include_bw_stealth_c__bw_seal_init --> n_include_bw_stealth_c__bw_getrandom
    n_include_bw_stealth_c__bw_seal_random_nonce --> n_include_bw_stealth_c__bw_getrandom
    n_include_bw_stealth_c__bw_seal_random_nonce --> n_include_bw_stealth_c__bw_seal_init
    n_include_bw_stealth_c__bw_chacha20_xor --> n_include_bw_stealth_c__bw_scrub
    n_include_bw_stealth_c__bw_seal --> n_include_bw_stealth_c__bw_chacha20_xor
    n_include_bw_stealth_c__bw_seal --> n_include_bw_stealth_c__bw_scrub
    n_include_bw_stealth_c__bw_seal --> n_include_bw_stealth_c__bw_seal_init
    n_include_bw_stealth_c__bw_sleep_ms --> n_include_bw_stealth_c__bw_sc2
    n_include_bw_stealth_c__bw_panic --> n_include_bw_stealth_c__bw_wipe_environ
```

## Functions

<a id="bw_sc0"></a>

### `bw_sc0`

`function` | [include/bw_stealth.c:49](../../include/bw_stealth.c#L49)

```c
long bw_sc0(long nr)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `nr` | `long` |  |  |

**Returns:** `long`

---

<a id="bw_sc1"></a>

### `bw_sc1`

`function` | [include/bw_stealth.c:50](../../include/bw_stealth.c#L50)

```c
long bw_sc1(long nr, long a)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `nr` | `long` |  |  |
| `a` | `long` |  |  |

**Returns:** `long`

*Called by:* [`bw_self_delete`](#bw_self_delete), [`bw_traced`](#bw_traced)

---

<a id="bw_sc2"></a>

### `bw_sc2`

`function` | [include/bw_stealth.c:51](../../include/bw_stealth.c#L51)

```c
long bw_sc2(long nr, long a, long b)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `nr` | `long` |  |  |
| `a` | `long` |  |  |
| `b` | `long` |  |  |

**Returns:** `long`

*Called by:* [`bw_harden_process`](#bw_harden_process), [`bw_sleep_ms`](#bw_sleep_ms)

---

<a id="bw_sc3"></a>

### `bw_sc3`

`function` | [include/bw_stealth.c:52](../../include/bw_stealth.c#L52)

```c
long bw_sc3(long nr, long a, long b, long c)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `nr` | `long` |  |  |
| `a` | `long` |  |  |
| `b` | `long` |  |  |
| `c` | `long` |  |  |

**Returns:** `long`

*Called by:* [`bw_getrandom`](#bw_getrandom), [`bw_harden_process`](#bw_harden_process), [`bw_self_delete`](#bw_self_delete), [`bw_traced`](#bw_traced)

---

<a id="bw_sc4"></a>

### `bw_sc4`

`function` | [include/bw_stealth.c:53](../../include/bw_stealth.c#L53)

```c
long bw_sc4(long nr, long a, long b, long c, long d)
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

`function` | [include/bw_stealth.c:54](../../include/bw_stealth.c#L54)

```c
long bw_sc5(long nr, long a, long b, long c, long d, long e)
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

*Called by:* [`bw_masquerade`](#bw_masquerade)

---

<a id="bw_sc6"></a>

### `bw_sc6`

`function` | [include/bw_stealth.c:58](../../include/bw_stealth.c#L58)

```c
long bw_sc6(long nr, long a, long b, long c, long d, long e, long f)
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

`function` | [include/bw_stealth.c:63](../../include/bw_stealth.c#L63)

```c
int bw_getrandom(void *buf, size_t len)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `buf` | `void *` |  |  |
| `len` | `size_t` |  |  |

**Returns:** `int`

*Calls:* [`bw_sc3`](#bw_sc3)

*Called by:* [`bw_seal_init`](#bw_seal_init), [`bw_seal_random_nonce`](#bw_seal_random_nonce)

---

<a id="bw_scrub"></a>

### `bw_scrub`

`function` | [include/bw_stealth.c:81](../../include/bw_stealth.c#L81)

```c
void bw_scrub(void *p, size_t n)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `p` | `void *` |  |  |
| `n` | `size_t` |  |  |

*Called by:* [`bw_chacha20_xor`](#bw_chacha20_xor), [`bw_masquerade`](#bw_masquerade), [`bw_seal`](#bw_seal), [`bw_wipe_environ`](#bw_wipe_environ)

---

<a id="bw_harden_process"></a>

### `bw_harden_process`

`function` | [include/bw_stealth.c:89](../../include/bw_stealth.c#L89)

```c
int bw_harden_process(void)
```

**Returns:** `int`

*Calls:* [`bw_sc2`](#bw_sc2), [`bw_sc3`](#bw_sc3)

---

<a id="bw_wipe_environ"></a>

### `bw_wipe_environ`

`function` | [include/bw_stealth.c:100](../../include/bw_stealth.c#L100)

```c
void bw_wipe_environ(void)
```

*Calls:* [`bw_scrub`](#bw_scrub)

*Called by:* [`bw_panic`](#bw_panic)

---

<a id="bw_masquerade"></a>

### `bw_masquerade`

`function` | [include/bw_stealth.c:110](../../include/bw_stealth.c#L110)

```c
void bw_masquerade(const char *name, char *argv0)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `name` | `char *` |  |  |
| `argv0` | `char *` |  |  |

*Calls:* [`bw_sc5`](#bw_sc5), [`bw_scrub`](#bw_scrub)

---

<a id="bw_traced"></a>

### `bw_traced`

`function` | [include/bw_stealth.c:125](../../include/bw_stealth.c#L125)

```c
int bw_traced(void)
```

**Returns:** `int`

*Calls:* [`bw_sc1`](#bw_sc1), [`bw_sc3`](#bw_sc3)

---

<a id="bw_self_delete"></a>

### `bw_self_delete`

`function` | [include/bw_stealth.c:153](../../include/bw_stealth.c#L153)

```c
void bw_self_delete(void)
```

*Calls:* [`bw_sc1`](#bw_sc1), [`bw_sc3`](#bw_sc3)

---

<a id="bw_seal_init"></a>

### `bw_seal_init`

`function` | [include/bw_stealth.c:213](../../include/bw_stealth.c#L213)

```c
void bw_seal_init(void)
```

*Calls:* [`bw_getrandom`](#bw_getrandom)

*Called by:* [`bw_seal`](#bw_seal), [`bw_seal_random_nonce`](#bw_seal_random_nonce)

---

<a id="bw_seal_random_nonce"></a>

### `bw_seal_random_nonce`

`function` | [include/bw_stealth.c:221](../../include/bw_stealth.c#L221)

```c
void bw_seal_random_nonce(uint8_t nonce[8])
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `nonce` | `uint8_t [8]` |  |  |

*Calls:* [`bw_getrandom`](#bw_getrandom), [`bw_seal_init`](#bw_seal_init)

---

<a id="bw_chacha20_xor"></a>

### `bw_chacha20_xor`

`function` | [include/bw_stealth.c:229](../../include/bw_stealth.c#L229)

```c
void bw_chacha20_xor(uint8_t *p, size_t n, const uint8_t key[32], const uint8_t nonce[12])
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `p` | `uint8_t *` |  |  |
| `n` | `size_t` |  |  |
| `key` | `uint8_t [32]` |  |  |
| `nonce` | `uint8_t [12]` |  |  |

*Calls:* [`bw_scrub`](#bw_scrub)

*Called by:* [`bw_seal`](#bw_seal)

---

<a id="bw_seal"></a>

### `bw_seal`

`function` | [include/bw_stealth.c:246](../../include/bw_stealth.c#L246)

```c
void bw_seal(uint8_t *p, size_t n, const uint8_t nonce8[8])
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `p` | `uint8_t *` |  |  |
| `n` | `size_t` |  |  |
| `nonce8` | `uint8_t [8]` |  |  |

*Calls:* [`bw_chacha20_xor`](#bw_chacha20_xor), [`bw_scrub`](#bw_scrub), [`bw_seal_init`](#bw_seal_init)

---

<a id="bw_sleep_ms"></a>

### `bw_sleep_ms`

`function` | [include/bw_stealth.c:260](../../include/bw_stealth.c#L260)

```c
void bw_sleep_ms(unsigned ms)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `ms` | `unsigned` |  |  |

*Calls:* [`bw_sc2`](#bw_sc2)

---

<a id="bw_panic"></a>

### `bw_panic`

`function` | [include/bw_stealth.c:271](../../include/bw_stealth.c#L271)

```c
void bw_panic(void)
```

*Calls:* [`bw_wipe_environ`](#bw_wipe_environ)

---

## Macros

<a id="_gnu_source"></a>

### `_GNU_SOURCE`

`macro` | [include/bw_stealth.c:2](../../include/bw_stealth.c#L2)

```c
#define _GNU_SOURCE
```

---

<a id="sys_read"></a>

### `SYS_read`

`macro` | [include/bw_stealth.c:16](../../include/bw_stealth.c#L16)

```c
#define SYS_read
```

Syscall numbers - x86_64 Linux ABI.

> **Inherited:** Documentation from [`SYS_read`](#sys_read) (bof/include/syscalls.h:17).

---

<a id="sys_write"></a>

### `SYS_write`

`macro` | [include/bw_stealth.c:17](../../include/bw_stealth.c#L17)

```c
#define SYS_write
```

---

<a id="sys_open"></a>

### `SYS_open`

`macro` | [include/bw_stealth.c:18](../../include/bw_stealth.c#L18)

```c
#define SYS_open
```

---

<a id="sys_close"></a>

### `SYS_close`

`macro` | [include/bw_stealth.c:19](../../include/bw_stealth.c#L19)

```c
#define SYS_close
```

---

<a id="sys_rt_sigaction"></a>

### `SYS_rt_sigaction`

`macro` | [include/bw_stealth.c:20](../../include/bw_stealth.c#L20)

```c
#define SYS_rt_sigaction
```

---

<a id="sys_rt_sigprocmask"></a>

### `SYS_rt_sigprocmask`

`macro` | [include/bw_stealth.c:21](../../include/bw_stealth.c#L21)

```c
#define SYS_rt_sigprocmask
```

---

<a id="sys_nanosleep"></a>

### `SYS_nanosleep`

`macro` | [include/bw_stealth.c:22](../../include/bw_stealth.c#L22)

```c
#define SYS_nanosleep
```

---

<a id="sys_getpid"></a>

### `SYS_getpid`

`macro` | [include/bw_stealth.c:23](../../include/bw_stealth.c#L23)

```c
#define SYS_getpid
```

---

<a id="sys_unlink"></a>

### `SYS_unlink`

`macro` | [include/bw_stealth.c:24](../../include/bw_stealth.c#L24)

```c
#define SYS_unlink
```

---

<a id="sys_readlink"></a>

### `SYS_readlink`

`macro` | [include/bw_stealth.c:25](../../include/bw_stealth.c#L25)

```c
#define SYS_readlink
```

---

<a id="sys_prctl"></a>

### `SYS_prctl`

`macro` | [include/bw_stealth.c:26](../../include/bw_stealth.c#L26)

```c
#define SYS_prctl
```

---

<a id="sys_setrlimit"></a>

### `SYS_setrlimit`

`macro` | [include/bw_stealth.c:27](../../include/bw_stealth.c#L27)

```c
#define SYS_setrlimit
```

---

<a id="sys_getrandom"></a>

### `SYS_getrandom`

`macro` | [include/bw_stealth.c:28](../../include/bw_stealth.c#L28)

```c
#define SYS_getrandom
```

---

<a id="pr_set_name"></a>

### `PR_SET_NAME`

`macro` | [include/bw_stealth.c:30](../../include/bw_stealth.c#L30)

```c
#define PR_SET_NAME
```

---

<a id="pr_set_dumpable"></a>

### `PR_SET_DUMPABLE`

`macro` | [include/bw_stealth.c:31](../../include/bw_stealth.c#L31)

```c
#define PR_SET_DUMPABLE
```

---

<a id="pr_set_no_new_privs"></a>

### `PR_SET_NO_NEW_PRIVS`

`macro` | [include/bw_stealth.c:32](../../include/bw_stealth.c#L32)

```c
#define PR_SET_NO_NEW_PRIVS
```

---

<a id="qr"></a>

### `QR`

`macro` | [include/bw_stealth.c:170](../../include/bw_stealth.c#L170)

```c
#define QR(a, b, c, d)
```

---

## Variables

<a id="environ"></a>

### `environ`

`variable` `extern` | [include/bw_stealth.c:34](../../include/bw_stealth.c#L34)

```c
extern char **environ;
```

---
