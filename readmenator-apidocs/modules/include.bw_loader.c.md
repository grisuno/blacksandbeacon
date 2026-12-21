# `include/bw_loader.c`

> Source: [include/bw_loader.c:1](../../include/bw_loader.c#L1) | language `c` | coverage 0.0% | [API index](../index.md)

## Contents

- **Structs:** [`bw_bof_sym`](#bw_bof_sym)
- **Functions:** [`bw_bof_release`](#bw_bof_release), [`bw_bof_load`](#bw_bof_load), [`bw_bof_load_file`](#bw_bof_load_file), [`bw_bof_invoke`](#bw_bof_invoke), [`bw_elf_last_error`](#bw_elf_last_error), [`bw_elf_load`](#bw_elf_load)
- **Macros:** [`_GNU_SOURCE`](#_gnu_source), [`ELF_FAIL`](#elf_fail)

## Call Graph

Solid arrows stay in this module, dashed arrows leave it.

```mermaid
flowchart LR
    n_include_bw_loader_c__bw_bof_load_file(["bw_bof_load_file"])
    n_include_bw_loader_c__bw_bof_load(["bw_bof_load"])
    n_include_bw_loader_c__bw_bof_release(["bw_bof_release"])
    n_include_bw_loader_c__bw_elf_load(["bw_elf_load"])
    n_include_bw_loader_c__ELF_FAIL(["ELF_FAIL"])
    n_include_bw_loader_c__bw_bof_load_file --> n_include_bw_loader_c__bw_bof_load
    n_include_bw_loader_c__bw_bof_load_file --> n_include_bw_loader_c__bw_bof_release
    n_include_bw_loader_c__bw_elf_load --> n_include_bw_loader_c__ELF_FAIL
```

## Structs

<a id="bw_bof_sym"></a>

### `bw_bof_sym`

`struct` | [include/bw_loader.c:95](../../include/bw_loader.c#L95)

```c
struct bw_bof_sym
```

---

## Functions

<a id="bw_bof_release"></a>

### `bw_bof_release`

`function` | [include/bw_loader.c:116](../../include/bw_loader.c#L116)

```c
void bw_bof_release(struct bw_bof_ctx *ctx)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `ctx` | `struct bw_bof_ctx *` |  |  |

*Called by:* [`bw_bof_load_file`](#bw_bof_load_file)

---

<a id="bw_bof_load"></a>

### `bw_bof_load`

`function` | [include/bw_loader.c:128](../../include/bw_loader.c#L128)

```c
int bw_bof_load(uint8_t *img, size_t len, struct bw_bof_ctx *ctx)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `img` | `uint8_t *` |  |  |
| `len` | `size_t` |  |  |
| `ctx` | `struct bw_bof_ctx *` |  |  |

**Returns:** `int`

*Called by:* [`bw_bof_load_file`](#bw_bof_load_file)

---

<a id="bw_bof_load_file"></a>

### `bw_bof_load_file`

`function` | [include/bw_loader.c:354](../../include/bw_loader.c#L354)

```c
int bw_bof_load_file(const char *path, struct bw_bof_ctx *ctx)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `path` | `char *` |  |  |
| `ctx` | `struct bw_bof_ctx *` |  |  |

**Returns:** `int`

*Calls:* [`bw_bof_load`](#bw_bof_load), [`bw_bof_release`](#bw_bof_release)

---

<a id="bw_bof_invoke"></a>

### `bw_bof_invoke`

`function` | [include/bw_loader.c:370](../../include/bw_loader.c#L370)

```c
int bw_bof_invoke(struct bw_bof_ctx *ctx, int argc, char **argv)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `ctx` | `struct bw_bof_ctx *` |  |  |
| `argc` | `int` |  |  |
| `argv` | `char **` |  |  |

**Returns:** `int`

---

<a id="bw_elf_last_error"></a>

### `bw_elf_last_error`

`function` `const` | [include/bw_loader.c:384](../../include/bw_loader.c#L384)

```c
const char *bw_elf_last_error(void)
```

**Returns:** `char *`

---

<a id="bw_elf_load"></a>

### `bw_elf_load`

`function` | [include/bw_loader.c:391](../../include/bw_loader.c#L391)

```c
int bw_elf_load(int fd, uintptr_t *entry_out, uintptr_t *sp_out)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `fd` | `int` |  |  |
| `entry_out` | `uintptr_t *` |  |  |
| `sp_out` | `uintptr_t *` |  |  |

**Returns:** `int`

*Calls:* [`ELF_FAIL`](#elf_fail)

---

## Macros

<a id="_gnu_source"></a>

### `_GNU_SOURCE`

`macro` | [include/bw_loader.c:2](../../include/bw_loader.c#L2)

```c
#define _GNU_SOURCE
```

---

<a id="elf_fail"></a>

### `ELF_FAIL`

`macro` | [include/bw_loader.c:389](../../include/bw_loader.c#L389)

```c
#define ELF_FAIL(why)
```

*Called by:* [`bw_elf_load`](#bw_elf_load)

---
