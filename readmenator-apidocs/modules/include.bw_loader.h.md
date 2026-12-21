# `include/bw_loader.h`

> Source: [include/bw_loader.h:1](../../include/bw_loader.h#L1) | language `h` | coverage 0.0% | [API index](../index.md)

## Contents

- **Structs:** [`bw_bof_ctx`](#bw_bof_ctx)
- **Functions:** [`bw_bof_release`](#bw_bof_release), [`bw_bof_load`](#bw_bof_load), [`bw_bof_load_file`](#bw_bof_load_file), [`bw_bof_invoke`](#bw_bof_invoke), [`bw_elf_load`](#bw_elf_load), [`bw_elf_last_error`](#bw_elf_last_error), [`bw_elf_jump`](#bw_elf_jump)

## Call Graph

Solid arrows stay in this module, dashed arrows leave it.

```mermaid
flowchart LR
    n_include_bw_loader_h__bw_elf_jump(["bw_elf_jump"])
    n_bof_c____attribute__["bof.__attribute__"]
    n_include_bw_loader_h__bw_elf_jump -.-> n_bof_c____attribute__
```

## Structs

<a id="bw_bof_ctx"></a>

### `bw_bof_ctx`

`struct` | [include/bw_loader.h:7](../../include/bw_loader.h#L7)

```c
struct bw_bof_ctx
```

---

## Functions

<a id="bw_bof_release"></a>

### `bw_bof_release`

`function` | [include/bw_loader.h:16](../../include/bw_loader.h#L16)

```c
void bw_bof_release(struct bw_bof_ctx *ctx);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `ctx` | `struct bw_bof_ctx *` |  |  |

---

<a id="bw_bof_load"></a>

### `bw_bof_load`

`function` | [include/bw_loader.h:17](../../include/bw_loader.h#L17)

```c
int bw_bof_load(uint8_t *img, size_t len, struct bw_bof_ctx *ctx);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `img` | `uint8_t *` |  |  |
| `len` | `size_t` |  |  |
| `ctx` | `struct bw_bof_ctx *` |  |  |

**Returns:** `int`

---

<a id="bw_bof_load_file"></a>

### `bw_bof_load_file`

`function` | [include/bw_loader.h:18](../../include/bw_loader.h#L18)

```c
int bw_bof_load_file(const char *path, struct bw_bof_ctx *ctx);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `path` | `char *` |  |  |
| `ctx` | `struct bw_bof_ctx *` |  |  |

**Returns:** `int`

---

<a id="bw_bof_invoke"></a>

### `bw_bof_invoke`

`function` | [include/bw_loader.h:19](../../include/bw_loader.h#L19)

```c
int bw_bof_invoke(struct bw_bof_ctx *ctx, int argc, char **argv);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `ctx` | `struct bw_bof_ctx *` |  |  |
| `argc` | `int` |  |  |
| `argv` | `char **` |  |  |

**Returns:** `int`

---

<a id="bw_elf_load"></a>

### `bw_elf_load`

`function` | [include/bw_loader.h:21](../../include/bw_loader.h#L21)

```c
int bw_elf_load(int fd, uintptr_t *entry_out, uintptr_t *sp_out);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `fd` | `int` |  |  |
| `entry_out` | `uintptr_t *` |  |  |
| `sp_out` | `uintptr_t *` |  |  |

**Returns:** `int`

---

<a id="bw_elf_last_error"></a>

### `bw_elf_last_error`

`function` `const` | [include/bw_loader.h:22](../../include/bw_loader.h#L22)

```c
const char *bw_elf_last_error(void);
```

**Returns:** `char *`

---

<a id="bw_elf_jump"></a>

### `bw_elf_jump`

`function` | [include/bw_loader.h:23](../../include/bw_loader.h#L23)

```c
void bw_elf_jump(uintptr_t entry, uintptr_t sp) __attribute__((noreturn));
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `entry` | `uintptr_t` |  |  |
| `sp` | `uintptr_t` |  |  |

*Calls:* [`__attribute__`](bof.c.md#__attribute__)

---
