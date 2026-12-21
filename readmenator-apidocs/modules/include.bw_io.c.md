# `include/bw_io.c`

> Source: [include/bw_io.c:1](../../include/bw_io.c#L1) | language `c` | coverage 0.0% | [API index](../index.md)

## Contents

- **Functions:** [`bw_memfd_new`](#bw_memfd_new), [`bw_write_all`](#bw_write_all), [`bw_read_fd_all`](#bw_read_fd_all), [`bw_read_file`](#bw_read_file)
- **Macros:** [`_GNU_SOURCE`](#_gnu_source)

## Call Graph

Solid arrows stay in this module, dashed arrows leave it.

```mermaid
flowchart LR
    n_include_bw_io_c__bw_read_file(["bw_read_file"])
    n_include_bw_io_c__bw_read_fd_all(["bw_read_fd_all"])
    n_include_bw_io_c__bw_read_file --> n_include_bw_io_c__bw_read_fd_all
```

## Functions

<a id="bw_memfd_new"></a>

### `bw_memfd_new`

`function` | [include/bw_io.c:15](../../include/bw_io.c#L15)

```c
int bw_memfd_new(const char *name)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `name` | `char *` |  |  |

**Returns:** `int`

---

<a id="bw_write_all"></a>

### `bw_write_all`

`function` | [include/bw_io.c:20](../../include/bw_io.c#L20)

```c
int bw_write_all(int fd, const void *buf, size_t len)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `fd` | `int` |  |  |
| `buf` | `void *` |  |  |
| `len` | `size_t` |  |  |

**Returns:** `int`

---

<a id="bw_read_fd_all"></a>

### `bw_read_fd_all`

`function` | [include/bw_io.c:36](../../include/bw_io.c#L36)

```c
uint8_t *bw_read_fd_all(int fd, size_t *out_len)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `fd` | `int` |  |  |
| `out_len` | `size_t *` |  |  |

**Returns:** `uint8_t *`

*Called by:* [`bw_read_file`](#bw_read_file)

---

<a id="bw_read_file"></a>

### `bw_read_file`

`function` | [include/bw_io.c:74](../../include/bw_io.c#L74)

```c
uint8_t *bw_read_file(const char *path, size_t *out_len)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `path` | `char *` |  |  |
| `out_len` | `size_t *` |  |  |

**Returns:** `uint8_t *`

*Calls:* [`bw_read_fd_all`](#bw_read_fd_all)

---

## Macros

<a id="_gnu_source"></a>

### `_GNU_SOURCE`

`macro` | [include/bw_io.c:2](../../include/bw_io.c#L2)

```c
#define _GNU_SOURCE
```

---
