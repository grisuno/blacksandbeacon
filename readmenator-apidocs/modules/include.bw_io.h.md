# `include/bw_io.h`

> Source: [include/bw_io.h:1](../../include/bw_io.h#L1) | language `h` | coverage 0.0% | [API index](../index.md)

## Contents

- **Functions:** [`bw_memfd_new`](#bw_memfd_new), [`bw_write_all`](#bw_write_all), [`bw_read_fd_all`](#bw_read_fd_all), [`bw_read_file`](#bw_read_file)

## Functions

<a id="bw_memfd_new"></a>

### `bw_memfd_new`

`function` | [include/bw_io.h:7](../../include/bw_io.h#L7)

```c
int bw_memfd_new(const char *name);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `name` | `char *` |  |  |

**Returns:** `int`

*Called by:* [`bw_pipeline_compile`](include.bw_pipeline.c.md#bw_pipeline_compile)

---

<a id="bw_write_all"></a>

### `bw_write_all`

`function` | [include/bw_io.h:8](../../include/bw_io.h#L8)

```c
int bw_write_all(int fd, const void *buf, size_t len);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `fd` | `int` |  |  |
| `buf` | `void *` |  |  |
| `len` | `size_t` |  |  |

**Returns:** `int`

*Called by:* [`bw_pipeline_compile`](include.bw_pipeline.c.md#bw_pipeline_compile)

---

<a id="bw_read_fd_all"></a>

### `bw_read_fd_all`

`function` | [include/bw_io.h:9](../../include/bw_io.h#L9)

```c
uint8_t *bw_read_fd_all(int fd, size_t *out_len);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `fd` | `int` |  |  |
| `out_len` | `size_t *` |  |  |

**Returns:** `uint8_t *`

*Called by:* [`bw_pipeline_compile`](include.bw_pipeline.c.md#bw_pipeline_compile)

---

<a id="bw_read_file"></a>

### `bw_read_file`

`function` | [include/bw_io.h:10](../../include/bw_io.h#L10)

```c
uint8_t *bw_read_file(const char *path, size_t *out_len);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `path` | `char *` |  |  |
| `out_len` | `size_t *` |  |  |

**Returns:** `uint8_t *`

---
