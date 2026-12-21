# `include/bw_pipeline.c`

> Source: [include/bw_pipeline.c:1](../../include/bw_pipeline.c#L1) | language `c` | coverage 0.0% | [API index](../index.md)

## Contents

- **Functions:** [`minigcc_main`](#minigcc_main), [`ld_main`](#ld_main), [`bw_pipeline_compile`](#bw_pipeline_compile), [`bw_compile_free`](#bw_compile_free)
- **Macros:** [`_GNU_SOURCE`](#_gnu_source)

## Call Graph

Solid arrows stay in this module, dashed arrows leave it.

```mermaid
flowchart LR
    n_include_bw_pipeline_c__bw_pipeline_compile(["bw_pipeline_compile"])
    n_include_bw_pipeline_c__bw_compile_free(["bw_compile_free"])
    n_include_bw_io_h__bw_memfd_new["bw_io.bw_memfd_new"]
    n_include_bw_io_h__bw_read_fd_all["bw_io.bw_read_fd_all"]
    n_include_bw_io_h__bw_write_all["bw_io.bw_write_all"]
    n_include_bw_pipeline_c__bw_pipeline_compile --> n_include_bw_pipeline_c__bw_compile_free
    n_include_bw_pipeline_c__bw_pipeline_compile -.-> n_include_bw_io_h__bw_memfd_new
    n_include_bw_pipeline_c__bw_pipeline_compile -.-> n_include_bw_io_h__bw_read_fd_all
    n_include_bw_pipeline_c__bw_pipeline_compile -.-> n_include_bw_io_h__bw_write_all
```

## Functions

<a id="minigcc_main"></a>

### `minigcc_main`

`function` | [include/bw_pipeline.c:18](../../include/bw_pipeline.c#L18)

```c
int minigcc_main(int argc, char **argv);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `argc` | `int` |  |  |
| `argv` | `char **` |  |  |

**Returns:** `int`

---

<a id="ld_main"></a>

### `ld_main`

`function` | [include/bw_pipeline.c:19](../../include/bw_pipeline.c#L19)

```c
int ld_main(int argc, char **argv);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `argc` | `int` |  |  |
| `argv` | `char **` |  |  |

**Returns:** `int`

---

<a id="bw_pipeline_compile"></a>

### `bw_pipeline_compile`

`function` | [include/bw_pipeline.c:81](../../include/bw_pipeline.c#L81)

```c
int bw_pipeline_compile(const uint8_t *src, size_t srclen, struct bw_compile *out)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `src` | `uint8_t *` |  |  |
| `srclen` | `size_t` |  |  |
| `out` | `struct bw_compile *` |  |  |

**Returns:** `int`

*Calls:* [`bw_memfd_new`](include.bw_io.h.md#bw_memfd_new), [`bw_read_fd_all`](include.bw_io.h.md#bw_read_fd_all), [`bw_write_all`](include.bw_io.h.md#bw_write_all), [`bw_compile_free`](#bw_compile_free)

---

<a id="bw_compile_free"></a>

### `bw_compile_free`

`function` | [include/bw_pipeline.c:146](../../include/bw_pipeline.c#L146)

```c
void bw_compile_free(struct bw_compile *c)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `c` | `struct bw_compile *` |  |  |

*Called by:* [`bw_pipeline_compile`](#bw_pipeline_compile)

---

## Macros

<a id="_gnu_source"></a>

### `_GNU_SOURCE`

`macro` | [include/bw_pipeline.c:2](../../include/bw_pipeline.c#L2)

```c
#define _GNU_SOURCE
```

---
