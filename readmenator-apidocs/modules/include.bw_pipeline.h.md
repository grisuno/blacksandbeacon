# `include/bw_pipeline.h`

> Source: [include/bw_pipeline.h:1](../../include/bw_pipeline.h#L1) | language `h` | coverage 0.0% | [API index](../index.md)

## Contents

- **Structs:** [`bw_compile`](#bw_compile)
- **Functions:** [`bw_pipeline_compile`](#bw_pipeline_compile), [`bw_compile_free`](#bw_compile_free)

## Structs

<a id="bw_compile"></a>

### `bw_compile`

`struct` | [include/bw_pipeline.h:7](../../include/bw_pipeline.h#L7)

```c
struct bw_compile
```

---

## Functions

<a id="bw_pipeline_compile"></a>

### `bw_pipeline_compile`

`function` | [include/bw_pipeline.h:19](../../include/bw_pipeline.h#L19)

```c
int bw_pipeline_compile(const uint8_t *src, size_t srclen, struct bw_compile *out);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `src` | `uint8_t *` |  |  |
| `srclen` | `size_t` |  |  |
| `out` | `struct bw_compile *` |  |  |

**Returns:** `int`

---

<a id="bw_compile_free"></a>

### `bw_compile_free`

`function` | [include/bw_pipeline.h:20](../../include/bw_pipeline.h#L20)

```c
void bw_compile_free(struct bw_compile *c);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `c` | `struct bw_compile *` |  |  |

---
