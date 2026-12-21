# `include/bw_slot.h`

> Source: [include/bw_slot.h:1](../../include/bw_slot.h#L1) | language `h` | coverage 0.0% | [API index](../index.md)

## Contents

- **Structs:** [`bw_slot`](#bw_slot)
- **Functions:** [`bw_slot_load`](#bw_slot_load), [`bw_slot_call`](#bw_slot_call), [`bw_slot_drop`](#bw_slot_drop), [`bw_slot_destroy_all`](#bw_slot_destroy_all), [`bw_slot_list`](#bw_slot_list)
- **Macros:** [`BW_MAX_SLOTS`](#bw_max_slots)

## Structs

<a id="bw_slot"></a>

### `bw_slot`

`struct` | [include/bw_slot.h:10](../../include/bw_slot.h#L10)

```c
struct bw_slot
```

---

## Functions

<a id="bw_slot_load"></a>

### `bw_slot_load`

`function` | [include/bw_slot.h:21](../../include/bw_slot.h#L21)

```c
int bw_slot_load(struct bw_slot *slots, int max, const char *name, const uint8_t *data, size_t len, char *err, size_t errlen);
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

---

<a id="bw_slot_call"></a>

### `bw_slot_call`

`function` | [include/bw_slot.h:23](../../include/bw_slot.h#L23)

```c
int bw_slot_call(struct bw_slot *slots, int max, const char *name, const char *func, int argc, uint64_t *args, int64_t *ret, char *err, size_t errlen);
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

---

<a id="bw_slot_drop"></a>

### `bw_slot_drop`

`function` | [include/bw_slot.h:25](../../include/bw_slot.h#L25)

```c
int bw_slot_drop(struct bw_slot *slots, int max, const char *name);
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

`function` | [include/bw_slot.h:26](../../include/bw_slot.h#L26)

```c
void bw_slot_destroy_all(struct bw_slot *slots, int max);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `slots` | `struct bw_slot *` |  |  |
| `max` | `int` |  |  |

---

<a id="bw_slot_list"></a>

### `bw_slot_list`

`function` | [include/bw_slot.h:27](../../include/bw_slot.h#L27)

```c
int bw_slot_list(struct bw_slot *slots, int max, FILE *out);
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

<a id="bw_max_slots"></a>

### `BW_MAX_SLOTS`

`macro` | [include/bw_slot.h:8](../../include/bw_slot.h#L8)

```c
#define BW_MAX_SLOTS
```

---
