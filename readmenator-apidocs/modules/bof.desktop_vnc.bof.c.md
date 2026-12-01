# `bof/desktop_vnc/bof.c`

> Source: [bof/desktop_vnc/bof.c:1](../../bof/desktop_vnc/bof.c#L1) | language `c` | coverage 18.2% | [API index](../index.md)

## Contents

- **Structs:** [`sockaddr_bsb`](#sockaddr_bsb), [`X11Api`](#x11api), [`vnc_state_t`](#vnc_state_t)
- **Type Aliases:** [`u32`](#u32), [`u16`](#u16)
- **Functions:** [`dlsym`](#dlsym), [`BeaconOutput`](#beaconoutput), [`BeaconPrintf`](#beaconprintf), [`long`](#long), [`go`](#go)
- **Macros:** [`DVNC_DEFAULT_SCALE`](#dvnc_default_scale), [`DVNC_DEFAULT_PORT`](#dvnc_default_port), [`DVNC_MAX_B64`](#dvnc_max_b64), [`DVNC_CHUNK`](#dvnc_chunk), [`DVNC_PID_FILE`](#dvnc_pid_file), [`MSG_NOSIGNAL_FLAG`](#msg_nosignal_flag), [`RTLD_NOW_GLOBAL`](#rtld_now_global), [`XZ_PIXMAP`](#xz_pixmap), [`XALL_PLANES`](#xall_planes), [`XWA_WIDTH_OFF`](#xwa_width_off), [`XWA_HEIGHT_OFF`](#xwa_height_off)

## Type Diagram

```mermaid
classDiagram
    direction LR
    class u32
    <<type_alias>> u32
    class u16
    <<type_alias>> u16
    class sockaddr_bsb
    <<struct>> sockaddr_bsb
    class X11Api
    <<struct>> X11Api
    class vnc_state_t
    <<struct>> vnc_state_t
```

## Call Graph

Solid arrows stay in this module, dashed arrows leave it.

```mermaid
flowchart LR
    n_bof_desktop_vnc_bof_c__go(["go"])
    n_bof_desktop_vnc_bof_c__BeaconPrintf(["BeaconPrintf"])
    n_bof_desktop_vnc_bof_c__go --> n_bof_desktop_vnc_bof_c__BeaconPrintf
```

## Structs

<a id="sockaddr_bsb"></a>

### `sockaddr_bsb`

`struct` | [bof/desktop_vnc/bof.c:69](../../bof/desktop_vnc/bof.c#L69)

```c
struct sockaddr_bsb
```

---

<a id="x11api"></a>

### `X11Api`

`struct` | [bof/desktop_vnc/bof.c:117](../../bof/desktop_vnc/bof.c#L117)

```c
typedef struct
```

---

<a id="vnc_state_t"></a>

### `vnc_state_t`

`struct` | [bof/desktop_vnc/bof.c:321](../../bof/desktop_vnc/bof.c#L321)

```c
typedef struct
```

---

## Type Aliases

<a id="u32"></a>

### `u32`

`type_alias` | [bof/desktop_vnc/bof.c:45](../../bof/desktop_vnc/bof.c#L45)

```c
typedef unsigned int u32;
```

define DVNC_DEFAULT_SCALE 50 define DVNC_DEFAULT_PORT 5900 define DVNC_MAX_B64 (180 * 1024) define DVNC_CHUNK 2048 define DVNC_PID_FILE "/tmp/.lzdskvnc.pid" define MSG_NOSIGNAL_FLAG 0x4000 define RTLD_NOW_GLOBAL 0x102 define XZ_PIXMAP 2 define XALL_PLANES 0xFFFFFFFFUL

---

<a id="u16"></a>

### `u16`

`type_alias` | [bof/desktop_vnc/bof.c:47](../../bof/desktop_vnc/bof.c#L47)

```c
typedef unsigned short u16;
```

---

## Functions

<a id="dlsym"></a>

### `dlsym`

`function` `extern` | [bof/desktop_vnc/bof.c:49](../../bof/desktop_vnc/bof.c#L49)

```c
extern void *dlsym(void *, const char *);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `void` |  |  |  |
| `char` |  |  |  |

**Returns:** `void *`

*Called by:* [`RunELF`](include.beacon_common.c.md#runelf), [`RunELF`](legacy.beacon3.c.md#runelf), [`RunELF`](legacy.beacon5.c.md#runelf), [`RunELF`](legacy.beacon6.c.md#runelf), [`RunELF`](legacy.beacon_p2p.c.md#runelf), [`RunELF`](legacy.gopher_beacon.c.md#runelf), [`RunELF`](legacy.v1_gopher_beacon.c.md#runelf)

---

<a id="beaconoutput"></a>

### `BeaconOutput`

`function` `extern` | [bof/desktop_vnc/bof.c:50](../../bof/desktop_vnc/bof.c#L50)

```c
extern void BeaconOutput(int type, const char *data, int len);
```

Beacon API: raw output capture (called by BOFs).

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `type` | `int` |  |  |
| `data` | `char *` |  |  |
| `len` | `int` |  |  |

> **Inherited:** Documentation from [`BeaconOutput`](#beaconoutput) (include/beacon_common.h:108).

---

<a id="beaconprintf"></a>

### `BeaconPrintf`

`function` `extern` | [bof/desktop_vnc/bof.c:51](../../bof/desktop_vnc/bof.c#L51)

```c
extern void BeaconPrintf(int type, const char *fmt, ...);
```

Beacon API: printf-style output capture (called by BOFs).

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `type` | `int` |  |  |
| `fmt` | `char *` |  |  |
| `...` |  |  |  |

> **Inherited:** Documentation from [`BeaconPrintf`](#beaconprintf) (include/beacon_common.h:105).

*Called by:* [`go`](#go)

---

<a id="long"></a>

### `long`

`function` | [bof/desktop_vnc/bof.c:66](../../bof/desktop_vnc/bof.c#L66)

```c
typedef unsigned long (*str_len_t)(const char *);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `str_len_t` |  |  |  |

**Returns:** `typedef unsigned`

---

<a id="go"></a>

### `go`

`function` | [bof/desktop_vnc/bof.c:1090](../../bof/desktop_vnc/bof.c#L1090)

```c
void go(char *args, int alen)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `args` | `char *` |  |  |
| `alen` | `int` |  |  |

*Calls:* [`BeaconPrintf`](#beaconprintf)

---

## Macros

<a id="dvnc_default_scale"></a>

### `DVNC_DEFAULT_SCALE`

`macro` | [bof/desktop_vnc/bof.c:36](../../bof/desktop_vnc/bof.c#L36)

```c
#define DVNC_DEFAULT_SCALE
```

---

<a id="dvnc_default_port"></a>

### `DVNC_DEFAULT_PORT`

`macro` | [bof/desktop_vnc/bof.c:37](../../bof/desktop_vnc/bof.c#L37)

```c
#define DVNC_DEFAULT_PORT
```

---

<a id="dvnc_max_b64"></a>

### `DVNC_MAX_B64`

`macro` | [bof/desktop_vnc/bof.c:38](../../bof/desktop_vnc/bof.c#L38)

```c
#define DVNC_MAX_B64
```

---

<a id="dvnc_chunk"></a>

### `DVNC_CHUNK`

`macro` | [bof/desktop_vnc/bof.c:39](../../bof/desktop_vnc/bof.c#L39)

```c
#define DVNC_CHUNK
```

---

<a id="dvnc_pid_file"></a>

### `DVNC_PID_FILE`

`macro` | [bof/desktop_vnc/bof.c:40](../../bof/desktop_vnc/bof.c#L40)

```c
#define DVNC_PID_FILE
```

---

<a id="msg_nosignal_flag"></a>

### `MSG_NOSIGNAL_FLAG`

`macro` | [bof/desktop_vnc/bof.c:41](../../bof/desktop_vnc/bof.c#L41)

```c
#define MSG_NOSIGNAL_FLAG
```

---

<a id="rtld_now_global"></a>

### `RTLD_NOW_GLOBAL`

`macro` | [bof/desktop_vnc/bof.c:42](../../bof/desktop_vnc/bof.c#L42)

```c
#define RTLD_NOW_GLOBAL
```

---

<a id="xz_pixmap"></a>

### `XZ_PIXMAP`

`macro` | [bof/desktop_vnc/bof.c:43](../../bof/desktop_vnc/bof.c#L43)

```c
#define XZ_PIXMAP
```

---

<a id="xall_planes"></a>

### `XALL_PLANES`

`macro` | [bof/desktop_vnc/bof.c:44](../../bof/desktop_vnc/bof.c#L44)

```c
#define XALL_PLANES
```

---

<a id="xwa_width_off"></a>

### `XWA_WIDTH_OFF`

`macro` | [bof/desktop_vnc/bof.c:136](../../bof/desktop_vnc/bof.c#L136)

```c
#define XWA_WIDTH_OFF
```

XImage holds the image; pixel access goes through the public XGetPixel so no libX11 struct layout is assumed.

XWindowAttributes field offsets verified against upstream Xlib: width=8, height=12.

---

<a id="xwa_height_off"></a>

### `XWA_HEIGHT_OFF`

`macro` | [bof/desktop_vnc/bof.c:137](../../bof/desktop_vnc/bof.c#L137)

```c
#define XWA_HEIGHT_OFF
```

---
