# The `brcmcv1` Linux driver

A TOD module for `libfprint`: `driver/`, build output
`driver/build/libfprint-tod-brcmcv1.so`. How the module plugs into the system is
described in [fprint-integration.md](fprint-integration.md). Protocol: [protocol.md](protocol.md).

## Naming

| Where | Name | Defined in |
|---|---|---|
| repository / project | `libfprint-tod-brcmcv1` | repository name |
| meson project | `libfprint-tod-brcmcv1` | `driver/meson.build` (`project()`) |
| module file | `libfprint-tod-brcmcv1.so` | `driver/meson.build` (`shared_module`) |
| driver id | `brcmcv1` | `driver/brcmcv1.c` (`dev_class->id`) |
| display name | "Broadcom ControlVault (BCM5880) swipe sensor" | `driver/brcmcv1.c` (`dev_class->full_name`) |
| GObject type | `FpDeviceBrcmCv1` | `driver/brcmcv1.c` |
| udev rule | `69-brcmcv1-no-uaccess.rules` | `driver/` |

Why these names:

- The repository name matches the module file and the meson project, and follows
  the convention of TOD module packages (e.g. `libfprint-2-tod1-goodix`,
  `libfprint-2-tod1-broadcom`), so it is clear this is a `libfprint` plugin.
- `brcm` is the prefix Broadcom uses in its own driver names; `cv1` distinguishes
  this driver from Dell's official ControlVault 3 driver.

**Renaming:** the repository can be renamed freely. **Do not change the driver id
(`brcmcv1`)** without a reason: `fprintd` stores enrolled prints under
`/var/lib/fprint/<user>/brcmcv1/…`, so a new id means every user has to enroll
their fingers again. The module file name can change (the TOD loader loads any
`.so` in its directory), but keep `install.sh` (`MODULE=`) in sync.

Suggested GitHub description keywords: Dell ControlVault, ControlVault 1,
Broadcom BCM5880, USH, `0a5c:5801`, Latitude E7440, E-series, swipe fingerprint
sensor, libfprint, fprintd, Linux.

## Files

| File | Lines | Contents |
|---|---|---|
| `driver/cvproto.h` | ~65 | protocol API: `CvCtx`, `cv_open_session`, `cv_close_session`, `cv_capture`, `cv_fir_free`, `cv_fir_pixels` |
| `driver/cvproto.c` | ~750 | protocol implementation (blocking): GUsb + OpenSSL 3 |
| `driver/brcmcv1.c` | ~310 | `FpImageDevice` driver, TOD entry point |
| `driver/tests/test-cvproto.c` | ~160 | unit tests of the parsers with malformed input (no hardware) |
| `driver/meson.build`, `meson_options.txt` | | module build, `cvproto` test; `drivers_dir` option |
| `driver/69-brcmcv1-no-uaccess.rules` | | udev rule that removes user access to the sensor |

Dependencies: `libfprint-2-tod-1` (≥ 1.95.1+tod1), `gusb`, `gio-2.0`, `gmodule-2.0`, `libcrypto` ≥ 3.0.

## Protocol layer (`cvproto.c`)

A 1:1 port of `tools/cvlib.py`. All functions block and are called from a worker thread.

| Function | Role |
|---|---|
| `put_hdr` | 0x2C B frame header |
| `param_u32`, `param_buf`, `param_out`, `param_get` | parameter list |
| `cv_hmac` | HMAC-SHA1(header ‖ params ‖ counter) via `EVP_MAC`; key = SHA1 of a constant |
| `aes_cbc` | AES-128-CBC without automatic padding (`EVP_CIPHER_CTX_set_padding(0)`) |
| `encrypt_cmd` / `decrypt_resp` | command encryption and reply verification (`CRYPTO_memcmp`) |
| `usb_write`, `usb_read_frame` | bulk OUT; interrupt + bulk IN up to the full length, frames limited to 0x19000 B |
| `transact` | frame loop; prompts → `CvPromptFunc` → reply with cmd = 1 |
| `cv_call` | encrypted call, decrypts the result, counter++; parameters only from authenticated replies |
| `rsa_encrypt_le` | RSA-2048 PKCS#1 v1.5 from an LE modulus, reversed output (OpenSSL 3 `EVP_PKEY_fromdata`) |
| `setup_secure_session` | 0x23 + 0x24 |
| `cv_open_session` | handshake + `cv_open` (0x02) |
| `cv_close_session` | `cv_close` (0x04) |
| `cv_capture` | `cv_fingerprint_capture_wbf` (0x5C) → copy of the FIR record |
| `cv_fir_free` | wipes (`OPENSSL_cleanse`) and frees the FIR record |
| `cv_fir_pixels` | ANSI-381 validation (8 bit, uncompressed) and pointer to the pixels |

Constants: EP 0x01/0x81/0x85, USB timeout 5 s, interface 0, FIR buffer 0x18080,
largest frame 0x19000.

### Input validation and key hygiene

`cvproto.c` runs inside `fprintd` (root) and treats every USB frame as untrusted:
a malicious USB device can claim `0a5c:5801` and complete the handshake itself,
because the chip is not authenticated (see [security.md](security.md)).

- All length fields from the chip (`total len`, `param blob length`, parameter
  lengths, FIR width × height) are checked in `gsize` arithmetic, without
  additions that could wrap around a 32-bit value.
- A frame that claims more than 0x19000 B, or less than a header, is rejected
  before it is buffered.
- Parameters (image, session handle) are taken only from replies that carry
  `FLAG_SECURE` and pass the HMAC check. A plaintext reply yields a status only.
- The HMAC is compared in constant time (`CRYPTO_memcmp`); failures of
  `RAND_bytes`, SHA-1, HMAC or AES abort the call instead of being ignored.
- The AES key, handshake nonces, decrypted reply buffers and FIR records are
  wiped with `OPENSSL_cleanse` before they are freed. The copy of the image
  inside the `FpImage` belongs to `libfprint` and is out of the driver's reach.
- Frame fields are read with `memcpy` (`rd16`/`rd32`), so unaligned buffers are fine.

## libfprint layer (`brcmcv1.c`)

Class `FpDeviceBrcmCv1` derives from `FpImageDevice`.

| Class field | Value |
|---|---|
| `id` / `full_name` | `brcmcv1` / "Broadcom ControlVault (BCM5880) swipe sensor" |
| `id_table` | `0a5c:5801` |
| `scan_type` | `FP_SCAN_TYPE_SWIPE` |
| `temp_hot_seconds` | `-1` (no overheating model; the firmware idles the sensor) |
| `bz3_threshold` | 25 |
| `img_width` / `img_height` | -1 / -1 (dimensions from the FIR record) |

### Threading model

`cvproto.c` blocks, while `libfprint` runs on a GLib main loop. Every device
operation goes through `GTask` + `g_task_run_in_thread`, and the result comes
back on the main context in a `*_done` callback. Only there are the
`fpi_image_device_*` functions called. The capture thread checks the atomic
`cancel` flag on every prompt.

### Lifecycle

```
img_open      claim_interface(0) → thread: handshake + cv_open(0x35) → open_complete
activate      active = TRUE → activate_complete
change_state  AWAIT_FINGER_ON → start_capture() (unless one is running)
  thread      cv_capture: prompts → 0 (continue) or 0x2F (when cancelled)
  capture_done:
    image OK      → report_finger_status(TRUE) → image_captured(img) → report_finger_status(FALSE)
    status 0x2F   → nothing (wait for the next state)
    other status  → finger TRUE → retry_scan(GENERAL) → finger FALSE
    USB error     → session_error(PROTO)
deactivate    capture running? → cancel = 1, deactivating = TRUE; completed in capture_done
              otherwise        → deactivate_complete
img_close     thread: cv_close → release_interface → close_complete
```

After `image_captured`, `libfprint` moves to AWAIT_FINGER_OFF, and after
`report_finger_status(FALSE)` back to AWAIT_FINGER_ON. `change_state` then
starts the next capture, so enrollment (5 swipes) runs in a loop.

Image: `fp_image_new(w, h)`, pixels copied, `ppmm = 500 / 25.4`. No flags
(dark ridges, orientation as NBIS expects).

### TOD entry point

```c
G_MODULE_EXPORT GType fpi_tod_shared_driver_get_type (void);
```

The module does not link its own copy of `libfprint`; it uses the `fpi_*`
symbols from `libfprint-2-tod.so.1` (exported by the system `libfprint`).

## Building

```bash
meson setup driver/build driver
ninja -C driver/build
```

or `./install.sh build`. The code uses only the OpenSSL 3 API (`EVP_MAC`,
`EVP_PKEY_fromdata`) and builds without warnings at `warning_level=2`.

### Tests

```bash
meson test -C driver/build
```

`driver/tests/test-cvproto.c` includes `cvproto.c` and feeds the parsers
(`param_get`, `decrypt_resp`, `cv_fir_pixels`) with malformed and tampered
frames, including the length values that used to wrap around. It needs no
hardware. With sanitizers:

```bash
meson setup build-asan driver -Db_sanitize=address,undefined -Db_lundef=false
meson test -C build-asan
```

### Fuzzing

Planned, not implemented: libFuzzer harness for the parsers and, later, for
the whole frame flow. Plan: [fuzzing.md](fuzzing.md).

## Test results (2026-12-06)

| Test | Result |
|---|---|
| module discovered and loaded by `libfprint` | ✅ |
| open (handshake + cv_open in C) / close | ✅ |
| enrollment via `fptest.py enroll-verify` | ✅ 5/5 stages |
| verification | 1× match, 1× no match, 1× "overheating" (fixed: `temp_hot_seconds = -1`) |
| `fprintd-enroll` after installation | ✅ 5/5 stages, `enroll-completed` |
| `fprintd-verify` after installation | ✅ `verify-match` |
| series: enrolled finger | ✅ 10/10 match |
| series: different finger | ✅ 5/5 no-match |

## Known limitations and future work

- **`bz3_threshold`:** 25. The 10/10 match and 5/5 no-match series supports it;
  it can be tuned if problems show up in daily use (vfs5011 uses 20).
- **Bad-swipe codes:** every status other than 0 and 0x2F is reported as
  `FP_DEVICE_RETRY_GENERAL`. To be mapped to TOO_SHORT / TOO_FAST etc.
- **No handling of chip-to-host requests** (HSREQ/HCREQ) – they do not occur during capture.
- **No suspend/resume handling.** After the laptop wakes up the session may
  need the device to be reopened.
- **Chip hang** after an interrupted capture: the driver always ends a capture
  with verdict 0x2F, but if the process is killed the chip may stop answering for a while.
- **Matching inside the chip** (match-on-chip) instead of on the host: see [security.md](security.md).
- **Fuzzing:** planned, see [fuzzing.md](fuzzing.md).
