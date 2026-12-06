# Tools

Scripts in `tools/` and the install script. All Python tools use `libusb-1.0`
through `ctypes` (no `pyusb`) and the `cryptography` library. Run them with
`-I` (isolated Python mode).

> **Privacy:** no tool writes or prints fingerprint images, at most their size.
>
> **Permissions:** once the udev rule is installed (`./install.sh`), the USB tools
> only work through `sudo`, because regular users lose access to the sensor.
> Before installation they worked without sudo thanks to the `uaccess` tag.
>
> **Conflict:** only one program can have the device open. If `fprintd` is
> running, stop it (`sudo systemctl stop fprintd`).

## Talking to the chip

### `tools/cvlib.py`

Python implementation of the host protocol, the reference for `driver/cvproto.c`.
Also usable as a library for debugging scripts.

| Element | Description |
|---|---|
| `USB` | open the device, `claim_interface(0)`, bulk write, wait for interrupt, read a frame |
| `pack_params` / `unpack_params` | parameter list `{type, len, data}` |
| `CV.setup_secure_session()` | 0x23/0x24 handshake (RSA) |
| `CV._encrypt` / `CV._decrypt` | AES-128-CBC + HMAC-SHA1 with counter |
| `CV.transact()` | frame loop: prompts (cmd = 1, verdict), timeout, cancellation with 0x2F (also on Ctrl+C) |
| `CV.call(cmd, params, …)` | encrypted API call, returns a `Response` |
| `CV.open(options)` / `CV.close_session()` | cv_open / cv_close |
| `CV.fp_enroll()`, `CV.fp_capture_cancel()` | experimental (enroll returns 0xd) |

Run directly, it opens and closes a session and prints the frames (debug).

### `tools/usbreset.py`

`libusb_reset_device` on the reader. Used when an interrupted test left the chip
busy. The reset can take tens of seconds, and the chip sometimes needs a moment
more before it answers again.

## Testing the driver

### `tools/fptest.py`

Exercises the driver through `libfprint` (GObject Introspection, `FPrint-2.0`),
without `fprintd`. Prints stay only in the process memory.

```bash
FP_TOD_DRIVERS_DIR=$PWD/driver/build python3 -I tools/fptest.py open
FP_TOD_DRIVERS_DIR=$PWD/driver/build python3 -I -u tools/fptest.py enroll-verify
```

- `open` – device discovery, open (handshake + cv_open in C), close.
- `enroll-verify` – enrollment (5 swipes) and 3 verifications.

`FP_TOD_DRIVERS_DIR` makes `libfprint` load TOD modules from the build directory
instead of the system one. More logging: `G_MESSAGES_DEBUG=all`.

## Installation

### `install.sh`

Builds and installs or updates the driver. Details: [../INSTALL.md](../INSTALL.md).

```bash
./install.sh            # build + install/update
./install.sh build      # build only
./install.sh status     # what is installed, whether the user can access the sensor
./install.sh uninstall  # remove
```
