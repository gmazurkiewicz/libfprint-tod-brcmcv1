# brcmcv1 – Linux driver for the Broadcom ControlVault 1 fingerprint reader

A `libfprint` driver (TOD module) for the **Broadcom BCM5880 / Dell ControlVault 1**
fingerprint reader (USB `0a5c:5801`, swipe sensor) found in Dell Latitude
E-series laptops, e.g. the E7440. Until now this reader was listed as
unsupported by `libfprint`.

Works with `fprintd`: fingerprint enrollment and verification, login, lock
screen and `sudo` through PAM.

| | |
|---|---|
| Status | works on a Latitude E7440 (firmware CV 1.0.235); test: own finger 10/10, other finger 0/5 |
| System | Ubuntu with `libfprint-2-tod1` (1.95.1+tod1) |
| Installation | [INSTALL.md](INSTALL.md) |
| Documentation | [docs/README.md](docs/README.md): protocol, driver design, integration, security |

```bash
sudo apt install meson ninja-build libfprint-2-tod-dev libglib2.0-dev libgusb-dev libssl-dev
./install.sh
fprintd-enroll
```

## Names

| What | Name |
|---|---|
| repository / project | `libfprint-tod-brcmcv1` |
| driver id in `libfprint` | `brcmcv1` |
| module file | `libfprint-tod-brcmcv1.so` |
| display name | "Broadcom ControlVault (BCM5880) swipe sensor" |

`brcm` is Broadcom's own prefix for its drivers; `cv1` sets it apart from Dell's
official ControlVault 3 driver (`libfprint-2-tod1-broadcom`). Details and the
rule for renaming: [docs/driver.md](docs/driver.md#naming).

Keywords: Dell ControlVault, ControlVault 1, Broadcom BCM5880, USH, `0a5c:5801`,
Latitude E7440, E-series, swipe fingerprint sensor, libfprint, fprintd, Linux.

## How it works

The chip assembles the finger swipe into an image itself (ANSI/INCITS 381,
500 dpi) and sends it over an encrypted channel (AES-128 + HMAC-SHA1). The
driver sets up the session, receives the image and hands it to `libfprint`,
which does the matching (NBIS). The protocol is described in
[docs/protocol.md](docs/protocol.md).

## Security

The reader does not authenticate the host, so access to the USB device is
restricted to root (`fprintd`) by a udev rule. Details: [docs/security.md](docs/security.md).

## License

LGPL-2.1-or-later, like `libfprint` (full text: [LICENSE](LICENSE)). Source
files carry `SPDX-License-Identifier` headers. Details: [docs/license.md](docs/license.md).

## Disclaimer

This project is not affiliated with or endorsed by Broadcom or Dell. Broadcom,
Dell, ControlVault and Latitude are trademarks of their respective owners. This
repository contains no code or binaries from these companies.
