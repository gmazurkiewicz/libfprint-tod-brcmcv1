# Broadcom ControlVault 1 on Linux – documentation

Driver for the Broadcom BCM5880 fingerprint reader (Dell ControlVault 1,
USB `0a5c:5801`) found in Dell Latitude E-series laptops.

## Status (2026-12-06)

| Stage | Status |
|---|---|
| encrypted session with the chip from Linux | ✅ |
| fingerprint image capture (200×N px, 500 dpi) | ✅ |
| TOD driver for `libfprint` | ✅ enroll 5/5; verify: own finger 10/10, other finger 0/5 |
| system installation (`fprintd`) | ✅ installed; `fprintd-enroll` 5/5, `fprintd-verify` → match |
| access restriction (udev) | ✅ root only after reboot |
| fingerprint login (PAM) | ✅ enabled (`pam-auth-update --enable fprintd`) |
| matching inside the chip (match-on-chip) | ❌ enroll 0x20 → status 0xd |

## Documents

| File | About |
|---|---|
| [../INSTALL.md](../INSTALL.md) | installation, updating, uninstalling (for users) |
| [protocol.md](protocol.md) | protocol specification: USB, frames, parameters, session, encryption, prompts, commands, image format |
| [tools.md](tools.md) | scripts in `tools/` and `install.sh` |
| [driver.md](driver.md) | structure of `driver/`: protocol in C, threading, lifecycle, tests |
| [fprint-integration.md](fprint-integration.md) | how the module plugs into udev → libfprint/TOD → fprintd → PAM |
| [security.md](security.md) | threat model, permissions, privacy of fingerprint data |
| [fuzzing.md](fuzzing.md) | plan for libFuzzer tests of the protocol parsers (not implemented yet) |
| [license.md](license.md) | project license, trademarks, what to commit and what not |

## Directory layout

```
libfprint-tod-brcmcv1/
├── README.md, INSTALL.md, LICENSE, install.sh, .gitignore
├── docs/              this documentation
├── driver/            TOD driver (C, meson) + udev rule; tests/ = unit tests
└── tools/             Python tools (protocol library, driver test, USB reset)
```
