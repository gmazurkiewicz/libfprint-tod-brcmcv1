# License, trademarks and what to commit

## Origin of the code

All code in this repository (`driver/`, `tools/`, `install.sh`) was written from
scratch for Linux (GObject/libfprint, GUsb, OpenSSL). It contains no code,
binaries or other files from Broadcom or Dell. The protocol facts it relies on
(frame layout, command numbers, key derivation, protocol constants) are
documented in [protocol.md](protocol.md) solely for interoperability.

## Trademarks

Broadcom, Dell, ControlVault and Latitude are trademarks of their respective
owners. Using the names to describe which hardware the project works with is
permitted (nominative use). The disclaimer that the project is not affiliated
with or endorsed by these companies is in the top-level `README.md`.

## Project license

**Chosen: LGPL-2.1-or-later** for the whole repository (code, scripts, udev
rule, documentation). Full text in `LICENSE`, `SPDX-License-Identifier` headers
in all source files, `license` field in `driver/meson.build`.

The rationale and the alternatives considered follow.

### Alternatives considered

| Part | License | Why |
|---|---|---|
| `driver/` (C, meson, udev rule) | **LGPL-2.1-or-later** | same as `libfprint`: the module uses its internal API and headers, and the same license allows upstreaming the driver later |
| `tools/`, `install.sh` | LGPL-2.1-or-later (or MIT) | consistency; MIT would make the tools easier to reuse |
| `docs/`, `*.md` | CC-BY-4.0 (optional) | documentation is not code |

Dependency compatibility:

- **libfprint** – LGPL-2.1-or-later ✅
- **GLib, GUsb** – LGPL-2.1-or-later ✅
- **OpenSSL 3** – Apache-2.0. Compatible with (L)GPL version 3. With
  "LGPL-2.1-**or-later**" recipients may use LGPL-3, so combining is fine ✅
  (do not pick "LGPL-2.1-only").
- **Python `cryptography`** – Apache-2.0/BSD ✅

Marking (done): a `LICENSE` file with the LGPL-2.1 text in the top directory and
SPDX headers in the source files, e.g.:

```c
/* SPDX-License-Identifier: LGPL-2.1-or-later */
```

```python
# SPDX-License-Identifier: LGPL-2.1-or-later
```

## What to commit

| Path | Commit? | Notes |
|---|---|---|
| `driver/*.c`, `*.h`, `meson.build`, `meson_options.txt` | ✅ | own code |
| `driver/69-brcmcv1-no-uaccess.rules` | ✅ | |
| `tools/*.py` | ✅ | own code; does not store fingerprint data |
| `install.sh` | ✅ | |
| `README.md`, `INSTALL.md`, `docs/*.md` | ✅ | describe the protocol and behavior, no Dell code |
| `.gitignore` | ✅ | |
| `LICENSE` | ✅ | LGPL-2.1 text |
| `driver/build/`, `*.log`, `__pycache__/` | ❌ | build output |
| images, FIR records, fingerprint templates | ❌ **never** | biometric data |

`.gitignore` excludes build output and common image extensions.

## Before the first push

1. `git status` – make sure no vendor files, binaries or build output are staged.
2. Search the files and history for personal data (home paths, host names) and
   fingerprint data.
3. ~~Add `LICENSE` and SPDX headers.~~ Done.
4. Keep the repository private at first, until you have reviewed its contents on GitHub.
