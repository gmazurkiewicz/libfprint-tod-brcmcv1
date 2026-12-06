# How the driver plugs into the Linux fingerprint stack

```
 login / sudo / lock screen
            │  PAM
            ▼
   pam_fprintd.so  ──────────────►  password when the fingerprint does not match
            │  D-Bus (net.reactivated.Fprint, system bus)
            ▼
   fprintd (systemd service, started on demand, root)
            │  stores/loads templates: /var/lib/fprint/
            ▼
   libfprint-2.so.2  (Ubuntu: TOD variant 1.95.1+tod1)
     ├─ built-in drivers (elan, synaptics, vfs…)
     └─ TOD loader ──► /usr/lib/x86_64-linux-gnu/libfprint-2/tod-1/*.so
                              └─ libfprint-tod-brcmcv1.so   ◄── our module
                                   │  GUsb / libusb
                                   ▼
                       /dev/bus/usb/… 0a5c:5801, interface 0
                                   │  USB, AES-128 encrypted
                                   ▼
                       Broadcom BCM5880 (swipe sensor)
```

## 1. udev and permissions

- **`libfprint` hwdb** (`60-autosuspend-libfprint-2.hwdb`) lists `0a5c:5801` among
  the "known unsupported" devices. The entry only enables USB autosuspend and blocks nothing.
- **`uaccess` tag:** the CCID interface makes udev set `ID_SMARTCARD_READER=1`,
  and the systemd rules then add the `uaccess` tag. The logged-in user gets an rw
  ACL on the device. Our rule `/etc/udev/rules.d/69-brcmcv1-no-uaccess.rules`
  (before `70-uaccess`) clears `ID_SMARTCARD_READER`, so the tag is never added
  and only root has access. See [security.md](security.md).
- `fprintd` runs as root, so the rule does not get in its way.

## 2. libfprint and TOD

**TOD (Touch OEM Drivers)** is a `libfprint` extension maintained by Canonical
(the `tod` branch of `gitlab.freedesktop.org/3v1n0/libfprint`). It loads drivers
as separate `.so` modules without rebuilding the library. Closed vendor drivers
(Goodix, Broadcom CV3) use this mechanism.

How `libfprint` finds our driver (`libfprint/tod/tod-shared-loader.c`):

1. When an `FpContext` is created it scans `TOD_DRIVERS_DIR`
   (`/usr/lib/x86_64-linux-gnu/libfprint-2/tod-1/`), or `$FP_TOD_DRIVERS_DIR` if set.
2. `g_module_open` on each `.so` file, then the symbol `fpi_tod_shared_driver_get_type`.
3. The returned `GType` must derive from `FpDevice`. The class joins the driver
   list alongside the built-in ones, and the device features (identify, verify…)
   are filled in automatically.
4. `FpContext` enumerates USB devices through GUsb and matches them against the
   drivers' `id_table`. Ours is the only driver that declares `0a5c:5801`.

The module uses the private `fpi_*` API, which `libfprint-2-tod.so.1` exports with
symbol versioning. Headers come from the `libfprint-2-tod-dev` package
(`pkg-config libfprint-2-tod-1`, `#include <drivers_api.h>`). Class structs have
a fixed layout (TOD v1 ABI, with `TOD_PADDING`), so the module survives
`libfprint` updates within that ABI.

## 3. Image driver and matching

Our driver is an `FpImageDevice`: it delivers images and `libfprint` does the rest.

| Stage | Who | How |
|---|---|---|
| capture | driver | `fpi_image_device_image_captured(FpImage)` |
| feature extraction | libfprint | NBIS `mindtct` (`fp_image_detect_minutiae`): minutiae from the image |
| enrollment | libfprint | `IMG_ENROLL_STAGES` = 5 images → an `FpPrint` with 5 minutiae sets |
| verification | libfprint | NBIS `bozorth3` (`fpi_print_bz3_match`): score ≥ `bz3_threshold` (25 here) = match |
| identification | libfprint | the same against several templates |

Image device state machine (`fpi-image-device.c`): INACTIVE → ACTIVATING → IDLE →
AWAIT_FINGER_ON → CAPTURE → AWAIT_FINGER_OFF → … → DEACTIVATING. The driver
reacts to the transition into AWAIT_FINGER_ON (starts a capture) and reports
finger presence and the image. Details: [driver.md](driver.md#lifecycle).

The image is only used in memory to extract minutiae. `libfprint` does not store it.

## 4. fprintd

- D-Bus service `net.reactivated.Fprint` (`Type=dbus`, `/usr/libexec/fprintd`),
  started on demand and exiting when idle. That is why `install.sh` only stops
  it: the next client starts it with the new module.
- Commands: `fprintd-enroll`, `fprintd-verify`, `fprintd-list`, `fprintd-delete`.
- Templates (a serialized `FpPrint`: minutiae and metadata, no image) are stored
  in `/var/lib/fprint/<user>/<driver>/<device id>/<finger>`, readable by root only.
  The path contains the driver name (`brcmcv1`), so renaming the driver would
  require re-enrolling.
- Client permissions are controlled by polkit (a regular user can enroll and
  verify their own fingers; enrollment asks for the password, `auth_self_keep`).

## 5. PAM (login, sudo, lock screen)

- Ubuntu ships the profile `/usr/share/pam-configs/fprintd`. Enable with:
  `sudo pam-auth-update --enable fprintd`.
- The profile adds `pam_fprintd.so` to `common-auth` before `pam_unix` (on this
  system: `max-tries=1 timeout=10`). The fingerprint is checked first; after a
  failed attempt or a cancel the system asks for the password.
- GDM has a separate `/etc/pam.d/gdm-fingerprint` file (it was already present before this work).
- A fingerprint does not unlock the GNOME keyring at login. That needs the
  password, a standard `fprintd` limitation.

## 6. Testing without installing

`FP_TOD_DRIVERS_DIR=$PWD/driver/build` makes any process using `libfprint`
(e.g. `tools/fptest.py` through GObject Introspection) load the module from the
build directory. `fprintd`, as a system service, does not see this variable, so
the module must be installed for tests with `fprintd-*`.
