# Installing the fingerprint reader driver

The `brcmcv1` driver supports the Broadcom ControlVault reader (BCM5880, USB
`0a5c:5801`) in Dell Latitude E-series laptops (e.g. E7440). It works as a TOD
module for `libfprint`, so the system library is left untouched and Ubuntu
updates do not overwrite it.

> **Status:** working. Enrollment 5/5; verification: enrolled finger recognized
> 10/10, different finger rejected 5/5 (tested 2026-12-06).

## Requirements

Ubuntu with the `libfprint-2-tod1` package (installed by default) and the build packages:

```bash
sudo apt install meson ninja-build libfprint-2-tod-dev libglib2.0-dev libgusb-dev libssl-dev
```

## Installing and updating

From the project directory, **as your own user** (not with `sudo`):

```bash
./install.sh
```

The script asks for the sudo password for the system-wide steps. In order, it:

1. checks that the required packages are present (if not, prints the `apt install` command),
2. builds the module in `driver/build/`,
3. copies `libfprint-tod-brcmcv1.so` to `/usr/lib/x86_64-linux-gnu/libfprint-2/tod-1/`
   (only if it changed; the replacement is atomic),
4. installs the udev rule `/etc/udev/rules.d/69-brcmcv1-no-uaccess.rules` and reloads udev,
5. stops `fprintd` so that it loads the new version on next use.

After the **first** installation, reboot once so the udev rule takes full effect.

The same script is used for updates: after changing the code, just run it again.

## Other commands

| Command | What it does |
|---|---|
| `./install.sh status` | whether the module and the rule are installed, whether the module matches the local build, whether your account can access the sensor |
| `./install.sh build` | build only, no sudo |
| `./install.sh uninstall` | removes the module and the udev rule |

## Checking that it works

Enroll a finger (the reader asks for several swipes; you will be asked for your password):

```bash
fprintd-enroll
```

Verify:

```bash
fprintd-verify
```

List enrolled fingers:

```bash
fprintd-list "$USER"
```

## Fingerprint login

Only once `fprintd-verify` recognizes your finger reliably:

```bash
sudo pam-auth-update --enable fprintd
```

To disable:

```bash
sudo pam-auth-update --disable fprintd
```

The password always remains an alternative: if the fingerprint is not
recognized, the system asks for the password.

## Uninstalling

```bash
./install.sh uninstall
```

Enrolled fingerprints stay in `/var/lib/fprint/`. To remove them:

```bash
fprintd-delete "$USER"
```

## Security and privacy

- **Transmission** between the reader and the computer is encrypted (AES-128 + HMAC-SHA1).
- **The reader does not check who is talking to it.** Any program with access to
  the USB device could receive a fingerprint image when you swipe. That is why
  the udev rule removes direct sensor access from regular users: only root,
  i.e. the `fprintd` service, can use it.
- **Storage:** `fprintd` does not store images, only the features extracted from
  them (minutiae), in `/var/lib/fprint/`, readable by root only.
- **The driver** neither stores nor logs fingerprint images.

Side effect of the udev rule: the test tools in `tools/` only work with `sudo`
after installation.

## Troubleshooting

- **`fprintd-enroll` does not see the reader:** check `./install.sh status`, then
  run `sudo systemctl stop fprintd` and try again.
- **The reader stopped responding** (e.g. after an interrupted test): usually
  waiting a moment is enough. Suspending and resuming the laptop, or a reboot, also helps.
- **`./install.sh status` shows "WARNING: … has raw USB access" or "stale uaccess udev tag":**
  reboot after the first installation of the udev rule. The tag set at boot,
  before the rule existed, stays in the udev database until a reboot.
- **`fprintd-enroll` does nothing and waits:** enrollment requires password
  confirmation (polkit `auth_self_keep`). Check whether a password dialog is
  waiting on screen. Run `fprintd-enroll` in a regular terminal, not in the background.
- **`fprintd` logs:** `journalctl -u fprintd -b`.
- **Technical details:** [docs/README.md](docs/README.md).
