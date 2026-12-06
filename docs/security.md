# Security and privacy

## Threat model: what is protected and what is not

| Threat | Protection | Status |
|---|---|---|
| eavesdropping on the USB bus | AES-128-CBC + HMAC-SHA1, session key from an RSA-2048 exchange | ✅ |
| tampering with frames in transit | HMAC with a counter | ✅ (partly, see MITM) |
| active MITM on USB (physical access, special hardware) | none: the host does not verify the chip's key and the HMAC key is constant | ❌ |
| malicious USB device posing as the reader (crash or memory disclosure in `fprintd`) | strict length checks, frame size limit, parameters only from authenticated replies, parser tests | ✅ (it can still feed fake images) |
| malicious user process reading images from the sensor | udev rule removes `uaccess` → root only | ✅ once the rule is installed |
| malicious root process | none: root can do anything (read the sensor, the templates) | ❌ (standard for `fprintd`) |
| theft of templates from disk | `/var/lib/fprint` readable by root only; disk encryption depends on the system | partly |
| driver/tools writing images to disk | the driver and tools neither store nor log images | ✅ |
| keys and images left in freed memory | AES key, nonces, decrypted frames and FIR records wiped (`OPENSSL_cleanse`) | ✅ (except the `FpImage` copy owned by `libfprint`) |

## Details

### No host authentication

The chip hands a fingerprint image to anyone who sets up a session. The
handshake needs no secret (see [protocol.md](protocol.md#secure-session-rsa-mode)).
Protection therefore comes down to
controlling access to the USB device in the operating system.

### Malicious USB device

`fprintd` runs as root and the driver parses whatever the device sends. Since
the chip is not authenticated, a device that claims `0a5c:5801` (a BadUSB stick
or modified hardware) can complete the handshake itself and send any frame it
likes. It cannot be stopped from feeding fake images (that is the MITM row
above), but it must not be able to crash `fprintd` or read its memory.

Fixed in the driver (2026-12-06), after a code review found two integer
overflows that led to out-of-bounds reads:

- `decrypt_resp`: `len + 20` in 32-bit arithmetic wrapped around for
  `len ≥ 0xFFFFFFEC`, and the HMAC was then computed over ~4 GB past the buffer.
- `setup_secure_session`: `HDR_LEN + plen` wrapped around, so the public key
  and nonce were read from beyond a short frame.
- `usb_read_frame` kept buffering as long as the device claimed a longer frame
  (memory exhaustion); frames are now limited to 0x19000 B.
- Plaintext replies were accepted with their parameters. Now parameters (image,
  session handle) come only from encrypted replies that pass the HMAC.

All length checks now use `gsize` arithmetic without wrap-around, and
`driver/tests/test-cvproto.c` covers these cases (also under ASan/UBSan). Details:
[driver.md](driver.md#input-validation-and-key-hygiene).

### Device access (udev)

The chip has a smart card reader interface (CCID), so systemd marks it as
`ID_SMARTCARD_READER=1` with the `uaccess` tag. The logged-in user then gets an
rw ACL on `/dev/bus/usb/…`, so any of their processes (a browser, an extension, a
malicious script) could silently capture a fingerprint on the next swipe.

Rule chain: `60-fido-id.rules` sets `ID_SMARTCARD_READER=1` (class 0x0B interface)
→ `70-uaccess.rules` adds the `uaccess` tag → `73-seat-late.rules` (`TAG=="uaccess"`)
runs the `uaccess` builtin, which grants the ACL.

The rule `driver/69-brcmcv1-no-uaccess.rules` clears `ID_SMARTCARD_READER` for
this device **before** `70-uaccess`, so the tag is never added. Root access
remains, used by `fprintd` and `pcscd`. The rule is installed by `./install.sh`.

**Why not `TAG-="uaccess"`** (first version, `72-…`): udev tags are "sticky".
`TAG-=` removes the tag only from `CURRENT_TAGS`, while `TAG==` in `73-seat-late`
matches every tag set during the event (`TAGS`). The ACL was granted despite the
rule, even after re-adding the device. Verified on hardware (2026-12-06).

After the rule is first installed, **reboot once**. The `uaccess` tag set at boot
stays in the udev database until the device is really removed (an internal
reader cannot be unplugged). Neither a `change` event nor toggling
`/sys/bus/usb/devices/…/authorized` 0 → 1 (tested) removes it, and `73-seat-late`
recreates the ACL from it. Until the reboot, `install.sh` removes the ACL
(`setfacl -b`). `./install.sh status` shows in the `access:` line whether the
user account has access, and warns about a stale tag.

Check:

```bash
getfacl /dev/bus/usb/$(lsusb -d 0a5c:5801 | awk '{print $2"/"substr($4,1,3)}')
```

With the rule active there should be no `user:<your account>:rw-` entry.

### Matching on the host

The image goes into the memory of the `fprintd` process (root), where
`libfprint` extracts minutiae. Only the template (minutiae) is stored, in
`/var/lib/fprint/<user>/…`, readable by root only. A photo of the finger cannot
be rebuilt from minutiae, but they are biometric data and must be protected like
a password. This is the standard model for all image sensors supported by `libfprint`.

### A better option for the future: matching inside the chip

The chip has `cv_fingerprint_enroll` / `verify` / `identify` commands
(0x20 / 0x21 / 0x2F). The template would then be created and compared inside the
chip, and the image would never leave the reader. For now enroll returns status
0xd (it probably needs authorization lists or object attributes). This is a separate, larger piece of work.

## Handling fingerprint data in this project

- Test captures made during development were deleted (`shred`); none are part
  of this repository.
- The tools (`tools/`) print at most the size of the image data. `fptest.py`
  keeps templates in memory only.
- **Never add** images, FIR records, capture logs containing parameter data or
  templates to the repository or the documentation. `.gitignore` excludes common
  image and binary extensions as a safety net.

## Recommendations

1. Install the udev rule (`./install.sh`) and reboot once.
2. A fingerprint is convenience, not strong authentication: it cannot be
   changed, and a swipe sensor is easier to fool than modern sensors with
   anti-spoofing. Use a password for disk encryption unlocking.
3. Disk encryption (LUKS) protects `/var/lib/fprint` if the laptop is stolen.
