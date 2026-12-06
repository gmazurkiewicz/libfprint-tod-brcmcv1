# Broadcom ControlVault 1 protocol (USB 0a5c:5801)

Specification of the protocol, confirmed on hardware
(Latitude E7440, firmware CV 1.0.235). Multi-byte fields are little endian
unless stated otherwise. Implementations: `tools/cvlib.py` (Python) and
`driver/cvproto.c` (C).

## USB transport

- Interface 0 (must be claimed: `claim_interface(0)`; the kernel binds no driver to it).
- **Command:** the whole struct in one bulk OUT transfer to EP `0x01`.
- **Reply ready:** interrupt IN on EP `0x85`, 8 B, e.g. `00 00 00 00 6c 01 00 00`,
  where the second word is the reply length.
- **Reply:** bulk IN from EP `0x81`, read until the length in the header is reached
  (up to ~0x18100 B with a fingerprint image).
- No extra USB framing.

## Frame header (0x2C bytes)

| Offset | Type | Field | Notes |
|---|---|---|---|
| 0x00 | u32 | transportType | always 1 |
| 0x04 | u32 | transportLen | length of the whole frame |
| 0x08 | u16 | commandID | `CV_CMD_*`; 1 when replying to a prompt |
| 0x0A | u16 | flags | see below |
| 0x0C | u32 | version | always 1 |
| 0x10 | u32 | hSession | session handle |
| 0x14 | u32 | returnStatus | 0 in a command; status or prompt code in a reply |
| 0x18 | 16 B | IV | random when the frame is encrypted; zeros otherwise |
| 0x28 | u32 | parameterBlobLen | length of the parameter list (before encryption) |
| 0x2C | … | parameters | plain or encrypted |

### Flags

| Bit | Meaning |
|---|---|
| 0x0001 | frame is encrypted |
| 0x0002 | command with callback (the chip will send prompts) |
| 0x0004 | 32-bit host on a 64-bit OS (0 for us) |
| 0x0040 | always set by the host |
| 0x0180 | kind of frame from the chip: `(flags >> 7) & 3` |
| 0x0200 | from session options (bit 3), not examined |

Kind of frame from the chip:

| Kind | flags & 0x180 | Meaning |
|---|---|---|
| 2 | 0x100 | final result |
| 1 | 0x080 | callback/prompt (e.g. "swipe finger") or a request to the host |
| 0 | 0x000 | intermediate frame; final if status = 0x50 |

Final replies typically have flags `0x0141` (encrypted, final) or `0x0143`
(with callback).

## Parameter list

Consecutive entries:

```
u32 type
u32 len
u8  data[len]   // omitted for type 3; zero-padded to a multiple of 4
```

| type | Meaning |
|---|---|
| 0 | value (usually u32; sometimes 1 byte, e.g. capture mode) |
| 1 | buffer |
| 2 | buffer (attributes, authorization lists) |
| 3 | output only: `len` = size of the buffer the host prepared for the result |

In a reply the list holds the output parameters in the same format.

## Secure session (RSA mode)

1. **0x23 GET_PUBKEY** (plain, flags `0x41`, hSession 0). Raw parameters, no list:
   `nonce_h1[20] ‖ u32 mode` (mode 0 = RSA, 1 = Suite B). parameterBlobLen = 0x18.
2. **Reply** (status 0, 0x140 B): `modulus[256]` (RSA-2048, **little endian**),
   …, `nonce_cv[20]` @ 0x128. The header carries a temporary hSession.
3. The host picks a random `nonce_h2[20]`.
4. **AES-128 key** = `SHA1(nonce_cv ‖ nonce_h2)[0:16]`.
5. **0x24 SS_FINISH** (plain, flags `0x41`, hSession from step 2):
   `RSA-PKCS#1v1.5(e = 65537, nonce_h2)`, 256 B, bytes **reversed** (little endian).
6. Reply status 0; the hSession in the header is the secure session handle.

`nonce_h1` does not enter the key. The host does not check a signature on the
chip's key, and the chip does not authenticate the host.

Suite B mode (ECDH P-256 with a persistent host key in the NCrypt store,
`NCryptDeriveKey "HMAC"`) exists in the driver but is not implemented here.

## Encryption of commands and replies

- **HMAC key** (constant) = `SHA1("CV secure session blob\0")` (23 bytes including the NUL).
- **Counter** u32: 0 after `cv_open`, +1 after every completed call
  (the same value for a command and its reply).

Command:

```
hdr   = header with flags |= 1, random IV, transportLen and parameterBlobLen = len(params)
mac   = HMAC-SHA1(key_hmac, hdr[0:0x2C] ‖ params ‖ u32 counter)
pt    = params ‖ mac, zero-padded to 16 B, + a full PKCS#7 block (16 × 0x10)
frame = hdr ‖ AES-128-CBC(key_aes, IV, pt)
transportLen = 0x2C + len(pt)
```

Reply: AES-CBC decryption with the IV from the reply header, strip PKCS#7,
`params = pt[0:parameterBlobLen]`, `mac = pt[parameterBlobLen:+20]`, check the
HMAC over the reply header, the parameters and the counter. Confirmed on hardware.

A reply without a body (transportLen = 0x2C, e.g. `cv_close`) is not decrypted.

## Prompts (callbacks)

When a command has flag 0x0002 the chip sends kind-1 frames with a code in the
status field. The host sends back **the same frame** with `commandID = 1` and its
verdict in the status field:

| Verdict | Meaning |
|---|---|
| 0 | continue |
| 0x2F | cancel (CV_CANCELLED_BY_USER) |

The host then reads the next frame (interrupt + bulk). Kind-0 frames are echoed
the same way, with the status unchanged. Prompts arrive in plain text (not encrypted).

Prompt codes during capture:

| Code | Meaning |
|---|---|
| 0x40000 | ready, swipe finger |
| 0x4000c | still waiting (every ~200 ms) |
| 0x10000 | finger processed / capture ending |

**Note:** interrupting the host during a capture leaves the chip busy (the next
bulk write times out). A USB reset and some waiting help; always end a capture
with verdict 0x2F.

## Command numbers

✅ = verified on hardware.

| ID | Function | Status |
|---|---|---|
| 0x01 | reply to a prompt (host → chip only) | ✅ |
| 0x02 | cv_open | ✅ |
| 0x03 | cv_open_remote | |
| 0x04 | cv_close | ✅ |
| 0x06 | cv_init | |
| 0x07 | cv_get_status(hSession, type) | ✅ |
| 0x08 | cv_set_config | |
| 0x09 / 0x0A | cv_create_object / cv_delete_object | |
| 0x0B / 0x0C | cv_set_object / cv_get_object | |
| 0x0D | cv_enumerate_objects | |
| 0x0E / 0x0F / 0x10 | duplicate / import / export object | |
| 0x14 | cv_get_random | |
| 0x15–0x1C | encrypt, decrypt, hmac, hash, hash_object, genkey, sign, verify | |
| 0x20 | cv_fingerprint_enroll | returns 0xd |
| 0x21 / 0x72 | cv_fingerprint_verify (/ w_hash) | |
| 0x23 / 0x24 | secure session: get pubkey / finish | ✅ |
| 0x2E | cv_fingerprint_capture | |
| 0x2F / 0x73 | cv_fingerprint_identify (/ w_hash) | |
| 0x31 | cv_fingerprint_test | |
| 0x32 | cv_fingerprint_calibrate | |
| 0x33 / 0x34 | cv_bind / cv_bind_challenge | |
| 0x35 | cv_identify_user | |
| 0x36 | cv_flash_update (**do not use**) | |
| 0x39 | cv_get_ush_ver | ✅ |
| 0x41 | cv_enable_fingerprint | |
| 0x4B / 0x4C | reboot to SBI / USH (**do not use**) | |
| 0x5C | cv_fingerprint_capture_wbf | ✅ |
| 0x5D | cv_fingerprint_reset | |
| 0x68 | cv_fingerprint_capture_cancel | |
| 0x6A | cv_fingerprint_create_feature_set | |
| 0x6E / 0x6F | commit_enrollment / create_template | |

Entries without ✅ have not been tested; for variants (remote, w_hash) the
mapping may be uncertain.

## Commands in detail

### cv_open (0x02)

Input: `[0: u32 options] [1: appID] [1: userID] [1: objAuth] [3: len 4]`,
hSession = secure session handle. Output: `[0: u32 hSession]`.

Working values: options `5` (open) or `0x35` (capture), appID = 10 B
`00 00 00 0b 00 00 00 00 00 00`, userID = 11 zero bytes, empty objAuth.
Options bit 0 =
secure session (required).

### cv_close (0x04)

Input: `[0: u32 hSession]`. Reply has no body.

### cv_get_ush_ver (0x39)

Input: `[0: u32 0]`. Output: `[1: text]` (~930 B), lines `KEY:value`
(`USH_CHIPID`, `USH_CV_VER`, `USH_FP_VALIDITY_5111_VER`, `USH_BUILD_TIME`…).

### cv_get_status (0x07)

Input: `[0: u32 hSession] [0: u32 type]`. Observed: type 0 → 2, 1 → 0,
2 → 16 B, 3 → status 0x4F, 4 → 1000, 5 → 5000, 6 → 1 B `01`, 7 → 0x346dc.
Meaning of the types unknown.

### cv_fingerprint_capture_wbf (0x5C)

Input (callback flag set):

```
[0: u32 hSession]
[0: len 1, 0x01]        mode
[2: empty]              attributes
[2: empty]              authorization lists
[3: len 0x18080]        image buffer
```

Result (status 0): `[3: FIR record] [0: u32 0]`. Status 0x2F after cancellation.
Open the session with options 0x35.

### cv_fingerprint_enroll (0x20) – not working

Input: `[0: hSession] [2: attributes] [2: authorization lists] [3: template size]`.
With empty attributes and lists the chip returns status 0xd.

## Image format: ANSI/INCITS 381-2004 (big endian)

| Offset | Field | Value from the chip |
|---|---|---|
| 0 | `"FIR\0"` | |
| 4 | version `"010\0"` | |
| 8 | record length (6 B) | 66,850 for 200×334 |
| 14 | CBEFF product ID | `00280401` |
| 20 | acquisition level | 0x001e |
| 22 | number of fingers | 1 |
| 24/26 | scan resolution H/V | 500/500 |
| 28/30 | image resolution H/V | 500/500 |
| 32 | depth | 8 |
| 33 | compression | 0 (none) |
| 36 | finger block length (4 B) | |
| 43 | quality | 254 |
| 45 | width (2 B) | 200 |
| 47 | height (2 B) | variable (e.g. 334) |
| 50 | pixels | w × h, 8 bit, dark = ridges |

## Status codes (observed)

| Code | Context | Meaning |
|---|---|---|
| 0x00 | everywhere | success |
| 0x0D | enroll 0x20 | error (probably parameters/authorization) |
| 0x2F | capture | cancelled |
| 0x34 | enroll/capture | treat as success |
| 0x4F | get_status type 3 | error |
| 0x50 | kind-0 frame | final |
| 0x70 / 0x71 | any | anti-hammering: the host waits (time from registry) and retries |
| 0x20002–0x20004 | any | PIN request (not examined) |
| 0x80000+ | host | host library errors (e.g. 0x80001 out of memory, 0x80006 crypto) |
