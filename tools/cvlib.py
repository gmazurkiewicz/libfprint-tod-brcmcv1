#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later
"""Prototype host library for Broadcom ControlVault 1 (0a5c:5801).

Protocol specification: docs/protocol.md.
"""
import ctypes as C
import hashlib
import hmac
import os
import struct

from cryptography.hazmat.primitives import padding as sympad
from cryptography.hazmat.primitives.asymmetric import padding as asympad
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicNumbers
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

VID, PID = 0x0A5C, 0x5801
EP_OUT, EP_IN, EP_INT = 0x01, 0x81, 0x85
HDR = struct.Struct("<IIHHIII16sI")  # 0x2C bytes
HMAC_KEY = hashlib.sha1(b"CV secure session blob\0").digest()

FLAG_SECURE = 0x0001
FLAG_CALLBACK = 0x0002
FLAG_HOST_REQ_MASK = 0x0180

PT_VALUE, PT_BUF, PT_OUT = 0, 1, 3
CV_CANCEL = 0x2F


class CVError(Exception):
    pass


# ---------------------------------------------------------------- USB layer
class USB:
    def __init__(self, debug=False):
        self.debug = debug
        lib = C.CDLL("libusb-1.0.so.0")
        lib.libusb_open_device_with_vid_pid.restype = C.c_void_p
        lib.libusb_open_device_with_vid_pid.argtypes = [C.c_void_p, C.c_uint16, C.c_uint16]
        lib.libusb_claim_interface.argtypes = [C.c_void_p, C.c_int]
        lib.libusb_release_interface.argtypes = [C.c_void_p, C.c_int]
        lib.libusb_bulk_transfer.argtypes = [C.c_void_p, C.c_ubyte, C.c_void_p, C.c_int,
                                             C.POINTER(C.c_int), C.c_uint]
        lib.libusb_interrupt_transfer.argtypes = lib.libusb_bulk_transfer.argtypes
        lib.libusb_close.argtypes = [C.c_void_p]
        lib.libusb_error_name.restype = C.c_char_p
        self.lib = lib
        lib.libusb_init(None)
        self.h = lib.libusb_open_device_with_vid_pid(None, VID, PID)
        if not self.h:
            raise CVError("cannot open device")
        rc = lib.libusb_claim_interface(self.h, 0)
        if rc:
            raise CVError(f"claim failed: {lib.libusb_error_name(rc).decode()}")

    def close(self):
        self.lib.libusb_release_interface(self.h, 0)
        self.lib.libusb_close(self.h)

    def _x(self, ep, data=None, size=4096, timeout=5000, intr=False):
        fn = self.lib.libusb_interrupt_transfer if intr else self.lib.libusb_bulk_transfer
        buf = C.create_string_buffer(data, len(data)) if data else C.create_string_buffer(size)
        n = C.c_int(0)
        rc = fn(self.h, ep, buf, len(data) if data else size, C.byref(n), timeout)
        return rc, buf.raw[: n.value]

    def write(self, data):
        if self.debug:
            print(f"  >> {len(data)} B {data[:0x2c].hex()}")
        rc, _ = self._x(EP_OUT, data)
        if rc:
            raise CVError(f"bulk write: {self.lib.libusb_error_name(rc).decode()}")

    def wait_int(self, timeout=5000):
        rc, b = self._x(EP_INT, size=16, timeout=timeout, intr=True)
        if rc:
            raise CVError(f"interrupt: {self.lib.libusb_error_name(rc).decode()}")
        return b

    def read(self, timeout=5000):
        resp = b""
        while True:
            rc, chunk = self._x(EP_IN, size=0x19000, timeout=timeout)
            if rc:
                raise CVError(f"bulk read: {self.lib.libusb_error_name(rc).decode()}")
            resp += chunk
            if len(resp) >= 8 and len(resp) >= struct.unpack_from("<I", resp, 4)[0]:
                break
        if self.debug:
            print(f"  << {len(resp)} B {resp[:0x2c].hex()}")
        return resp


# ---------------------------------------------------------------- helpers
def pack_params(params):
    """params: list of (type, bytes). Each -> u32 type, u32 len, data padded to 4."""
    out = b""
    for t, data in params:
        out += struct.pack("<II", t, len(data))
        if t != PT_OUT:
            out += data + b"\0" * (-len(data) % 4)
    return out


def unpack_params(blob):
    res = []
    off = 0
    while off + 8 <= len(blob):
        t, ln = struct.unpack_from("<II", blob, off)
        off += 8
        if t not in (0, 1, 2, 3):
            break
        res.append((t, blob[off:off + ln]))
        off += ln + (-ln % 4)
    return res


def u32(v):
    return (PT_VALUE, struct.pack("<I", v))


def buf(b):
    return (PT_BUF, b)


class Response:
    def __init__(self, raw, params_blob):
        (self.ttype, self.tlen, self.cmd, self.flags, self.ver, self.session,
         self.status, self.iv, self.plen) = HDR.unpack_from(raw)
        self.raw = raw
        self.blob = params_blob

    @property
    def params(self):
        return unpack_params(self.blob)

    def __repr__(self):
        return (f"<Resp cmd={self.cmd:#x} flags={self.flags:#x} session={self.session:#x} "
                f"status={self.status:#x} plen={self.plen}>")


# ---------------------------------------------------------------- CV session
class CV:
    def __init__(self, debug=False):
        self.usb = USB(debug)
        self.debug = debug
        self.aes_key = None
        self.counter = 0
        self.ss_handle = 0      # handle from secure-session setup
        self.session = 0        # hSession from cv_open

    def close(self):
        self.usb.close()

    # -- crypto
    def _hmac(self, data):
        return hmac.new(HMAC_KEY, data, hashlib.sha1).digest()

    def _encrypt(self, header_wo_len, params):
        iv = os.urandom(16)
        mac_len = len(params) + 20
        body_len = mac_len + (-mac_len % 16) + 16
        tlen = 0x2C + body_len
        t, _, cmd, flags, ver, sess, st, _, _ = header_wo_len
        hdr = HDR.pack(t, tlen, cmd, flags, ver, sess, st, iv, len(params))
        mac = self._hmac(hdr + params + struct.pack("<I", self.counter))
        pt = params + mac
        pt += b"\0" * (-len(pt) % 16)
        p = sympad.PKCS7(128).padder()
        pt = p.update(pt) + p.finalize()
        enc = Cipher(algorithms.AES(self.aes_key), modes.CBC(iv)).encryptor()
        ct = enc.update(pt) + enc.finalize()
        assert len(ct) == body_len, (len(ct), body_len)
        return hdr + ct

    def _decrypt(self, raw):
        hdr = raw[:0x2C]
        _, tlen, cmd, flags, ver, sess, st, iv, plen = HDR.unpack(hdr)
        dec = Cipher(algorithms.AES(self.aes_key), modes.CBC(iv)).decryptor()
        pt = dec.update(raw[0x2C:tlen]) + dec.finalize()
        u = sympad.PKCS7(128).unpadder()
        pt = u.update(pt) + u.finalize()
        params, mac = pt[:plen], pt[plen:plen + 20]
        want = self._hmac(hdr + params + struct.pack("<I", self.counter))
        if not hmac.compare_digest(mac, want):
            raise CVError("response HMAC mismatch")
        return params

    # -- transport
    def transact(self, raw, on_status=None, timeout=5000):
        """Send a command and pump frames until the final result.

        Frame kind = (flags >> 7) & 3:
          2 -> final result; 1 -> callback/prompt from chip; 0 -> intermediate.
        For kinds 0/1 the host echoes the frame back with cmd = 1 and the
        callback's verdict in the status field, then reads the next frame.
        """
        import time
        deadline = time.monotonic() + max(timeout, 5000) / 1000.0
        cancel = False
        self.usb.write(raw)
        while True:
            try:
                self.usb.wait_int(timeout)
            except KeyboardInterrupt:
                cancel = True
                self.usb.wait_int(timeout)
            resp = self.usb.read(timeout)
            flags = struct.unpack_from("<H", resp, 10)[0]
            kind = (flags >> 7) & 3
            if kind == 2:
                return resp
            status = struct.unpack_from("<I", resp, 0x14)[0]
            if self.debug:
                print(f"  .. kind={kind} cmd={struct.unpack_from('<H', resp, 8)[0]:#x} "
                      f"status={status:#x}")
            if kind == 0 and status == 0x50:
                return resp
            verdict = status
            if kind == 1:
                verdict = on_status(status, resp) if on_status else 0
            if cancel or time.monotonic() > deadline:
                verdict = CV_CANCEL  # callback "cancelled by user"
                if self.debug:
                    print("  .. cancelling (0x2f)")
            reply = bytearray(resp)
            struct.pack_into("<H", reply, 8, 1)
            struct.pack_into("<I", reply, 0x14, verdict)
            self.usb.write(bytes(reply))

    def handle_host_request(self, resp):
        raise CVError(f"unhandled chip->host request: {resp[:0x40].hex()}")

    def call(self, cmd, params, session=None, secure=True, on_status=None, timeout=5000):
        blob = pack_params(params)
        sess = self.session if session is None else session
        flags = 0x40 | (FLAG_SECURE if secure else 0) | (FLAG_CALLBACK if on_status else 0)
        hdr = (1, 0, cmd, flags, 1, sess, 0, b"", 0)
        if secure:
            raw = self._encrypt(hdr, blob)
        else:
            raw = HDR.pack(1, 0x2C + len(blob), cmd, flags, 1, sess, 0,
                           b"\0" * 16, len(blob)) + blob
        resp = self.transact(raw, on_status, timeout)
        rflags = struct.unpack_from("<H", resp, 10)[0]
        if rflags & FLAG_SECURE and cmd != 4:
            pblob = self._decrypt(resp)
        else:
            plen = struct.unpack_from("<I", resp, 0x28)[0]
            pblob = resp[0x2C:0x2C + plen]
        self.counter += 1
        r = Response(resp, pblob)
        if self.debug:
            print("  ", r)
        return r

    # -- secure session (legacy RSA mode)
    def setup_secure_session(self):
        n1 = os.urandom(20)
        raw = HDR.pack(1, 0x44, 0x23, 0x41, 1, 0, 0, b"\0" * 16, 0x18) + n1 + struct.pack("<I", 0)
        resp = self.transact(raw)
        r = Response(resp, resp[0x2C:])
        if r.status:
            raise CVError(f"get pubkey failed: {r.status:#x}")
        pk = r.blob[: r.plen]
        modulus = int.from_bytes(pk[:256], "little")
        nonce_cv = pk[0x128:0x13C]
        nonce_h2 = os.urandom(20)
        pub = RSAPublicNumbers(65537, modulus).public_key()
        ct = pub.encrypt(nonce_h2, asympad.PKCS1v15())[::-1]  # chip expects little-endian
        self.aes_key = hashlib.sha1(nonce_cv + nonce_h2).digest()[:16]
        raw = HDR.pack(1, 0x2C + 0x100, 0x24, 0x41, 1, r.session, 0, b"\0" * 16, 0x100) + ct
        resp2 = self.transact(raw)
        r2 = Response(resp2, resp2[0x2C:])
        if r2.status:
            raise CVError(f"secure session finish failed: {r2.status:#x}")
        self.ss_handle = r2.session
        if self.debug:
            print(f"secure session ok, handle={self.ss_handle:#x}")
        return self.ss_handle

    # -- API
    def open(self, options=5, app_id=b"\0\0\0\x0b\0\0\0\0\0\0", user_id=b"\0" * 11):
        if options & 1 and self.aes_key is None:
            self.setup_secure_session()
        self.counter = 0
        r = self.call(0x02, [u32(options), buf(app_id), buf(user_id), buf(b""),
                             (PT_OUT, b"\0" * 4)],
                      session=self.ss_handle, secure=bool(options & 1))
        if r.status:
            raise CVError(f"cv_open failed: {r.status:#x}")
        ps = r.params
        if ps:
            self.session = struct.unpack("<I", ps[0][1][:4])[0]
        return r

    def close_session(self):
        r = self.call(0x04, [u32(self.session)])
        return r

    # -- fingerprint
    def fp_enroll(self, on_status, template_max=0x1000, timeout=30000):
        """cv_fingerprint_enroll (0x20): chip drives swipes, returns template + handle."""
        r = self.call(0x20, [u32(self.session), (2, b""), (2, b""),
                             (PT_OUT, b"\0" * template_max)],
                      on_status=on_status, timeout=timeout)
        return r

    def fp_capture_cancel(self):
        return self.call(0x68, [u32(self.session)])


if __name__ == "__main__":
    cv = CV(debug=True)
    try:
        r = cv.open()
        print("cv_open:", r, "session", hex(cv.session), r.params)
        print("cv_close:", cv.close_session())
    finally:
        cv.close()
