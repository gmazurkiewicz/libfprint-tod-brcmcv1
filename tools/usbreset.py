# SPDX-License-Identifier: LGPL-2.1-or-later
import ctypes as C
lib = C.CDLL("libusb-1.0.so.0")
lib.libusb_open_device_with_vid_pid.restype = C.c_void_p
lib.libusb_open_device_with_vid_pid.argtypes = [C.c_void_p, C.c_uint16, C.c_uint16]
lib.libusb_reset_device.argtypes = [C.c_void_p]; lib.libusb_close.argtypes = [C.c_void_p]
lib.libusb_error_name.restype = C.c_char_p
lib.libusb_init(None)
h = lib.libusb_open_device_with_vid_pid(None, 0x0a5c, 0x5801)
print("open", bool(h)); rc = lib.libusb_reset_device(h); print("reset:", lib.libusb_error_name(rc).decode())
lib.libusb_close(h)
