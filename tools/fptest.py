#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later
"""Exercise the brcmcv1 TOD driver through libfprint (no fprintd needed).

Usage:
  FP_TOD_DRIVERS_DIR=driver/build python3 tools/fptest.py open
  FP_TOD_DRIVERS_DIR=driver/build python3 tools/fptest.py enroll-verify

Privacy: no image or template is written to disk or printed.
"""
import sys

import gi

gi.require_version("FPrint", "2.0")
from gi.repository import FPrint, GLib  # noqa: E402


def find_dev(ctx):
    for d in ctx.get_devices():
        print(f"device: {d.get_driver()} / {d.get_name()} scan={d.get_scan_type().value_nick}")
        if d.get_driver() == "brcmcv1":
            return d
    sys.exit("brcmcv1 device not found")


def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else "open"
    ctx = FPrint.Context()
    dev = find_dev(ctx)
    dev.open_sync()
    print("opened")
    try:
        if mode == "enroll-verify":
            stages = dev.get_nr_enroll_stages()
            print(f"ENROLL: swipe your finger {stages} times")

            def progress(dev, stage, prnt, data, err):
                if err:
                    print(f"  stage {stage}: retry ({err.message})")
                else:
                    print(f"  stage {stage}/{stages} ok")

            tmpl = FPrint.Print.new(dev)
            tmpl.set_finger(FPrint.Finger.RIGHT_INDEX)
            prnt = dev.enroll_sync(tmpl, None, progress, None)
            print("enrolled")
            for i in range(3):
                print(f"VERIFY {i + 1}/3: swipe the same finger")
                try:
                    match, _ = dev.verify_sync(prnt, None, None, None)
                    print("  MATCH" if match else "  no match")
                except GLib.Error as e:
                    print("  error:", e.message)
    finally:
        dev.close_sync()
        print("closed")


if __name__ == "__main__":
    main()
