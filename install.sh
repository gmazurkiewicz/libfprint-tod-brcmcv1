#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
# Build and install (or update / remove) the brcmcv1 libfprint TOD driver
# for the Broadcom ControlVault 1 fingerprint reader (USB 0a5c:5801).
#
# Usage:
#   ./install.sh            build + install/update (asks for sudo)
#   ./install.sh build      only build (no sudo)
#   ./install.sh uninstall  remove the module and the udev rule
#   ./install.sh status     show what is installed
#
# Run as your normal user; sudo is used only for the system-wide steps.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
SRC="$ROOT/driver"
BUILD="$SRC/build"
MODULE="libfprint-tod-brcmcv1.so"
RULE="69-brcmcv1-no-uaccess.rules"
RULE_DST="/etc/udev/rules.d/$RULE"
# Earlier version of the rule (ran too late to stop the uaccess ACL).
LEGACY_RULE="/etc/udev/rules.d/72-brcmcv1-no-uaccess.rules"

die() { echo "error: $*" >&2; exit 1; }
info() { echo "==> $*"; }

drivers_dir() {
    pkg-config --variable=tod_driversdir libfprint-2-tod-1 2>/dev/null \
        || echo "/usr/lib/x86_64-linux-gnu/libfprint-2/tod-1"
}

check_deps() {
    local missing=()
    for b in meson ninja pkg-config cc; do
        command -v "$b" >/dev/null || missing+=("$b")
    done
    for p in libfprint-2-tod-1 gusb libcrypto gmodule-2.0; do
        pkg-config --exists "$p" || missing+=("$p (pkg-config)")
    done
    if ((${#missing[@]})); then
        echo "Missing: ${missing[*]}" >&2
        echo "Install with:" >&2
        echo "  sudo apt install meson ninja-build libfprint-2-tod-dev libglib2.0-dev libgusb-dev libssl-dev" >&2
        exit 1
    fi
}

do_build() {
    [[ $EUID -ne 0 ]] || die "run as your normal user, not root (sudo is used when needed)"
    check_deps
    if [[ -f "$BUILD/build.ninja" ]]; then
        meson setup --reconfigure "$BUILD" "$SRC" >/dev/null
    else
        meson setup "$BUILD" "$SRC" >/dev/null
    fi
    ninja -C "$BUILD"
    nm -D --defined-only "$BUILD/$MODULE" | grep -q fpi_tod_shared_driver_get_type \
        || die "built module lacks the TOD entry point"
    info "built $BUILD/$MODULE"
}

restart_fprintd() {
    # fprintd is D-Bus activated; stopping it makes the next client load the new module.
    if systemctl is-active --quiet fprintd; then
        info "stopping fprintd (it restarts on demand)"
        sudo systemctl stop fprintd
    fi
}

reader_sysfs() {
    local d
    for d in /sys/bus/usb/devices/*; do
        [[ -f "$d/idVendor" && "$(cat "$d/idVendor")" == 0a5c && "$(cat "$d/idProduct")" == 5801 ]] \
            && echo "$d"
    done
}

user_has_access() {
    local d node
    for d in $(reader_sysfs); do
        node="/dev/bus/usb/$(printf '%03d/%03d' "$(cat "$d/busnum")" "$(cat "$d/devnum")")"
        [[ -r "$node" && -w "$node" ]] && return 0
    done
    return 1
}

reload_udev() {
    sudo udevadm control --reload
    sudo udevadm trigger --action=change --subsystem-match=usb --attr-match=idVendor=0a5c || true
    sudo udevadm settle || true
    # udev tags are sticky: the "uaccess" tag set at boot (before the rule
    # existed) stays in the udev database until the device is really removed,
    # i.e. until reboot, and 73-seat-late.rules re-applies the user ACL from it.
    # Drop the ACL now; the reboot makes it permanent.
    local d node
    for d in $(reader_sysfs); do
        node="/dev/bus/usb/$(printf '%03d/%03d' "$(cat "$d/busnum")" "$(cat "$d/devnum")")"
        info "removing user ACLs from $node"
        sudo setfacl -b "$node" || true
    done
}

sticky_uaccess() {
    local d
    for d in $(reader_sysfs); do
        udevadm info -q property -p "$d" | grep -q '^TAGS=.*:uaccess:' && return 0
    done
    return 1
}

do_install() {
    do_build
    local dst
    dst="$(drivers_dir)"
    local old_sum new_sum
    new_sum="$(sha256sum "$BUILD/$MODULE" | cut -d' ' -f1)"
    old_sum="$( [[ -f "$dst/$MODULE" ]] && sha256sum "$dst/$MODULE" | cut -d' ' -f1 || echo none)"

    if [[ "$old_sum" == "$new_sum" ]]; then
        info "module already up to date in $dst"
    else
        info "installing module to $dst"
        sudo install -d -m 755 "$dst"
        # Write next to the target then rename, so a running fprintd never
        # sees a half-written file.
        sudo install -m 644 "$BUILD/$MODULE" "$dst/.$MODULE.new"
        sudo mv -f "$dst/.$MODULE.new" "$dst/$MODULE"
    fi

    if [[ -f "$LEGACY_RULE" ]]; then
        info "removing old udev rule $LEGACY_RULE"
        sudo rm -f "$LEGACY_RULE"
    fi
    if ! cmp -s "$SRC/$RULE" "$RULE_DST" 2>/dev/null; then
        info "installing udev rule $RULE_DST (removes raw user access to the sensor)"
        sudo install -m 644 "$SRC/$RULE" "$RULE_DST"
        reload_udev
    elif user_has_access; then
        info "your account still has raw access to the sensor; re-applying udev rule"
        reload_udev
    fi
    if user_has_access; then
        echo "warning: $USER still has raw USB access to the sensor; reboot to apply the udev rule" >&2
    elif sticky_uaccess; then
        echo "note: user ACL removed; reboot once so it does not come back (stale udev tag)" >&2
    fi

    restart_fprintd
    info "done. Test with: fprintd-enroll  /  fprintd-verify"
}

do_uninstall() {
    local dst
    dst="$(drivers_dir)"
    if [[ -f "$dst/$MODULE" ]]; then
        info "removing $dst/$MODULE"
        sudo rm -f "$dst/$MODULE"
    fi
    if [[ -f "$RULE_DST" || -f "$LEGACY_RULE" ]]; then
        info "removing $RULE_DST"
        sudo rm -f "$RULE_DST" "$LEGACY_RULE"
        reload_udev
    fi
    restart_fprintd
    echo "Note: enrolled prints stay in /var/lib/fprint; remove them with fprintd-delete \"\$USER\"."
}

do_status() {
    local dst
    dst="$(drivers_dir)"
    if [[ -f "$dst/$MODULE" ]]; then
        echo "module:   $dst/$MODULE ($(stat -c '%y' "$dst/$MODULE" | cut -d. -f1))"
        if [[ -f "$BUILD/$MODULE" ]] && cmp -s "$BUILD/$MODULE" "$dst/$MODULE"; then
            echo "          matches local build"
        else
            echo "          differs from local build (run ./install.sh to update)"
        fi
    else
        echo "module:   not installed"
    fi
    [[ -f "$RULE_DST" ]] && echo "udev:     $RULE_DST" || echo "udev:     rule not installed"
    if user_has_access; then echo "access:   WARNING: $USER has raw USB access to the sensor"; else echo "access:   root only"; fi
    if sticky_uaccess; then echo "          stale uaccess udev tag present: reboot once to clear it"; fi
    if lsusb -d 0a5c:5801 >/dev/null 2>&1; then echo "device:   present"; else echo "device:   not found"; fi
    echo "fprintd:  $(systemctl is-active fprintd 2>/dev/null || true)"
}

case "${1:-install}" in
    install|update) do_install ;;
    build) do_build ;;
    uninstall|remove) do_uninstall ;;
    status) do_status ;;
    *) die "unknown command '$1' (install | build | uninstall | status)" ;;
esac
