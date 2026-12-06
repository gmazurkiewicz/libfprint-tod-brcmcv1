# SPDX-License-Identifier: LGPL-2.1-or-later
project('libfprint-tod-brcmcv1', 'c',
  version: '0.1.0',
  license: 'LGPL-2.1-or-later',
  meson_version: '>= 0.60',
  default_options: ['c_std=gnu11', 'warning_level=2', 'buildtype=debugoptimized'])

tod_dep = dependency('libfprint-2-tod-1')
gusb_dep = dependency('gusb')
gmodule_dep = dependency('gmodule-2.0')
gio_dep = dependency('gio-2.0')
crypto_dep = dependency('libcrypto', version: '>= 3.0')

add_project_arguments('-Wno-unused-parameter', language: 'c')

drivers_dir = get_option('drivers_dir')
if drivers_dir == ''
  drivers_dir = tod_dep.get_variable(pkgconfig: 'tod_driversdir')
endif

shared_module('fprint-tod-brcmcv1',
  'brcmcv1.c', 'cvproto.c',
  dependencies: [tod_dep, gusb_dep, gmodule_dep, gio_dep, crypto_dep],
  name_prefix: 'lib',
  install: true,
  install_dir: drivers_dir)

# Unit tests for the frame/record parsers (no hardware needed): meson test -C build
test('cvproto',
  executable('test-cvproto', 'tests/test-cvproto.c',
    dependencies: [gusb_dep, gio_dep, crypto_dep],
    include_directories: include_directories('.'),
    build_by_default: false))
