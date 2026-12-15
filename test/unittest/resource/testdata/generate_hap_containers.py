#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# Copyright (C) 2026 Huawei Device Co., Ltd.
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""Generate hap-series demo containers with an uncompressed (STORED) native library.

Purpose:
  hiperf symbol resolution self-test resource. Reproduces the CompressNativeLibs
  layout used by hap/hsp/hqf packages: the .so is embedded as a STORED
  (uncompressed) zip entry, so a process can mmap it directly and
  /proc/<pid>/maps shows it as "container!libs/arm64-v8a/libdemo.so".

Layout note:
  Files are written into "data/storage/" below the testdata root, so the
  deployed path contains the "/data/storage/" substring required by
  CompressHapElfFactory (faultloggerd dfx_define.h SANDBOX_FILE_PATH_PREFIX),
  and the test reaches them with the "/proc/self/cwd/" prefix required by
  ElfFileSymbols::CreateElfFile.

Usage:
  python3 generate_hap_containers.py [output_dir] [so_path]

Outputs demo.hap / demo.hsp / demo.hqf and demo.meta (embedded elf offset and
size, shared by the three containers) in output_dir
(default: <script_dir>/data/storage).

Note: the entry data is page aligned with a padded local header extra field
(the zipalign approach), because CompressHapElfFactory mmaps the embedded elf
directly at the entry data offset.
"""
import os
import struct
import sys
import zipfile

CONTAINER_NAMES = ("demo.hap", "demo.hsp", "demo.hqf")
ENTRY_NAME = "libs/arm64-v8a/libdemo.so"
META_NAME = "demo.meta"
PAGE_SIZE = 4096


def entry_data_offset(archive_path):
    """Locate the data offset of the single stored entry (local header + name + extra)."""
    with open(archive_path, "rb") as archive:
        header = archive.read(30)
    if len(header) != 30 or header[:4] != b"PK\x03\x04":
        return None
    name_len, extra_len = struct.unpack("<HH", header[26:30])
    return 30 + name_len + extra_len


def make_container(path, so_data):
    with zipfile.ZipFile(path, "w") as archive:
        entry = zipfile.ZipInfo(ENTRY_NAME)
        entry.compress_type = zipfile.ZIP_STORED
        header_size = 30 + len(ENTRY_NAME)
        pad = (PAGE_SIZE - header_size % PAGE_SIZE) % PAGE_SIZE
        entry.extra = b"\x00" * pad
        archive.writestr(entry, so_data)
    offset = entry_data_offset(path)
    if offset is None or offset % PAGE_SIZE != 0:
        raise RuntimeError("entry data is not page aligned in %s" % path)
    print("generated %s (%d bytes, entry %s STORED at offset %d)" %
          (path, os.path.getsize(path), ENTRY_NAME, offset))
    return offset


def main():
    script_dir = os.path.dirname(os.path.abspath(__file__))
    out_dir = sys.argv[1] if len(sys.argv) > 1 else os.path.join(script_dir, "data", "storage")
    so_path = sys.argv[2] if len(sys.argv) > 2 else os.path.join(script_dir, "symbols_file_test_elf64")
    if not os.path.isfile(so_path):
        print("so file not found: %s" % so_path)
        return 1
    with open(so_path, "rb") as so_file:
        so_data = so_file.read()
    if not so_data.startswith(b"\x7fELF"):
        print("not an ELF file: %s" % so_path)
        return 1
    os.makedirs(out_dir, exist_ok=True)
    offsets = {name: make_container(os.path.join(out_dir, name), so_data)
               for name in CONTAINER_NAMES}
    if len(set(offsets.values())) != 1:
        print("container layouts differ, please check: %s" % offsets)
        return 1
    meta_path = os.path.join(out_dir, META_NAME)
    with open(meta_path, "w") as meta:
        meta.write("%d %d\n" % (offsets[CONTAINER_NAMES[0]], len(so_data)))
    print("wrote %s (offset %d, size %d)" %
          (meta_path, offsets[CONTAINER_NAMES[0]], len(so_data)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
