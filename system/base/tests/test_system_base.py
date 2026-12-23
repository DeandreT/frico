# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Strictly offline isolated unit tests for ``frico_system_base`` using synthetic archives only."""

from __future__ import annotations

import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest
from typing import Any

from compression import zstd

from frico_system_base import (
    BaseBuildError,
    BaseSafetyError,
    BaseVerifyError,
    PROFILE_MINIMAL,
    PROFILE_XR_EXTENDED,
    build_clean_base,
    check_merged_viability,
    plan_clean_base,
    verify_clean_base,
)
from frico_system_base.cli import main as cli_main
from frico_system_base.safety import check_clean_entry_policy


def _make_minimal_aarch64_elf(
    *,
    interp: str | None = None,
    needed: tuple[str, ...] = (),
    build_id: bytes | None = None,
) -> bytes:
    """Create a tiny valid little-endian ELF64 AArch64 binary with PT_LOAD, PT_INTERP, PT_NOTE, SHT_DYNAMIC."""
    # Layout:
    #   0x0000: ELF64 header (64 B)
    #   0x0040: Program headers (up to 3 x 56 B = 168 B -> ends 0x00E8)
    #   0x0100: .interp (optional)
    #   0x0180: .note.gnu.build-id (optional)
    #   0x0200: .dynstr
    #   0x0300: .dynamic
    #   0x0480: .shstrtab
    #   0x0500: Section headers (4 x 64 B = 256 B)
    buf = bytearray(0x0600)

    phdrs: list[bytes] = []
    # PT_LOAD (align 4096)
    phdrs.append(struct.pack("<IIQQQQQQ", 1, 5, 0, 0x400000, 0x400000, 0x0600, 0x0600, 4096))

    if interp is not None:
        interp_b = interp.encode("utf-8") + b"\x00"
        buf[0x0100 : 0x0100 + len(interp_b)] = interp_b
        phdrs.append(
            struct.pack("<IIQQQQQQ", 3, 4, 0x0100, 0x400100, 0x400100, len(interp_b), len(interp_b), 1)
        )

    if build_id is not None:
        name_b = b"GNU\x00"
        note_blob = struct.pack("<III", len(name_b), len(build_id), 3) + name_b + build_id
        while len(note_blob) % 4:
            note_blob += b"\x00"
        buf[0x0180 : 0x0180 + len(note_blob)] = note_blob
        phdrs.append(
            struct.pack("<IIQQQQQQ", 4, 4, 0x0180, 0x400180, 0x400180, len(note_blob), len(note_blob), 4)
        )

    # .dynstr at 0x0200
    dynstr = bytearray(b"\x00")
    dyn_entries = bytearray()
    for lib in needed:
        off = len(dynstr)
        dynstr.extend(lib.encode("utf-8") + b"\x00")
        dyn_entries.extend(struct.pack("<qQ", 1, off))  # DT_NEEDED
    dyn_entries.extend(struct.pack("<qQ", 0, 0))  # DT_NULL
    buf[0x0200 : 0x0200 + len(dynstr)] = dynstr
    buf[0x0300 : 0x0300 + len(dyn_entries)] = dyn_entries

    # .shstrtab at 0x0480
    shstr = b"\x00.dynstr\x00.dynamic\x00.shstrtab\x00"
    buf[0x0480 : 0x0480 + len(shstr)] = shstr

    # Section headers at 0x0500: [0]=NULL, [1]=.dynstr, [2]=.dynamic, [3]=.shstrtab
    shdrs = [
        struct.pack("<IIQQQQIIQQ", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
        struct.pack("<IIQQQQIIQQ", 1, 3, 2, 0, 0x0200, len(dynstr), 0, 0, 1, 0),
        struct.pack("<IIQQQQIIQQ", 9, 6, 3, 0, 0x0300, len(dyn_entries), 1, 0, 8, 16),
        struct.pack("<IIQQQQIIQQ", 18, 3, 0, 0, 0x0480, len(shstr), 0, 0, 1, 0),
    ]
    for i, ph in enumerate(phdrs):
        buf[0x0040 + i * 56 : 0x0040 + (i + 1) * 56] = ph
    for i, sh in enumerate(shdrs):
        buf[0x0500 + i * 64 : 0x0500 + (i + 1) * 64] = sh

    # ELF64 header
    e_ident = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        e_ident,
        3,  # ET_DYN
        183,  # EM_AARCH64
        1,  # EV_CURRENT
        0,
        0x0040,  # e_phoff
        0x0500,  # e_shoff
        0,
        64,  # e_ehsize
        56,  # e_phentsize
        len(phdrs),
        64,  # e_shentsize
        len(shdrs),
        3,  # e_shstrndx
    )
    buf[0:64] = ehdr
    return bytes(buf)


def _write_pkg_tar_zst(dest: Path, members: dict[str, tuple[str, bytes | str, int]]) -> tuple[int, str]:
    """Build a synthetic ``.pkg.tar.zst`` archive and return ``(size, sha256)``."""
    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w:") as tf:
        for path, (kind, payload, mode) in sorted(members.items()):
            ti = tarfile.TarInfo(name=path)
            ti.mode = mode
            ti.uid = 0
            ti.gid = 0
            ti.mtime = 1796973319
            if kind == "file":
                assert isinstance(payload, bytes)
                ti.type = tarfile.REGTYPE
                ti.size = len(payload)
                tf.addfile(ti, io.BytesIO(payload))
            elif kind == "symlink":
                assert isinstance(payload, str)
                ti.type = tarfile.SYMTYPE
                ti.linkname = payload
                ti.size = 0
                tf.addfile(ti)
            else:
                raise AssertionError(f"Unsupported kind: {kind}")
    compressed = zstd.compress(tar_buf.getvalue())
    dest.write_bytes(compressed)
    return len(compressed), hashlib.sha256(compressed).hexdigest()


def _create_synthetic_fixture(root: Path) -> dict[str, Any]:
    """Create a minimal synthetic set of manifests + pinned FOSS archives in ``root``."""
    inputs = root / "inputs"
    manifests = root / "manifests"
    inputs.mkdir(mode=0o700)
    manifests.mkdir(mode=0o700)

    # Synthetic AArch64 ELFs with deterministic Build IDs
    elf_ld = _make_minimal_aarch64_elf(build_id=b"\x01" * 20)
    elf_libc = _make_minimal_aarch64_elf(needed=("ld-linux-aarch64.so.1",), build_id=b"\x02" * 20)
    elf_libm = _make_minimal_aarch64_elf(needed=("libc.so.6",), build_id=b"\x03" * 20)
    elf_libdl = _make_minimal_aarch64_elf(needed=("libc.so.6",), build_id=b"\x04" * 20)
    elf_libgcc = _make_minimal_aarch64_elf(needed=("libc.so.6",), build_id=b"\x05" * 20)
    elf_libstdcxx = _make_minimal_aarch64_elf(
        needed=("libc.so.6", "libm.so.6", "libgcc_s.so.1"), build_id=b"\x06" * 20
    )
    elf_libsystemd = _make_minimal_aarch64_elf(needed=("libc.so.6",), build_id=b"\x07" * 20)
    elf_libudev = _make_minimal_aarch64_elf(needed=("libc.so.6",), build_id=b"\x08" * 20)
    elf_systemd = _make_minimal_aarch64_elf(
        interp="/lib/ld-linux-aarch64.so.1",
        needed=("libc.so.6", "libsystemd.so.0"),
        build_id=b"\x09" * 20,
    )
    elf_bash = _make_minimal_aarch64_elf(
        interp="/lib/ld-linux-aarch64.so.1", needed=("libc.so.6",), build_id=b"\x0a" * 20
    )
    elf_uname = _make_minimal_aarch64_elf(
        interp="/lib/ld-linux-aarch64.so.1", needed=("libc.so.6",), build_id=b"\x0b" * 20
    )
    elf_jsoncpp = _make_minimal_aarch64_elf(
        needed=("libc.so.6", "libstdc++.so.6", "libgcc_s.so.1"), build_id=b"\x0c" * 20
    )
    elf_openxr = _make_minimal_aarch64_elf(
        needed=("libc.so.6", "libjsoncpp.so.26", "libstdc++.so.6", "libgcc_s.so.1", "libm.so.6"),
        build_id=b"\x0d" * 20,
    )
    elf_vulkan = _make_minimal_aarch64_elf(needed=("libc.so.6",), build_id=b"\x0e" * 20)
    elf_libdrm = _make_minimal_aarch64_elf(needed=("libc.so.6",), build_id=b"\x0f" * 20)
    elf_wayland = _make_minimal_aarch64_elf(needed=("libc.so.6",), build_id=b"\x10" * 20)
    elf_driver_target = _make_minimal_aarch64_elf(needed=("libc.so.6",), build_id=b"\x11" * 20)
    elf_basalt_target = _make_minimal_aarch64_elf(needed=("libc.so.6",), build_id=b"\x12" * 20)

    os_release_bytes = b'NAME="SteamOS"\nPRETTY_NAME="SteamOS"\nVERSION_CODENAME=holo\nID=steamos\n'
    nsswitch_upstream = b"passwd: files systemd\ngroup: files [SUCCESS=merge] systemd\n"

    # Build synthetic .pkg.tar.zst archives
    pkgs: dict[str, tuple[str, int, str]] = {}
    for name, fname, members in (
        (
            "systemd",
            "systemd-257.7-2.2-aarch64.pkg.tar.zst",
            {
                "usr/lib/systemd/systemd": ("file", elf_systemd, 0o755),
                "usr/lib/systemd/system/basic.target": ("file", b"[Unit]\nDescription=Basic\n", 0o644),
                "usr/lib/systemd/system/multi-user.target": (
                    "file",
                    b"[Unit]\nDescription=Multi-User\nRequires=basic.target\n",
                    0o644,
                ),
                "usr/lib/systemd/system/default.target": ("symlink", "multi-user.target", 0o777),
            },
        ),
        (
            "systemd-libs",
            "systemd-libs-257.7-2.2-aarch64.pkg.tar.zst",
            {
                "usr/lib/libsystemd.so.0": ("symlink", "libsystemd.so.0.40.0", 0o777),
                "usr/lib/libsystemd.so.0.40.0": ("file", elf_libsystemd, 0o755),
                "usr/lib/libudev.so.1": ("symlink", "libudev.so.1.7.10", 0o777),
                "usr/lib/libudev.so.1.7.10": ("file", elf_libudev, 0o755),
            },
        ),
        (
            "glibc",
            "glibc-2.42-1-aarch64.pkg.tar.zst",
            {
                "usr/lib/ld-linux-aarch64.so.1": ("file", elf_ld, 0o755),
                "usr/lib/libc.so.6": ("file", elf_libc, 0o755),
                "usr/lib/libm.so.6": ("file", elf_libm, 0o755),
                "usr/lib/libdl.so.2": ("file", elf_libdl, 0o755),
            },
        ),
        (
            "gcc-libs",
            "gcc-libs-15.2-1-aarch64.pkg.tar.zst",
            {
                "usr/lib/libgcc_s.so.1": ("file", elf_libgcc, 0o755),
                "usr/lib/libstdc++.so.6": ("symlink", "libstdc++.so.6.0.34", 0o777),
                "usr/lib/libstdc++.so.6.0.34": ("file", elf_libstdcxx, 0o755),
            },
        ),
        (
            "bash",
            "bash-5.3.3-3-aarch64.pkg.tar.zst",
            {
                "usr/bin/bash": ("file", elf_bash, 0o755),
                "usr/bin/sh": ("symlink", "bash", 0o777),
            },
        ),
        (
            "filesystem",
            "filesystem-2021.12.07-1.26-aarch64.pkg.tar.zst",
            {
                "bin": ("symlink", "usr/bin", 0o777),
                "sbin": ("symlink", "usr/bin", 0o777),
                "lib": ("symlink", "usr/lib", 0o777),
                "usr/sbin": ("symlink", "bin", 0o777),
                "var/run": ("symlink", "../run", 0o777),
                "var/lock": ("symlink", "../run/lock", 0o777),
                "etc/nsswitch.conf": ("file", nsswitch_upstream, 0o644),
                "etc/passwd": ("file", b"root:x:0:0::/root:/bin/bash\n", 0o644),
                "etc/group": ("file", b"root:x:0:root\n", 0o644),
                "usr/lib/os-release": ("file", os_release_bytes, 0o644),
            },
        ),
        (
            "coreutils",
            "coreutils-9.9-1-aarch64.pkg.tar.zst",
            {
                "usr/bin/uname": ("file", elf_uname, 0o755),
                "usr/bin/env": ("file", elf_uname, 0o755),
            },
        ),
        (
            "openxr",
            "openxr-1.1.53-1-aarch64.pkg.tar.zst",
            {
                "usr/lib/libopenxr_loader.so.1": ("symlink", "libopenxr_loader.so.1.1.53", 0o777),
                "usr/lib/libopenxr_loader.so.1.1.53": ("file", elf_openxr, 0o755),
            },
        ),
        (
            "jsoncpp",
            "jsoncpp-1.9.6-3-aarch64.pkg.tar.zst",
            {
                "usr/lib/libjsoncpp.so.26": ("file", elf_jsoncpp, 0o755),
            },
        ),
        (
            "vulkan-icd-loader",
            "vulkan-icd-loader-1.4.328.1-1-aarch64.pkg.tar.zst",
            {
                "usr/lib/libvulkan.so.1": ("symlink", "libvulkan.so.1.4.328", 0o777),
                "usr/lib/libvulkan.so.1.4.328": ("file", elf_vulkan, 0o755),
            },
        ),
        (
            "libdrm",
            "libdrm-2.4.134-1-aarch64.pkg.tar.zst",
            {
                "usr/lib/libdrm.so.2": ("symlink", "libdrm.so.2.134.0", 0o777),
                "usr/lib/libdrm.so.2.134.0": ("file", elf_libdrm, 0o755),
            },
        ),
        (
            "wayland",
            "wayland-1.26.0-1-aarch64.pkg.tar.zst",
            {
                "usr/lib/libwayland-client.so.0": ("symlink", "libwayland-client.so.0.26.0", 0o777),
                "usr/lib/libwayland-client.so.0.26.0": ("file", elf_wayland, 0o755),
            },
        ),
        (
            "pico4-monado",
            "pico4-monado-25.1.0-41-aarch64.pkg.tar.zst",
            {
                "usr/share/steamvr-monado/bin/linuxarm64/driver_monado.so": ("file", elf_driver_target, 0o755),
                "usr/bin/monado-service": ("file", elf_driver_target, 0o755),
            },
        ),
        (
            "pico4-basalt",
            "pico4-basalt-2.0.1-3-aarch64.pkg.tar.zst",
            {
                "usr/lib/libbasalt.so": ("symlink", "libbasalt.so.2", 0o777),
                "usr/lib/libbasalt.so.2": ("symlink", "libbasalt.so.2.0.1", 0o777),
                "usr/lib/libbasalt.so.2.0.1": ("file", elf_basalt_target, 0o755),
            },
        ),
    ):
        sz, sha = _write_pkg_tar_zst(inputs / fname, members)
        pkgs[name] = (fname, sz, sha)

    dummy_sha = "a" * 64

    def _sf_pkg(name: str, ver: str, repo: str, lics: list[str], files: list[str]) -> dict[str, Any]:
        fn, sz, sha = pkgs[name]
        return {
            "name": name,
            "repo": repo,
            "version": ver,
            "arch": "aarch64",
            "filename": fn,
            "url": f"https://example.invalid/{fn}",
            "license": lics,
            "packager": "Synthetic",
            "size": sz,
            "sha256": sha,
            "overpressure_lock_match": True,
            "extract_files": files,
        }

    sf_manifest = {
        "schema_version": 1,
        "name": "synthetic-systemd-base",
        "description": "Synthetic test manifest",
        "scope_boundaries": {},
        "primary_sources": {},
        "kernel": {
            "id": "synthetic-k",
            "filename": "kernel.img",
            "url": "https://example.invalid/k",
            "license": "GPL-2.0-only",
            "size": 1024,
            "sha256": dummy_sha,
        },
        "packages": [
            _sf_pkg("systemd", "257.7-2.2", "archlinux-deckard-hotfixes-0.3.x", ["LGPL-2.1-or-later"], [
                "usr/lib/systemd/systemd",
                "usr/lib/systemd/system/basic.target",
            ]),
            _sf_pkg("systemd-libs", "257.7-2.2", "archlinux-deckard-hotfixes-0.3.x", ["LGPL-2.1-or-later"], [
                "usr/lib/libsystemd.so.0",
                "usr/lib/libsystemd.so.0.40.0",
            ]),
            _sf_pkg("glibc", "2.42-1", "core", ["LGPL-2.1-or-later"], [
                "usr/lib/ld-linux-aarch64.so.1",
                "usr/lib/libc.so.6",
                "usr/lib/libm.so.6",
            ]),
            _sf_pkg("gcc-libs", "15.2-1", "core", ["GPL-3.0-with-GCC-exception"], [
                "usr/lib/libgcc_s.so.1",
            ]),
            _sf_pkg("bash", "5.3.3-3", "archlinux-deckard-hotfixes-0.3.x", ["GPL-3.0-or-later"], [
                "usr/bin/bash",
                "usr/bin/sh",
            ]),
            _sf_pkg("filesystem", "2021.12.07-1.26", "archlinux-deckard-hotfixes-0.3.x", ["GPL-2.0-or-later"], [
                "usr/lib/os-release",
                "etc/passwd",
                "etc/group",
            ]),
            _sf_pkg("coreutils", "9.9-1", "core", ["GPL-3.0-or-later"], ["usr/bin/uname"]),
        ],
        "expected_member_digests": {
            "usr/lib/systemd/systemd": {"sha256": hashlib.sha256(elf_systemd).hexdigest(), "require_aarch64_elf": True},
            "usr/lib/libsystemd.so.0.40.0": {"sha256": hashlib.sha256(elf_libsystemd).hexdigest(), "require_aarch64_elf": True},
            "usr/lib/libc.so.6": {"sha256": hashlib.sha256(elf_libc).hexdigest(), "require_aarch64_elf": True},
            "usr/lib/os-release": {"sha256": hashlib.sha256(os_release_bytes).hexdigest(), "require_aarch64_elf": False},
        },
        "expected_guest_facts": {},
    }
    sf_path = manifests / "sf.json"
    sf_path.write_text(json.dumps(sf_manifest), encoding="utf-8")

    def _vm_pkg(name: str, ver: str, repo: str, lics: list[str], files: list[str]) -> dict[str, Any]:
        fn, sz, sha = pkgs[name]
        return {
            "name": name,
            "repo": repo,
            "version": ver,
            "arch": "aarch64",
            "filename": fn,
            "url": f"https://example.invalid/{fn}",
            "license": lics,
            "packager": "Synthetic",
            "size": sz,
            "sha256": sha,
            "extract_files": files,
        }

    vm_manifest = {
        "schema_version": 1,
        "name": "synthetic-vm",
        "description": "Synthetic VM manifest",
        "scope_boundaries": {},
        "primary_sources": {},
        "kernel": {
            "id": "default",
            "filename": "kernel.img",
            "description": "Synthetic",
            "url": "https://example.invalid/k",
            "license": "GPL-2.0-only",
            "size": 1024,
            "sha256": dummy_sha,
            "upstream_index_entry": "./k",
            "expected_uname_r_prefix": "6.12.",
        },
        "packages": [
            _vm_pkg("glibc", "2.42-1", "core", ["LGPL-2.1-or-later"], [
                "usr/lib/ld-linux-aarch64.so.1",
                "usr/lib/libc.so.6",
            ]),
        ],
        "expected_member_digests": {},
        "expected_guest_facts": {},
        "xr_profile": {
            "description": "Synthetic OpenXR loader",
            "extra_extract_from_base": {"glibc": ["usr/lib/libm.so.6", "usr/lib/libdl.so.2"]},
            "packages": [
                _vm_pkg("openxr", "1.1.53-1", "extra", ["Apache-2.0"], [
                    "usr/lib/libopenxr_loader.so.1",
                    "usr/lib/libopenxr_loader.so.1.1.53",
                ]),
                _vm_pkg("jsoncpp", "1.9.6-3", "extra", ["MIT"], ["usr/lib/libjsoncpp.so.26"]),
                _vm_pkg("gcc-libs", "15.2-1", "core", ["GPL-3.0-with-GCC-exception"], [
                    "usr/lib/libstdc++.so.6",
                    "usr/lib/libstdc++.so.6.0.34",
                    "usr/lib/libgcc_s.so.1",
                ]),
            ],
            "expected_member_digests": {
                "usr/lib/libopenxr_loader.so.1.1.53": {
                    "sha256": hashlib.sha256(elf_openxr).hexdigest(),
                    "elf_build_id": (b"\x0d" * 20).hex(),
                    "require_aarch64_elf": True,
                },
                "usr/lib/libjsoncpp.so.26": {
                    "sha256": hashlib.sha256(elf_jsoncpp).hexdigest(),
                    "elf_build_id": (b"\x0c" * 20).hex(),
                    "require_aarch64_elf": True,
                },
            },
            "expected_guest_xr_facts": {},
        },
    }
    vm_path = manifests / "vm.json"
    vm_path.write_text(json.dumps(vm_manifest), encoding="utf-8")

    def _drv_pkg(name: str, ver: str, repo: str, spdx: str, files: list[str], lock: bool = True) -> dict[str, Any]:
        fn, sz, sha = pkgs[name]
        return {
            "name": name,
            "repo": repo,
            "version": ver,
            "arch": "aarch64",
            "filename": fn,
            "url": f"https://example.invalid/{fn}",
            "license": [spdx],
            "verified_spdx_license": spdx,
            "packager": "Synthetic",
            "size": sz,
            "sha256": sha,
            "overpressure_lock_match": lock,
            "already_pinned_in": [],
            "extract_files": files,
            "additional_extract_files_over_siblings": [],
        }

    drv_manifest = {
        "schema_version": 1,
        "name": "synthetic-driver",
        "description": "Synthetic XR driver closure",
        "scope_boundaries": {},
        "primary_sources": {},
        "driver_target": {"package": "pico4-monado", "path": "/usr/share/steamvr-monado/bin/linuxarm64/driver_monado.so"},
        "packages": [
            _drv_pkg("glibc", "2.42-1", "core", "LGPL-2.1-or-later", ["usr/lib/libc.so.6"]),
            _drv_pkg("systemd-libs", "257.7-2.2", "archlinux-deckard-hotfixes-0.3.x", "LGPL-2.1-or-later", [
                "usr/lib/libudev.so.1",
                "usr/lib/libudev.so.1.7.10",
            ]),
            _drv_pkg("pico4-monado", "25.1.0-41", "overpressure-packages-2026.12.6", "BSL-1.0", [
                "usr/share/steamvr-monado/bin/linuxarm64/driver_monado.so",
            ], lock=False),
        ],
        "expected_member_digests": {
            "usr/lib/libudev.so.1.7.10": {
                "sha256": hashlib.sha256(elf_libudev).hexdigest(),
                "elf_build_id": (b"\x08" * 20).hex(),
                "size": len(elf_libudev),
                "require_aarch64_elf": True,
            },
            "usr/share/steamvr-monado/bin/linuxarm64/driver_monado.so": {
                "sha256": hashlib.sha256(elf_driver_target).hexdigest(),
                "elf_build_id": (b"\x11" * 20).hex(),
                "size": len(elf_driver_target),
                "require_aarch64_elf": True,
            },
        },
        "expected_smoke_facts": {},
    }
    drv_path = manifests / "drv.json"
    drv_path.write_text(json.dumps(drv_manifest), encoding="utf-8")

    delta_manifest = {
        "schema_version": 1,
        "name": "synthetic-delta",
        "description": "Synthetic Monado/Basalt delta",
        "scope_boundaries": {},
        "base_manifest_ref": "drv.json",
        "reused_sibling_pin_refs": [],
        "extra_extract_from_base": {"pico4-monado": ["usr/bin/monado-service"]},
        "packages": [
            _drv_pkg("pico4-basalt", "2.0.1-3", "overpressure-packages-2026.12.6", "BSD-3-Clause", [
                "usr/lib/libbasalt.so",
                "usr/lib/libbasalt.so.2",
                "usr/lib/libbasalt.so.2.0.1",
            ], lock=False),
            _drv_pkg("vulkan-icd-loader", "1.4.328.1-1", "extra", "Apache-2.0", [
                "usr/lib/libvulkan.so.1",
                "usr/lib/libvulkan.so.1.4.328",
            ]),
            _drv_pkg("libdrm", "2.4.134-1", "extra", "MIT", [
                "usr/lib/libdrm.so.2",
                "usr/lib/libdrm.so.2.134.0",
            ]),
            _drv_pkg("wayland", "1.26.0-1", "extra", "MIT", [
                "usr/lib/libwayland-client.so.0",
                "usr/lib/libwayland-client.so.0.26.0",
            ]),
        ],
        "expected_member_digests": {
            "usr/bin/monado-service": {
                "sha256": hashlib.sha256(elf_driver_target).hexdigest(),
                "elf_build_id": (b"\x11" * 20).hex(),
                "size": len(elf_driver_target),
                "require_aarch64_elf": True,
            },
            "usr/lib/libbasalt.so.2.0.1": {
                "sha256": hashlib.sha256(elf_basalt_target).hexdigest(),
                "elf_build_id": (b"\x12" * 20).hex(),
                "size": len(elf_basalt_target),
                "require_aarch64_elf": True,
            },
            "usr/lib/libvulkan.so.1.4.328": {
                "sha256": hashlib.sha256(elf_vulkan).hexdigest(),
                "elf_build_id": (b"\x0e" * 20).hex(),
                "size": len(elf_vulkan),
                "require_aarch64_elf": True,
            },
            "usr/lib/libdrm.so.2.134.0": {
                "sha256": hashlib.sha256(elf_libdrm).hexdigest(),
                "elf_build_id": (b"\x0f" * 20).hex(),
                "size": len(elf_libdrm),
                "require_aarch64_elf": True,
            },
            "usr/lib/libwayland-client.so.0.26.0": {
                "sha256": hashlib.sha256(elf_wayland).hexdigest(),
                "elf_build_id": (b"\x10" * 20).hex(),
                "size": len(elf_wayland),
                "require_aarch64_elf": True,
            },
        },
        "expected_linkage_facts": {},
    }
    delta_path = manifests / "delta.json"
    delta_path.write_text(json.dumps(delta_manifest), encoding="utf-8")

    extra_extract = {
        "filesystem": ("bin", "sbin", "lib", "usr/sbin", "var/run", "var/lock", "etc/nsswitch.conf"),
        "systemd": ("usr/lib/systemd/system/multi-user.target", "usr/lib/systemd/system/default.target"),
        "systemd-libs": ("usr/lib/libudev.so.1", "usr/lib/libudev.so.1.7.10"),
        "coreutils": ("usr/bin/env",),
    }

    return {
        "inputs": inputs,
        "sf_path": sf_path,
        "vm_path": vm_path,
        "drv_path": drv_path,
        "delta_path": delta_path,
        "extra_extract": extra_extract,
        "nsswitch_upstream": nsswitch_upstream,
    }


class TestSystemBase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="frico-sysbase-test-")
        self.root = Path(self._tmp.name)
        self.fx = _create_synthetic_fixture(self.root)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_build_and_verify_minimal_strips_vm_test_artifacts(self) -> None:
        out = self.root / "out-minimal"
        plan = plan_clean_base(
            self.fx["inputs"],
            profile=PROFILE_MINIMAL,
            systemd_manifest_path=self.fx["sf_path"],
            vm_manifest_path=self.fx["vm_path"],
        )
        self.assertTrue(plan["ready"])
        self.assertFalse(plan["boot_ready"])
        self.assertEqual(plan["verified_package_count"], 9)

        manifest = build_clean_base(
            self.fx["inputs"],
            out,
            profile=PROFILE_MINIMAL,
            systemd_manifest_path=self.fx["sf_path"],
            vm_manifest_path=self.fx["vm_path"],
            extra_extract_override=self.fx["extra_extract"],
        )
        self.assertFalse(manifest["boot_ready"])
        self.assertFalse(manifest["flashable_image"])
        self.assertFalse(manifest["host_binaries_executed"])
        self.assertEqual(stat.S_IMODE(os.lstat(out).st_mode), 0o700)

        base_dir = out / "base"
        # VM smoke / test artifacts must be completely absent
        self.assertFalse((base_dir / "etc/machine-id").exists())
        self.assertFalse((base_dir / "etc/hostname").exists())
        self.assertFalse((base_dir / "usr/libexec/frico").exists())
        self.assertFalse((base_dir / "etc/systemd/system/default.target").exists())
        # Genuine upstream nsswitch.conf replaces systemd_vm's synthetic stub
        self.assertEqual((base_dir / "etc/nsswitch.conf").read_bytes(), self.fx["nsswitch_upstream"])
        # Real Holo OpenXR loader + upstream Frame os-release + multi-user.target present
        self.assertTrue((base_dir / "usr/lib/libopenxr_loader.so.1.1.53").is_file())
        self.assertIn("ID=steamos", (base_dir / "usr/lib/os-release").read_text(encoding="utf-8"))
        self.assertTrue((base_dir / "usr/lib/systemd/system/multi-user.target").is_file())

        ver = verify_clean_base(out)
        self.assertTrue(ver["verified"], ver["errors"])
        self.assertEqual(ver["base_tree_sha256"], manifest["base_tree_sha256"])

    def test_xr_extended_excludes_pico_target_packages_even_when_absent_from_inputs(self) -> None:
        # Remove PICO target archives from inputs to prove xr-extended never requires or stages them!
        (self.fx["inputs"] / "pico4-monado-25.1.0-41-aarch64.pkg.tar.zst").unlink()
        (self.fx["inputs"] / "pico4-basalt-2.0.1-3-aarch64.pkg.tar.zst").unlink()

        out = self.root / "out-xr"
        manifest = build_clean_base(
            self.fx["inputs"],
            out,
            profile=PROFILE_XR_EXTENDED,
            systemd_manifest_path=self.fx["sf_path"],
            vm_manifest_path=self.fx["vm_path"],
            xr_driver_manifest_path=self.fx["drv_path"],
            xr_delta_manifest_path=self.fx["delta_path"],
            extra_extract_override=self.fx["extra_extract"],
        )
        base_dir = out / "base"
        self.assertTrue((base_dir / "usr/lib/libvulkan.so.1.4.328").is_file())
        self.assertTrue((base_dir / "usr/lib/libdrm.so.2.134.0").is_file())
        self.assertTrue((base_dir / "usr/lib/libwayland-client.so.0.26.0").is_file())
        # Target packages/files strictly excluded
        self.assertFalse((base_dir / "usr/bin/monado-service").exists())
        self.assertFalse((base_dir / "usr/lib/libbasalt.so.2.0.1").exists())
        self.assertFalse((base_dir / "usr/lib/libbasalt.so").is_symlink())
        self.assertFalse((base_dir / "usr/share/steamvr-monado/bin/linuxarm64/driver_monado.so").exists())
        excl_names = [x["name"] for x in manifest["excluded_target_packages"]]
        self.assertEqual(excl_names, ["pico4-basalt", "pico4-monado"])

        ver = verify_clean_base(out)
        self.assertTrue(ver["verified"], ver["errors"])

    def test_refuses_tampered_pin_conflicting_pin_and_overwrite(self) -> None:
        # 1. Tampered archive bytes rejected before extraction
        tampered_inputs = self.root / "tampered-inputs"
        shutil.copytree(self.fx["inputs"], tampered_inputs)
        p = tampered_inputs / "openxr-1.1.53-1-aarch64.pkg.tar.zst"
        p.write_bytes(p.read_bytes() + b"\x00")
        with self.assertRaises(BaseBuildError):
            build_clean_base(
                tampered_inputs,
                self.root / "out-tampered",
                profile=PROFILE_MINIMAL,
                systemd_manifest_path=self.fx["sf_path"],
                vm_manifest_path=self.fx["vm_path"],
                extra_extract_override=self.fx["extra_extract"],
            )
        self.assertFalse((self.root / "out-tampered").exists())

        # 2. Conflicting pin across manifests rejected
        bad_vm = json.loads(self.fx["vm_path"].read_text(encoding="utf-8"))
        bad_vm["xr_profile"]["packages"][2]["sha256"] = "0" * 64
        bad_vm_path = self.root / "bad-vm.json"
        bad_vm_path.write_text(json.dumps(bad_vm), encoding="utf-8")
        with self.assertRaises(BaseBuildError):
            plan_clean_base(
                self.fx["inputs"],
                profile=PROFILE_MINIMAL,
                systemd_manifest_path=self.fx["sf_path"],
                vm_manifest_path=bad_vm_path,
            )

        # 3. Existing output directory refused (never overwrites)
        existing = self.root / "already-exists"
        existing.mkdir(mode=0o700)
        with self.assertRaises(BaseBuildError):
            build_clean_base(
                self.fx["inputs"],
                existing,
                profile=PROFILE_MINIMAL,
                systemd_manifest_path=self.fx["sf_path"],
                vm_manifest_path=self.fx["vm_path"],
                extra_extract_override=self.fx["extra_extract"],
            )

        # 4. Symlink ancestor refused
        real_parent = self.root / "real-parent"
        real_parent.mkdir(mode=0o700)
        sym_parent = self.root / "sym-parent"
        os.symlink(real_parent, sym_parent)
        with self.assertRaises(BaseBuildError):
            build_clean_base(
                self.fx["inputs"],
                sym_parent / "out",
                profile=PROFILE_MINIMAL,
                systemd_manifest_path=self.fx["sf_path"],
                vm_manifest_path=self.fx["vm_path"],
                extra_extract_override=self.fx["extra_extract"],
            )

    def test_verify_detects_post_build_tampering_and_unlisted_files(self) -> None:
        out = self.root / "out-verify"
        build_clean_base(
            self.fx["inputs"],
            out,
            profile=PROFILE_MINIMAL,
            systemd_manifest_path=self.fx["sf_path"],
            vm_manifest_path=self.fx["vm_path"],
            extra_extract_override=self.fx["extra_extract"],
        )
        # Inject unlisted file
        (out / "base/usr/bin/extra-evil").write_bytes(b"x")
        ver = verify_clean_base(out)
        self.assertFalse(ver["verified"])
        self.assertTrue(any("Unlisted entry" in e for e in ver["errors"]))
        (out / "base/usr/bin/extra-evil").unlink()

        # Tamper tracked file bytes
        osr = out / "base/usr/lib/os-release"
        osr.write_bytes(osr.read_bytes() + b"\n# tampered\n")
        ver2 = verify_clean_base(out)
        self.assertFalse(ver2["verified"])
        self.assertTrue(any("Digest/size mismatch" in e for e in ver2["errors"]))

    def test_verify_rejects_single_field_manifest_mutations_and_malformed_types(self) -> None:
        out = self.root / "out-manifest-mutations"
        build_clean_base(
            self.fx["inputs"],
            out,
            profile=PROFILE_MINIMAL,
            systemd_manifest_path=self.fx["sf_path"],
            vm_manifest_path=self.fx["vm_path"],
            extra_extract_override=self.fx["extra_extract"],
        )
        man_path = out / "manifest.json"
        original_text = man_path.read_text(encoding="utf-8")
        original = json.loads(original_text)

        # Single-field mutations must ALL return verified=False cleanly (never unhandled TypeError)
        mutations: list[tuple[str, dict[str, Any]]] = [
            ("empty_packages", {"packages": []}),
            ("non_list_packages", {"packages": "not-a-list"}),
            ("malformed_package_record", {"packages": [{"name": "glibc"}]}),
            ("zero_regular_files_count", {"counts": {"regular_files": 0}}),
            ("inconsistent_count_value", {"counts": {**original["counts"], "regular_files": 0}}),
            ("bool_count_value", {"counts": {**original["counts"], "packages": True}}),
            ("non_dict_counts", {"counts": 42}),
            ("wrong_xr_flag_on_minimal", {"includes_xr_extended_libs": True}),
            ("non_list_entries_int", {"entries": 7}),
            ("empty_entries", {"entries": []}),
            ("malformed_entry_item", {"entries": [123]}),
            ("boot_ready_true", {"boot_ready": True}),
            ("flashable_image_true", {"flashable_image": True}),
            ("host_binaries_executed_true", {"host_binaries_executed": True}),
            ("wrong_profile", {"profile": "unknown-profile"}),
            ("non_string_profile", {"profile": 99}),
            ("non_bool_shipped_flag", {"is_shipped_default_manifests": "yes"}),
            ("shipped_true_with_synthetic_pkgs", {"is_shipped_default_manifests": True}),
        ]

        for label, patch in mutations:
            mutated = dict(original)
            mutated.update(patch)
            man_path.write_text(json.dumps(mutated, indent=2) + "\n", encoding="utf-8")
            try:
                ver = verify_clean_base(out)
                self.assertFalse(ver["verified"], f"Mutation {label!r} unexpectedly verified True")
                self.assertTrue(ver["errors"], f"Mutation {label!r} produced no error details")
            finally:
                man_path.write_text(original_text, encoding="utf-8")

        # Confirm CLI verify exits cleanly (nonzero, no unhandled traceback) on entries=7
        bad_entries = dict(original)
        bad_entries["entries"] = 7
        man_path.write_text(json.dumps(bad_entries, indent=2) + "\n", encoding="utf-8")
        try:
            env = dict(os.environ)
            env["PYTHONDONTWRITEBYTECODE"] = "1"
            env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src")
            proc = subprocess.run(
                [sys.executable, "-m", "frico_system_base", "verify", str(out), "--format", "json"],
                env=env,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(proc.returncode, 1)
            self.assertNotIn("Traceback", proc.stderr)
            parsed = json.loads(proc.stdout)
            self.assertFalse(parsed["verified"])
        finally:
            man_path.write_text(original_text, encoding="utf-8")

        # Original unmodified manifest still verifies cleanly
        self.assertTrue(verify_clean_base(out)["verified"])

    def test_safety_policy_rejects_lavapipe_suid_smoke_and_symlink_escape(self) -> None:
        sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "system" / "src"))
        from frico_system import vfs as sys_vfs

        for bad_path, kind, mode, target in (
            ("usr/lib/libvulkan_lvp.so", "file", 0o755, None),
            ("usr/share/vulkan/icd.d/lvp_icd.aarch64.json", "file", 0o644, None),
            ("usr/bin/suid-tool", "file", 0o4755, None),
            ("etc/machine-id", "file", 0o444, None),
            ("etc/systemd/system/frico-steamframe-smoke.target", "file", 0o644, None),
            ("home/deck/.bashrc", "file", 0o644, None),
            ("usr/lib/escape", "symlink", 0o777, "../../../../etc/passwd"),
        ):
            with self.assertRaises(BaseSafetyError, msg=f"Should reject {bad_path}"):
                check_clean_entry_policy(bad_path, kind, mode, target, sys_vfs=sys_vfs)

    def test_merged_viability_reports_missing_sonames_and_interpreters_honestly(self) -> None:
        out = self.root / "out-viab"
        build_clean_base(
            self.fx["inputs"],
            out,
            profile=PROFILE_XR_EXTENDED,
            systemd_manifest_path=self.fx["sf_path"],
            vm_manifest_path=self.fx["vm_path"],
            xr_driver_manifest_path=self.fx["drv_path"],
            xr_delta_manifest_path=self.fx["delta_path"],
            extra_extract_override=self.fx["extra_extract"],
        )
        # Create a synthetic target overlay with one viable ELF, one ELF missing libasound.so.2,
        # one /bin/sh script (present), and one python3 script (missing).
        ov = self.root / "synth-overlay"
        (ov / "usr/bin").mkdir(parents=True)
        (ov / "usr/bin/ok-tool").write_bytes(
            _make_minimal_aarch64_elf(
                interp="/lib/ld-linux-aarch64.so.1",
                needed=("libc.so.6", "libvulkan.so.1", "libopenxr_loader.so.1"),
            )
        )
        (ov / "usr/bin/audio-tool").write_bytes(
            _make_minimal_aarch64_elf(
                interp="/lib/ld-linux-aarch64.so.1",
                needed=("libc.so.6", "libasound.so.2"),
            )
        )
        (ov / "usr/bin/sh-helper").write_text("#!/bin/sh\necho hi\n", encoding="utf-8")
        (ov / "usr/bin/py-helper").write_text("#!/usr/bin/env python3\nprint(1)\n", encoding="utf-8")

        rep = check_merged_viability(out / "base", ov)
        self.assertFalse(rep["boot_ready"])
        self.assertEqual(rep["base_summary"]["elf_viable"], rep["base_summary"]["elf_total"])
        self.assertEqual(rep["target_summary"]["elf_total"], 2)
        self.assertEqual(rep["target_summary"]["elf_viable"], 1)
        self.assertEqual(rep["target_summary"]["script_total"], 2)
        self.assertEqual(rep["target_summary"]["script_interpreter_present"], 1)
        self.assertIn("libasound.so.2", rep["missing_sonames"])
        self.assertIn("python3", rep["missing_interpreters"])

    def test_ext4_handoff_via_frico_system_and_readback(self) -> None:
        if not Path("/usr/bin/mke2fs").is_file() or not Path("/usr/bin/e2fsck").is_file():
            self.skipTest("System e2fsprogs (/usr/bin/mke2fs, /usr/bin/e2fsck) unavailable")

        out = self.root / "out-ext4-base"
        build_clean_base(
            self.fx["inputs"],
            out,
            profile=PROFILE_MINIMAL,
            systemd_manifest_path=self.fx["sf_path"],
            vm_manifest_path=self.fx["vm_path"],
            extra_extract_override=self.fx["extra_extract"],
        )
        sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "system" / "src"))
        from frico_system import assembler as sys_asm

        work = self.root / "ext4-work"
        work.mkdir(mode=0o700)
        ext4_out = self.root / "clean.ext4"
        cfg = sys_asm.AssemblyConfig(
            name="synthetic-clean-base",
            layout="usr-merge",
            require_aarch64_elf=True,
            allow_suid=False,
            base_dir=sys_asm.DirectoryLayerSpec(path=out / "base", layer_kind="base_dir"),
        )
        res = sys_asm.assemble_ext4(cfg, ext4_out, work_dir=work, verify=True, check_all_bytes=True)
        self.assertTrue(res["verification"]["verified"])
        self.assertFalse(res["boot_ready"])
        self.assertEqual(res["suid_paths"], [])

    def test_cli_verify_and_check_viability_json(self) -> None:
        out = self.root / "out-cli"
        build_clean_base(
            self.fx["inputs"],
            out,
            profile=PROFILE_MINIMAL,
            systemd_manifest_path=self.fx["sf_path"],
            vm_manifest_path=self.fx["vm_path"],
            extra_extract_override=self.fx["extra_extract"],
        )
        env = dict(os.environ)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src")
        proc = subprocess.run(
            [sys.executable, "-m", "frico_system_base", "verify", str(out), "--format", "json"],
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        parsed = json.loads(proc.stdout)
        self.assertTrue(parsed["verified"])
        self.assertFalse(parsed["boot_ready"])

        # Bad profile rejected cleanly by argparse/CLI
        self.assertNotEqual(cli_main(["plan", "--inputs-dir", str(self.root / "missing")]), 0)


if __name__ == "__main__":
    unittest.main()
