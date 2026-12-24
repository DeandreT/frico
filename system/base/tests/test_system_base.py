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
    PROFILE_PICO4_RUNTIME,
    PROFILE_XR_EXTENDED,
    build_clean_base,
    check_merged_viability,
    describe_profile_inputs,
    plan_clean_base,
    verify_clean_base,
)
from frico_system_base.cli import main as cli_main
from frico_system_base.profiles import PICO4_RUNTIME_EXACT_EXTRACT
from frico_system_base.safety import check_clean_entry_policy


SYSTEMD_DBUS_POLICIES = {
    f"usr/share/dbus-1/system.d/{name}.conf": (
        "<busconfig>\n"
        f'  <policy user="root"><allow own="{name}"/></policy>\n'
        f'  <policy context="default"><deny send_destination="{name}"/></policy>\n'
        "</busconfig>\n"
    ).encode("utf-8")
    for name in ("org.freedesktop.systemd1", "org.freedesktop.login1")
}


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
            elif kind == "hardlink":
                assert isinstance(payload, str)
                ti.type = tarfile.LNKTYPE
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
                **{rel: ("file", data, 0o644) for rel, data in SYSTEMD_DBUS_POLICIES.items()},
                "usr/lib/udev/ata_id": ("file", elf_bash, 0o755),
                "usr/lib/udev/scsi_id": ("file", elf_bash, 0o755),
                "usr/lib/udev/rules.d/60-drm.rules": ("file", b'SUBSYSTEM=="drm", IMPORT{builtin}="path_id"\n', 0o644),
                "usr/lib/udev/rules.d/60-input-id.rules": ("file", b'SUBSYSTEM=="input", IMPORT{builtin}="input_id"\n', 0o644),
                "usr/lib/udev/rules.d/60-persistent-alsa.rules": ("file", b'SUBSYSTEM=="sound", IMPORT{builtin}="path_id"\n', 0o644),
                "usr/lib/udev/rules.d/60-persistent-input.rules": ("file", b'SUBSYSTEM=="input", IMPORT{builtin}="path_id"\n', 0o644),
                "usr/lib/udev/rules.d/60-persistent-storage.rules": (
                    "file",
                    b'SUBSYSTEM=="block", ENV{ID_PART_ENTRY_NAME}=="?*", SYMLINK+="disk/by-partlabel/$env{ID_PART_ENTRY_NAME}"\n',
                    0o644,
                ),
                "usr/lib/udev/rules.d/75-net-description.rules": ("file", b'SUBSYSTEM=="net", IMPORT{builtin}="net_id"\n', 0o644),
                "usr/lib/udev/rules.d/80-net-setup-link.rules": (
                    "file",
                    b'SUBSYSTEM=="net", IMPORT{builtin}="net_setup_link"\n',
                    0o644,
                ),
                "usr/lib/udev/rules.d/70-uaccess.rules": ("file", b'TAG+="uaccess"\n', 0o644),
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
        for rel in SYSTEMD_DBUS_POLICIES:
            self.assertFalse(os.path.lexists(base_dir / rel), rel)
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
        for rel in SYSTEMD_DBUS_POLICIES:
            self.assertFalse(os.path.lexists(base_dir / rel), rel)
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
            ("wrong_p4_flag_on_minimal", {"includes_pico4_runtime_stack": True}),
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

    def _make_pico4_runtime_addon(self) -> dict[str, Any]:
        """Build synthetic Turnip/audio/network/delta archives split into a second inputs dir."""
        shared_dir = self.fx["inputs"]
        delta_dir = self.root / "inputs-delta"
        delta_dir.mkdir(mode=0o700)
        manifests = self.root / "manifests"

        elf_turnip = _make_minimal_aarch64_elf(needed=("libc.so.6", "libdbus-1.so.3"))
        elf_dbus_lib = _make_minimal_aarch64_elf(needed=("libc.so.6",))
        elf_dbus_broker = _make_minimal_aarch64_elf(
            interp="/lib/ld-linux-aarch64.so.1", needed=("libc.so.6",)
        )
        elf_libpw = _make_minimal_aarch64_elf(needed=("libc.so.6",))
        elf_pipewire = _make_minimal_aarch64_elf(
            interp="/lib/ld-linux-aarch64.so.1", needed=("libc.so.6", "libpipewire-0.3.so.0")
        )
        elf_spa_alsa = _make_minimal_aarch64_elf(needed=("libc.so.6", "libasound.so.2"))
        elf_libasound = _make_minimal_aarch64_elf(needed=("libc.so.6",))
        elf_wireplumber = _make_minimal_aarch64_elf(
            interp="/lib/ld-linux-aarch64.so.1", needed=("libc.so.6", "libpipewire-0.3.so.0")
        )
        elf_nm = _make_minimal_aarch64_elf(
            interp="/lib/ld-linux-aarch64.so.1", needed=("libc.so.6", "libdbus-1.so.3")
        )
        elf_iwd = _make_minimal_aarch64_elf(interp="/lib/ld-linux-aarch64.so.1", needed=("libc.so.6",))
        elf_bt = _make_minimal_aarch64_elf(interp="/lib/ld-linux-aarch64.so.1", needed=("libc.so.6",))
        elf_calib3d = _make_minimal_aarch64_elf(needed=("libc.so.6",))
        elf_python = _make_minimal_aarch64_elf(interp="/lib/ld-linux-aarch64.so.1", needed=("libc.so.6",))
        elf_tkinter_bad = _make_minimal_aarch64_elf(needed=("libc.so.6", "libtcl8.6.so"))
        elf_suid_helper = _make_minimal_aarch64_elf(
            interp="/lib/ld-linux-aarch64.so.1", needed=("libc.so.6",)
        )

        icd_json = json.dumps(
            {
                "file_format_version": "1.0.0",
                "ICD": {"library_path": "/usr/lib/libvulkan_freedreno.so", "api_version": "1.4.359"},
            }
        ).encode("utf-8")

        def _add(dest_dir: Path, fn: str, members: dict[str, tuple[str, bytes | str, int]]) -> tuple[int, str]:
            return _write_pkg_tar_zst(dest_dir / fn, members)

        # Put Turnip + audio in primary shared_dir, and network + delta in separate delta_dir.
        mesa_fn = "deckard-mesa-linux-aarch64-26.3.0-1-aarch64.pkg.tar.zst"
        mesa_sz, mesa_sha = _add(
            shared_dir,
            mesa_fn,
            {
                "usr/share/vulkan/icd.d/freedreno_icd.aarch64.json": ("file", icd_json, 0o644),
                "usr/lib/libvulkan_freedreno.so": ("file", elf_turnip, 0o755),
                "usr/share/licenses/deckard-mesa-linux-aarch64/LICENSE": ("file", b"MIT\n", 0o644),
            },
        )
        dbus_fn = "dbus-1.16.2-1-aarch64.pkg.tar.zst"
        dbus_sz, dbus_sha = _add(
            shared_dir,
            dbus_fn,
            {
                "usr/lib/libdbus-1.so.3.38.3": ("file", elf_dbus_lib, 0o755),
                "usr/lib/libdbus-1.so.3": ("symlink", "libdbus-1.so.3.38.3", 0o777),
                "usr/lib/dbus-daemon-launch-helper": ("file", elf_suid_helper, 0o4110),
            },
        )
        pw_fn = "pipewire-1:1.6.8-1.2-aarch64.pkg.tar.zst"
        pw_sz, pw_sha = _add(
            shared_dir,
            pw_fn,
            {
                "usr/bin/pipewire": ("file", elf_pipewire, 0o755),
                "usr/lib/libpipewire-0.3.so.0.1608.0": ("file", elf_libpw, 0o755),
                "usr/lib/libpipewire-0.3.so.0": ("symlink", "libpipewire-0.3.so.0.1608.0", 0o777),
                "usr/lib/spa-0.2/alsa/libspa-alsa.so": ("file", elf_spa_alsa, 0o755),
                "usr/lib/libasound.so.2.0.0": ("file", elf_libasound, 0o755),
                "usr/lib/libasound.so.2": ("symlink", "libasound.so.2.0.0", 0o777),
                "usr/bin/wireplumber": ("file", elf_wireplumber, 0o755),
                "usr/share/alsa/alsa.conf.d/50-pipewire.conf": ("file", b"# pw\n", 0o644),
                "etc/alsa/conf.d/50-pipewire.conf": (
                    "symlink",
                    "/usr/share/alsa/alsa.conf.d/50-pipewire.conf",
                    0o777,
                ),
            },
        )
        nm_fn = "networkmanager-1.52.1-1.1-aarch64.pkg.tar.zst"
        nm_sz, nm_sha = _add(
            delta_dir,
            nm_fn,
            {
                "usr/bin/NetworkManager": ("file", elf_nm, 0o755),
                "usr/lib/iwd/iwd": ("file", elf_iwd, 0o755),
                "usr/lib/bluetooth/bluetoothd": ("file", elf_bt, 0o755),
                "usr/lib/NetworkManager/conf.d/10-steamos-defaults.conf": ("file", b"[main]\n", 0o644),
            },
        )
        py_fn = "python-3.13.7-1-aarch64.pkg.tar.zst"
        py_sz, py_sha = _add(
            delta_dir,
            py_fn,
            {
                ".PKGINFO": ("file", b"pkgname = python\n", 0o644),
                "usr/bin/python3.13": ("file", elf_python, 0o755),
                "usr/bin/python3": ("symlink", "python3.13", 0o777),
                "usr/bin/dbus-broker": ("file", elf_dbus_broker, 0o755),
                "usr/lib/libopencv_calib3d.so.4.12.0": ("file", elf_calib3d, 0o755),
                "usr/lib/libopencv_calib3d.so.412": ("symlink", "libopencv_calib3d.so.4.12.0", 0o777),
                "usr/lib/python3.13/os.py": ("file", b"# stdlib\n", 0o644),
                "usr/lib/python3.13/__pycache__/os.cpython-313.pyc": ("file", b"pyc", 0o644),
                "usr/lib/python3.13/test/test_skip.py": ("file", b"# test\n", 0o644),
                "usr/lib/python3.13/lib-dynload/_tkinter.cpython-313-aarch64-linux-gnu.so": (
                    "file",
                    elf_tkinter_bad,
                    0o755,
                ),
            },
        )
        tz_fn = "tzdata-2025b-1-aarch64.pkg.tar.zst"
        tz_sz, tz_sha = _add(
            delta_dir,
            tz_fn,
            {
                "usr/share/zoneinfo/Etc/UCT": ("file", b"TZif2-utc-bytes", 0o644),
                "usr/share/zoneinfo/UTC": ("hardlink", "usr/share/zoneinfo/Etc/UCT", 0o644),
            },
        )
        elf_mount = _make_minimal_aarch64_elf(
            interp="/lib/ld-linux-aarch64.so.1", needed=("libc.so.6",)
        )
        elf_umount = _make_minimal_aarch64_elf(
            interp="/lib/ld-linux-aarch64.so.1", needed=("libc.so.6",)
        )
        ul_fn = "util-linux-2.41.2-1-aarch64.pkg.tar.zst"
        ul_sz, ul_sha = _add(
            delta_dir,
            ul_fn,
            {
                "usr/bin/mount": ("file", elf_mount, 0o4755),
                "usr/bin/umount": ("file", elf_umount, 0o4755),
                "usr/bin/mountpoint": ("file", elf_mount, 0o755),
            },
        )

        turnip_path = manifests / "turnip.json"
        turnip_path.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "packages": [
                        {
                            "name": "deckard-mesa-linux-aarch64",
                            "repo": "archlinux-deckard-hotfixes-0.3.x",
                            "version": "26.3.0-1",
                            "arch": "aarch64",
                            "filename": mesa_fn,
                            "url": f"https://example.invalid/{mesa_fn}",
                            "size": mesa_sz,
                            "sha256": mesa_sha,
                            "license": ["MIT"],
                        },
                        {
                            "name": "dbus",
                            "repo": "core",
                            "version": "1.16.2-1",
                            "arch": "aarch64",
                            "filename": dbus_fn,
                            "url": f"https://example.invalid/{dbus_fn}",
                            "size": dbus_sz,
                            "sha256": dbus_sha,
                            "license": ["AFL-2.1 OR GPL-2.0-or-later"],
                        },
                    ],
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        audio_path = manifests / "audio.json"
        audio_path.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "audio_packages": [
                        {
                            "pkgname": "pipewire",
                            "repo": "archlinux-deckard-hotfixes-release-0.3",
                            "version": "1:1.6.8-1.2",
                            "arch": "aarch64",
                            "filename": pw_fn,
                            "url": f"https://example.invalid/{pw_fn}",
                            "size_bytes": pw_sz,
                            "sha256": pw_sha,
                            "licenses": ["MIT"],
                        }
                    ],
                    "expected_member_digests": {
                        "usr/lib/spa-0.2/alsa/libspa-alsa.so": {
                            "sha256": hashlib.sha256(elf_spa_alsa).hexdigest(),
                            "require_aarch64_elf": True,
                        },
                        "usr/lib/libpipewire-0.3.so.0.1608.0": {
                            "sha256": hashlib.sha256(elf_libpw).hexdigest(),
                            "require_aarch64_elf": True,
                        },
                        "usr/lib/libasound.so.2.0.0": {
                            "sha256": hashlib.sha256(elf_libasound).hexdigest(),
                            "require_aarch64_elf": True,
                        },
                    },
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        network_path = manifests / "network.json"
        network_path.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "network_packages": [
                        {
                            "pkgname": "networkmanager",
                            "repo": "archlinux-deckard-hotfixes-release-0.3",
                            "version": "1.52.1-1.1",
                            "arch": "aarch64",
                            "filename": nm_fn,
                            "url": f"https://example.invalid/{nm_fn}",
                            "size_bytes": nm_sz,
                            "sha256": nm_sha,
                            "licenses": ["LGPL-2.1-or-later"],
                        }
                    ],
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        p4_delta_path = manifests / "p4_delta.json"
        p4_delta_path.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "packages": [
                        {
                            "name": "python",
                            "repo": "core",
                            "version": "3.13.7-1",
                            "arch": "aarch64",
                            "filename": py_fn,
                            "url": f"https://example.invalid/{py_fn}",
                            "size_bytes": py_sz,
                            "sha256": py_sha,
                            "licenses": ["PSF-2.0"],
                        },
                        {
                            "name": "tzdata",
                            "repo": "core",
                            "version": "2025b-1",
                            "arch": "aarch64",
                            "filename": tz_fn,
                            "url": f"https://example.invalid/{tz_fn}",
                            "size_bytes": tz_sz,
                            "sha256": tz_sha,
                            "licenses": ["LicenseRef-Public-Domain", "BSD-3-Clause"],
                        },
                        {
                            "name": "util-linux",
                            "repo": "core",
                            "version": "2.41.2-1",
                            "arch": "aarch64",
                            "filename": ul_fn,
                            "url": f"https://example.invalid/{ul_fn}",
                            "size_bytes": ul_sz,
                            "sha256": ul_sha,
                            "licenses": ["GPL-2.0-or-later"],
                        },
                    ],
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        exact_override = {
            "deckard-mesa-linux-aarch64": (
                "usr/share/vulkan/icd.d/freedreno_icd.aarch64.json",
                "usr/lib/libvulkan_freedreno.so",
                "usr/share/licenses/deckard-mesa-linux-aarch64/LICENSE",
            ),
            "dbus": ("usr/lib/libdbus-1.so.3", "usr/lib/libdbus-1.so.3.38.3"),
            "pipewire": (
                "usr/bin/pipewire",
                "usr/lib/libpipewire-0.3.so.0",
                "usr/lib/libpipewire-0.3.so.0.1608.0",
                "usr/lib/spa-0.2/alsa/libspa-alsa.so",
                "usr/lib/libasound.so.2",
                "usr/lib/libasound.so.2.0.0",
                "usr/bin/wireplumber",
                "usr/share/alsa/alsa.conf.d/50-pipewire.conf",
            ),
            "networkmanager": (
                "usr/bin/NetworkManager",
                "usr/lib/iwd/iwd",
                "usr/lib/bluetooth/bluetoothd",
                "usr/lib/NetworkManager/conf.d/10-steamos-defaults.conf",
            ),
            "python": (
                "usr/bin/python3",
                "usr/bin/python3.13",
                "usr/bin/dbus-broker",
                "usr/lib/libopencv_calib3d.so.412",
                "usr/lib/libopencv_calib3d.so.4.12.0",
            ),
            "util-linux": ("usr/bin/mountpoint",),
            "systemd": PICO4_RUNTIME_EXACT_EXTRACT["systemd"],
        }
        prefix_override = {
            "pipewire": {
                "allow_prefixes": (),
                "allow_exact": ("etc/alsa/conf.d/50-pipewire.conf",),
                "exclude_prefixes": (),
                "exclude_substrings": (),
                "exclude_suffixes": (),
            },
            "python": {
                "allow_prefixes": ("usr/lib/python3.13/",),
                "allow_exact": (),
                "exclude_prefixes": ("usr/lib/python3.13/test/",),
                "exclude_substrings": ("__pycache__/", "/_tkinter.cpython-"),
                "exclude_suffixes": (".pyc",),
            },
            "tzdata": {
                "allow_prefixes": (),
                "allow_exact": ("usr/share/zoneinfo/Etc/UCT", "usr/share/zoneinfo/UTC"),
                "exclude_prefixes": (),
                "exclude_substrings": (),
                "exclude_suffixes": (),
            },
            "util-linux": {
                "allow_prefixes": (),
                "allow_exact": ("usr/bin/mount", "usr/bin/umount"),
                "strip_suid_exact": ("usr/bin/mount", "usr/bin/umount"),
                "exclude_prefixes": (),
                "exclude_substrings": (),
                "exclude_suffixes": (),
            },
        }
        return {
            "delta_dir": delta_dir,
            "turnip_path": turnip_path,
            "audio_path": audio_path,
            "network_path": network_path,
            "p4_delta_path": p4_delta_path,
            "exact_override": exact_override,
            "prefix_override": prefix_override,
        }

    def test_describe_profile_inputs_shipped_manifests_and_cli_json(self) -> None:
        m_min = describe_profile_inputs(PROFILE_MINIMAL)
        m_xr = describe_profile_inputs(PROFILE_XR_EXTENDED)
        m_p4 = describe_profile_inputs(PROFILE_PICO4_RUNTIME)

        self.assertEqual(m_min["package_count"], 21)
        self.assertEqual(m_min["delta_package_count"], 0)
        self.assertIsNone(m_min["delta_manifest_relpath"])

        self.assertEqual(m_xr["package_count"], 54)
        self.assertEqual(m_xr["delta_package_count"], 0)
        self.assertIsNone(m_xr["delta_manifest_relpath"])

        self.assertEqual(m_p4["package_count"], 110)
        self.assertEqual(m_p4["delta_package_count"], 25)
        self.assertEqual(m_p4["delta_manifest_relpath"], "system/base/manifests/pico4_runtime_delta.json")
        self.assertTrue(m_p4["lavapipe_excluded"])
        self.assertTrue(m_p4["target_overlay_excluded"])
        self.assertFalse(m_p4["boot_ready"])
        self.assertFalse(m_p4["flashable_image"])

        all_names = {p["name"] for p in m_p4["all_packages"]}
        for forbidden in ("vulkan-swrast", "llvm-libs", "pico4-monado", "pico4-basalt", "pico4-base"):
            self.assertNotIn(forbidden, all_names)
        for required in (
            "deckard-mesa-linux-aarch64",
            "pipewire-audio",
            "networkmanager",
            "iwd",
            "bluez",
            "python",
            "dbus-broker",
            "util-linux",
            "e2fsprogs",
            "alsa-utils",
            "grep",
            "iproute2",
            "libbpf",
            "libelf",
            "libmnl",
            "sed",
            "v4l-utils",
        ):
            self.assertIn(required, all_names)

        # CLI profile-inputs --format json returns identical counts cleanly
        env = dict(os.environ)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src")
        proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "frico_system_base",
                "profile-inputs",
                "--profile",
                PROFILE_PICO4_RUNTIME,
                "--format",
                "json",
            ],
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        parsed = json.loads(proc.stdout)
        self.assertEqual(parsed["package_count"], 110)
        self.assertEqual(parsed["delta_package_count"], 25)

    def test_pico4_runtime_split_inputs_build_verify_viability_and_hardlinks(self) -> None:
        addon = self._make_pico4_runtime_addon()
        inputs_pair = [self.fx["inputs"], addon["delta_dir"]]

        plan = plan_clean_base(
            inputs_pair,
            profile=PROFILE_PICO4_RUNTIME,
            systemd_manifest_path=self.fx["sf_path"],
            vm_manifest_path=self.fx["vm_path"],
            xr_driver_manifest_path=self.fx["drv_path"],
            xr_delta_manifest_path=self.fx["delta_path"],
            turnip_manifest_path=addon["turnip_path"],
            audio_pins_path=addon["audio_path"],
            network_pins_path=addon["network_path"],
            pico4_delta_manifest_path=addon["p4_delta_path"],
        )
        self.assertTrue(plan["ready"], plan["errors"])
        self.assertEqual(len(plan["inputs_dirs"]), 2)
        self.assertTrue(plan["includes_pico4_runtime_stack"])
        self.assertFalse(plan["boot_ready"])

        out = self.root / "out-pico4-runtime"
        man = build_clean_base(
            inputs_pair,
            out,
            profile=PROFILE_PICO4_RUNTIME,
            systemd_manifest_path=self.fx["sf_path"],
            vm_manifest_path=self.fx["vm_path"],
            xr_driver_manifest_path=self.fx["drv_path"],
            xr_delta_manifest_path=self.fx["delta_path"],
            turnip_manifest_path=addon["turnip_path"],
            audio_pins_path=addon["audio_path"],
            network_pins_path=addon["network_path"],
            pico4_delta_manifest_path=addon["p4_delta_path"],
            extra_extract_override=self.fx["extra_extract"],
            pico4_exact_extract_override=addon["exact_override"],
            pico4_prefix_extract_override=addon["prefix_override"],
        )
        self.assertEqual(man["profile"], PROFILE_PICO4_RUNTIME)
        self.assertTrue(man["includes_pico4_runtime_stack"])
        self.assertFalse(man["boot_ready"])
        self.assertFalse(man["flashable_image"])
        self.assertIn("usr/lib/libvulkan_freedreno.so", man["verified_pico4_runtime_members"])
        self.assertIn("usr/lib/spa-0.2/alsa/libspa-alsa.so", man["verified_pico4_runtime_members"])

        base = out / "base"
        # Clean runtime files, mount/umount with SUID stripped to 0755, empty 0-byte /etc/machine-id,
        # absolute symlink & hardlink resolution present
        self.assertTrue((base / "usr/share/vulkan/icd.d/freedreno_icd.aarch64.json").is_file())
        self.assertTrue((base / "usr/lib/python3.13/os.py").is_file())
        self.assertTrue((base / "etc/alsa/conf.d/50-pipewire.conf").is_symlink())
        self.assertEqual((base / "usr/share/zoneinfo/UTC").read_bytes(), b"TZif2-utc-bytes")
        # util-linux mount/umount + key #5 executables are 0755 (executable, zero SUID)
        for exe_rel in (
            "usr/bin/env",
            "usr/bin/mount",
            "usr/bin/umount",
            "usr/bin/python3.13",
            "usr/lib/systemd/systemd",
            "usr/lib/iwd/iwd",
            "usr/bin/NetworkManager",
        ):
            st = os.lstat(base / exe_rel)
            self.assertEqual(stat.S_IMODE(st.st_mode), 0o755, f"Expected 0755 on /{exe_rel}")
        # Empty zero-byte /etc/machine-id mountpoint (mode 0444, no populated ID)
        mid_path = base / "etc/machine-id"
        self.assertTrue(mid_path.is_file() and not mid_path.is_symlink())
        self.assertEqual(mid_path.read_bytes(), b"")
        self.assertEqual(stat.S_IMODE(os.lstat(mid_path).st_mode), 0o444)
        self.assertIn("etc/machine-id", man["verified_pico4_runtime_members"])
        self.assertIn("usr/bin/mount", man["verified_pico4_runtime_members"])
        self.assertIn("usr/bin/umount", man["verified_pico4_runtime_members"])
        for rel, data in SYSTEMD_DBUS_POLICIES.items():
            path = base / rel
            self.assertEqual(path.lstat().st_mode, stat.S_IFREG | 0o644)
            self.assertEqual(path.read_bytes(), data)
            self.assertEqual(
                man["verified_pico4_runtime_members"][rel],
                {
                    "sha256": hashlib.sha256(data).hexdigest(),
                    "size_bytes": len(data),
                    "source": "steamframe:systemd_257_foss",
                },
            )
        # SUID helper, pycache, test stdlib, and _tkinter strictly excluded
        self.assertFalse((base / "usr/lib/dbus-daemon-launch-helper").exists())
        self.assertFalse((base / "usr/lib/python3.13/__pycache__").exists())
        self.assertFalse((base / "usr/lib/python3.13/test").exists())
        self.assertFalse((base / "usr/lib/python3.13/lib-dynload").exists())
        # Upstream systemd udev device/seat rules and zram-generator stay omitted and are explicitly disclosed
        for omitted_rel in (
            "usr/lib/udev/rules.d/50-udev-default.rules",
            "usr/lib/udev/rules.d/70-uaccess.rules",
            "usr/lib/udev/rules.d/71-seat.rules",
            "usr/lib/udev/rules.d/73-seat-late.rules",
            "usr/lib/udev/rules.d/99-systemd.rules",
            "usr/lib/systemd/system-generators/zram-generator",
        ):
            self.assertFalse((base / omitted_rel).exists(), f"Unexpectedly staged /{omitted_rel}")
        absent_by_comp = {item["component"]: item["detail"] for item in man["known_absent"]}
        self.assertIn("systemd_udev_device_and_seat_rules", absent_by_comp)
        self.assertIn("70-uaccess.rules", absent_by_comp["systemd_udev_device_and_seat_rules"])
        self.assertIn("71-seat.rules", absent_by_comp["systemd_udev_device_and_seat_rules"])
        self.assertIn("never grants hardware device access", absent_by_comp["systemd_udev_device_and_seat_rules"])
        self.assertIn("zram_generator_binary", absent_by_comp)
        self.assertIn("50-pico4.conf", absent_by_comp["zram_generator_binary"])
        self.assertIn("static configuration only", absent_by_comp["zram_generator_binary"])

        ver = verify_clean_base(out)
        self.assertTrue(ver["verified"], ver["errors"])

        # Populating /etc/machine-id in pico4-runtime MUST fail verification
        os.chmod(mid_path, 0o644)
        mid_path.write_bytes(b"0123456789abcdef0123456789abcdef\n")
        os.chmod(mid_path, 0o444)
        try:
            ver_pop = verify_clean_base(out)
            self.assertFalse(ver_pop["verified"])
            self.assertTrue(any("machine-id" in e for e in ver_pop["errors"]))
        finally:
            os.chmod(mid_path, 0o644)
            mid_path.write_bytes(b"")
            os.chmod(mid_path, 0o444)

        # Even empty /etc/machine-id remains forbidden on minimal/xr-extended policy
        sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "system" / "src"))
        from frico_system import vfs as sys_vfs
        with self.assertRaises(BaseSafetyError):
            check_clean_entry_policy(
                "etc/machine-id",
                "file",
                0o444,
                None,
                sys_vfs=sys_vfs,
                allow_empty_machine_id=False,
                size_bytes=0,
                sha256="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            )

        # Synthetic target overlay needing libdbus-1, libopencv_calib3d, libasound, and python3 -> 100% viable
        ov = self.root / "synth-p4-overlay"
        (ov / "usr/bin").mkdir(parents=True)
        (ov / "usr/bin/monado-cli").write_bytes(
            _make_minimal_aarch64_elf(
                interp="/lib/ld-linux-aarch64.so.1",
                needed=("libc.so.6", "libdbus-1.so.3", "libopencv_calib3d.so.412"),
            )
        )
        (ov / "usr/bin/spa-alsa-check").write_bytes(
            _make_minimal_aarch64_elf(
                interp="/lib/ld-linux-aarch64.so.1",
                needed=("libc.so.6", "libasound.so.2"),
            )
        )
        (ov / "usr/bin/pico4-helper").write_text("#!/usr/bin/env python3\nprint('ok')\n", encoding="utf-8")

        rep = check_merged_viability(base, ov)
        self.assertEqual(rep["base_summary"]["elf_viable"], rep["base_summary"]["elf_total"])
        self.assertEqual(rep["target_summary"]["elf_viable"], 2)
        self.assertEqual(rep["target_summary"]["script_interpreter_present"], 1)
        self.assertEqual(rep["missing_sonames"], {})
        self.assertEqual(rep["missing_interpreters"], {})

        # Verify pico4-runtime single-field manifest mutations are rejected cleanly
        man_path = out / "manifest.json"
        orig_txt = man_path.read_text(encoding="utf-8")
        orig = json.loads(orig_txt)
        for label, patch in (
            ("p4_flag_false", {"includes_pico4_runtime_stack": False}),
            ("p4_verified_members_not_dict", {"verified_pico4_runtime_members": []}),
            ("p4_profile_downgraded_to_minimal", {"profile": PROFILE_MINIMAL}),
        ):
            mut = dict(orig)
            mut.update(patch)
            man_path.write_text(json.dumps(mut, indent=2) + "\n", encoding="utf-8")
            try:
                v_bad = verify_clean_base(out)
                self.assertFalse(v_bad["verified"], f"Mutation {label!r} unexpectedly verified True")
            finally:
                man_path.write_text(orig_txt, encoding="utf-8")

    def test_pico4_runtime_refuses_lavapipe_package_and_bad_icd(self) -> None:
        addon = self._make_pico4_runtime_addon()

        # 1. Manifest attempting to pull in vulkan-swrast (Lavapipe) is refused before extraction
        bad_delta = self.root / "manifests/bad_lavapipe_delta.json"
        doc = json.loads(addon["p4_delta_path"].read_text(encoding="utf-8"))
        doc["packages"].append(
            {
                "name": "vulkan-swrast",
                "repo": "extra",
                "version": "1:25.2.7-1",
                "arch": "aarch64",
                "filename": "vulkan-swrast-1:25.2.7-1-aarch64.pkg.tar.zst",
                "url": "https://example.invalid/vulkan-swrast.pkg.tar.zst",
                "size_bytes": 1234,
                "sha256": "a" * 64,
                "licenses": ["MIT"],
            }
        )
        bad_delta.write_text(json.dumps(doc, indent=2), encoding="utf-8")
        with self.assertRaises(BaseBuildError):
            plan_clean_base(
                [self.fx["inputs"], addon["delta_dir"]],
                profile=PROFILE_PICO4_RUNTIME,
                systemd_manifest_path=self.fx["sf_path"],
                vm_manifest_path=self.fx["vm_path"],
                xr_driver_manifest_path=self.fx["drv_path"],
                xr_delta_manifest_path=self.fx["delta_path"],
                turnip_manifest_path=addon["turnip_path"],
                audio_pins_path=addon["audio_path"],
                network_pins_path=addon["network_path"],
                pico4_delta_manifest_path=bad_delta,
            )

        # 2. Vulkan ICD pointing at libvulkan_lvp.so is refused
        bad_mesa_fn = "deckard-mesa-linux-aarch64-26.3.0-1-aarch64.pkg.tar.zst"
        bad_shared = self.root / "bad-turnip-shared"
        shutil.copytree(self.fx["inputs"], bad_shared)
        bad_icd = json.dumps(
            {"file_format_version": "1.0.0", "ICD": {"library_path": "/usr/lib/libvulkan_lvp.so"}}
        ).encode("utf-8")
        sz, sha = _write_pkg_tar_zst(
            bad_shared / bad_mesa_fn,
            {
                "usr/share/vulkan/icd.d/freedreno_icd.aarch64.json": ("file", bad_icd, 0o644),
                "usr/lib/libvulkan_freedreno.so": ("file", _make_minimal_aarch64_elf(needed=("libc.so.6",)), 0o755),
                "usr/share/licenses/deckard-mesa-linux-aarch64/LICENSE": ("file", b"MIT\n", 0o644),
            },
        )
        bad_turnip = self.root / "manifests/bad_turnip.json"
        t_doc = json.loads(addon["turnip_path"].read_text(encoding="utf-8"))
        t_doc["packages"][0]["size"] = sz
        t_doc["packages"][0]["sha256"] = sha
        bad_turnip.write_text(json.dumps(t_doc, indent=2), encoding="utf-8")
        with self.assertRaises(BaseBuildError):
            build_clean_base(
                [bad_shared, addon["delta_dir"]],
                self.root / "out-bad-icd",
                profile=PROFILE_PICO4_RUNTIME,
                systemd_manifest_path=self.fx["sf_path"],
                vm_manifest_path=self.fx["vm_path"],
                xr_driver_manifest_path=self.fx["drv_path"],
                xr_delta_manifest_path=self.fx["delta_path"],
                turnip_manifest_path=bad_turnip,
                audio_pins_path=addon["audio_path"],
                network_pins_path=addon["network_path"],
                pico4_delta_manifest_path=addon["p4_delta_path"],
                extra_extract_override=self.fx["extra_extract"],
                pico4_exact_extract_override=addon["exact_override"],
                pico4_prefix_extract_override=addon["prefix_override"],
            )
        self.assertFalse((self.root / "out-bad-icd").exists())

    def test_issue40_helper_commands_licenses_udev_allowlist_and_omissions(self) -> None:
        from frico_system_base.profiles import (
            CORE_CLEAN_EXTRA_EXTRACT,
            PICO4_RUNTIME_DELTA_RELPATH,
            PICO4_RUNTIME_EXACT_EXTRACT,
            PICO4_RUNTIME_PREFIX_EXTRACT,
            known_absent_for_profile,
        )

        repo_root = Path(__file__).resolve().parents[3]
        delta_doc = json.loads((repo_root / PICO4_RUNTIME_DELTA_RELPATH).read_text(encoding="utf-8"))
        pkgs_by_name = {p["name"]: p for p in delta_doc["packages"]}
        self.assertEqual(len(pkgs_by_name), 25)

        # 1. Accurate licenses for all 8 added packages (including GPL-2.0-or-later for v4l2-ctl)
        expected_licenses = {
            "alsa-utils": ["GPL-2.0-or-later"],
            "grep": ["GPL-3.0-or-later"],
            "iproute2": ["GPL-2.0-or-later"],
            "libbpf": ["LGPL-2.1-only OR BSD-2-Clause"],
            "libelf": ["GPL-2.0-or-later OR LGPL-3.0-or-later"],
            "libmnl": ["LGPL-2.1-or-later"],
            "sed": ["GPL-3.0-or-later"],
            "v4l-utils": ["GPL-2.0-or-later", "LGPL-2.1-or-later"],
        }
        for name, exp_lic in expected_licenses.items():
            self.assertIn(name, pkgs_by_name)
            rec = pkgs_by_name[name]
            self.assertEqual(rec["licenses"], exp_lic)
            self.assertTrue(rec["overpressure_lock_match"])
            self.assertEqual(len(rec["sha256"]), 64)
            self.assertGreater(rec["size_bytes"], 0)
        self.assertEqual(pkgs_by_name["v4l-utils"]["verified_spdx_license"], "GPL-2.0-or-later AND LGPL-2.1-or-later")

        # 2. All curated script commands, transitive libs, notices, and minimal intact udev rules selected
        all_p4_exact: set[str] = set()
        for paths in PICO4_RUNTIME_EXACT_EXTRACT.values():
            all_p4_exact.update(paths)
        for rule in PICO4_RUNTIME_PREFIX_EXTRACT.values():
            all_p4_exact.update(rule.get("allow_exact", ()))

        for req_path in (
            "usr/bin/blockdev",
            "usr/bin/e2fsck",
            "usr/bin/fsck.ext4",
            "usr/bin/grep",
            "usr/bin/sed",
            "usr/bin/ip",
            "usr/bin/amixer",
            "usr/bin/v4l2-ctl",
            "usr/lib/libv4l2.so.0",
            "usr/lib/libv4lconvert.so.0",
            "usr/lib/libbpf.so.1",
            "usr/lib/libelf.so.1",
            "usr/lib/libmnl.so.0",
            "usr/share/licenses/bzip2/LICENSE",
            "usr/share/licenses/e2fsprogs/MIT-LICENSE",
            "usr/share/licenses/libbpf/LICENSE.BSD-2-Clause",
            "usr/share/licenses/libwireplumber/LICENSE",
            "usr/share/licenses/lua/LICENSE",
            "usr/share/licenses/mpdecimal/COPYRIGHT.txt",
            "usr/share/licenses/sqlite/license.txt",
            "usr/share/licenses/tzdata/LICENSE",
            "usr/share/licenses/util-linux/COPYING.BSD-2-Clause",
            "usr/lib/udev/rules.d/60-drm.rules",
            "usr/lib/udev/rules.d/60-input-id.rules",
            "usr/lib/udev/rules.d/60-persistent-alsa.rules",
            "usr/lib/udev/rules.d/60-persistent-input.rules",
            "usr/lib/udev/rules.d/60-persistent-storage.rules",
            "usr/lib/udev/rules.d/75-net-description.rules",
            "usr/lib/udev/rules.d/80-net-setup-link.rules",
            "usr/lib/udev/ata_id",
            "usr/lib/udev/scsi_id",
        ):
            self.assertIn(req_path, all_p4_exact, f"Missing required pico4-runtime extract /{req_path}")

        # 3. Strict negative omissions: no fsck services, no 99-default.link, no perm/seat/camera/RUN udev rules, no minimal leakage
        all_core_exact: set[str] = set()
        for paths in CORE_CLEAN_EXTRA_EXTRACT.values():
            all_core_exact.update(paths)
        all_selected = all_p4_exact | all_core_exact
        for forbidden_path in (
            "usr/lib/systemd/network/99-default.link",
            "usr/lib/systemd/systemd-fsck",
            "usr/lib/systemd/system/systemd-fsck-root.service",
            "usr/lib/systemd/system/systemd-fsck@.service",
            "usr/lib/udev/rules.d/50-udev-default.rules",
            "usr/lib/udev/rules.d/60-block.rules",
            "usr/lib/udev/rules.d/60-evdev.rules",
            "usr/lib/udev/rules.d/60-persistent-v4l.rules",
            "usr/lib/udev/rules.d/70-power-switch.rules",
            "usr/lib/udev/rules.d/70-uaccess.rules",
            "usr/lib/udev/rules.d/71-seat.rules",
            "usr/lib/udev/rules.d/73-seat-late.rules",
            "usr/lib/udev/rules.d/78-sound-card.rules",
            "usr/lib/udev/rules.d/80-drivers.rules",
            "usr/lib/udev/rules.d/99-systemd.rules",
            "usr/lib/udev/v4l_id",
            "usr/bin/alsamixer",
            "usr/bin/alsactl",
            "usr/bin/tc",
            "usr/bin/ss",
            "usr/bin/v4l2-compliance",
            "usr/bin/mke2fs",
        ):
            self.assertNotIn(forbidden_path, all_selected, f"Forbidden path selected: /{forbidden_path}")

        # Minimal/xr-extended extraction must not pull in the new pico4-runtime systemd udev rules
        self.assertFalse(any(p.startswith("usr/lib/udev/rules.d/") for p in all_core_exact))

        # 4. Honest disclosure in known_absent (udev boundaries, persist by-name prerequisite, omitted fsck services)
        absent_map = {item["component"]: item["detail"] for item in known_absent_for_profile(PROFILE_PICO4_RUNTIME)}
        self.assertIn("systemd_udev_device_and_seat_rules", absent_map)
        self.assertIn("80-net-setup-link", absent_map["systemd_udev_device_and_seat_rules"])
        self.assertIn("99-default.link", absent_map["systemd_udev_device_and_seat_rules"])
        self.assertIn("persist_by_name_udev_alias", absent_map)
        self.assertIn("/dev/block/by-name/persist", absent_map["persist_by_name_udev_alias"])
        self.assertIn("/dev/disk/by-partlabel/persist", absent_map["persist_by_name_udev_alias"])
        self.assertIn("systemd_fsck_services_omitted", absent_map)

        # 5. Synthetic build exercising e2fsprogs hardlink (fsck.ext4 -> e2fsck), executable modes, and safe udev rule contents
        addon = self._make_pico4_runtime_addon()
        elf_exec = _make_minimal_aarch64_elf(
            interp="/lib/ld-linux-aarch64.so.1",
            needed=("libc.so.6", "ld-linux-aarch64.so.1"),
        )
        safe_rule = (
            b'SUBSYSTEM!="net", GOTO="net_setup_link_end"\n'
            b'IMPORT{builtin}="path_id"\n'
            b'IMPORT{builtin}="net_setup_link"\n'
            b'NAME=="", ENV{ID_NET_NAME}!="", NAME="$env{ID_NET_NAME}"\n'
            b'LABEL="net_setup_link_end"\n'
        )
        e2fs_pkg = addon["delta_dir"] / "e2fsprogs-synth.pkg.tar.zst"
        _write_pkg_tar_zst(
            e2fs_pkg,
            {
                "usr/bin/e2fsck": ("file", elf_exec, 0o755),
                "usr/bin/fsck.ext4": ("hardlink", "usr/bin/e2fsck", 0o755),
                "usr/share/licenses/e2fsprogs/MIT-LICENSE": ("file", b"MIT\n", 0o644),
                "usr/lib/udev/rules.d/80-net-setup-link.rules": ("file", safe_rule, 0o644),
                "usr/lib/udev/rules.d/70-uaccess.rules": ("file", b'TAG+="uaccess"\n', 0o644),
            },
        )
        from frico_system_base.builder import _extract_prefix_filtered_entries
        from frico_system_base._imports import import_frico_vm

        _, vm_initramfs = import_frico_vm()
        entries = _extract_prefix_filtered_entries(
            e2fs_pkg,
            vm_initramfs,
            allow_exact=(
                "usr/bin/e2fsck",
                "usr/bin/fsck.ext4",
                "usr/share/licenses/e2fsprogs/MIT-LICENSE",
                "usr/lib/udev/rules.d/80-net-setup-link.rules",
            ),
        )
        by_path = {e.path: e for e in entries}
        self.assertEqual(set(by_path), {
            "usr/bin/e2fsck",
            "usr/bin/fsck.ext4",
            "usr/share/licenses/e2fsprogs/MIT-LICENSE",
            "usr/lib/udev/rules.d/80-net-setup-link.rules",
        })
        self.assertEqual(by_path["usr/bin/fsck.ext4"].data, elf_exec)
        self.assertEqual(stat.S_IMODE(by_path["usr/bin/fsck.ext4"].mode), 0o755)
        self.assertNotIn("usr/lib/udev/rules.d/70-uaccess.rules", by_path)
        rule_txt = by_path["usr/lib/udev/rules.d/80-net-setup-link.rules"].data.decode("utf-8")
        for forbidden_tok in ("MODE=", "GROUP=", "OWNER=", "TAG+=", "SYSTEMD_WANTS", "RUN+"):
            self.assertNotIn(forbidden_tok, rule_txt)


if __name__ == "__main__":
    unittest.main()
