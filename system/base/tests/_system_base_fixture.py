# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Synthetic base packages, ELF records, and test lifecycle."""

from __future__ import annotations

from collections.abc import Generator, Mapping
from contextlib import contextmanager
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tarfile
import tempfile
from typing import IO, Any
import unittest

if sys.version_info >= (3, 14):
    try:
        from compression import zstd as _stdlib_zstd
    except ImportError:
        _stdlib_zstd = None
else:
    _stdlib_zstd = None


def compress_zstd(raw: bytes) -> bytes:
    """Compress bytes to a zstd frame using stdlib compression.zstd or host zstd."""
    if _stdlib_zstd is not None:
        return _stdlib_zstd.compress(raw)
    proc = subprocess.run(
        ["zstd", "-q", "-c", "-"],
        input=raw,
        capture_output=True,
        check=True,
    )
    return proc.stdout


@contextmanager
def open_zstd_writer(buf: io.BytesIO) -> Generator[IO[bytes], None, None]:
    """Yield a binary writer whose compressed zstd output is appended to ``buf``."""
    if _stdlib_zstd is not None:
        with _stdlib_zstd.open(buf, mode="wb") as zf:
            yield zf
        return
    # The decoded-limit fixture exceeds 200 MiB; keep the raw tar off heap.
    with tempfile.TemporaryFile() as raw:
        yield raw
        raw.seek(0)
        proc = subprocess.run(
            ["zstd", "-q", "-c", "-"],
            stdin=raw,
            capture_output=True,
            check=True,
        )
    buf.write(proc.stdout)


SYSTEMD_DBUS_POLICIES = {
    f"usr/share/dbus-1/system.d/{name}.conf": (
        "<busconfig>\n"
        f'  <policy user="root"><allow own="{name}"/></policy>\n'
        f'  <policy context="default"><deny send_destination="{name}"/></policy>\n'
        "</busconfig>\n"
    ).encode()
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
    phdrs.append(
        struct.pack("<IIQQQQQQ", 1, 5, 0, 0x400000, 0x400000, 0x0600, 0x0600, 4096)
    )

    if interp is not None:
        interp_b = interp.encode("utf-8") + b"\x00"
        buf[0x0100 : 0x0100 + len(interp_b)] = interp_b
        phdrs.append(
            struct.pack(
                "<IIQQQQQQ",
                3,
                4,
                0x0100,
                0x400100,
                0x400100,
                len(interp_b),
                len(interp_b),
                1,
            )
        )

    if build_id is not None:
        name_b = b"GNU\x00"
        note_blob = (
            struct.pack("<III", len(name_b), len(build_id), 3) + name_b + build_id
        )
        while len(note_blob) % 4:
            note_blob += b"\x00"
        buf[0x0180 : 0x0180 + len(note_blob)] = note_blob
        phdrs.append(
            struct.pack(
                "<IIQQQQQQ",
                4,
                4,
                0x0180,
                0x400180,
                0x400180,
                len(note_blob),
                len(note_blob),
                4,
            )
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


def _write_pkg_tar_zst(
    dest: Path, members: Mapping[str, tuple[str, bytes | str, int]]
) -> tuple[int, str]:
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
    compressed = compress_zstd(tar_buf.getvalue())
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
    elf_libc = _make_minimal_aarch64_elf(
        needed=("ld-linux-aarch64.so.1",), build_id=b"\x02" * 20
    )
    elf_libm = _make_minimal_aarch64_elf(needed=("libc.so.6",), build_id=b"\x03" * 20)
    elf_libdl = _make_minimal_aarch64_elf(needed=("libc.so.6",), build_id=b"\x04" * 20)
    elf_libgcc = _make_minimal_aarch64_elf(needed=("libc.so.6",), build_id=b"\x05" * 20)
    elf_libstdcxx = _make_minimal_aarch64_elf(
        needed=("libc.so.6", "libm.so.6", "libgcc_s.so.1"), build_id=b"\x06" * 20
    )
    elf_libsystemd = _make_minimal_aarch64_elf(
        needed=("libc.so.6",), build_id=b"\x07" * 20
    )
    elf_libudev = _make_minimal_aarch64_elf(
        needed=("libc.so.6",), build_id=b"\x08" * 20
    )
    elf_systemd = _make_minimal_aarch64_elf(
        interp="/lib/ld-linux-aarch64.so.1",
        needed=("libc.so.6", "libsystemd.so.0"),
        build_id=b"\x09" * 20,
    )
    elf_bash = _make_minimal_aarch64_elf(
        interp="/lib/ld-linux-aarch64.so.1",
        needed=("libc.so.6",),
        build_id=b"\x0a" * 20,
    )
    elf_uname = _make_minimal_aarch64_elf(
        interp="/lib/ld-linux-aarch64.so.1",
        needed=("libc.so.6",),
        build_id=b"\x0b" * 20,
    )
    elf_jsoncpp = _make_minimal_aarch64_elf(
        needed=("libc.so.6", "libstdc++.so.6", "libgcc_s.so.1"), build_id=b"\x0c" * 20
    )
    elf_openxr = _make_minimal_aarch64_elf(
        needed=(
            "libc.so.6",
            "libjsoncpp.so.26",
            "libstdc++.so.6",
            "libgcc_s.so.1",
            "libm.so.6",
        ),
        build_id=b"\x0d" * 20,
    )
    elf_vulkan = _make_minimal_aarch64_elf(needed=("libc.so.6",), build_id=b"\x0e" * 20)
    elf_libdrm = _make_minimal_aarch64_elf(needed=("libc.so.6",), build_id=b"\x0f" * 20)
    elf_wayland = _make_minimal_aarch64_elf(
        needed=("libc.so.6",), build_id=b"\x10" * 20
    )
    elf_driver_target = _make_minimal_aarch64_elf(
        needed=("libc.so.6",), build_id=b"\x11" * 20
    )
    elf_basalt_target = _make_minimal_aarch64_elf(
        needed=("libc.so.6",), build_id=b"\x12" * 20
    )

    os_release_bytes = (
        b'NAME="SteamOS"\nPRETTY_NAME="SteamOS"\nVERSION_CODENAME=holo\nID=steamos\n'
    )
    nsswitch_upstream = b"passwd: files systemd\ngroup: files [SUCCESS=merge] systemd\n"

    # Build synthetic .pkg.tar.zst archives
    pkgs: dict[str, tuple[str, int, str]] = {}
    for name, fname, members in (
        (
            "systemd",
            "systemd-257.7-2.2-aarch64.pkg.tar.zst",
            {
                "usr/lib/systemd/systemd": ("file", elf_systemd, 0o755),
                "usr/lib/systemd/system/basic.target": (
                    "file",
                    b"[Unit]\nDescription=Basic\n",
                    0o644,
                ),
                "usr/lib/systemd/system/multi-user.target": (
                    "file",
                    b"[Unit]\nDescription=Multi-User\nRequires=basic.target\n",
                    0o644,
                ),
                "usr/lib/systemd/system/default.target": (
                    "symlink",
                    "multi-user.target",
                    0o777,
                ),
                **{
                    rel: ("file", data, 0o644)
                    for rel, data in SYSTEMD_DBUS_POLICIES.items()
                },
                "usr/lib/udev/ata_id": ("file", elf_bash, 0o755),
                "usr/lib/udev/scsi_id": ("file", elf_bash, 0o755),
                "usr/lib/udev/rules.d/60-drm.rules": (
                    "file",
                    b'SUBSYSTEM=="drm", IMPORT{builtin}="path_id"\n',
                    0o644,
                ),
                "usr/lib/udev/rules.d/60-input-id.rules": (
                    "file",
                    b'SUBSYSTEM=="input", IMPORT{builtin}="input_id"\n',
                    0o644,
                ),
                "usr/lib/udev/rules.d/60-persistent-alsa.rules": (
                    "file",
                    b'SUBSYSTEM=="sound", IMPORT{builtin}="path_id"\n',
                    0o644,
                ),
                "usr/lib/udev/rules.d/60-persistent-input.rules": (
                    "file",
                    b'SUBSYSTEM=="input", IMPORT{builtin}="path_id"\n',
                    0o644,
                ),
                "usr/lib/udev/rules.d/60-persistent-storage.rules": (
                    "file",
                    b'SUBSYSTEM=="block", ENV{ID_PART_ENTRY_NAME}=="?*", SYMLINK+="disk/by-partlabel/$env{ID_PART_ENTRY_NAME}"\n',
                    0o644,
                ),
                "usr/lib/udev/rules.d/75-net-description.rules": (
                    "file",
                    b'SUBSYSTEM=="net", IMPORT{builtin}="net_id"\n',
                    0o644,
                ),
                "usr/lib/udev/rules.d/80-net-setup-link.rules": (
                    "file",
                    b'SUBSYSTEM=="net", IMPORT{builtin}="net_setup_link"\n',
                    0o644,
                ),
                "usr/lib/udev/rules.d/70-uaccess.rules": (
                    "file",
                    b'TAG+="uaccess"\n',
                    0o644,
                ),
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
                "usr/lib/libopenxr_loader.so.1": (
                    "symlink",
                    "libopenxr_loader.so.1.1.53",
                    0o777,
                ),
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
                "usr/lib/libwayland-client.so.0": (
                    "symlink",
                    "libwayland-client.so.0.26.0",
                    0o777,
                ),
                "usr/lib/libwayland-client.so.0.26.0": ("file", elf_wayland, 0o755),
            },
        ),
        (
            "pico4-monado",
            "pico4-monado-25.1.0-41-aarch64.pkg.tar.zst",
            {
                "usr/share/steamvr-monado/bin/linuxarm64/driver_monado.so": (
                    "file",
                    elf_driver_target,
                    0o755,
                ),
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

    def _sf_pkg(
        name: str, ver: str, repo: str, lics: list[str], files: list[str]
    ) -> dict[str, Any]:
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
            _sf_pkg(
                "systemd",
                "257.7-2.2",
                "archlinux-deckard-hotfixes-0.3.x",
                ["LGPL-2.1-or-later"],
                [
                    "usr/lib/systemd/systemd",
                    "usr/lib/systemd/system/basic.target",
                ],
            ),
            _sf_pkg(
                "systemd-libs",
                "257.7-2.2",
                "archlinux-deckard-hotfixes-0.3.x",
                ["LGPL-2.1-or-later"],
                [
                    "usr/lib/libsystemd.so.0",
                    "usr/lib/libsystemd.so.0.40.0",
                ],
            ),
            _sf_pkg(
                "glibc",
                "2.42-1",
                "core",
                ["LGPL-2.1-or-later"],
                [
                    "usr/lib/ld-linux-aarch64.so.1",
                    "usr/lib/libc.so.6",
                    "usr/lib/libm.so.6",
                ],
            ),
            _sf_pkg(
                "gcc-libs",
                "15.2-1",
                "core",
                ["GPL-3.0-with-GCC-exception"],
                [
                    "usr/lib/libgcc_s.so.1",
                ],
            ),
            _sf_pkg(
                "bash",
                "5.3.3-3",
                "archlinux-deckard-hotfixes-0.3.x",
                ["GPL-3.0-or-later"],
                [
                    "usr/bin/bash",
                    "usr/bin/sh",
                ],
            ),
            _sf_pkg(
                "filesystem",
                "2021.12.07-1.26",
                "archlinux-deckard-hotfixes-0.3.x",
                ["GPL-2.0-or-later"],
                [
                    "usr/lib/os-release",
                    "etc/passwd",
                    "etc/group",
                ],
            ),
            _sf_pkg(
                "coreutils", "9.9-1", "core", ["GPL-3.0-or-later"], ["usr/bin/uname"]
            ),
        ],
        "expected_member_digests": {
            "usr/lib/systemd/systemd": {
                "sha256": hashlib.sha256(elf_systemd).hexdigest(),
                "require_aarch64_elf": True,
            },
            "usr/lib/libsystemd.so.0.40.0": {
                "sha256": hashlib.sha256(elf_libsystemd).hexdigest(),
                "require_aarch64_elf": True,
            },
            "usr/lib/libc.so.6": {
                "sha256": hashlib.sha256(elf_libc).hexdigest(),
                "require_aarch64_elf": True,
            },
            "usr/lib/os-release": {
                "sha256": hashlib.sha256(os_release_bytes).hexdigest(),
                "require_aarch64_elf": False,
            },
        },
        "expected_guest_facts": {},
    }
    sf_path = manifests / "sf.json"
    sf_path.write_text(json.dumps(sf_manifest), encoding="utf-8")

    def _vm_pkg(
        name: str, ver: str, repo: str, lics: list[str], files: list[str]
    ) -> dict[str, Any]:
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
            _vm_pkg(
                "glibc",
                "2.42-1",
                "core",
                ["LGPL-2.1-or-later"],
                [
                    "usr/lib/ld-linux-aarch64.so.1",
                    "usr/lib/libc.so.6",
                ],
            ),
        ],
        "expected_member_digests": {},
        "expected_guest_facts": {},
        "xr_profile": {
            "description": "Synthetic OpenXR loader",
            "extra_extract_from_base": {
                "glibc": ["usr/lib/libm.so.6", "usr/lib/libdl.so.2"]
            },
            "packages": [
                _vm_pkg(
                    "openxr",
                    "1.1.53-1",
                    "extra",
                    ["Apache-2.0"],
                    [
                        "usr/lib/libopenxr_loader.so.1",
                        "usr/lib/libopenxr_loader.so.1.1.53",
                    ],
                ),
                _vm_pkg(
                    "jsoncpp", "1.9.6-3", "extra", ["MIT"], ["usr/lib/libjsoncpp.so.26"]
                ),
                _vm_pkg(
                    "gcc-libs",
                    "15.2-1",
                    "core",
                    ["GPL-3.0-with-GCC-exception"],
                    [
                        "usr/lib/libstdc++.so.6",
                        "usr/lib/libstdc++.so.6.0.34",
                        "usr/lib/libgcc_s.so.1",
                    ],
                ),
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

    def _drv_pkg(
        name: str, ver: str, repo: str, spdx: str, files: list[str], lock: bool = True
    ) -> dict[str, Any]:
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
        "driver_target": {
            "package": "pico4-monado",
            "path": "/usr/share/steamvr-monado/bin/linuxarm64/driver_monado.so",
        },
        "packages": [
            _drv_pkg(
                "glibc", "2.42-1", "core", "LGPL-2.1-or-later", ["usr/lib/libc.so.6"]
            ),
            _drv_pkg(
                "systemd-libs",
                "257.7-2.2",
                "archlinux-deckard-hotfixes-0.3.x",
                "LGPL-2.1-or-later",
                [
                    "usr/lib/libudev.so.1",
                    "usr/lib/libudev.so.1.7.10",
                ],
            ),
            _drv_pkg(
                "pico4-monado",
                "25.1.0-41",
                "overpressure-packages-2026.12.6",
                "BSL-1.0",
                [
                    "usr/share/steamvr-monado/bin/linuxarm64/driver_monado.so",
                ],
                lock=False,
            ),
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
            _drv_pkg(
                "pico4-basalt",
                "2.0.1-3",
                "overpressure-packages-2026.12.6",
                "BSD-3-Clause",
                [
                    "usr/lib/libbasalt.so",
                    "usr/lib/libbasalt.so.2",
                    "usr/lib/libbasalt.so.2.0.1",
                ],
                lock=False,
            ),
            _drv_pkg(
                "vulkan-icd-loader",
                "1.4.328.1-1",
                "extra",
                "Apache-2.0",
                [
                    "usr/lib/libvulkan.so.1",
                    "usr/lib/libvulkan.so.1.4.328",
                ],
            ),
            _drv_pkg(
                "libdrm",
                "2.4.134-1",
                "extra",
                "MIT",
                [
                    "usr/lib/libdrm.so.2",
                    "usr/lib/libdrm.so.2.134.0",
                ],
            ),
            _drv_pkg(
                "wayland",
                "1.26.0-1",
                "extra",
                "MIT",
                [
                    "usr/lib/libwayland-client.so.0",
                    "usr/lib/libwayland-client.so.0.26.0",
                ],
            ),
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
        "filesystem": (
            "bin",
            "sbin",
            "lib",
            "usr/sbin",
            "var/run",
            "var/lock",
            "etc/nsswitch.conf",
        ),
        "systemd": (
            "usr/lib/systemd/system/multi-user.target",
            "usr/lib/systemd/system/default.target",
        ),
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


class SystemBaseFixture(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="frico-sysbase-test-")
        self.root = Path(self._tmp.name)
        self.fx = _create_synthetic_fixture(self.root)

    def tearDown(self) -> None:
        self._tmp.cleanup()
