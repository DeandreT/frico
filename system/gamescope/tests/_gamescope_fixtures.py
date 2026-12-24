# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Synthetic package archives, ELF objects and fixture paths."""

from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path
import struct
import tarfile

from frico_system_gamescope._imports import repo_root

REPO_ROOT = repo_root()
UPSTREAM_XR_FIXTURES = (
    REPO_ROOT / "xr" / "tests" / "fixtures" / "overpressure-2026.12.6"
)


def _make_loadable_elf64_aarch64(
    *,
    e_machine: int = 183,
    e_type: int = 3,
    dt_needed: list[str] | None = None,
    exported_symbols: list[str] | None = None,
    extra_strings: list[bytes] | None = None,
) -> bytes:
    """Build a minimal structurally loadable ELF64 LSB binary with PT_LOAD + dynamic sections."""
    needed = dt_needed or []
    exports = exported_symbols or []

    strtab = bytearray(b"\x00")
    offsets: dict[str, int] = {}
    for s in [*needed, *exports]:
        if s not in offsets:
            offsets[s] = len(strtab)
            strtab.extend(s.encode("utf-8") + b"\x00")

    dynamic = bytearray()
    for s in needed:
        dynamic.extend(struct.pack("<qQ", 1, offsets[s]))
    dynamic.extend(struct.pack("<qQ", 0, 0))

    dynsym = bytearray(struct.pack("<IBBHQQ", 0, 0, 0, 0, 0, 0))
    for sym in exports:
        dynsym.extend(struct.pack("<IBBHQQ", offsets[sym], (1 << 4) | 2, 0, 1, 0, 0))

    payload = b"".join(extra_strings or [])
    off_ph = 64
    off_str = off_ph + 56
    off_dyn = off_str + len(strtab)
    off_sym = off_dyn + len(dynamic)
    off_pay = off_sym + len(dynsym)
    off_sh = off_pay + len(payload)
    total_size = off_sh + 4 * 64

    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        b"\x7fELF\x02\x01\x01" + b"\x00" * 9,
        e_type,
        e_machine,
        1,
        0,
        off_ph,
        off_sh,
        0,
        64,
        56,
        1,
        64,
        4,
        0,
    )
    ph0 = struct.pack("<IIQQQQQQ", 1, 5, 0, 0, 0, total_size, total_size, 0x1000)
    sh0 = struct.pack("<IIQQQQIIQQ", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
    sh1 = struct.pack("<IIQQQQIIQQ", 0, 3, 0, 0, off_str, len(strtab), 0, 0, 1, 0)
    sh2 = struct.pack("<IIQQQQIIQQ", 0, 6, 0, 0, off_dyn, len(dynamic), 1, 0, 8, 16)
    sh3 = struct.pack("<IIQQQQIIQQ", 0, 11, 0, 0, off_sym, len(dynsym), 1, 0, 8, 24)
    return (
        ehdr
        + ph0
        + bytes(strtab)
        + bytes(dynamic)
        + bytes(dynsym)
        + payload
        + sh0
        + sh1
        + sh2
        + sh3
    )


def _write_tar_pkg(
    dest: Path,
    entries: list[tuple[str, str, bytes | str, int]],
) -> tuple[str, int]:
    """Create an uncompressed .tar package fixture; entries = (path, 'file'|'symlink', content, mode)."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as tf:
        for rel, kind, content, mode in entries:
            ti = tarfile.TarInfo(name=rel)
            ti.mode = mode
            if kind == "file":
                assert isinstance(content, bytes)
                ti.type = tarfile.REGTYPE
                ti.size = len(content)
                tf.addfile(ti, io.BytesIO(content))
            elif kind == "symlink":
                assert isinstance(content, str)
                ti.type = tarfile.SYMTYPE
                ti.linkname = content
                tf.addfile(ti)
    raw = buf.getvalue()
    dest.write_bytes(raw)
    return hashlib.sha256(raw).hexdigest(), len(raw)


def _create_synthetic_manifest_and_pkgs(
    inputs_dir: Path,
    manifest_path: Path,
    *,
    inject_suid: bool = False,
    inject_escape_symlink: bool = False,
    inject_legacy_dri_stub: bool = False,
    omit_lm_sensors: bool = False,
    extra_license_files: int = 0,
) -> dict[str, Path]:
    """Build a small self-contained synthetic Gamescope+Xwayland+EGL-Zink manifest + archives."""
    inputs_dir.mkdir(parents=True, exist_ok=True)
    elf_so = _make_loadable_elf64_aarch64(e_machine=183, e_type=3)
    gs_elf = _make_loadable_elf64_aarch64(
        e_machine=183,
        e_type=3,
        extra_strings=[b"COpenVRBackend\x00--backend\x00openvr\x00vr-overlay-key\x00"],
    )
    sdl2_elf = _make_loadable_elf64_aarch64(
        e_machine=183,
        e_type=3,
        extra_strings=[b"libSDL3.so.0\x00"],
    )
    egl_elf = _make_loadable_elf64_aarch64(
        dt_needed=["ld-linux-aarch64.so.1", "libGLdispatch.so.0", "libc.so.6"],
    )
    gles2_elf = _make_loadable_elf64_aarch64(
        dt_needed=["libGLdispatch.so.0", "libc.so.6"],
    )
    opengl_elf = _make_loadable_elf64_aarch64(
        dt_needed=["libGLdispatch.so.0", "libc.so.6"],
    )
    wl_egl_elf = _make_loadable_elf64_aarch64(
        dt_needed=["libc.so.6"],
    )
    xcb_glx_elf = _make_loadable_elf64_aarch64(
        dt_needed=["ld-linux-aarch64.so.1", "libc.so.6", "libxcb.so.1"],
    )
    sensors_elf = _make_loadable_elf64_aarch64(
        dt_needed=["ld-linux-aarch64.so.1", "libc.so.6", "libm.so.6"],
    )
    gbm_elf = _make_loadable_elf64_aarch64(
        dt_needed=[
            "ld-linux-aarch64.so.1",
            "libc.so.6",
            "libdrm.so.2",
            "libexpat.so.1",
            "libm.so.6",
        ],
        extra_strings=[b"/usr/lib/gbm\x00GBM_BACKENDS_PATH\x00"],
    )
    gallium_elf = _make_loadable_elf64_aarch64(
        dt_needed=[
            "ld-linux-aarch64.so.1",
            "libSPIRV-Tools.so",
            "libc.so.6",
            "libdrm.so.2",
            "libexpat.so.1",
            "libgcc_s.so.1",
            "libm.so.6",
            "libsensors.so.5",
            "libstdc++.so.6",
            "libxcb-dri3.so.0",
            "libxcb-present.so.0",
            "libxcb-randr.so.0",
            "libxcb-sync.so.1",
            "libxcb-xfixes.so.0",
            "libxcb.so.1",
            "libxshmfence.so.1",
            "libz.so.1",
            "libzstd.so.1",
        ],
        exported_symbols=["driCreateNewScreen3", "driCreateContextAttribs"],
        extra_strings=[b"MESA_LOADER_DRIVER_OVERRIDE\x00libvulkan.so.1\x00zink\x00"],
    )
    dri_gbm_elf = _make_loadable_elf64_aarch64(
        dt_needed=[
            "ld-linux-aarch64.so.1",
            "libc.so.6",
            "libdrm.so.2",
            "libexpat.so.1",
            "libgallium-26.3.0-devel.so",
            "libm.so.6",
        ],
        exported_symbols=["gbmint_get_backend"],
    )
    egl_mesa_elf = _make_loadable_elf64_aarch64(
        dt_needed=[
            "ld-linux-aarch64.so.1",
            "libX11-xcb.so.1",
            "libX11.so.6",
            "libc.so.6",
            "libdrm.so.2",
            "libexpat.so.1",
            "libgallium-26.3.0-devel.so",
            "libgbm.so.1",
            "libgcc_s.so.1",
            "libm.so.6",
            "libstdc++.so.6",
            "libwayland-client.so.0",
            "libxcb-dri3.so.0",
            "libxcb-present.so.0",
            "libxcb-randr.so.0",
            "libxcb-shm.so.0",
            "libxcb-xfixes.so.0",
            "libxcb.so.1",
        ],
        exported_symbols=["__egl_Main"],
    )
    glx_mesa_elf = _make_loadable_elf64_aarch64(
        dt_needed=[
            "ld-linux-aarch64.so.1",
            "libX11-xcb.so.1",
            "libX11.so.6",
            "libXext.so.6",
            "libXxf86vm.so.1",
            "libc.so.6",
            "libdrm.so.2",
            "libexpat.so.1",
            "libgallium-26.3.0-devel.so",
            "libm.so.6",
            "libxcb-dri3.so.0",
            "libxcb-glx.so.0",
            "libxcb-present.so.0",
            "libxcb-shm.so.0",
            "libxcb-xfixes.so.0",
            "libxcb.so.1",
        ],
        exported_symbols=["__glx_Main"],
    )

    gs_entries: list[tuple[str, str, bytes | str, int]] = [
        ("usr/bin/gamescope", "file", gs_elf, 0o4755 if inject_suid else 0o755),
        ("usr/lib/libVkLayer_FROG_gamescope_wsi_aarch64.so", "file", elf_so, 0o755),
        (
            "usr/share/vulkan/implicit_layer.d/VkLayer_FROG_gamescope_wsi.aarch64.json",
            "file",
            b'{"file_format_version":"1.0.0"}\n',
            0o644,
        ),
        (
            "usr/share/licenses/overpressure-gamescope/LICENSE",
            "file",
            b"BSD-2-Clause\n",
            0o644,
        ),
    ]
    if inject_escape_symlink:
        gs_entries.append(
            ("usr/share/gamescope/bad-link", "symlink", "../../../../etc/passwd", 0o777)
        )

    pkg_specs: list[
        tuple[str, str, list[str], list[tuple[str, str, bytes | str, int]]]
    ] = [
        ("overpressure-gamescope", "3.16.28-1", ["BSD-2-Clause"], gs_entries),
        (
            "xorg-xwayland",
            "24.1.9-1",
            ["MIT"],
            [
                ("usr/bin/Xwayland", "file", elf_so, 0o755),
                ("usr/share/man/man1/Xwayland.1.gz", "file", b"ignored-man", 0o644),
                ("usr/share/licenses/xorg-xwayland/COPYING", "file", b"MIT\n", 0o644),
            ],
        ),
        (
            "xorg-xkbcomp",
            "1.4.7-1",
            ["MIT"],
            [
                ("usr/bin/xkbcomp", "file", elf_so, 0o755),
                ("usr/share/licenses/xorg-xkbcomp/COPYING", "file", b"MIT\n", 0o644),
            ],
        ),
        (
            "sdl2-compat",
            "2.32.58-1.2",
            ["Zlib"],
            [
                ("usr/lib/libSDL2-2.0.so.0.3200.58", "file", sdl2_elf, 0o755),
                (
                    "usr/lib/libSDL2-2.0.so.0",
                    "symlink",
                    "libSDL2-2.0.so.0.3200.58",
                    0o777,
                ),
                ("usr/include/SDL2/SDL.h", "file", b"// header must be skipped", 0o644),
                ("usr/bin/sdl2-config", "file", b"#!/bin/sh\n", 0o755),
            ],
        ),
        (
            "sdl3",
            "3.2.26-1",
            ["Zlib"],
            [
                ("usr/lib/libSDL3.so.0.2.26", "file", elf_so, 0o755),
                ("usr/lib/libSDL3.so.0", "symlink", "libSDL3.so.0.2.26", 0o777),
                ("usr/include/SDL3/SDL.h", "file", b"// header must be skipped", 0o644),
            ],
        ),
        (
            "seatd",
            "0.9.1-1",
            ["MIT"],
            [
                ("usr/lib/libseat.so.1", "file", elf_so, 0o755),
                ("usr/bin/seatd", "file", elf_so, 0o755),
                ("usr/lib/systemd/system/seatd.service", "file", b"[Unit]\n", 0o644),
                ("usr/lib/sysusers.d/seatd.conf", "file", b"g seat -\n", 0o644),
            ],
        ),
        (
            "libxkbcommon",
            "1.13.2-1",
            ["MIT"],
            [
                ("usr/lib/libxkbcommon.so.0.13.2", "file", elf_so, 0o755),
                (
                    "usr/lib/libxkbcommon.so.0",
                    "symlink",
                    "libxkbcommon.so.0.13.2",
                    0o777,
                ),
                ("usr/lib/libxkbregistry.so.0", "file", elf_so, 0o755),
            ],
        ),
        (
            "libinput",
            "1.29.2-1",
            ["MIT"],
            [
                ("usr/lib/libinput.so.10.13.0", "file", elf_so, 0o755),
                ("usr/lib/libinput.so.10", "symlink", "libinput.so.10.13.0", 0o777),
            ],
        ),
        (
            "libei",
            "1.5.0-1",
            ["MIT"],
            [
                ("usr/lib/libeis.so.1", "file", elf_so, 0o755),
                ("usr/lib/libei.so.1", "file", elf_so, 0o755),
            ],
        ),
        (
            "libxext",
            "1.3.6-1",
            ["MIT"],
            [
                ("usr/lib/libXext.so.6.4.0", "file", elf_so, 0o755),
                ("usr/lib/libXext.so.6", "symlink", "libXext.so.6.4.0", 0o777),
            ],
        ),
        (
            "libxxf86vm",
            "1.1.6-1",
            ["MIT"],
            [
                ("usr/lib/libXxf86vm.so.1.0.0", "file", elf_so, 0o755),
                ("usr/lib/libXxf86vm.so.1", "symlink", "libXxf86vm.so.1.0.0", 0o777),
            ],
        ),
    ]
    if not omit_lm_sensors:
        pkg_specs.append(
            (
                "lm_sensors",
                "1:3.6.2-1.2",
                ["GPL-2.0-only OR LGPL-2.1-only"],
                [
                    ("usr/lib/libsensors.so.5.0.0", "file", sensors_elf, 0o755),
                    (
                        "usr/lib/libsensors.so.5",
                        "symlink",
                        "libsensors.so.5.0.0",
                        0o777,
                    ),
                    ("usr/lib/libsensors.so", "symlink", "libsensors.so.5", 0o777),
                    ("etc/sensors3.conf", "file", b"# ignored config\n", 0o644),
                    ("etc/conf.d/sensord", "file", b"# ignored conf.d\n", 0o644),
                    ("usr/bin/sensors", "file", elf_so, 0o755),
                    ("usr/bin/sensord", "file", elf_so, 0o755),
                    ("usr/bin/fancontrol", "file", b"#!/bin/sh\n", 0o755),
                    (
                        "usr/lib/systemd/system/lm_sensors.service",
                        "file",
                        b"[Unit]\n",
                        0o644,
                    ),
                    (
                        "usr/include/sensors/sensors.h",
                        "file",
                        b"// header must be skipped",
                        0o644,
                    ),
                ],
            )
        )

    pkg_paths: dict[str, Path] = {}
    pkg_recs: list[dict[str, object]] = []
    for name, ver, lics, ents in pkg_specs:
        fn = f"{name}-{ver}-aarch64.pkg.tar"
        p = inputs_dir / fn
        sha, sz = _write_tar_pkg(p, ents)
        pkg_paths[name] = p
        pkg_recs.append(
            {
                "name": name,
                "repo": "synthetic-test",
                "version": ver,
                "arch": "aarch64",
                "filename": fn,
                "url": f"https://example.invalid/{fn}",
                "size_bytes": sz,
                "sha256": sha,
                "licenses": lics,
                "purpose": "synthetic test",
            }
        )

    # Synthetic reused archive mirroring real Mesa 26.3 direct-link EGL/GLX/GBM-DRI/Gallium-Zink + GLVND + Wayland-EGL + XCB-GLX
    # (strictly WITHOUT usr/lib/dri/zink_dri.so or libdril_dri.so unless inject_legacy_dri_stub=True)
    reused_fn = "synthetic-mesa-reused-1.0-aarch64.pkg.tar"
    reused_p = inputs_dir / reused_fn
    reused_tar_entries: list[tuple[str, str, bytes | str, int]] = [
        ("usr/lib/libEGL.so.1.1.0", "file", egl_elf, 0o755),
        ("usr/lib/libEGL.so.1", "symlink", "libEGL.so.1.1.0", 0o777),
        ("usr/lib/libGLESv2.so.2.1.0", "file", gles2_elf, 0o755),
        ("usr/lib/libGLESv2.so.2", "symlink", "libGLESv2.so.2.1.0", 0o777),
        ("usr/lib/libOpenGL.so.0.0.0", "file", opengl_elf, 0o755),
        ("usr/lib/libOpenGL.so.0", "symlink", "libOpenGL.so.0.0.0", 0o777),
        ("usr/share/licenses/libglvnd/LICENSE", "file", b"MIT\n", 0o644),
        ("usr/share/licenses/wayland/COPYING", "file", b"MIT\n", 0o644),
        ("usr/share/licenses/libxcb/COPYING", "file", b"MIT\n", 0o644),
        ("usr/lib/libmvec.so.1", "file", elf_so, 0o755),
        ("usr/lib/xorg/protocol.txt", "file", b"R001 SyntheticProtocol\n", 0o644),
        ("usr/lib/libwayland-server.so.0", "file", elf_so, 0o755),
        ("usr/lib/libwayland-egl.so.1.26.0", "file", wl_egl_elf, 0o755),
        ("usr/lib/libwayland-egl.so.1", "symlink", "libwayland-egl.so.1.26.0", 0o777),
        ("usr/lib/libxcb-glx.so.0.0.0", "file", xcb_glx_elf, 0o755),
        ("usr/lib/libxcb-glx.so.0", "symlink", "libxcb-glx.so.0.0.0", 0o777),
        ("usr/lib/libgbm.so.1.0.0", "file", gbm_elf, 0o755),
        ("usr/lib/libgbm.so.1", "symlink", "libgbm.so.1.0.0", 0o777),
        ("usr/lib/gbm/dri_gbm.so", "file", dri_gbm_elf, 0o755),
        ("usr/lib/libEGL_mesa.so.0.0.0", "file", egl_mesa_elf, 0o755),
        ("usr/lib/libEGL_mesa.so.0", "symlink", "libEGL_mesa.so.0.0.0", 0o777),
        ("usr/lib/libGLX_mesa.so.0.0.0", "file", glx_mesa_elf, 0o755),
        ("usr/lib/libGLX_mesa.so.0", "symlink", "libGLX_mesa.so.0.0.0", 0o777),
        ("usr/lib/libgallium-26.3.0-devel.so", "file", gallium_elf, 0o755),
        (
            "usr/share/glvnd/egl_vendor.d/50_mesa.json",
            "file",
            b'{"file_format_version":"1.0.0","ICD":{"library_path":"libEGL_mesa.so.0"}}\n',
            0o644,
        ),
        (
            "usr/share/drirc.d/00-zink-defaults.conf",
            "file",
            b'<?xml version="1.0"?><driconf/>\n',
            0o644,
        ),
        (
            "usr/lib/libvulkan_freedreno.so",
            "file",
            elf_so,
            0o755,
        ),  # NOT in extract_files -> must not clobber!
        (
            "usr/lib/dri/libdril_dri.so",
            "file",
            elf_so,
            0o755,
        ),  # NOT in extract_files -> must stay absent!
        (
            "usr/lib/dri/zink_dri.so",
            "symlink",
            "libdril_dri.so",
            0o777,
        ),  # NOT in extract_files -> must stay absent!
    ]
    reused_extract_files = [
        "usr/lib/libEGL.so.1.1.0",
        "usr/lib/libEGL.so.1",
        "usr/lib/libGLESv2.so.2.1.0",
        "usr/lib/libGLESv2.so.2",
        "usr/lib/libOpenGL.so.0.0.0",
        "usr/lib/libOpenGL.so.0",
        "usr/share/licenses/libglvnd/LICENSE",
        "usr/share/licenses/wayland/COPYING",
        "usr/share/licenses/libxcb/COPYING",
        "usr/lib/libmvec.so.1",
        "usr/lib/xorg/protocol.txt",
        "usr/lib/libwayland-server.so.0",
        "usr/lib/libwayland-egl.so.1.26.0",
        "usr/lib/libwayland-egl.so.1",
        "usr/lib/libxcb-glx.so.0.0.0",
        "usr/lib/libxcb-glx.so.0",
        "usr/lib/libgbm.so.1.0.0",
        "usr/lib/libgbm.so.1",
        "usr/lib/gbm/dri_gbm.so",
        "usr/lib/libEGL_mesa.so.0.0.0",
        "usr/lib/libEGL_mesa.so.0",
        "usr/lib/libGLX_mesa.so.0.0.0",
        "usr/lib/libGLX_mesa.so.0",
        "usr/lib/libgallium-26.3.0-devel.so",
        "usr/share/glvnd/egl_vendor.d/50_mesa.json",
        "usr/share/drirc.d/00-zink-defaults.conf",
    ]
    if inject_legacy_dri_stub:
        reused_extract_files.append("usr/lib/dri/zink_dri.so")
    for index in range(extra_license_files):
        path = f"usr/share/licenses/wayland/fixture-{index:03d}"
        reused_extract_files.append(path)
        reused_tar_entries.append((path, "file", f"fixture {index}\n".encode(), 0o644))
    r_sha, r_sz = _write_tar_pkg(reused_p, reused_tar_entries)
    pkg_paths["synthetic-mesa-reused"] = reused_p

    manifest = {
        "schema_version": 1,
        "license": "MIT",
        "name": "synthetic-gamescope-test",
        "reused_manifests": {},
        "reused_archive_extracts": [
            {
                "name": "synthetic-mesa-reused",
                "filename": reused_fn,
                "size_bytes": r_sz,
                "sha256": r_sha,
                "licenses": ["MIT"],
                "extract_files": reused_extract_files,
                "purpose": "synthetic reused direct-link EGL/GLX/GBM-DRI/Gallium-Zink test",
            }
        ],
        "packages": pkg_recs,
    }
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return pkg_paths
