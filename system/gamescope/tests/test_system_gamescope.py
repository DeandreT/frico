# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Offline positive and negative tests for ``frico_system_gamescope``."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import stat
import struct
import tarfile
import tempfile
import unittest
from unittest import mock

from frico_system_gamescope import (
    COMPATIBLE_BASE_PROFILE,
    COMPOSED_MANIFEST_NAME,
    DELTA_MANIFEST_RELPATH,
    LAYER_NAME,
    GamescopeBuildError,
    GamescopeVerifyError,
    build_gamescope_layer,
    compose_base_with_gamescope,
    describe_layer_inputs,
    inspect_composed_session,
    plan_gamescope_layer,
    verify_composed_base,
    verify_gamescope_layer,
    verify_sandbox_execution,
)
from frico_system_gamescope._imports import import_frico_system_base, repo_root
from frico_system_gamescope.cli import main as cli_main
from frico_system_gamescope.profile import FORBIDDEN_PACKAGE_NAMES

REPO_ROOT = repo_root()
UPSTREAM_XR_FIXTURES = REPO_ROOT / "xr" / "tests" / "fixtures" / "overpressure-2026.12.6"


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
    return ehdr + ph0 + bytes(strtab) + bytes(dynamic) + bytes(dynsym) + payload + sh0 + sh1 + sh2 + sh3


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
) -> dict[str, Path]:
    """Build a small self-contained synthetic Gamescope+Xwayland manifest + archives."""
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

    gs_entries: list[tuple[str, str, bytes | str, int]] = [
        ("usr/bin/gamescope", "file", gs_elf, 0o4755 if inject_suid else 0o755),
        ("usr/lib/libVkLayer_FROG_gamescope_wsi_aarch64.so", "file", elf_so, 0o755),
        (
            "usr/share/vulkan/implicit_layer.d/VkLayer_FROG_gamescope_wsi.aarch64.json",
            "file",
            b'{"file_format_version":"1.0.0"}\n',
            0o644,
        ),
        ("usr/share/licenses/overpressure-gamescope/LICENSE", "file", b"BSD-2-Clause\n", 0o644),
    ]
    if inject_escape_symlink:
        gs_entries.append(("usr/share/gamescope/bad-link", "symlink", "../../../../etc/passwd", 0o777))

    pkg_specs = [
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
                ("usr/lib/libSDL2-2.0.so.0", "symlink", "libSDL2-2.0.so.0.3200.58", 0o777),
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
                ("usr/lib/libxkbcommon.so.0", "symlink", "libxkbcommon.so.0.13.2", 0o777),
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
    ]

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

    # Synthetic reused archive simulating libgbm.so.1 + libwayland-server.so.0 extraction
    reused_fn = "synthetic-mesa-reused-1.0-aarch64.pkg.tar"
    reused_p = inputs_dir / reused_fn
    r_sha, r_sz = _write_tar_pkg(
        reused_p,
        [
            ("usr/lib/libgbm.so.1.0.0", "file", elf_so, 0o755),
            ("usr/lib/libgbm.so.1", "symlink", "libgbm.so.1.0.0", 0o777),
            ("usr/lib/libwayland-server.so.0", "file", elf_so, 0o755),
            ("usr/lib/libvulkan_freedreno.so", "file", elf_so, 0o755),  # NOT in extract_files -> must not clobber!
        ],
    )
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
                "extract_files": [
                    "usr/lib/libgbm.so.1.0.0",
                    "usr/lib/libgbm.so.1",
                    "usr/lib/libwayland-server.so.0",
                ],
                "purpose": "synthetic reused test",
            }
        ],
        "packages": pkg_recs,
    }
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return pkg_paths


class TestSystemGamescope(unittest.TestCase):
    def test_shipped_manifest_integrity_and_zero_base_duplication(self) -> None:
        info = describe_layer_inputs()
        self.assertEqual(info["schema_version"], 1)
        self.assertEqual(info["layer_name"], LAYER_NAME)
        self.assertEqual(info["compatible_base_profile"], COMPATIBLE_BASE_PROFILE)
        self.assertEqual(info["delta_manifest_relpath"], DELTA_MANIFEST_RELPATH)
        self.assertTrue(info["lavapipe_excluded"])
        self.assertTrue(info["proprietary_excluded"])
        self.assertTrue(info["steamvr_excluded"])
        self.assertFalse(info["boot_ready"])
        self.assertFalse(info["flashable_image"])

        self.assertEqual(info["delta_package_count"], 47)
        self.assertEqual(info["reused_package_count"], 3)
        self.assertEqual(info["package_count"], 50)

        # Verify zero duplication with frico_system_base pico4-runtime all_packages
        base_mod = import_frico_system_base()
        base_names = {p["name"] for p in base_mod.describe_profile_inputs("pico4-runtime")["all_packages"]}
        delta_names = {p["name"] for p in info["delta_packages"]}
        reused_names = {p["name"] for p in info["reused_packages"]}
        self.assertEqual(delta_names & base_names, set())
        self.assertEqual(reused_names, {"deckard-mesa-linux-aarch64", "glibc", "wayland"})
        self.assertTrue(reused_names.issubset(base_names))

        # Verify core packages present and zero forbidden packages
        self.assertIn("overpressure-gamescope", delta_names)
        self.assertIn("xorg-xwayland", delta_names)
        self.assertIn("sdl2-compat", delta_names)
        self.assertIn("sdl3", delta_names)
        self.assertEqual(delta_names & FORBIDDEN_PACKAGE_NAMES, set())

        for pkg in info["all_packages"]:
            self.assertEqual(len(pkg["sha256"]), 64)
            self.assertGreater(pkg["size_bytes"], 0)
            self.assertTrue(pkg["licenses"])

    def test_plan_handles_missing_and_mismatched_inputs_explicitly(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-gs-plan-") as tmp_str:
            tmp = Path(tmp_str)
            inputs = tmp / "inputs"
            empty_dir = tmp / "empty"
            empty_dir.mkdir()
            manifest = tmp / "delta.json"
            pkgs = _create_synthetic_manifest_and_pkgs(inputs, manifest)

            # 1. Missing inputs reported explicitly with actionable metadata
            p_miss = plan_gamescope_layer(empty_dir, delta_manifest_path=manifest)
            self.assertFalse(p_miss["ready"])
            self.assertEqual(p_miss["verified_package_count"], 0)
            self.assertEqual(p_miss["missing_package_count"], p_miss["expected_package_count"])
            self.assertTrue(all("sha256" in m and "filename" in m for m in p_miss["missing_packages"]))

            out_cli = io.StringIO()
            with redirect_stdout(out_cli):
                rc = cli_main(["plan", "--inputs-dir", str(empty_dir), "--manifest", str(manifest), "--format", "json"])
            self.assertEqual(rc, 1)
            self.assertFalse(json.loads(out_cli.getvalue())["ready"])

            # 2. Digest mismatch detected and build refused fail-closed
            tampered_dir = tmp / "tampered"
            shutil.copytree(inputs, tampered_dir)
            sdl3_copy = tampered_dir / pkgs["sdl3"].name
            sdl3_copy.write_bytes(sdl3_copy.read_bytes() + b"corrupted")
            p_bad = plan_gamescope_layer(tampered_dir, delta_manifest_path=manifest)
            self.assertFalse(p_bad["ready"])
            self.assertEqual(p_bad["mismatched_package_count"], 1)
            self.assertEqual(p_bad["mismatched_packages"][0]["name"], "sdl3")
            with self.assertRaises(GamescopeBuildError):
                build_gamescope_layer(tampered_dir, tmp / "must-not-build", delta_manifest_path=manifest)
            self.assertFalse((tmp / "must-not-build").exists())

            # 3. Positive plan across multiple read-only input dirs
            split_a, split_b = tmp / "split-a", tmp / "split-b"
            split_a.mkdir()
            split_b.mkdir()
            for idx, p in enumerate(sorted(inputs.iterdir())):
                shutil.copyfile(p, (split_a if idx % 2 == 0 else split_b) / p.name)
            p_ok = plan_gamescope_layer([split_a, split_b], delta_manifest_path=manifest)
            self.assertTrue(p_ok["ready"])
            self.assertEqual(p_ok["verified_package_count"], p_ok["expected_package_count"])

    def test_build_verify_non_clobber_and_safety_guards(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-gs-build-") as tmp_str:
            tmp = Path(tmp_str)
            inputs = tmp / "inputs"
            manifest = tmp / "delta.json"
            _create_synthetic_manifest_and_pkgs(inputs, manifest)

            clean_base = tmp / "clean-base"
            (clean_base / "usr/lib").mkdir(parents=True)
            (clean_base / "usr/lib/libvulkan_freedreno.so").write_bytes(_make_loadable_elf64_aarch64())

            out_dir = tmp / "gamescope-out"
            built = build_gamescope_layer(inputs, out_dir, base_dir=clean_base, delta_manifest_path=manifest)
            self.assertTrue(built["built"])
            self.assertTrue(built["base_non_clobber_checked"])
            self.assertFalse(built["boot_ready"])
            self.assertEqual(stat.S_IMODE(out_dir.stat().st_mode), 0o700)
            self.assertFalse((out_dir / "overlay/manifest.json").exists())

            # Excluded files must NOT be extracted (headers, systemd units, sysusers, seatd daemon, libxkbregistry)
            for excluded in (
                "usr/include/SDL2/SDL.h",
                "usr/include/SDL3/SDL.h",
                "usr/bin/sdl2-config",
                "usr/bin/seatd",
                "usr/lib/systemd/system/seatd.service",
                "usr/lib/sysusers.d/seatd.conf",
                "usr/lib/libxkbregistry.so.0",
                "usr/share/man/man1/Xwayland.1.gz",
                "usr/lib/libvulkan_freedreno.so",
            ):
                self.assertFalse((out_dir / "overlay" / excluded).exists(), f"Should exclude {excluded}")

            # Default verify MUST reject custom fixture (no false claim of shipped provenance)
            ver_default = verify_gamescope_layer(out_dir, base_dir=clean_base)
            self.assertFalse(ver_default["verified"])
            self.assertFalse(ver_default["shipped_provenance_checked"])

            # Explicit custom manifest verification passes cleanly
            ver = verify_gamescope_layer(out_dir, base_dir=clean_base, delta_manifest_path=manifest)
            self.assertTrue(ver["verified"], ver["errors"])
            self.assertFalse(ver["shipped_provenance_checked"])
            self.assertEqual(ver["base_clobber_count"], 0)
            self.assertTrue(ver["elf_checks"]["/usr/bin/gamescope"]["ok"])
            self.assertTrue(all(ver["elf_checks"]["/usr/bin/gamescope"]["openvr_markers"].values()))
            self.assertTrue(ver["elf_checks"]["/usr/bin/Xwayland"]["ok"])

            # Negative: clobber detection against base_dir on BOTH build and verify
            clobber_base = tmp / "clobber-base"
            shutil.copytree(clean_base, clobber_base)
            (clobber_base / "usr/lib/libgbm.so.1").write_bytes(b"existing-base-file")
            with self.assertRaisesRegex(GamescopeBuildError, "clobber|conflict"):
                build_gamescope_layer(inputs, tmp / "clobber-out", base_dir=clobber_base, delta_manifest_path=manifest)
            self.assertFalse((tmp / "clobber-out").exists())
            ver_clobber = verify_gamescope_layer(out_dir, base_dir=clobber_base, delta_manifest_path=manifest)
            self.assertFalse(ver_clobber["verified"])
            self.assertEqual(ver_clobber["base_clobber_count"], 1)

            # Negative: pre-existing empty directory refused without chmod
            pre_empty = tmp / "preexisting-empty"
            pre_empty.mkdir()
            os.chmod(pre_empty, 0o755)
            with self.assertRaisesRegex(GamescopeBuildError, "already exists"):
                build_gamescope_layer(inputs, pre_empty, delta_manifest_path=manifest)
            self.assertEqual(stat.S_IMODE(pre_empty.stat().st_mode), 0o755)

            # Negative: refuse live $HOME and repository tree
            fake_home = tmp / "fake-home"
            fake_home.mkdir()
            with (
                mock.patch.dict(os.environ, {"HOME": str(fake_home)}),
                mock.patch.object(Path, "home", return_value=fake_home),
            ):
                with self.assertRaisesRegex(GamescopeBuildError, "HOME"):
                    build_gamescope_layer(inputs, fake_home / "never-write", delta_manifest_path=manifest)
                self.assertFalse((fake_home / "never-write").exists())
            with self.assertRaisesRegex(GamescopeBuildError, "repository"):
                build_gamescope_layer(inputs, REPO_ROOT / "system/gamescope/never-write", delta_manifest_path=manifest)

            # Negative: tamper detection on verify
            tampered_out = tmp / "tampered-out"
            shutil.copytree(out_dir, tampered_out, symlinks=True)
            os.chmod(tampered_out, 0o700)
            os.chmod(tampered_out / "manifest.json", 0o600)
            (tampered_out / "overlay/usr/bin/extra-untracked").write_bytes(b"oops")
            v_tamper = verify_gamescope_layer(tampered_out, delta_manifest_path=manifest)
            self.assertFalse(v_tamper["verified"])

            # Negative: SUID member and escaping symlink rejected fail-closed
            suid_inputs, suid_manifest = tmp / "suid-in", tmp / "suid.json"
            _create_synthetic_manifest_and_pkgs(suid_inputs, suid_manifest, inject_suid=True)
            with self.assertRaisesRegex(GamescopeBuildError, "SUID"):
                build_gamescope_layer(suid_inputs, tmp / "suid-out", delta_manifest_path=suid_manifest)
            self.assertFalse((tmp / "suid-out").exists())

            esc_inputs, esc_manifest = tmp / "esc-in", tmp / "esc.json"
            _create_synthetic_manifest_and_pkgs(esc_inputs, esc_manifest, inject_escape_symlink=True)
            with self.assertRaises(Exception):
                build_gamescope_layer(esc_inputs, tmp / "esc-out", delta_manifest_path=esc_manifest)
            self.assertFalse((tmp / "esc-out").exists())

    def test_composed_offline_session_inspection_and_cli_entrypoints(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main(["layer-inputs", "--format", "json"])
        self.assertEqual(rc, 0)
        doc = json.loads(buf.getvalue())
        self.assertEqual(doc["delta_package_count"], 47)

        # Compose synthetic clean base + built synthetic Gamescope overlay + authentic xr fixtures
        with tempfile.TemporaryDirectory(prefix="frico-gs-xrs-") as tmp_str:
            tmp = Path(tmp_str)
            inputs = tmp / "inputs"
            manifest = tmp / "delta.json"
            _create_synthetic_manifest_and_pkgs(inputs, manifest)

            base = tmp / "base"
            elf_so = _make_loadable_elf64_aarch64()
            (base / "usr/lib").mkdir(parents=True)
            (base / "usr/share/vulkan/icd.d").mkdir(parents=True)
            for soname in (
                "libudev.so.1",
                "libusb-1.0.so.0",
                "libopencv_imgcodecs.so.412",
                "libopencv_core.so.412",
                "libsystemd.so.0",
                "libstdc++.so.6",
                "libm.so.6",
                "libgcc_s.so.1",
                "libc.so.6",
                "ld-linux-aarch64.so.1",
                "libvulkan.so.1",
                "libdrm.so.2",
                "libwayland-client.so.0",
                "libX11.so.6",
                "libpipewire-0.3.so.0",
                "libvulkan_freedreno.so",
            ):
                (base / "usr/lib" / soname).write_bytes(elf_so)
            (base / "usr/share/vulkan/icd.d/freedreno_icd.aarch64.json").write_text(
                json.dumps(
                    {
                        "file_format_version": "1.0.0",
                        "ICD": {"library_path": "/usr/lib/libvulkan_freedreno.so", "api_version": "1.4.359"},
                    }
                ),
                encoding="utf-8",
            )

            gs_out = tmp / "gs-out"
            build_gamescope_layer(inputs, gs_out, base_dir=base, delta_manifest_path=manifest)

            # Build authentic frico_target overlay (without owner /opt/steamvr)
            tgt = tmp / "target"
            for rel in (
                "usr/share/steamvr-monado/bin/linuxarm64",
                "usr/share/steamvr-monado/resources/input",
                "usr/share/openxr/1",
                "etc/openxr/1",
                "usr/share/pico4",
                "usr/lib/systemd/user/gamescope-session.service.d",
                "usr/bin",
                "usr/libexec/pico4",
            ):
                (tgt / rel).mkdir(parents=True, exist_ok=True)
            (tgt / "usr/share/steamvr-monado/bin/linuxarm64/driver_monado.so").write_bytes(
                _make_loadable_elf64_aarch64(
                    dt_needed=["libc.so.6", "libopencv_core.so.412"],
                    exported_symbols=["HmdDriverFactory"],
                )
            )
            shutil.copyfile(UPSTREAM_XR_FIXTURES / "driver.vrdrivermanifest", tgt / "usr/share/steamvr-monado/driver.vrdrivermanifest")
            shutil.copyfile(UPSTREAM_XR_FIXTURES / "openxr_monado.json", tgt / "usr/share/openxr/1/openxr_monado.json")
            os.symlink("/usr/share/openxr/1/openxr_monado.json", tgt / "etc/openxr/1/active_runtime.json")
            shutil.copyfile(UPSTREAM_XR_FIXTURES / "openvrpaths.vrpath", tgt / "usr/share/pico4/openvrpaths.vrpath")
            shutil.copyfile(UPSTREAM_XR_FIXTURES / "steamvr.vrsettings", tgt / "usr/share/pico4/steamvr.vrsettings")
            shutil.copyfile(UPSTREAM_XR_FIXTURES / "frame-controller-remapping.json", tgt / "usr/share/pico4/frame-controller-remapping.json")
            for fn in (
                "pico4_controller_profile.json",
                "pico4_vrcompositor_bindings.json",
                "pico4_vrlink_bindings.json",
                "pico4_hmd_profile.json",
                "pico4_hmd_vrcompositor_bindings.json",
            ):
                shutil.copyfile(UPSTREAM_XR_FIXTURES / fn, tgt / "usr/share/steamvr-monado/resources/input" / fn)
            os.symlink(
                "/opt/steamvr/resources/input/default_pico_controller_remapping.json",
                tgt / "usr/share/steamvr-monado/resources/input/default_pico_controller_remapping.json",
            )
            (tgt / "usr/lib/systemd/user/gamescope-session.service.d/50-pico4.conf").write_text(
                "[Service]\nEnvironment=WLR_LIBINPUT_NO_DEVICES=1\nEnvironment=MESA_LOADER_DRIVER_OVERRIDE=zink\n",
                encoding="utf-8",
            )

            rep = inspect_composed_session(base, gs_out / "overlay", tgt, redact_paths=True)
            self.assertEqual(rep["overall_status"], "foss-ready-pending-owner-steamvr")
            self.assertEqual(rep["foss_integration_status"], "ready")
            self.assertEqual(rep["owner_steamvr_status"], "absent_owner_prerequisite")
            self.assertEqual(rep["foss_errors"], [])

    def test_umask_077_and_single_field_manifest_tamper_regressions(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-gs-umask-") as tmp_str:
            tmp = Path(tmp_str)
            inputs = tmp / "inputs"
            manifest = tmp / "delta.json"
            _create_synthetic_manifest_and_pkgs(inputs, manifest)

            out_dir = tmp / "gs-umask077"
            old_umask = os.umask(0o077)
            try:
                build_gamescope_layer(inputs, out_dir, delta_manifest_path=manifest)
            finally:
                os.umask(old_umask)

            # Outer stays 0700, manifest stays 0600, overlay/ and internal dirs get exact 0755
            self.assertEqual(stat.S_IMODE(out_dir.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE((out_dir / "manifest.json").stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE((out_dir / "overlay").stat().st_mode), 0o755)
            self.assertEqual(stat.S_IMODE((out_dir / "overlay/usr/bin").stat().st_mode), 0o755)
            ver_ok = verify_gamescope_layer(out_dir, delta_manifest_path=manifest)
            self.assertTrue(ver_ok["verified"], ver_ok["errors"])

            # Single-field tamper checks: each MUST fail verification!
            def _copy_and_edit_manifest(name: str, mutator) -> Path:
                dst = tmp / name
                shutil.copytree(out_dir, dst, symlinks=True)
                os.chmod(dst, 0o700)
                mp = dst / "manifest.json"
                doc = json.loads(mp.read_text(encoding="utf-8"))
                mutator(doc)
                mp.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
                os.chmod(mp, 0o600)
                return dst

            t_boot = _copy_and_edit_manifest(
                "t-boot", lambda d: d["scope_boundaries"].__setitem__("boot_ready", True)
            )
            self.assertFalse(verify_gamescope_layer(t_boot, delta_manifest_path=manifest)["verified"])

            t_pkgs = _copy_and_edit_manifest("t-pkgs", lambda d: d.__setitem__("packages", []))
            self.assertFalse(verify_gamescope_layer(t_pkgs, delta_manifest_path=manifest)["verified"])

            t_cnt = _copy_and_edit_manifest(
                "t-cnt", lambda d: d["counts"].__setitem__("regular_files", 0)
            )
            self.assertFalse(verify_gamescope_layer(t_cnt, delta_manifest_path=manifest)["verified"])

            t_name = _copy_and_edit_manifest("t-name", lambda d: d.__setitem__("layer_name", "forged"))
            self.assertFalse(verify_gamescope_layer(t_name, delta_manifest_path=manifest)["verified"])

            t_claim_shipped = _copy_and_edit_manifest(
                "t-shipped", lambda d: d.__setitem__("is_shipped_default_manifest", True)
            )
            self.assertFalse(verify_gamescope_layer(t_claim_shipped)["verified"])
            self.assertFalse(verify_gamescope_layer(t_claim_shipped, delta_manifest_path=manifest)["verified"])

            # Corrupted internal directory mode (0700) must fail verify
            t_dirmode = tmp / "t-dirmode"
            shutil.copytree(out_dir, t_dirmode, symlinks=True)
            os.chmod(t_dirmode, 0o700)
            os.chmod(t_dirmode / "manifest.json", 0o600)
            os.chmod(t_dirmode / "overlay/usr/bin", 0o700)
            self.assertFalse(verify_gamescope_layer(t_dirmode, delta_manifest_path=manifest)["verified"])

    def test_structural_leaf_dir_and_ancestor_symlink_conflict_guards(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-gs-struct-") as tmp_str:
            tmp = Path(tmp_str)
            inputs = tmp / "inputs"
            manifest = tmp / "delta.json"
            _create_synthetic_manifest_and_pkgs(inputs, manifest)

            gs_out = tmp / "gs-out"
            build_gamescope_layer(inputs, gs_out, delta_manifest_path=manifest)

            # Case 1: Leaf-vs-directory conflict (base has file at usr/share/vulkan, overlay has dir)
            b_leaf = tmp / "base-leaf-vs-dir"
            (b_leaf / "usr/share").mkdir(parents=True)
            (b_leaf / "usr/share/vulkan").write_bytes(b"file-blocking-dir")
            with self.assertRaisesRegex(GamescopeBuildError, "conflict"):
                build_gamescope_layer(inputs, tmp / "out-c1", base_dir=b_leaf, delta_manifest_path=manifest)
            self.assertFalse((tmp / "out-c1").exists())
            v1 = verify_gamescope_layer(gs_out, base_dir=b_leaf, delta_manifest_path=manifest)
            self.assertFalse(v1["verified"])
            self.assertGreater(v1["base_clobber_count"], 0)

            # Case 2: Directory-vs-leaf conflict (base has dir at usr/bin/gamescope, overlay has file)
            b_dir = tmp / "base-dir-vs-leaf"
            (b_dir / "usr/bin/gamescope").mkdir(parents=True)
            with self.assertRaisesRegex(GamescopeBuildError, "conflict"):
                build_gamescope_layer(inputs, tmp / "out-c2", base_dir=b_dir, delta_manifest_path=manifest)
            v2 = verify_gamescope_layer(gs_out, base_dir=b_dir, delta_manifest_path=manifest)
            self.assertFalse(v2["verified"])

            # Case 3: Ancestor symlink in base (usr/bin -> target-dir inside base); overlay writes usr/bin/gamescope
            # Must reject without following symlink or modifying target-dir!
            b_sym = tmp / "base-ancestor-symlink"
            (b_sym / "usr/realbin").mkdir(parents=True)
            os.symlink("realbin", b_sym / "usr/bin")
            with self.assertRaisesRegex(GamescopeBuildError, "traverses non-directory|conflict"):
                build_gamescope_layer(inputs, tmp / "out-c3", base_dir=b_sym, delta_manifest_path=manifest)
            self.assertEqual(list((b_sym / "usr/realbin").iterdir()), [])
            v3 = verify_gamescope_layer(gs_out, base_dir=b_sym, delta_manifest_path=manifest)
            self.assertFalse(v3["verified"])
            # Merge routine inside inspect_composed_session must also reject without touching realbin
            dummy_tgt = tmp / "dummy-tgt"
            dummy_tgt.mkdir()
            with self.assertRaises(GamescopeVerifyError):
                inspect_composed_session(b_sym, gs_out / "overlay", dummy_tgt)
            self.assertEqual(list((b_sym / "usr/realbin").iterdir()), [])

    def test_compose_base_provenance_enforcement_umask_and_sandbox_gate(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-gs-compose-") as tmp_str:
            tmp = Path(tmp_str)
            inputs = tmp / "inputs"
            manifest = tmp / "delta.json"
            _create_synthetic_manifest_and_pkgs(inputs, manifest)

            gs_out = tmp / "gs-custom"
            build_gamescope_layer(inputs, gs_out, delta_manifest_path=manifest)

            # Synthetic clean-base directory with special FHS modes (proc=0555, tmp=1777, lib->usr/lib)
            base_out = tmp / "base-out"
            base_out.mkdir(mode=0o700)
            os.chmod(base_out, 0o700)
            b_root = base_out / "base"
            for d in ("usr/lib", "usr/bin", "etc", "proc", "tmp"):
                (b_root / d).mkdir(parents=True, exist_ok=True)
            (b_root / "usr/lib/libc.so.6").write_bytes(_make_loadable_elf64_aarch64())
            os.symlink("usr/lib", b_root / "lib")
            os.chmod(b_root / "proc", 0o555)
            os.chmod(b_root / "tmp", 0o1777)

            # 1. Production compose-base declines unverified / custom Gamescope layer
            fake_base_ver = {
                "verified": True,
                "profile": "pico4-runtime",
                "shipped_provenance_checked": True,
                "manifest_sha256": "a" * 64,
                "base_tree_sha256": "b" * 64,
                "checked_entries": 7,
                "errors": [],
            }
            fake_base_mod = mock.MagicMock()
            fake_base_mod.verify_clean_base.return_value = fake_base_ver
            with mock.patch("frico_system_gamescope.builder.import_frico_system_base", return_value=fake_base_mod):
                with self.assertRaisesRegex(GamescopeBuildError, "unverified or non-shipped"):
                    compose_base_with_gamescope(base_out, gs_out, tmp / "decline-custom")
            self.assertFalse((tmp / "decline-custom").exists())

            # 2. Production compose-base declines wrong profile (minimal)
            fake_base_mod.verify_clean_base.return_value = {**fake_base_ver, "profile": "minimal"}
            with mock.patch("frico_system_gamescope.builder.import_frico_system_base", return_value=fake_base_mod):
                with self.assertRaisesRegex(GamescopeBuildError, "pico4-runtime"):
                    compose_base_with_gamescope(base_out, gs_out, tmp / "decline-minimal")
            self.assertFalse((tmp / "decline-minimal").exists())

            # 3. Positive compose-base under umask 077 with verified shipped base + Gamescope layer
            fake_base_mod.verify_clean_base.return_value = fake_base_ver
            fake_gs_ver = {
                **verify_gamescope_layer(gs_out, base_dir=b_root, delta_manifest_path=manifest),
                "shipped_provenance_checked": True,
            }
            composed_out = tmp / "composed-out"
            old_umask = os.umask(0o077)
            try:
                with (
                    mock.patch("frico_system_gamescope.builder.import_frico_system_base", return_value=fake_base_mod),
                    mock.patch("frico_system_gamescope.builder.verify_gamescope_layer", return_value=fake_gs_ver),
                ):
                    res = compose_base_with_gamescope(base_out, gs_out, composed_out)
            finally:
                os.umask(old_umask)

            self.assertTrue(res["composed"])
            self.assertEqual(res["counts"]["overridden_paths"], 0)
            self.assertEqual(stat.S_IMODE(composed_out.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE((composed_out / "base").stat().st_mode), 0o755)
            self.assertEqual(stat.S_IMODE((composed_out / COMPOSED_MANIFEST_NAME).stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE((composed_out / "base/proc").stat().st_mode), 0o555)
            self.assertEqual(stat.S_IMODE((composed_out / "base/tmp").stat().st_mode), 0o1777)
            self.assertEqual(stat.S_IMODE((composed_out / "base/usr/bin").stat().st_mode), 0o755)
            # Must not conflate with clean-base manifest.json
            self.assertFalse((composed_out / "manifest.json").exists())
            self.assertFalse((composed_out / "base/manifest.json").exists())
            # Pristine source base untouched
            self.assertFalse((b_root / "usr/bin/gamescope").exists())

            v_comp = verify_composed_base(composed_out)
            self.assertTrue(v_comp["verified"], v_comp["errors"])

            # Single-field tamper on composed-manifest.json must fail verify_composed_base
            mp = composed_out / COMPOSED_MANIFEST_NAME
            cdoc = json.loads(mp.read_text(encoding="utf-8"))
            cdoc["scope_boundaries"]["boot_ready"] = True
            mp.write_text(json.dumps(cdoc, indent=2) + "\n", encoding="utf-8")
            os.chmod(mp, 0o600)
            self.assertFalse(verify_composed_base(composed_out)["verified"])

            # Sandbox execution refuses unverified composed_base_dir before calling subprocess
            with mock.patch("subprocess.run") as m_sub:
                with self.assertRaisesRegex(GamescopeVerifyError, "unverified"):
                    verify_sandbox_execution(composed_base_dir=composed_out)
                m_sub.assert_not_called()


if __name__ == "__main__":
    unittest.main()
