# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Offline pin planning, extraction and layer verification cases."""

from __future__ import annotations

from collections.abc import Callable
from contextlib import redirect_stdout
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import stat
import tempfile
from typing import TYPE_CHECKING, Any
import unittest
from unittest import mock

from frico_system_gamescope import (
    COMPATIBLE_BASE_PROFILE,
    DELTA_MANIFEST_RELPATH,
    LAYER_NAME,
    GamescopeBuildError,
    GamescopeSafetyError,
    GamescopeVerifyError,
    build_gamescope_layer,
    check_composed_viability,
    describe_layer_inputs,
    inspect_composed_session,
    plan_gamescope_layer,
    verify_gamescope_layer,
)
from frico_system_gamescope._contracts import MAX_ARCHIVE_FILE_BYTES
from frico_system_gamescope._imports import (
    import_frico_system,
    import_frico_system_base,
)
from frico_system_gamescope.builder import (
    _SANDBOX_RTLD_NOW_PY,
    _parse_sandbox_rtld_now_probe,
)
from frico_system_gamescope.cli import main as cli_main
from frico_system_gamescope.profile import (
    FORBIDDEN_PACKAGE_NAMES,
    SANDBOX_RTLD_NOW_LIBS,
)

if TYPE_CHECKING or __package__:
    from ._gamescope_fixtures import (
        REPO_ROOT,
        _create_synthetic_manifest_and_pkgs,
        _make_loadable_elf64_aarch64,
    )
else:
    from _gamescope_fixtures import (
        REPO_ROOT,
        _create_synthetic_manifest_and_pkgs,
        _make_loadable_elf64_aarch64,
    )


class LayerCases(unittest.TestCase):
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

        self.assertEqual(info["delta_package_count"], 48)
        self.assertEqual(info["reused_package_count"], 5)
        self.assertEqual(info["package_count"], 53)

        # Verify zero duplication with frico_system_base pico4-runtime all_packages
        base_mod = import_frico_system_base()
        base_names = {
            p["name"]
            for p in base_mod.describe_profile_inputs("pico4-runtime")["all_packages"]
        }
        delta_names = {p["name"] for p in info["delta_packages"]}
        reused_names = {p["name"] for p in info["reused_packages"]}
        self.assertEqual(delta_names & base_names, set())
        self.assertEqual(
            reused_names,
            {"deckard-mesa-linux-aarch64", "glibc", "libglvnd", "libxcb", "wayland"},
        )
        self.assertTrue(reused_names.issubset(base_names))

        # Verify core packages present and zero forbidden packages
        self.assertIn("overpressure-gamescope", delta_names)
        self.assertIn("xorg-xwayland", delta_names)
        self.assertIn("sdl2-compat", delta_names)
        self.assertIn("sdl3", delta_names)
        self.assertIn("lm_sensors", delta_names)
        self.assertEqual(delta_names & FORBIDDEN_PACKAGE_NAMES, set())

        # Verify reused extracts include Mesa 26.3 direct-link EGL/GLX/GBM/Gallium-Zink and never legacy /usr/lib/dri/*
        reused_by_name = {p["name"]: p for p in info["reused_packages"]}
        mesa_extracts = set(
            reused_by_name["deckard-mesa-linux-aarch64"]["extract_files"]
        )
        for req_mesa in (
            "usr/lib/gbm/dri_gbm.so",
            "usr/lib/libEGL_mesa.so.0",
            "usr/lib/libGLX_mesa.so.0",
            "usr/lib/libgallium-26.3.0-devel.so",
            "usr/share/glvnd/egl_vendor.d/50_mesa.json",
        ):
            self.assertIn(req_mesa, mesa_extracts)
        self.assertFalse(any(p.startswith("usr/lib/dri/") for p in mesa_extracts))
        self.assertIn(
            "usr/share/licenses/wayland/COPYING",
            reused_by_name["wayland"]["extract_files"],
        )
        self.assertIn(
            "usr/share/licenses/libxcb/COPYING",
            reused_by_name["libxcb"]["extract_files"],
        )
        self.assertIn(
            "usr/share/licenses/libglvnd/LICENSE",
            reused_by_name["libglvnd"]["extract_files"],
        )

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
            self.assertEqual(
                p_miss["missing_package_count"], p_miss["expected_package_count"]
            )
            self.assertTrue(
                all(
                    "sha256" in m and "filename" in m
                    for m in p_miss["missing_packages"]
                )
            )

            out_cli = io.StringIO()
            with redirect_stdout(out_cli):
                rc = cli_main(
                    [
                        "plan",
                        "--inputs-dir",
                        str(empty_dir),
                        "--manifest",
                        str(manifest),
                        "--format",
                        "json",
                    ]
                )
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
                build_gamescope_layer(
                    tampered_dir, tmp / "must-not-build", delta_manifest_path=manifest
                )
            self.assertFalse((tmp / "must-not-build").exists())

            # 3. Positive plan across multiple read-only input dirs
            split_a, split_b = tmp / "split-a", tmp / "split-b"
            split_a.mkdir()
            split_b.mkdir()
            for idx, p in enumerate(sorted(inputs.iterdir())):
                shutil.copyfile(p, (split_a if idx % 2 == 0 else split_b) / p.name)
            p_ok = plan_gamescope_layer(
                [split_a, split_b], delta_manifest_path=manifest
            )
            self.assertTrue(p_ok["ready"])
            self.assertEqual(
                p_ok["verified_package_count"], p_ok["expected_package_count"]
            )

    def test_build_verify_non_clobber_and_safety_guards(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-gs-build-") as tmp_str:
            tmp = Path(tmp_str)
            inputs = tmp / "inputs"
            manifest = tmp / "delta.json"
            _create_synthetic_manifest_and_pkgs(inputs, manifest)

            clean_base = tmp / "clean-base"
            (clean_base / "usr/lib").mkdir(parents=True)
            (clean_base / "usr/lib/libvulkan_freedreno.so").write_bytes(
                _make_loadable_elf64_aarch64()
            )

            out_dir = tmp / "gamescope-out"
            built = build_gamescope_layer(
                inputs, out_dir, base_dir=clean_base, delta_manifest_path=manifest
            )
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
                self.assertFalse(
                    (out_dir / "overlay" / excluded).exists(),
                    f"Should exclude {excluded}",
                )

            # Default verify MUST reject custom fixture (no false claim of shipped provenance)
            ver_default = verify_gamescope_layer(out_dir, base_dir=clean_base)
            self.assertFalse(ver_default["verified"])
            self.assertFalse(ver_default["shipped_provenance_checked"])

            # Explicit custom manifest verification passes cleanly
            ver = verify_gamescope_layer(
                out_dir, base_dir=clean_base, delta_manifest_path=manifest
            )
            self.assertTrue(ver["verified"], ver["errors"])
            self.assertFalse(ver["shipped_provenance_checked"])
            self.assertEqual(ver["base_clobber_count"], 0)
            self.assertTrue(ver["elf_checks"]["/usr/bin/gamescope"]["ok"])
            self.assertTrue(
                all(ver["elf_checks"]["/usr/bin/gamescope"]["openvr_markers"].values())
            )
            self.assertTrue(ver["elf_checks"]["/usr/bin/Xwayland"]["ok"])

            # Negative: clobber detection against base_dir on BOTH build and verify
            clobber_base = tmp / "clobber-base"
            shutil.copytree(clean_base, clobber_base)
            (clobber_base / "usr/lib/libgbm.so.1").write_bytes(b"existing-base-file")
            with self.assertRaisesRegex(GamescopeBuildError, "clobber|conflict"):
                build_gamescope_layer(
                    inputs,
                    tmp / "clobber-out",
                    base_dir=clobber_base,
                    delta_manifest_path=manifest,
                )
            self.assertFalse((tmp / "clobber-out").exists())
            ver_clobber = verify_gamescope_layer(
                out_dir, base_dir=clobber_base, delta_manifest_path=manifest
            )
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
                    build_gamescope_layer(
                        inputs, fake_home / "never-write", delta_manifest_path=manifest
                    )
                self.assertFalse((fake_home / "never-write").exists())
            with self.assertRaisesRegex(GamescopeBuildError, "repository"):
                build_gamescope_layer(
                    inputs,
                    REPO_ROOT / "system/gamescope/never-write",
                    delta_manifest_path=manifest,
                )

            # Negative: tamper detection on verify
            tampered_out = tmp / "tampered-out"
            shutil.copytree(out_dir, tampered_out, symlinks=True)
            os.chmod(tampered_out, 0o700)
            os.chmod(tampered_out / "manifest.json", 0o600)
            (tampered_out / "overlay/usr/bin/extra-untracked").write_bytes(b"oops")
            v_tamper = verify_gamescope_layer(
                tampered_out, delta_manifest_path=manifest
            )
            self.assertFalse(v_tamper["verified"])

            # Negative: SUID member and escaping symlink rejected fail-closed
            suid_inputs, suid_manifest = tmp / "suid-in", tmp / "suid.json"
            _create_synthetic_manifest_and_pkgs(
                suid_inputs, suid_manifest, inject_suid=True
            )
            with self.assertRaisesRegex(GamescopeBuildError, "SUID"):
                build_gamescope_layer(
                    suid_inputs, tmp / "suid-out", delta_manifest_path=suid_manifest
                )
            self.assertFalse((tmp / "suid-out").exists())

            esc_inputs, esc_manifest = tmp / "esc-in", tmp / "esc.json"
            _create_synthetic_manifest_and_pkgs(
                esc_inputs, esc_manifest, inject_escape_symlink=True
            )
            with self.assertRaises(GamescopeSafetyError):
                build_gamescope_layer(
                    esc_inputs, tmp / "esc-out", delta_manifest_path=esc_manifest
                )
            self.assertFalse((tmp / "esc-out").exists())

    def test_verify_materialized_files_in_one_manifest_bound_transaction(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-gs-batches-") as tmp_str:
            tmp = Path(tmp_str)
            inputs, manifest, output = tmp / "inputs", tmp / "delta.json", tmp / "out"
            _create_synthetic_manifest_and_pkgs(
                inputs, manifest, extra_license_files=260
            )
            built = build_gamescope_layer(inputs, output, delta_manifest_path=manifest)
            manifest_bytes = (output / "manifest.json").read_bytes()
            _, _, integrity, _ = import_frico_system()
            bridge = integrity.native_boundary
            cli_output = io.StringIO()
            with (
                mock.patch.object(
                    bridge, "_run_request", wraps=bridge._run_request
                ) as run,
                redirect_stdout(cli_output),
            ):
                rc = cli_main(
                    [
                        "verify",
                        str(output),
                        "--manifest",
                        str(manifest),
                        "--format",
                        "json",
                    ]
                )
            report = json.loads(cli_output.getvalue())
            self.assertEqual(rc, 0, report)
            self.assertTrue(report["verified"], report["errors"])
            self.assertEqual(
                report["overlay_tree_sha256"], built["overlay_tree_sha256"]
            )
            self.assertEqual(
                report["manifest_sha256"], hashlib.sha256(manifest_bytes).hexdigest()
            )
            run.assert_called_once()
            payload = run.call_args.args[0]
            self.assertLessEqual(len(payload), 64 * 1024)
            self.assertEqual(
                json.loads(payload),
                {
                    "operation": "verify_staged_tree",
                    "policy": "gamescope_materialized",
                    "variant": "layer",
                    "root_hex": os.fsencode(output).hex(),
                    "manifest_sha256": hashlib.sha256(manifest_bytes).hexdigest(),
                    "max_file_bytes": MAX_ARCHIVE_FILE_BYTES,
                },
            )

    def test_verify_materialized_files_refuses_changes_and_absent_engine(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-gs-file-change-") as tmp_str:
            tmp = Path(tmp_str)
            inputs, manifest, output = tmp / "inputs", tmp / "delta.json", tmp / "out"
            _create_synthetic_manifest_and_pkgs(inputs, manifest)
            build_gamescope_layer(inputs, output, delta_manifest_path=manifest)
            rel = "usr/share/licenses/wayland/COPYING"
            leaf = output / "overlay" / rel
            original = leaf.read_bytes()
            _, _, integrity, _ = import_frico_system()
            bridge = integrity.native_boundary
            run: Callable[..., tuple[int, bytes]] = bridge._run_request

            for change, reason in (
                ("contents", "digest/size mismatch"),
                ("mode", "mode mismatch"),
                ("symlink", "expected regular file, got symlink"),
                ("escape", "escapes virtual root"),
                ("fifo", "Refusing special non-regular/non-dir node"),
                ("oversize", "exceeds size limit"),
            ):

                def change_before_tree_read(
                    payload: bytes,
                    *,
                    mutation: str = change,
                ) -> tuple[int, bytes]:
                    if mutation == "contents":
                        leaf.write_bytes(b"x" * len(original))
                    elif mutation == "mode":
                        leaf.chmod(0o600)
                    elif mutation == "symlink":
                        leaf.unlink()
                        leaf.symlink_to("../libxcb/COPYING")
                    elif mutation == "escape":
                        leaf.unlink()
                        leaf.symlink_to("../../../../../outside")
                    elif mutation == "fifo":
                        leaf.unlink()
                        os.mkfifo(leaf)
                    else:
                        with leaf.open("r+b") as regular:
                            regular.truncate(MAX_ARCHIVE_FILE_BYTES + 1)
                    return run(payload)

                with (
                    self.subTest(change=change),
                    mock.patch.object(
                        bridge, "_run_request", side_effect=change_before_tree_read
                    ) as checked,
                ):
                    result = verify_gamescope_layer(
                        output, delta_manifest_path=manifest
                    )
                    self.assertFalse(result["verified"])
                    self.assertTrue(
                        any(
                            f"/{rel}" in error and reason in error
                            for error in result["errors"]
                        ),
                        result["errors"],
                    )
                    checked.assert_called_once()
                leaf.unlink()
                leaf.write_bytes(original)
                leaf.chmod(0o644)

            # Rust verifies the path set from the manifest, without reading unlisted files.
            extra = leaf.with_name("unlisted")
            leaf.rename(extra)
            with mock.patch.object(bridge, "_run_request", wraps=run) as checked:
                result = verify_gamescope_layer(output, delta_manifest_path=manifest)
            self.assertFalse(result["verified"])
            self.assertIn(
                f"Missing expected path in overlay/: /{rel}", result["errors"]
            )
            self.assertIn(
                "Unexpected extra path in overlay/: /usr/share/licenses/wayland/unlisted",
                result["errors"],
            )
            checked.assert_called_once()
            self.assertEqual(
                json.loads(checked.call_args.args[0])["policy"],
                "gamescope_materialized",
            )
            extra.rename(leaf)

            stage_manifest = output / "manifest.json"
            original_manifest = stage_manifest.read_bytes()

            def swap_manifest(payload: bytes) -> tuple[int, bytes]:
                stage_manifest.write_bytes(original_manifest + b"\n")
                return run(payload)

            with mock.patch.object(bridge, "_run_request", swap_manifest):
                report = verify_gamescope_layer(output, delta_manifest_path=manifest)
            self.assertFalse(report["verified"])
            self.assertIn(
                "Gamescope tree could not use the exact manifest bytes",
                report["errors"],
            )
            stage_manifest.write_bytes(original_manifest)

            def swap_root(payload: bytes) -> tuple[int, bytes]:
                saved = output.with_name("saved")
                output.rename(saved)
                output.symlink_to(saved, target_is_directory=True)
                return run(payload)

            with mock.patch.object(bridge, "_run_request", swap_root):
                report = verify_gamescope_layer(output, delta_manifest_path=manifest)
            self.assertFalse(report["verified"])
            self.assertIn(
                "Cannot safely open private Gamescope stage or its tree",
                report["errors"],
            )
            output.unlink()
            output.with_name("saved").rename(output)

            cli_output = io.StringIO()
            absent = tmp / "missing" / "frico-rs"
            with (
                mock.patch.dict(os.environ, {"FRICO_RS_BIN": str(absent)}),
                redirect_stdout(cli_output),
            ):
                rc = cli_main(
                    [
                        "verify",
                        str(output),
                        "--manifest",
                        str(manifest),
                        "--format",
                        "json",
                    ]
                )
            report = json.loads(cli_output.getvalue())
            self.assertEqual(rc, 1)
            self.assertFalse(report["verified"])
            self.assertTrue(
                any(
                    "offline Rust artifact engine is unavailable" in error
                    for error in report["errors"]
                )
            )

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
            self.assertEqual(
                stat.S_IMODE((out_dir / "manifest.json").stat().st_mode), 0o600
            )
            self.assertEqual(stat.S_IMODE((out_dir / "overlay").stat().st_mode), 0o755)
            self.assertEqual(
                stat.S_IMODE((out_dir / "overlay/usr/bin").stat().st_mode), 0o755
            )
            ver_ok = verify_gamescope_layer(out_dir, delta_manifest_path=manifest)
            self.assertTrue(ver_ok["verified"], ver_ok["errors"])

            # Single-field tamper checks: each MUST fail verification!
            def _copy_and_edit_manifest(
                name: str, mutator: Callable[[dict[str, Any]], None]
            ) -> Path:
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
                "t-boot",
                lambda d: d["scope_boundaries"].__setitem__("boot_ready", True),
            )
            self.assertFalse(
                verify_gamescope_layer(t_boot, delta_manifest_path=manifest)["verified"]
            )

            t_pkgs = _copy_and_edit_manifest(
                "t-pkgs", lambda d: d.__setitem__("packages", [])
            )
            self.assertFalse(
                verify_gamescope_layer(t_pkgs, delta_manifest_path=manifest)["verified"]
            )

            t_cnt = _copy_and_edit_manifest(
                "t-cnt", lambda d: d["counts"].__setitem__("regular_files", 0)
            )
            self.assertFalse(
                verify_gamescope_layer(t_cnt, delta_manifest_path=manifest)["verified"]
            )

            t_name = _copy_and_edit_manifest(
                "t-name", lambda d: d.__setitem__("layer_name", "forged")
            )
            self.assertFalse(
                verify_gamescope_layer(t_name, delta_manifest_path=manifest)["verified"]
            )

            t_claim_shipped = _copy_and_edit_manifest(
                "t-shipped",
                lambda d: d.__setitem__("is_shipped_default_manifest", True),
            )
            self.assertFalse(verify_gamescope_layer(t_claim_shipped)["verified"])
            self.assertFalse(
                verify_gamescope_layer(t_claim_shipped, delta_manifest_path=manifest)[
                    "verified"
                ]
            )

            # Corrupted internal directory mode (0700) must fail verify
            t_dirmode = tmp / "t-dirmode"
            shutil.copytree(out_dir, t_dirmode, symlinks=True)
            os.chmod(t_dirmode, 0o700)
            os.chmod(t_dirmode / "manifest.json", 0o600)
            os.chmod(t_dirmode / "overlay/usr/bin", 0o700)
            self.assertFalse(
                verify_gamescope_layer(t_dirmode, delta_manifest_path=manifest)[
                    "verified"
                ]
            )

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
                build_gamescope_layer(
                    inputs,
                    tmp / "out-c1",
                    base_dir=b_leaf,
                    delta_manifest_path=manifest,
                )
            self.assertFalse((tmp / "out-c1").exists())
            v1 = verify_gamescope_layer(
                gs_out, base_dir=b_leaf, delta_manifest_path=manifest
            )
            self.assertFalse(v1["verified"])
            self.assertGreater(v1["base_clobber_count"], 0)

            # Case 2: Directory-vs-leaf conflict (base has dir at usr/bin/gamescope, overlay has file)
            b_dir = tmp / "base-dir-vs-leaf"
            (b_dir / "usr/bin/gamescope").mkdir(parents=True)
            with self.assertRaisesRegex(GamescopeBuildError, "conflict"):
                build_gamescope_layer(
                    inputs, tmp / "out-c2", base_dir=b_dir, delta_manifest_path=manifest
                )
            v2 = verify_gamescope_layer(
                gs_out, base_dir=b_dir, delta_manifest_path=manifest
            )
            self.assertFalse(v2["verified"])

            # Case 3: Ancestor symlink in base (usr/bin -> target-dir inside base); overlay writes usr/bin/gamescope
            # Must reject without following symlink or modifying target-dir!
            b_sym = tmp / "base-ancestor-symlink"
            (b_sym / "usr/realbin").mkdir(parents=True)
            os.symlink("realbin", b_sym / "usr/bin")
            with self.assertRaisesRegex(
                GamescopeBuildError, "traverses non-directory|conflict"
            ):
                build_gamescope_layer(
                    inputs, tmp / "out-c3", base_dir=b_sym, delta_manifest_path=manifest
                )
            self.assertEqual(list((b_sym / "usr/realbin").iterdir()), [])
            v3 = verify_gamescope_layer(
                gs_out, base_dir=b_sym, delta_manifest_path=manifest
            )
            self.assertFalse(v3["verified"])
            # Merge routine inside inspect_composed_session must also reject without touching realbin
            dummy_tgt = tmp / "dummy-tgt"
            dummy_tgt.mkdir()
            with self.assertRaises(GamescopeVerifyError):
                inspect_composed_session(b_sym, gs_out / "overlay", dummy_tgt)
            self.assertEqual(list((b_sym / "usr/realbin").iterdir()), [])

    def test_egl_zink_direct_link_closure_lm_sensors_hygiene_and_negatives(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-gs-egl-") as tmp_str:
            tmp = Path(tmp_str)
            inputs = tmp / "inputs"
            manifest = tmp / "delta.json"
            _create_synthetic_manifest_and_pkgs(inputs, manifest)

            # Build realistic synthetic pico4-runtime base library set (without Gamescope/EGL-Zink overlay)
            base = tmp / "base"
            elf_so = _make_loadable_elf64_aarch64()
            (base / "usr/lib").mkdir(parents=True)
            for soname in (
                "ld-linux-aarch64.so.1",
                "libc.so.6",
                "libm.so.6",
                "libgcc_s.so.1",
                "libstdc++.so.6",
                "libdrm.so.2",
                "libexpat.so.1",
                "libSPIRV-Tools.so",
                "libwayland-client.so.0",
                "libX11.so.6",
                "libX11-xcb.so.1",
                "libxcb.so.1",
                "libxcb-dri3.so.0",
                "libxcb-present.so.0",
                "libxcb-randr.so.0",
                "libxcb-shm.so.0",
                "libxcb-sync.so.1",
                "libxcb-xfixes.so.0",
                "libxshmfence.so.1",
                "libz.so.1",
                "libzstd.so.1",
                "libGL.so.1",
                "libGLX.so.0",
                "libGLdispatch.so.0",
                "libvulkan.so.1",
                "libvulkan_freedreno.so",
            ):
                (base / "usr/lib" / soname).write_bytes(elf_so)

            out_dir = tmp / "gs-egl-ok"
            build_gamescope_layer(
                inputs, out_dir, base_dir=base, delta_manifest_path=manifest
            )
            ov = out_dir / "overlay"

            # 1. lm_sensors hygiene: runtime libsensors.so.5* only; zero daemons, units, configs, CLI tools, headers, dev .so
            self.assertTrue((ov / "usr/lib/libsensors.so.5").is_symlink())
            self.assertTrue((ov / "usr/lib/libsensors.so.5.0.0").is_file())
            for excluded in (
                "usr/lib/libsensors.so",
                "etc/sensors3.conf",
                "etc/conf.d/sensord",
                "usr/bin/sensors",
                "usr/bin/sensord",
                "usr/bin/fancontrol",
                "usr/lib/systemd/system/lm_sensors.service",
                "usr/include/sensors/sensors.h",
                "usr/lib/dri/libdril_dri.so",
                "usr/lib/dri/zink_dri.so",
            ):
                self.assertFalse((ov / excluded).exists(), f"Should exclude {excluded}")

            # 2. Positive verify + positive DT_NEEDED ELF closure without legacy /usr/lib/dri/*
            ver_ok = verify_gamescope_layer(
                out_dir, base_dir=base, delta_manifest_path=manifest
            )
            self.assertTrue(ver_ok["verified"], ver_ok["errors"])
            for key_lib in (
                "/usr/lib/libEGL.so.1",
                "/usr/lib/libGLESv2.so.2",
                "/usr/lib/libOpenGL.so.0",
                "/usr/lib/libwayland-egl.so.1",
                "/usr/lib/libxcb-glx.so.0",
                "/usr/lib/libsensors.so.5",
                "/usr/lib/libgbm.so.1",
                "/usr/lib/gbm/dri_gbm.so",
                "/usr/lib/libEGL_mesa.so.0",
                "/usr/lib/libGLX_mesa.so.0",
                "/usr/lib/libgallium-26.3.0-devel.so",
            ):
                self.assertTrue(ver_ok["elf_checks"][key_lib]["ok"], key_lib)

            via_ok = check_composed_viability(base, ov)
            self.assertEqual(via_ok["missing_sonames"], {})

            # 3. Negative: missing libsensors.so.5 causes DT_NEEDED failure on libgallium-26.3.0-devel.so
            no_sens_in, no_sens_man = tmp / "no-sens-in", tmp / "no-sens.json"
            _create_synthetic_manifest_and_pkgs(
                no_sens_in, no_sens_man, omit_lm_sensors=True
            )
            no_sens_out = tmp / "gs-no-sens"
            build_gamescope_layer(
                no_sens_in, no_sens_out, base_dir=base, delta_manifest_path=no_sens_man
            )
            via_bad = check_composed_viability(base, no_sens_out / "overlay")
            self.assertIn("libsensors.so.5", via_bad["missing_sonames"])
            self.assertIn(
                "/usr/lib/libgallium-26.3.0-devel.so",
                via_bad["missing_sonames"]["libsensors.so.5"],
            )

            # 4. Negative: legacy /usr/lib/dri/zink_dri.so rejected fail-closed at build time
            dri_in, dri_man = tmp / "dri-in", tmp / "dri.json"
            _create_synthetic_manifest_and_pkgs(
                dri_in, dri_man, inject_legacy_dri_stub=True
            )
            with self.assertRaisesRegex(GamescopeBuildError, "Forbidden path"):
                build_gamescope_layer(
                    dri_in, tmp / "gs-dri-bad", delta_manifest_path=dri_man
                )
            self.assertFalse((tmp / "gs-dri-bad").exists())

            # 5. Negative: tampered 50_mesa.json library_path fails verify_gamescope_layer
            bad_egl = tmp / "gs-bad-50-mesa"
            shutil.copytree(out_dir, bad_egl, symlinks=True)
            os.chmod(bad_egl, 0o700)
            egl_json = bad_egl / "overlay/usr/share/glvnd/egl_vendor.d/50_mesa.json"
            bad_bytes = b'{"file_format_version":"1.0.0","ICD":{"library_path":"libEGL_evil.so.0"}}\n'
            egl_json.write_bytes(bad_bytes)
            # Re-sign manifest digest for 50_mesa.json to prove the semantic ICD check itself rejects it
            mp = bad_egl / "manifest.json"
            mdoc = json.loads(mp.read_text(encoding="utf-8"))
            for rec in mdoc["entries"]:
                if rec["path"] == "usr/share/glvnd/egl_vendor.d/50_mesa.json":
                    rec["size_bytes"] = len(bad_bytes)
                    rec["sha256"] = hashlib.sha256(bad_bytes).hexdigest()
            mp.write_text(json.dumps(mdoc, indent=2) + "\n", encoding="utf-8")
            os.chmod(mp, 0o600)
            v_bad_egl = verify_gamescope_layer(bad_egl, delta_manifest_path=manifest)
            self.assertFalse(v_bad_egl["verified"])
            self.assertTrue(any("50_mesa.json" in e for e in v_bad_egl["errors"]))

            # 6. Confined RTLD_NOW probe syntax & parser: positive and negative (missing libsensors.so.5 / malformed)
            compile(_SANDBOX_RTLD_NOW_PY, "<sandbox_rtld_now>", "exec")
            ok_payload = json.dumps(
                {lib: {"ok": True, "error": None} for lib in SANDBOX_RTLD_NOW_LIBS}
            )
            parsed_ok, errs_ok = _parse_sandbox_rtld_now_probe(
                {"returncode": 0, "stdout": ok_payload, "stderr": ""},
                SANDBOX_RTLD_NOW_LIBS,
            )
            self.assertEqual(errs_ok, [])
            self.assertTrue(all(v["ok"] for v in parsed_ok.values()))

            bad_map: dict[str, dict[str, bool | str | None]] = {
                lib: {"ok": True, "error": None} for lib in SANDBOX_RTLD_NOW_LIBS
            }
            bad_map["/usr/lib/libgallium-26.3.0-devel.so"] = {
                "ok": False,
                "error": "libsensors.so.5: cannot open shared object file: No such file or directory",
            }
            parsed_bad, errs_bad = _parse_sandbox_rtld_now_probe(
                {"returncode": 1, "stdout": json.dumps(bad_map), "stderr": ""},
                SANDBOX_RTLD_NOW_LIBS,
            )
            self.assertFalse(parsed_bad["/usr/lib/libgallium-26.3.0-devel.so"]["ok"])
            self.assertTrue(any("libsensors.so.5" in e for e in errs_bad))

            _, errs_empty = _parse_sandbox_rtld_now_probe(
                {"returncode": 127, "stdout": "", "stderr": "exec failed"},
                SANDBOX_RTLD_NOW_LIBS,
            )
            self.assertTrue(errs_empty)
