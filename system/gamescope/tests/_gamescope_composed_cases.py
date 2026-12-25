# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Offline composition, session, and sandbox refusal cases."""

from __future__ import annotations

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
    COMPOSED_MANIFEST_NAME,
    GamescopeBuildError,
    GamescopeVerifyError,
    _handoff,
    build_gamescope_layer,
    builder,
    compose_and_verify_ext4,
    compose_base_with_gamescope,
    inspect_composed_session,
    safety,
    verify_composed_base,
    verify_sandbox_execution,
)
from frico_system_gamescope._imports import (
    import_frico_system,
    import_frico_target,
    import_frico_xr_session,
)
from frico_system_gamescope.builder import _load_pin_catalog
from frico_system_gamescope.cli import main as cli_main

if TYPE_CHECKING or __package__:
    from ._gamescope_fixtures import (
        UPSTREAM_XR_FIXTURES,
        _create_synthetic_manifest_and_pkgs,
        _make_loadable_elf64_aarch64,
    )
else:
    from _gamescope_fixtures import (
        UPSTREAM_XR_FIXTURES,
        _create_synthetic_manifest_and_pkgs,
        _make_loadable_elf64_aarch64,
    )


def _base_verdict(base_out: Path) -> dict[str, Any]:
    entries: list[dict[str, Any]] = []
    root = base_out / "base"
    for path, meta in safety.scan_tree_structure(root).items():
        rec = {"path": path, "kind": meta["kind"], "mode": f"{meta['mode']:04o}"}
        if meta["kind"] == "file":
            rec.update(
                sha256=hashlib.sha256((root / path).read_bytes()).hexdigest(),
                size_bytes=meta["size"],
            )
        elif meta["kind"] == "symlink":
            rec["linkname"] = meta["linkname"]
        entries.append(rec)
    raw = json.dumps({"entries": entries}).encode()
    (base_out / "manifest.json").write_bytes(raw)
    return {
        "verified": True,
        "profile": "pico4-runtime",
        "shipped_provenance_checked": True,
        "manifest_sha256": hashlib.sha256(raw).hexdigest(),
        "base_tree_sha256": "b" * 64,
        "checked_entries": len(entries),
        "errors": [],
    }


_TARGET_PAYLOAD = "usr/share/handoff/payload"


def _target_stage(stage: Path, data: bytes, *, payload: str = _TARGET_PAYLOAD) -> None:
    from frico_target.stager import IN_OVERLAY_MANIFEST_REL, compute_overlay_tree_sha256

    stage.mkdir(mode=0o700)
    overlay = stage / "overlay"
    manifest: dict[str, Any] = {
        "schema_version": 1,
        "generator": "frico_target",
        "frico_license": "MIT",
        "boot_ready": False,
        "flashable_image": False,
        "profile": "custom",
        "upstream_pin": {
            "repository": "fixture",
            "tag": "fixture",
            "commit": "fixture",
            "sha256sums_sha256": "b" * 64,
        },
        "packages": [
            {
                "pkgname": "synthetic",
                "pkgver": "1.0",
                "filename": "synthetic.pkg.tar",
                "arch": "aarch64",
                "sha256": "a" * 64,
                "licenses": ["MIT"],
                "staged_entry_count": 1,
            }
        ],
    }
    records: list[dict[str, Any]] = []
    for rel, raw, package in (
        (IN_OVERLAY_MANIFEST_REL, json.dumps(manifest).encode(), "frico_target"),
        (payload, data, "synthetic"),
    ):
        path = overlay / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        for parent in path.parents:
            if parent == stage:
                break
            parent.chmod(0o755)
        path.write_bytes(raw)
        path.chmod(0o644)
        records.append(
            {
                "relative_path": rel,
                "kind": "file",
                "mode": "0644",
                "size_bytes": len(raw),
                "sha256": hashlib.sha256(raw).hexdigest(),
                "source_package": package,
                "license": "MIT",
            }
        )
    records.sort(key=lambda rec: rec["relative_path"])
    manifest.update(
        staged_files=records,
        staged_entry_count=len(records),
        overlay_tree_sha256=compute_overlay_tree_sha256(records),
    )
    (stage / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")


class ComposedCases(unittest.TestCase):
    def test_composed_offline_session_inspection_and_cli_entrypoints(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main(["layer-inputs", "--format", "json"])
        self.assertEqual(rc, 0)
        doc = json.loads(buf.getvalue())
        self.assertEqual(doc["delta_package_count"], 48)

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
                "libopencv_features2d.so.412",
                "libopencv_flann.so.412",
                "libopencv_imgproc.so.412",
                "libtbb.so.12",
                "libfmt.so.12",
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
                "libX11-xcb.so.1",
                "libxcb.so.1",
                "libxcb-dri3.so.0",
                "libxcb-present.so.0",
                "libxcb-randr.so.0",
                "libxcb-shm.so.0",
                "libxcb-sync.so.1",
                "libxcb-xfixes.so.0",
                "libxshmfence.so.1",
                "libexpat.so.1",
                "libSPIRV-Tools.so",
                "libz.so.1",
                "libzstd.so.1",
                "libGL.so.1",
                "libGLX.so.0",
                "libGLdispatch.so.0",
                "libpipewire-0.3.so.0",
                "libvulkan_freedreno.so",
            ):
                (base / "usr/lib" / soname).write_bytes(elf_so)
            (base / "usr/share/vulkan/icd.d/freedreno_icd.aarch64.json").write_text(
                json.dumps(
                    {
                        "file_format_version": "1.0.0",
                        "ICD": {
                            "library_path": "/usr/lib/libvulkan_freedreno.so",
                            "api_version": "1.4.359",
                        },
                    }
                ),
                encoding="utf-8",
            )

            gs_out = tmp / "gs-out"
            build_gamescope_layer(
                inputs, gs_out, base_dir=base, delta_manifest_path=manifest
            )

            # Build authentic frico_target overlay (without owner /opt/steamvr or user home)
            xrs = import_frico_xr_session()
            tgt = tmp / "target"
            for rel in (
                "usr/share/steamvr-monado/bin/linuxarm64",
                "usr/share/steamvr-monado/resources/input",
                "usr/share/openxr/1",
                "etc/openxr/1",
                "usr/share/pico4",
                "usr/share/pico4-basalt",
                "usr/share/vulkan/implicit_layer.d",
                "usr/lib",
                "usr/lib/systemd/user/gamescope-session.service.d",
                "usr/bin",
                "usr/libexec/pico4",
            ):
                (tgt / rel).mkdir(parents=True, exist_ok=True)
            (
                tgt / "usr/share/steamvr-monado/bin/linuxarm64/driver_monado.so"
            ).write_bytes(
                _make_loadable_elf64_aarch64(
                    dt_needed=["libc.so.6", "libopencv_core.so.412"],
                    exported_symbols=["HmdDriverFactory"],
                )
            )
            # FOSS pico4-basalt DSO (relative versioned symlinks + 9 VIT exports) and VIO config
            (tgt / "usr/lib/libbasalt.so.2.0.1").write_bytes(
                _make_loadable_elf64_aarch64(
                    dt_needed=[
                        "libopencv_features2d.so.412",
                        "libopencv_flann.so.412",
                        "libopencv_imgproc.so.412",
                        "libopencv_core.so.412",
                        "libtbb.so.12",
                        "libfmt.so.12",
                        "libstdc++.so.6",
                        "libc.so.6",
                    ],
                    exported_symbols=list(xrs.REQUIRED_BASALT_VIT_EXPORTS),
                )
            )
            os.symlink("libbasalt.so.2.0.1", tgt / "usr/lib/libbasalt.so.2")
            os.symlink("libbasalt.so.2", tgt / "usr/lib/libbasalt.so")
            (tgt / "usr/share/pico4-basalt/pico4-vio.json").write_text(
                json.dumps(
                    {
                        "config": {
                            "optical_flow_type": "frame_to_frame",
                            "vio_max_states": 3,
                        }
                    },
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )
            # FOSS pico4-swapchain-usage implicit Vulkan layer manifest + AArch64 DSO
            (tgt / "usr/lib/libVkLayer_PICO4_swapchain_usage.so").write_bytes(
                _make_loadable_elf64_aarch64(
                    dt_needed=["libc.so.6", "ld-linux-aarch64.so.1"],
                    exported_symbols=["pico4_swapchain_usage_negotiate"],
                )
            )
            (
                tgt
                / "usr/share/vulkan/implicit_layer.d/VkLayer_PICO4_swapchain_usage.json"
            ).write_text(
                json.dumps(
                    {
                        "file_format_version": "1.1.2",
                        "layer": {
                            "name": "VK_LAYER_PICO4_swapchain_usage",
                            "type": "GLOBAL",
                            "library_path": "/usr/lib/libVkLayer_PICO4_swapchain_usage.so",
                            "api_version": "1.3.0",
                            "implementation_version": "1",
                            "functions": {
                                "vkNegotiateLoaderLayerInterfaceVersion": "pico4_swapchain_usage_negotiate"
                            },
                            "disable_environment": {
                                "PICO4_SWAPCHAIN_USAGE_DISABLE": "1"
                            },
                        },
                    },
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )
            shutil.copyfile(
                UPSTREAM_XR_FIXTURES / "driver.vrdrivermanifest",
                tgt / "usr/share/steamvr-monado/driver.vrdrivermanifest",
            )
            shutil.copyfile(
                UPSTREAM_XR_FIXTURES / "openxr_monado.json",
                tgt / "usr/share/openxr/1/openxr_monado.json",
            )
            os.symlink(
                "/usr/share/openxr/1/openxr_monado.json",
                tgt / "etc/openxr/1/active_runtime.json",
            )
            shutil.copyfile(
                UPSTREAM_XR_FIXTURES / "openvrpaths.vrpath",
                tgt / "usr/share/pico4/openvrpaths.vrpath",
            )
            shutil.copyfile(
                UPSTREAM_XR_FIXTURES / "steamvr.vrsettings",
                tgt / "usr/share/pico4/steamvr.vrsettings",
            )
            shutil.copyfile(
                UPSTREAM_XR_FIXTURES / "frame-controller-remapping.json",
                tgt / "usr/share/pico4/frame-controller-remapping.json",
            )
            for fn in (
                "pico4_controller_profile.json",
                "pico4_vrcompositor_bindings.json",
                "pico4_vrlink_bindings.json",
                "pico4_hmd_profile.json",
                "pico4_hmd_vrcompositor_bindings.json",
            ):
                shutil.copyfile(
                    UPSTREAM_XR_FIXTURES / fn,
                    tgt / "usr/share/steamvr-monado/resources/input" / fn,
                )
            os.symlink(
                "/opt/steamvr/resources/input/default_pico_controller_remapping.json",
                tgt
                / "usr/share/steamvr-monado/resources/input/default_pico_controller_remapping.json",
            )
            (
                tgt / "usr/lib/systemd/user/gamescope-session.service.d/50-pico4.conf"
            ).write_text(
                "[Service]\nEnvironment=WLR_LIBINPUT_NO_DEVICES=1\nEnvironment=MESA_LOADER_DRIVER_OVERRIDE=zink\n",
                encoding="utf-8",
            )
            drm_helper = tgt / "usr/bin/displays_turn_off_drm_master"
            drm_helper.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            os.chmod(drm_helper, 0o755)
            monado_wrap = tgt / "usr/libexec/pico4/monado-service"
            monado_wrap.write_text(
                "#!/bin/sh\nexec /usr/bin/monado-service\n", encoding="utf-8"
            )
            os.chmod(monado_wrap, 0o755)

            rep = inspect_composed_session(
                base, gs_out / "overlay", tgt, redact_paths=True
            )
            self.assertEqual(rep["overall_status"], "foss-ready-pending-owner-steamvr")
            self.assertEqual(rep["foss_integration_status"], "ready")
            self.assertEqual(rep["owner_steamvr_status"], "absent_owner_prerequisite")
            self.assertEqual(rep["foss_errors"], [])
            # Verify shared #32 EGL/GLX/GBM/Gallium-Zink and #42 Basalt/swapchain-layer contracts
            self.assertEqual(rep["basalt_slam"]["status"], "ok_aarch64")
            self.assertEqual(
                rep["nested_compositor_and_graphics"]["swapchain_usage_layer"][
                    "status"
                ],
                "ok_aarch64",
            )
            self.assertEqual(
                rep["active_user_config"]["status"],
                "absent_not_required_for_foss_stage",
            )
            self.assertEqual(len(xrs.REQUIRED_EGL_GLX_DISPATCH_SONAMES), 9)
            glz = rep["nested_compositor_and_graphics"]["opengl_egl_zink"]
            self.assertEqual(glz["egl_vendor"]["status"], "ok_aarch64")
            self.assertEqual(glz["glx_mesa"]["status"], "ok_aarch64")
            self.assertEqual(glz["gbm_backend"]["mode"], "split_dri_gbm_plugin")
            self.assertEqual(glz["zink_backing"]["mode"], "direct_linked_gallium")
            self.assertFalse(glz["zink_backing"]["legacy_dri_required"])
            for soname in xrs.REQUIRED_EGL_GLX_DISPATCH_SONAMES:
                self.assertEqual(
                    glz["dispatch_libraries"][soname]["status"], "ok_aarch64"
                )
            self.assertIn("libgallium-26.3.0-devel.so", glz["gallium_libraries"])
            self.assertEqual(
                glz["gallium_libraries"]["libgallium-26.3.0-devel.so"]["dependencies"][
                    "libsensors.so.5"
                ]["status"],
                "ok_aarch64",
            )
            self.assertFalse((gs_out / "overlay/usr/lib/dri/zink_dri.so").exists())
            self.assertFalse((gs_out / "overlay/usr/lib/dri/libdril_dri.so").exists())

    def test_compose_base_provenance_enforcement_umask_and_sandbox_gate(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-gs-compose-") as tmp_str:
            tmp = Path(tmp_str)
            inputs = tmp / "inputs"
            manifest = tmp / "delta.json"
            _create_synthetic_manifest_and_pkgs(inputs, manifest)

            gs_out = tmp / "gs-custom"
            build_gamescope_layer(inputs, gs_out, delta_manifest_path=manifest)

            # Give the clean-base fixture known modes before testing the merge's umask.
            base_out = tmp / "base-out"
            base_out.mkdir(mode=0o700)
            os.chmod(base_out, 0o700)
            b_root = base_out / "base"
            for d in ("usr/lib", "usr/bin", "etc", "proc", "tmp"):
                (b_root / d).mkdir(parents=True, exist_ok=True)
            (b_root / "usr/bin").chmod(0o755)
            elf_so = _make_loadable_elf64_aarch64()
            for so_name in (
                "libc.so.6",
                "libGL.so.1",
                "libGLX.so.0",
                "libGLdispatch.so.0",
            ):
                (b_root / "usr/lib" / so_name).write_bytes(elf_so)
            os.symlink("usr/lib", b_root / "lib")
            os.chmod(b_root / "proc", 0o555)
            os.chmod(b_root / "tmp", 0o1777)

            # 1. Production compose-base declines unverified / custom Gamescope layer
            fake_base_ver = _base_verdict(base_out)
            fake_base_mod = mock.MagicMock()
            fake_base_mod.verify_clean_base.return_value = fake_base_ver
            with (
                mock.patch(
                    "frico_system_gamescope.builder.import_frico_system_base",
                    return_value=fake_base_mod,
                ),
                self.assertRaisesRegex(
                    GamescopeBuildError, "unverified or non-shipped"
                ),
            ):
                compose_base_with_gamescope(base_out, gs_out, tmp / "decline-custom")
            self.assertFalse((tmp / "decline-custom").exists())

            # 2. Production compose-base declines wrong profile (minimal)
            fake_base_mod.verify_clean_base.return_value = {
                **fake_base_ver,
                "profile": "minimal",
            }
            with (
                mock.patch(
                    "frico_system_gamescope.builder.import_frico_system_base",
                    return_value=fake_base_mod,
                ),
                self.assertRaisesRegex(GamescopeBuildError, "pico4-runtime"),
            ):
                compose_base_with_gamescope(base_out, gs_out, tmp / "decline-minimal")
            self.assertFalse((tmp / "decline-minimal").exists())

            # 3. Run the real layer verifier during composition with synthetic shipped pins.
            fake_base_mod.verify_clean_base.return_value = fake_base_ver
            fixture_catalog = _load_pin_catalog(
                delta_manifest_path=manifest, enforce_base_disjoint=False
            )
            layer_manifest = gs_out / "manifest.json"
            layer_doc = json.loads(layer_manifest.read_bytes())
            layer_doc["is_shipped_default_manifest"] = True
            layer_manifest.write_text(json.dumps(layer_doc), encoding="utf-8")
            composed_out = tmp / "composed-out"
            old_umask = os.umask(0o077)
            try:
                with (
                    mock.patch(
                        "frico_system_gamescope.builder.import_frico_system_base",
                        return_value=fake_base_mod,
                    ),
                    mock.patch.multiple(
                        "frico_system_gamescope.builder",
                        _load_pin_catalog=mock.Mock(return_value=fixture_catalog),
                        TRUSTED_SHIPPED_GAMESCOPE_OVERLAY_TREE_SHA256=layer_doc[
                            "overlay_tree_sha256"
                        ],
                    ),
                ):
                    res = compose_base_with_gamescope(base_out, gs_out, composed_out)
                    for source in (
                        b_root / "usr/lib/libc.so.6",
                        gs_out / "overlay/usr/share/licenses/wayland/COPYING",
                    ):
                        original = source.read_bytes()

                        copy_tree = builder.copy_merge_no_clobber_confined

                        def change_before_copy(
                            base: Path,
                            overlay: Path,
                            dest_fd: int,
                            *,
                            path: Path = source,
                            size: int = len(original),
                        ) -> tuple[
                            dict[str, dict[str, Any]], dict[str, dict[str, Any]]
                        ]:
                            path.write_bytes(b"z" * size)
                            return copy_tree(base, overlay, dest_fd)  # noqa: B023 - synchronous hook

                        try:
                            with (
                                mock.patch.object(
                                    builder,
                                    "copy_merge_no_clobber_confined",
                                    side_effect=change_before_copy,
                                ),
                                self.assertRaisesRegex(
                                    GamescopeBuildError,
                                    "differs from verified source digest",
                                ),
                            ):
                                compose_base_with_gamescope(
                                    base_out, gs_out, tmp / "decline-replaced"
                                )
                            self.assertFalse((tmp / "decline-replaced").exists())
                        finally:
                            source.write_bytes(original)
                    declined = tmp / "decline-no-engine"
                    with (
                        mock.patch.dict(
                            os.environ,
                            {"FRICO_RS_BIN": str(tmp / "missing" / "frico-rs")},
                        ),
                        self.assertRaisesRegex(
                            GamescopeBuildError,
                            "offline Rust artifact engine is unavailable",
                        ),
                    ):
                        compose_base_with_gamescope(base_out, gs_out, declined)
                    self.assertFalse(declined.exists())
            finally:
                os.umask(old_umask)

            self.assertTrue(res["composed"])
            self.assertEqual(res["counts"]["overridden_paths"], 0)
            self.assertEqual(stat.S_IMODE(composed_out.stat().st_mode), 0o700)
            self.assertEqual(
                stat.S_IMODE((composed_out / "base").stat().st_mode), 0o755
            )
            self.assertEqual(
                stat.S_IMODE((composed_out / COMPOSED_MANIFEST_NAME).stat().st_mode),
                0o600,
            )
            self.assertEqual(
                stat.S_IMODE((composed_out / "base/proc").stat().st_mode), 0o555
            )
            self.assertEqual(
                stat.S_IMODE((composed_out / "base/tmp").stat().st_mode), 0o1777
            )
            self.assertEqual(
                stat.S_IMODE((composed_out / "base/usr/bin").stat().st_mode), 0o755
            )
            # Must not conflate with clean-base manifest.json
            self.assertFalse((composed_out / "manifest.json").exists())
            self.assertFalse((composed_out / "base/manifest.json").exists())
            # Pristine source base untouched
            self.assertFalse((b_root / "usr/bin/gamescope").exists())

            # Production verify_composed_base unconditionally rejects unpinned synthetic fixture (no metadata-only shipped origin claim)
            v_strict = verify_composed_base(composed_out)
            self.assertFalse(v_strict["verified"])
            self.assertFalse(v_strict["trusted_shipped_digest_matched"])
            self.assertTrue(
                any("trusted shipped composition pins" in e for e in v_strict["errors"])
            )

            # Synthetic positive verification restricts digest substitution strictly to the test harness
            with mock.patch.multiple(
                "frico_system_gamescope.builder",
                TRUSTED_SHIPPED_CLEAN_BASE_TREE_SHA256=res["source_base_tree_sha256"],
                TRUSTED_SHIPPED_GAMESCOPE_OVERLAY_TREE_SHA256=res[
                    "source_gamescope_tree_sha256"
                ],
                TRUSTED_SHIPPED_COMPOSED_BASE_TREE_SHA256=res[
                    "composed_base_tree_sha256"
                ],
            ):
                cli_output = io.StringIO()
                _, _, integrity, _ = import_frico_system()
                bridge = integrity.native_boundary
                with (
                    redirect_stdout(cli_output),
                    mock.patch.object(
                        bridge, "_run_request", wraps=bridge._run_request
                    ) as run,
                ):
                    rc = cli_main(
                        ["verify-composed-base", str(composed_out), "--format", "json"]
                    )
                run.assert_called_once()
                request = json.loads(run.call_args.args[0])
                self.assertEqual(request["policy"], "gamescope_materialized")
                self.assertEqual(request["variant"], "composed")
                v_comp = json.loads(cli_output.getvalue())
                self.assertEqual(rc, 0, v_comp)
                self.assertTrue(v_comp["verified"], v_comp["errors"])
                self.assertTrue(v_comp["trusted_shipped_digest_matched"])
                self.assertEqual(
                    v_comp["composed_base_tree_sha256"],
                    res["composed_base_tree_sha256"],
                )
                mp = composed_out / COMPOSED_MANIFEST_NAME
                self.assertEqual(
                    v_comp["manifest_sha256"],
                    hashlib.sha256(mp.read_bytes()).hexdigest(),
                )

                changed = composed_out / "base/usr/share/licenses/wayland/COPYING"
                old_mode = stat.S_IMODE(changed.stat().st_mode)
                changed.chmod(0o600)
                try:
                    wrong_mode = verify_composed_base(composed_out)
                    self.assertFalse(wrong_mode["verified"])
                    self.assertTrue(
                        any(
                            "/usr/share/licenses/wayland/COPYING: mode mismatch"
                            in error
                            for error in wrong_mode["errors"]
                        ),
                        wrong_mode["errors"],
                    )
                finally:
                    changed.chmod(old_mode)
                original = changed.read_bytes()
                changed.write_bytes(b"x" * len(original))
                tampered = verify_composed_base(composed_out)
                self.assertFalse(tampered["verified"])
                self.assertIn(
                    "/usr/share/licenses/wayland/COPYING: digest/size mismatch",
                    tampered["errors"],
                )
                changed.write_bytes(original)

                # Single-field tamper on composed-manifest.json must still fail verify_composed_base even with matching tree digest
                cdoc = json.loads(mp.read_text(encoding="utf-8"))
                cdoc["scope_boundaries"]["boot_ready"] = True
                mp.write_text(json.dumps(cdoc, indent=2) + "\n", encoding="utf-8")
                os.chmod(mp, 0o600)
                v_tamper = verify_composed_base(composed_out)
                self.assertFalse(v_tamper["verified"])
                self.assertTrue(any("boot_ready" in e for e in v_tamper["errors"]))

            # Unmocked sandbox execution refuses unverified composed_base_dir before host loader lookup or subprocess
            with (
                mock.patch("subprocess.run") as m_sub,
                mock.patch(
                    "frico_system_gamescope.builder.import_frico_xr_driver"
                ) as m_xrd,
            ):
                with self.assertRaisesRegex(GamescopeVerifyError, "unverified"):
                    verify_sandbox_execution(composed_base_dir=composed_out)
                m_sub.assert_not_called()
                m_xrd.assert_not_called()

    def test_ext4_assembles_only_the_verified_private_overlays(self) -> None:
        from frico_system import assembler

        with tempfile.TemporaryDirectory(prefix="frico-gs-ext4-case-") as scratch:
            root = Path(scratch)
            inputs, catalog_path = root / "inputs", root / "delta.json"
            _create_synthetic_manifest_and_pkgs(inputs, catalog_path)
            gamescope = root / "gamescope"
            build_gamescope_layer(inputs, gamescope, delta_manifest_path=catalog_path)
            catalog = _load_pin_catalog(
                delta_manifest_path=catalog_path, enforce_base_disjoint=False
            )
            gs_manifest = gamescope / "manifest.json"
            doc = json.loads(gs_manifest.read_bytes())
            doc["is_shipped_default_manifest"] = True
            gs_manifest.write_text(json.dumps(doc), encoding="utf-8")
            base = root / "base"
            (base / "bin").mkdir(parents=True)
            (base / "bin/local-base").write_bytes(b"base")
            work = root / "work"
            work.mkdir()
            target = root / "target"
            _target_stage(target, b"accepted")
            source_target = target / "overlay" / _TARGET_PAYLOAD
            gs_rel = "usr/share/licenses/wayland/COPYING"
            source_gs = gamescope / "overlay" / gs_rel
            gs_bytes = source_gs.read_bytes()
            assemble = assembler.assemble_ext4

            def mutate_sources_before_assembly(
                cfg: assembler.AssemblyConfig,
                output: Path,
                *,
                work_dir: Path,
                verify: bool,
                check_all_bytes: bool,
            ) -> dict[str, Any]:
                source_target.write_bytes(b"replaced")
                source_gs.write_bytes(b"z" * len(gs_bytes))
                self.assertNotEqual(cfg.overlays[0].path, gamescope / "overlay")
                self.assertNotEqual(cfg.overlays[1].path, target / "overlay")
                return assemble(
                    cfg,
                    output,
                    work_dir=work_dir,
                    verify=verify,
                    check_all_bytes=check_all_bytes,
                )

            with mock.patch.multiple(
                builder,
                _load_pin_catalog=mock.Mock(return_value=catalog),
                TRUSTED_SHIPPED_GAMESCOPE_OVERLAY_TREE_SHA256=doc[
                    "overlay_tree_sha256"
                ],
            ):
                image = root / "root.ext4"
                with mock.patch.object(
                    assembler,
                    "assemble_ext4",
                    side_effect=mutate_sources_before_assembly,
                ):
                    report = compose_and_verify_ext4(
                        base, gamescope, target, image, work
                    )
                self.assertTrue(report["verification"]["verified"])
                manifest = json.loads(Path(report["ext4_manifest_path"]).read_bytes())
                entries = {rec["path"]: rec for rec in manifest["entries"]}
                self.assertEqual(
                    entries[f"/{_TARGET_PAYLOAD}"]["sha256"],
                    hashlib.sha256(b"accepted").hexdigest(),
                )
                self.assertEqual(
                    entries[f"/{gs_rel}"]["sha256"],
                    hashlib.sha256(gs_bytes).hexdigest(),
                )
                self.assertEqual(entries["/usr/bin/local-base"]["uid"], 0)
                source_gs.write_bytes(gs_bytes)
                source_target.write_bytes(b"accepted")

                # A separately valid target cannot replace the payload after the first control
                # file is captured. Its own manifest would have approved the different bytes.
                wrong = root / "wrong-target"
                _target_stage(wrong, b"replaced")
                _, target_verifier = import_frico_target()
                self.assertTrue(target_verifier.verify_staged_target(wrong)["verified"])
                capture = safety.copy_stage_for_verification
                copy_file = safety._copy_regular_file

                def switch_overlay(
                    src_fd: int, name: str, dst_fd: int, limit: int
                ) -> None:
                    copy_file(src_fd, name, dst_fd, limit)
                    if name == "manifest.json":
                        (target / "overlay").rename(target / "original-overlay")
                        (wrong / "overlay").rename(target / "overlay")

                def capture_interleaved(
                    source: Path,
                    dest: Path,
                    payload: str,
                    manifest: str,
                    *,
                    manifest_limit: int,
                ) -> None:
                    if source == target:
                        with mock.patch.object(
                            safety, "_copy_regular_file", side_effect=switch_overlay
                        ):
                            capture(
                                source,
                                dest,
                                payload,
                                manifest,
                                manifest_limit=manifest_limit,
                            )
                    else:
                        capture(
                            source,
                            dest,
                            payload,
                            manifest,
                            manifest_limit=manifest_limit,
                        )

                with (
                    mock.patch.object(
                        _handoff,
                        "copy_stage_for_verification",
                        side_effect=capture_interleaved,
                    ),
                    self.assertRaisesRegex(
                        GamescopeBuildError, "target stage failed verification"
                    ),
                ):
                    compose_and_verify_ext4(
                        base, gamescope, target, root / "wrong.ext4", work
                    )
                self.assertFalse((root / "wrong.ext4").exists())
                (target / "overlay").rename(wrong / "overlay")
                (target / "original-overlay").rename(target / "overlay")

                collision = root / "collision"
                _target_stage(collision, b"collision", payload=gs_rel)
                with self.assertRaisesRegex(
                    GamescopeBuildError, "conflicts with target overlay"
                ):
                    compose_and_verify_ext4(
                        base, gamescope, collision, root / "collision.ext4", work
                    )
                self.assertFalse((root / "collision.ext4").exists())

                mapped_collision = root / "mapped-collision"
                _target_stage(
                    mapped_collision, b"collision", payload="usr/bin/local-base"
                )
                with self.assertRaisesRegex(
                    GamescopeBuildError, "Conflict at /usr/bin/local-base"
                ):
                    compose_and_verify_ext4(
                        base, gamescope, mapped_collision, root / "mapped.ext4", work
                    )
                self.assertFalse((root / "mapped.ext4").exists())

                (target / "manifest.json").unlink()
                with self.assertRaisesRegex(GamescopeBuildError, "manifest.json"):
                    compose_and_verify_ext4(
                        base, gamescope, target, root / "missing.ext4", work
                    )
                self.assertFalse((root / "missing.ext4").exists())
