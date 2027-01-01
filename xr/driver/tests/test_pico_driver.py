# SPDX-License-Identifier: MIT
"""Offline refusal tests for the independent board and fixture builds."""

from __future__ import annotations

from hashlib import sha256
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from frico_xr_driver import frame_libraries, pico_driver, reproduce_repaired_driver
from frico_xr_driver import openvr_lifecycle as lifecycle
from frico_xr_driver._smoke_manifest import DriverSmokeError


class PicoDriverTests(unittest.TestCase):
    def test_frame_controller_fixture_is_guest_only(self) -> None:
        pin = lifecycle._driver_pin("frame-controller-fixture")
        actions = lifecycle._driver_pin("frame-action-fixture")
        self.assertNotEqual(actions[1], pin[1])
        for variant in ("frame-pico", "pico-only", "controller-fixture", "stock"):
            self.assertNotEqual(pin[1], lifecycle._driver_pin(variant)[1])
            self.assertNotEqual(actions[1], lifecycle._driver_pin(variant)[1])
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            # Even a correctly sized fixture cannot replace the board plugin.
            fixture = root / "fixture.so"
            fixture.write_bytes(bytes(pin[0]))
            with self.assertRaisesRegex(DriverSmokeError, "pinned frame-pico"):
                lifecycle._verify_pinned_driver_file(
                    fixture, "frame-pico", label="PICO-only plugin"
                )

    def test_frame_providers_leave_system_and_driver_intact(self) -> None:
        manifest = frame_libraries.frame_manifest()
        paths = {path for pkg in manifest.packages for path in pkg.extract_files}
        self.assertEqual(len(paths), 36)
        self.assertTrue(
            {
                "usr/lib/libopencv_core.so.412",
                "usr/lib/libopencv_imgcodecs.so.412",
                "usr/lib/libopencv_features2d.so.412",
                "usr/lib/libfmt.so.12",
            }
            <= paths
        )
        self.assertFalse(
            {"usr/lib/libc.so.6", "usr/lib/libstdc++.so.6", lifecycle.DRIVER_GUEST_REL}
            & paths
        )

    def test_frame_0511_keeps_native_fmt_and_jpeg_xl(self) -> None:
        old = frame_libraries.frame_manifest()
        self.assertEqual(old, frame_libraries.frame_manifest("0.3.0"))
        current = frame_libraries.frame_manifest("0.5.11")
        self.assertEqual(
            {pkg.name for pkg in current.packages},
            {"blas", "cblas", "imath", "lapack", "opencv", "openexr"},
        )
        paths = {path for pkg in current.packages for path in pkg.extract_files}
        self.assertEqual(len(paths), 28)
        self.assertTrue(
            {
                "usr/lib/libopencv_core.so.412",
                "usr/lib/libopencv_imgcodecs.so.412",
                "usr/lib/libImath-3_2.so.30",
                "usr/lib/libOpenEXR-3_4.so.33",
                "usr/lib/libopenjph.so.0.24",
            }
            <= paths
        )
        removed = {
            path
            for pkg in old.packages
            if pkg.name in {"fmt", "libjxl"}
            for path in pkg.extract_files
        }
        self.assertTrue(paths.isdisjoint(removed))
        self.assertEqual(
            current.expected_member_digests,
            {k: v for k, v in old.expected_member_digests.items() if k not in removed},
        )
        with self.assertRaisesRegex(DriverSmokeError, "profile"):
            frame_libraries.frame_manifest("latest")

    def test_provider_stage_rejects_mixed_roots_before_extraction(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            work = Path(temp).resolve()
            base = work / "base"
            lib = base / "usr/lib"
            lib.mkdir(parents=True)
            packages = work / "packages"
            packages.mkdir()
            output = work / "output"
            pins = {}
            for soname, (target, _) in frame_libraries.NATIVE_0511.items():
                data = target.encode()
                (lib / target).write_bytes(data)
                (lib / soname).symlink_to(target)
                pins[soname] = (target, sha256(data).hexdigest())

            def stage() -> None:
                frame_libraries.stage(
                    packages, output, profile="0.5.11", base_root=base
                )

            with (
                mock.patch.object(frame_libraries, "NATIVE_0511", pins),
                mock.patch.object(
                    frame_libraries.smoke, "stage_verified_sysroot"
                ) as emit,
            ):
                with self.assertRaisesRegex(DriverSmokeError, "base-root"):
                    frame_libraries.stage(packages, output, profile="0.5.11")
                with self.assertRaisesRegex(DriverSmokeError, "profile"):
                    frame_libraries.stage(packages, output, base_root=base)
                collision = lib / "libopencv_core.so.412"
                collision.symlink_to("missing")
                with self.assertRaisesRegex(DriverSmokeError, "shadow"):
                    stage()
                collision.unlink()
                fmt = lib / "libfmt.so.12"
                original = fmt.read_bytes()
                fmt.write_bytes(b"wrong package revision")
                with self.assertRaisesRegex(DriverSmokeError, "native provider"):
                    stage()
                fmt.write_bytes(original)
                fmt_target = pins[fmt.name][0]
                for suffix in ("/", "/."):
                    fmt.unlink()
                    fmt.symlink_to(fmt_target + suffix)
                    with self.assertRaisesRegex(DriverSmokeError, "native provider"):
                        stage()
                fmt.unlink()
                fmt.symlink_to(fmt_target)
                jxl = lib / "libjxl.so.0.11"
                target = jxl.readlink()
                jxl.unlink()
                jxl.symlink_to("libjxl.so.0.11.1")
                with self.assertRaisesRegex(DriverSmokeError, "native provider"):
                    stage()
                jxl.unlink()
                jxl.symlink_to(target)
                emit.assert_not_called()
                self.assertFalse(output.exists())
                stage()
                emit.assert_called_once_with(
                    frame_libraries.frame_manifest("0.5.11"), packages, output
                )

    def test_frame_toolchain_keeps_original_target_distinct(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            stage = Path(temp)
            for frame, version in ((True, "2.39"), (False, "2.42")):
                reproduce_repaired_driver._write_toolchain_files(
                    stage,
                    monado_dir=stage,
                    build_dir=stage,
                    sysroot_dir=stage,
                    zig_cache=stage,
                    frame=frame,
                    tools={
                        tool: f"/usr/bin/{tool}"
                        for tool in ("zig", "pkg-config", "llvm-ar", "llvm-ranlib")
                    },
                )
                for compiler in ("aarch64-cc", "aarch64-cxx"):
                    wrapper = (stage / "bin" / compiler).read_text()
                    self.assertIn(f"-target aarch64-linux-gnu.{version} ", wrapper)

    def test_unknown_source_is_not_patched(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            builder = Path(root) / "target_builder_legacy.c"
            sentinel = b"static const char *driver_list[] = {\n    NULL,\n};\n"
            builder.write_bytes(sentinel)
            with self.assertRaisesRegex(DriverSmokeError, "SHA-256"):
                reproduce_repaired_driver._register_frame_prober(builder)
            self.assertEqual(builder.read_bytes(), sentinel)
            src = Path(root) / "ovrd_driver.cpp"
            original = b"\tm_left->m_xdev = NULL;\n\tm_right->m_xdev = NULL;"
            src.write_bytes(original)
            with self.assertRaisesRegex(DriverSmokeError, "SHA-256"):
                reproduce_repaired_driver._repair_controller_cleanup(src)
            with self.assertRaisesRegex(DriverSmokeError, "SHA-256"):
                reproduce_repaired_driver._drive_simulated_actions(src)
            self.assertEqual(src.read_bytes(), original)

    def test_stage_rejects_foreign_predecessor_and_alias_before_output(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            base = Path(root)
            stock = base / "stock"
            so = stock / lifecycle.DRIVER_GUEST_REL
            so.parent.mkdir(parents=True)
            so.write_bytes(b"wrong predecessor")
            with self.assertRaisesRegex(DriverSmokeError, "Stock predecessor"):
                pico_driver.stage_driver(stock, base / "plugin", base / "out")
            self.assertEqual(so.read_bytes(), b"wrong predecessor")
            so.rename(base / "outside")
            so.symlink_to(base / "outside")
            with self.assertRaisesRegex(DriverSmokeError, "aliases"):
                pico_driver.stage_driver(stock, base / "plugin", base / "out")
            self.assertFalse((base / "out").exists())

    def test_optional_roles_never_reach_other_drivers(self) -> None:
        with mock.patch.object(lifecycle, "_execute") as execute:
            for case in ("hmd-only", "left-only", "right-only"):
                for variant in ("stock", "repaired", "pico-only", "frame-pico"):
                    with self.assertRaisesRegex(
                        DriverSmokeError, "Unsupported lifecycle"
                    ):
                        lifecycle._run_case(Path("."), case, variant)
            execute.assert_not_called()
