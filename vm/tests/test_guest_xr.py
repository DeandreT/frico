# SPDX-License-Identifier: MIT
"""Offline checks of #24's disk/payload integrity and guest evidence contract."""

from collections.abc import Sequence
import hashlib
import io
import json
from pathlib import Path
import shutil
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

from frico_vm import guest_xr
from frico_vm.native_boot import NativeBootVerification

from tests.guest_xr_console_fixtures import (
    _console,
    _console_with_zink,
    _default_zink_entries,
    _zink_negative_report,
    _zink_positive_report,
)


def _archive(path: Path, entries: Sequence[bytes | None]) -> None:
    with tarfile.open(path, "w") as archive:
        for entry in entries:
            member = tarfile.TarInfo("usr/lib/only.so")
            if entry is None:
                member.type = tarfile.SYMTYPE
                member.linkname = "another.so"
                archive.addfile(member)
            else:
                member.size = len(entry)
                archive.addfile(member, io.BytesIO(entry))


class GuestXREvidenceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.reports = [
            (case, {"rendered_frames_submitted": 2}) for case in guest_xr.CASES
        ]

    def test_accepts_one_ordered_complete_matrix(self) -> None:
        with patch.object(
            guest_xr._stereo_helpers(),
            "evaluate_stereo_frame_outcome",
            return_value=(True, [], {}),
        ) as evaluate:
            cases, errors = guest_xr.evaluate_console(
                _console(self.reports), 0, False, guest_xr._stereo_helpers()
            )
        self.assertEqual(errors, [])
        self.assertEqual(tuple(cases), guest_xr.CASES)
        self.assertEqual(evaluate.call_args_list[1].args[1], 1)
        self.assertIs(evaluate.call_args_list[1].args[5], False)
        self.assertIn("could not load ICD", evaluate.call_args_list[2].args[3])

    def test_duplicate_reordered_or_missing_case_is_not_a_pass(self) -> None:
        stereo = guest_xr._stereo_helpers()
        for cases in (
            self.reports + self.reports[:1],
            self.reports[::-1],
            self.reports[:-1],
        ):
            with self.subTest(cases=cases):
                self.assertIn(
                    "Missing, duplicated, or out-of-order stereo case evidence",
                    guest_xr.evaluate_console(_console(cases), 0, False, stereo)[1],
                )

    def test_bad_json_and_failed_runtime_evidence_are_rejected(self) -> None:
        stereo = guest_xr._stereo_helpers()
        _, errors = guest_xr.evaluate_console(
            _console(self.reports, overloaded_case=True), 0, False, stereo
        )
        self.assertEqual(
            sum("invalid stereo client JSON" in error for error in errors), 4
        )
        self.assertTrue(
            guest_xr.evaluate_console(_console(self.reports), 0, False, stereo)[1]
        )

    def test_positive_must_be_exactly_two_frames_and_clean_shutdown(self) -> None:
        self.reports[0][1]["rendered_frames_submitted"] = 3
        stereo = guest_xr._stereo_helpers()
        with patch.object(
            stereo, "evaluate_stereo_frame_outcome", return_value=(True, [], {})
        ):
            _, errors = guest_xr.evaluate_console(
                _console(self.reports), None, True, stereo
            )
        self.assertTrue(any("exactly two" in error for error in errors))
        self.assertTrue(any("did not shut down" in error for error in errors))

    def test_boot_failed_marker_is_explicitly_rejected(self) -> None:
        stereo = guest_xr._stereo_helpers()
        bare = b"guest-xr init failed: no_nvme0n1\r\nFRICO_GUEST_XR_BOOT_FAILED\r\n[ 8.2] reboot: Power down\r\n"
        _, errors = guest_xr.evaluate_console(bare, 0, False, stereo)
        self.assertTrue(any("FRICO_GUEST_XR_BOOT_FAILED" in error for error in errors))

        spoofed = b"FRICO_GUEST_XR_BOOT_FAILED\r\n" + _console(self.reports)
        with patch.object(
            stereo, "evaluate_stereo_frame_outcome", return_value=(True, [], {})
        ):
            _, errors = guest_xr.evaluate_console(spoofed, 0, False, stereo)
        self.assertTrue(any("FRICO_GUEST_XR_BOOT_FAILED" in error for error in errors))

    def test_qemu_wrapper_bounds_output_and_timeout(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            with (
                patch.object(guest_xr, "MAX_CONSOLE_BYTES", 32),
                self.assertRaisesRegex(guest_xr.GuestXRError, "console exceeded"),
            ):
                guest_xr._run_qemu([sys.executable, "-c", "print('x' * 64)"], work)
            with patch.object(guest_xr, "GUEST_TIMEOUT_SECONDS", 0.05):
                rc, timed_out, _ = guest_xr._run_qemu(
                    [sys.executable, "-c", "import time; time.sleep(10)"],
                    work,
                )
            self.assertIsNone(rc)
            self.assertTrue(timed_out)


class GuestXRIntegrityTests(unittest.TestCase):
    def test_supervisor_rejects_dynamic_or_truncated_arm64_elf(self) -> None:
        data = bytearray(128)
        data[:7] = b"\x7fELF\x02\x01\x01"
        struct.pack_into("<HHIQQQ", data, 16, 2, 183, 1, 0x400078, 64, 0)
        struct.pack_into("<HHH", data, 52, 64, 56, 1)
        # PT_LOAD (type=1), PF_R|PF_X (flags=5), offset=0, vaddr=0x400000, paddr=0x400000, filesz=128, memsz=128, align=4096
        struct.pack_into(
            "<IIQQQQQQ", data, 64, 1, 5, 0, 0x400000, 0x400000, 128, 128, 0x1000
        )
        guest_xr._validate_supervisor_elf(bytes(data))
        with self.assertRaisesRegex(guest_xr.GuestXRError, "load segment"):
            guest_xr._validate_supervisor_elf(bytes(data[:-1]))
        with self.assertRaisesRegex(guest_xr.GuestXRError, "static ARM64"):
            guest_xr._validate_supervisor_elf(bytes(data[:119]))
        non_exec = bytearray(data)
        struct.pack_into("<I", non_exec, 68, 4)  # PF_R without PF_X
        with self.assertRaisesRegex(guest_xr.GuestXRError, "executable bytes"):
            guest_xr._validate_supervisor_elf(bytes(non_exec))
        unaligned = bytearray(data)
        struct.pack_into("<Q", unaligned, 24, 0x400079)
        with self.assertRaisesRegex(guest_xr.GuestXRError, "static ARM64"):
            guest_xr._validate_supervisor_elf(bytes(unaligned))
        for kind in (2, 3):
            dynamic = bytearray(data) + bytearray(56)
            struct.pack_into("<H", dynamic, 56, 2)
            struct.pack_into("<IIQQQQQQ", dynamic, 120, kind, 4, 0, 0, 0, 0, 0, 8)
            with (
                self.subTest(kind=kind),
                self.assertRaisesRegex(guest_xr.GuestXRError, "dynamic loader"),
            ):
                guest_xr._validate_supervisor_elf(bytes(dynamic))

    def test_requires_pinned_native_member_and_systemd_digest(self) -> None:
        pins = {
            path.lstrip("/"): digest for path, digest in guest_xr.DISK_RUNTIME.items()
        }
        pins["usr/lib/systemd/systemd"] = "1" * 64
        self.assertIn("/usr/bin/monado-service", guest_xr._verifier_digests(pins))
        pins["usr/bin/monado-service"] = "2" * 64
        with self.assertRaisesRegex(guest_xr.GuestXRError, "pinned runtime member"):
            guest_xr._verifier_digests(pins)

    def test_exact_size_and_archive_digest(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "package.tar"
            _archive(path, [b"xyz"])
            contents = path.read_bytes()
            digest = hashlib.sha256(contents).hexdigest()
            with guest_xr._verify_archive(path, len(contents), digest) as admitted:
                replacement = path.with_suffix(".replacement")
                _archive(replacement, [b"bad"])
                replacement.replace(path)
                self.assertEqual(admitted.name, path.name)
                self.assertEqual(
                    guest_xr._extract_pinned_members(admitted, {"usr/lib/only.so": 3}),
                    {"usr/lib/only.so": b"xyz"},
                )
            self.assertFalse(admitted.exists())
            with (
                self.assertRaisesRegex(guest_xr.GuestXRError, "SHA-256 mismatch"),
                guest_xr._verify_archive(path, len(contents), "0" * 64),
            ):
                self.fail("unverified archive was admitted")
            for members in ([b"xy"], [None], [b"xyz", b"xyz"], []):
                with self.subTest(members=members):
                    _archive(path, members)
                    with self.assertRaises(guest_xr.GuestXRError):
                        guest_xr._extract_pinned_members(path, {"usr/lib/only.so": 3})

    def test_same_size_disk_mutation_fails_integrity_check(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "root.ext4"
            data = bytearray(4096)
            data[1080:1082] = b"\x53\xef"
            path.write_bytes(data)
            original = len(data), hashlib.sha256(data).hexdigest()
            self.assertEqual(guest_xr._unchanged_disk(path, original), original[1])
            data[2048] = 1
            path.write_bytes(data)
            with self.assertRaisesRegex(
                guest_xr.GuestXRError, "size or SHA-256 changed"
            ):
                guest_xr._unchanged_disk(path, original)


def _gamescope_ext4_manifest_entries() -> list[dict[str, str]]:
    entries = [
        {"path": path.lstrip("/"), "kind": "file", "sha256": digest}
        for path, digest in guest_xr.DISK_ZINK_PROVIDERS.items()
    ]
    entries.extend(
        {"path": path.lstrip("/"), "kind": "symlink", "linkname": target}
        for path, target in guest_xr.DISK_ZINK_SYMLINKS.items()
    )
    return entries


class GuestXRZinkTests(unittest.TestCase):
    def setUp(self) -> None:
        self.stereo_reports = [
            (case, {"rendered_frames_submitted": 2}) for case in guest_xr.CASES
        ]
        self.zink_entries = _default_zink_entries()

    def test_default_mode_preserves_units_and_rejects_unexpected_zink_markers(
        self,
    ) -> None:
        default_units = guest_xr._units_for_mode(False)
        self.assertIs(default_units, guest_xr.UNITS)
        self.assertNotIn(
            "FRICO_GUEST_XR_CHECK_ZINK", default_units["frico-guest-xr.service"]
        )
        self.assertIn("TimeoutStartSec=95s", default_units["frico-guest-xr.service"])

        zink_units = guest_xr._units_for_mode(True)
        self.assertIn(
            "Environment=FRICO_GUEST_XR_CHECK_ZINK=1",
            zink_units["frico-guest-xr.service"],
        )
        self.assertIn(
            f"TimeoutStartSec={guest_xr.ZINK_SERVICE_TIMEOUT_SECONDS}s",
            zink_units["frico-guest-xr.service"],
        )
        self.assertNotIn(
            "FRICO_GUEST_XR_CHECK_ZINK", guest_xr.UNITS["frico-guest-xr.service"]
        )

        stereo = guest_xr._stereo_helpers()
        with patch.object(
            stereo, "evaluate_stereo_frame_outcome", return_value=(True, [], {})
        ):
            _, errors = guest_xr.evaluate_console(
                _console_with_zink(self.stereo_reports, self.zink_entries),
                0,
                False,
                stereo,
                check_zink=False,
            )
        self.assertTrue(any("Unexpected Zink case evidence" in e for e in errors))

    def test_zink_preflight_requires_pinned_gamescope_disk_providers(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manifest = root / "ext4.manifest.json"
            manifest.write_text(
                json.dumps({"entries": _gamescope_ext4_manifest_entries()}),
                encoding="utf-8",
            )
            self.assertEqual(
                guest_xr._verify_zink_disk_providers(manifest),
                guest_xr.DISK_ZINK_PROVIDERS,
            )

            # Plain pico4-runtime disk missing Gamescope EGL/Mesa Gallium/lm_sensors providers.
            plain_entries = [
                e
                for e in _gamescope_ext4_manifest_entries()
                if e["path"]
                not in (
                    "usr/lib/libEGL.so.1.1.0",
                    "usr/lib/libgallium-26.3.0-devel.so",
                    "usr/share/glvnd/egl_vendor.d/50_mesa.json",
                )
            ]
            manifest.write_text(
                json.dumps({"entries": plain_entries}), encoding="utf-8"
            )
            with self.assertRaisesRegex(
                guest_xr.GuestXRError,
                "Gamescope-enabled native disk.*missing /usr/lib/libEGL",
            ):
                guest_xr._verify_zink_disk_providers(manifest)

            # Digest mismatch on Mesa Gallium.
            bad_sha = _gamescope_ext4_manifest_entries()
            for item in bad_sha:
                if item["path"] == "usr/lib/libgallium-26.3.0-devel.so":
                    item["sha256"] = "0" * 64
            manifest.write_text(json.dumps({"entries": bad_sha}), encoding="utf-8")
            with self.assertRaisesRegex(
                guest_xr.GuestXRError,
                "unpinned or non-file /usr/lib/libgallium-26.3.0-devel.so",
            ):
                guest_xr._verify_zink_disk_providers(manifest)

            # Wrong SONAME symlink target.
            bad_link = _gamescope_ext4_manifest_entries()
            for item in bad_link:
                if item["path"] == "usr/lib/libEGL.so.1":
                    item["linkname"] = "libEGL.so.9.9.9"
            manifest.write_text(json.dumps({"entries": bad_link}), encoding="utf-8")
            with self.assertRaisesRegex(
                guest_xr.GuestXRError,
                "unexpected symlink target for /usr/lib/libEGL.so.1",
            ):
                guest_xr._verify_zink_disk_providers(manifest)

            # Forbidden on-disk Lavapipe must fail preflight.
            for forbidden in guest_xr.DISK_ZINK_FORBIDDEN:
                with_lvp = _gamescope_ext4_manifest_entries() + [
                    {"path": forbidden.lstrip("/"), "kind": "file", "sha256": "a" * 64}
                ]
                manifest.write_text(json.dumps({"entries": with_lvp}), encoding="utf-8")
                with self.assertRaisesRegex(
                    guest_xr.GuestXRError, "forbidden Lavapipe file on disk"
                ):
                    guest_xr._verify_zink_disk_providers(manifest)

            # Symlink manifest path is refused.
            sym = root / "sym.manifest.json"
            sym.symlink_to(manifest)
            with self.assertRaisesRegex(
                guest_xr.GuestXRError, "non-regular or symlink"
            ):
                guest_xr._verify_zink_disk_providers(sym)

            # Missing path fails cleanly.
            with self.assertRaisesRegex(
                guest_xr.GuestXRError, "requires a verified native ext4 manifest"
            ):
                guest_xr._verify_zink_disk_providers(None)

    def test_zink_console_accepts_complete_ordered_matrix(self) -> None:
        stereo = guest_xr._stereo_helpers()
        with patch.object(
            stereo, "evaluate_stereo_frame_outcome", return_value=(True, [], {})
        ):
            cases, errors = guest_xr.evaluate_console(
                _console_with_zink(self.stereo_reports, self.zink_entries),
                0,
                False,
                stereo,
                check_zink=True,
            )
        self.assertEqual(errors, [])
        self.assertEqual(tuple(cases), guest_xr.CASES + guest_xr.ZINK_CASES)
        for name in guest_xr.ZINK_CASES:
            self.assertTrue(cases[name]["passed"], msg=f"expected {name} to pass")
        self.assertEqual(cases["zink_egl_surfaceless_fbo"]["pixels_matched"], 4096)
        self.assertEqual(cases["zink_egl_pbuffer"]["surface_mode"], "pbuffer")

    def test_zink_console_rejects_missing_duplicate_reordered_or_unmapped(self) -> None:
        stereo = guest_xr._stereo_helpers()
        with patch.object(
            stereo, "evaluate_stereo_frame_outcome", return_value=(True, [], {})
        ):
            for count in (0, 2):
                _, errors = guest_xr.evaluate_console(
                    _console_with_zink(
                        self.stereo_reports,
                        self.zink_entries,
                        mapped_marker_count=count,
                    ),
                    0,
                    False,
                    stereo,
                    check_zink=True,
                )
                self.assertIn(
                    "Missing or duplicated guest proof marker: FRICO_GUEST_XR_ZINK_MAPPED_RUNTIME_OK",
                    errors,
                )

            for bad_order in (
                self.zink_entries[:-1],
                self.zink_entries + self.zink_entries[:1],
                self.zink_entries[::-1],
            ):
                with self.subTest(names=[e[0] for e in bad_order]):
                    _, errors = guest_xr.evaluate_console(
                        _console_with_zink(self.stereo_reports, bad_order),
                        0,
                        False,
                        stereo,
                        check_zink=True,
                    )
                    self.assertIn(
                        "Missing, duplicated, or out-of-order Zink case evidence",
                        errors,
                    )

    def test_zink_positive_semantic_validation_rejects_tampering(self) -> None:
        samples = _zink_positive_report()["samples"]
        assert isinstance(samples, dict)
        mutants = [
            ("non_dict_json", "zink_egl_surfaceless_fbo", 0, [], "JSON object"),
            (
                "bad_schema",
                "zink_egl_surfaceless_fbo",
                0,
                {**_zink_positive_report(), "schema_version": 2},
                "schema_version",
            ),
            (
                "bool_as_int",
                "zink_egl_surfaceless_fbo",
                0,
                {**_zink_positive_report(), "pixels_bad": False},
                "pixels_bad",
            ),
            (
                "wrong_surface",
                "zink_egl_pbuffer",
                0,
                _zink_positive_report("surfaceless_fbo"),
                "surface_mode",
            ),
            (
                "non_zink_renderer",
                "zink_egl_surfaceless_fbo",
                0,
                {
                    **_zink_positive_report(),
                    "gl_renderer": "llvmpipe (LLVM 21.1.5, 128 bits)",
                },
                "renderer",
            ),
            (
                "wrong_mesa_version",
                "zink_egl_surfaceless_fbo",
                0,
                {**_zink_positive_report(), "gl_version": "OpenGL ES 3.2 Mesa 25.2.7"},
                "Mesa 26.3",
            ),
            (
                "missing_wayland_ext",
                "zink_egl_surfaceless_fbo",
                0,
                {**_zink_positive_report(), "client_ext_wayland": False},
                "client_ext_wayland",
            ),
            (
                "missing_no_cfg_ext",
                "zink_egl_surfaceless_fbo",
                0,
                {**_zink_positive_report(), "dpy_ext_no_config_context": False},
                "dpy_ext_no_config_context",
            ),
            (
                "bad_pixel_count",
                "zink_egl_surfaceless_fbo",
                0,
                {**_zink_positive_report(), "pixels_matched": 4095, "pixels_bad": 1},
                "pixels_matched",
            ),
            (
                "bad_region_count",
                "zink_egl_surfaceless_fbo",
                0,
                {**_zink_positive_report(), "region_left_ok": 2047},
                "region_left_ok",
            ),
            (
                "bad_digest",
                "zink_egl_surfaceless_fbo",
                0,
                {**_zink_positive_report(), "fnv1a_64": "0000000000000000"},
                "digest",
            ),
            (
                "bad_sample_pixel",
                "zink_egl_surfaceless_fbo",
                0,
                {
                    **_zink_positive_report(),
                    "samples": {**samples, "seam_right_32_16": [224, 64, 32, 255]},
                },
                "seam_right_32_16",
            ),
            (
                "nonzero_rc",
                "zink_egl_surfaceless_fbo",
                1,
                _zink_positive_report(),
                "expected exit 0",
            ),
        ]
        for label, case, rc, report, expected_substr in mutants:
            with self.subTest(label=label):
                passed, failures, _ = guest_xr.evaluate_zink_case(case, rc, report, "")
                self.assertFalse(passed)
                self.assertTrue(
                    any(expected_substr in f for f in failures), msg=failures
                )

    def test_zink_negative_controls_reject_crash_garbage_fallback_or_wrong_reason(
        self,
    ) -> None:
        mutants = [
            (
                "segfault_rc",
                "zink_negative_software_disallowed",
                139,
                _zink_negative_report(),
                "ZINK: failed to choose pdev",
                "exit 1",
            ),
            (
                "timeout_rc",
                "zink_negative_missing_icd",
                124,
                _zink_negative_report(),
                "VK_ERROR_INCOMPATIBLE_DRIVER",
                "exit 1",
            ),
            (
                "accidental_pass_rc",
                "zink_negative_turnip_no_gpu",
                0,
                _zink_negative_report(),
                "VK_ERROR_INITIALIZATION_FAILED\nZINK: failed to choose pdev",
                "exit 1",
            ),
            (
                "wrong_stage",
                "zink_negative_missing_icd",
                1,
                {**_zink_negative_report(), "stage": "dlopen_egl"},
                "VK_ERROR_INCOMPATIBLE_DRIVER",
                "eglInitialize",
            ),
            (
                "fallback_renderer",
                "zink_negative_software_disallowed",
                1,
                {**_zink_negative_report(), "gl_renderer": "llvmpipe"},
                "ZINK: failed to choose pdev",
                "gl_renderer",
            ),
            (
                "software_wrong_vk_err",
                "zink_negative_software_disallowed",
                1,
                _zink_negative_report(),
                "ZINK: failed to choose pdev\nVK_ERROR_INCOMPATIBLE_DRIVER",
                "wrong Vulkan reason",
            ),
            (
                "software_no_stderr",
                "zink_negative_software_disallowed",
                1,
                _zink_negative_report(),
                "",
                "ZINK: failed to choose pdev",
            ),
            (
                "turnip_no_stderr",
                "zink_negative_turnip_no_gpu",
                1,
                _zink_negative_report(),
                "ZINK: failed to choose pdev",
                "VK_ERROR_INITIALIZATION_FAILED",
            ),
            (
                "missing_icd_no_stderr",
                "zink_negative_missing_icd",
                1,
                _zink_negative_report(),
                "ZINK: failed to choose pdev",
                "VK_ERROR_INCOMPATIBLE_DRIVER",
            ),
        ]
        for label, case, rc, report, stderr, expected_substr in mutants:
            with self.subTest(label=label):
                passed, failures, _ = guest_xr.evaluate_zink_case(
                    case, rc, report, stderr
                )
                self.assertFalse(passed)
                self.assertTrue(
                    any(expected_substr in f for f in failures), msg=failures
                )

        # Invalid/empty JSON from a crashed negative case is rejected in evaluate_console.
        crashed = list(self.zink_entries)
        crashed[2] = (
            "zink_negative_software_disallowed",
            139,
            "",
            "Segmentation fault",
        )
        stereo = guest_xr._stereo_helpers()
        with patch.object(
            stereo, "evaluate_stereo_frame_outcome", return_value=(True, [], {})
        ):
            _, errors = guest_xr.evaluate_console(
                _console_with_zink(self.stereo_reports, crashed),
                0,
                False,
                stereo,
                check_zink=True,
            )
        self.assertTrue(
            any(
                "zink_negative_software_disallowed: invalid Zink probe JSON" in e
                for e in errors
            )
        )

    def test_run_check_default_compatibility_and_zink_preflight_gate(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            bundle = root / "bundle"
            inputs = root / "inputs"
            work = root / "work"
            for d in (bundle, inputs, work):
                d.mkdir()
            disk = root / "native.ext4"
            disk_bytes = bytearray(4096)
            disk_bytes[1080:1082] = b"\x53\xef"
            disk.write_bytes(disk_bytes)
            disk_sha = hashlib.sha256(disk_bytes).hexdigest()
            kernel = root / "Image.gz"
            kernel.write_bytes(b"unused")
            ext4_manifest = root / "native.ext4.manifest.json"
            ext4_manifest.write_text(
                json.dumps(
                    {
                        "entries": [
                            {
                                "path": "usr/bin/monado-service",
                                "kind": "file",
                                "sha256": guest_xr.DISK_RUNTIME[
                                    "/usr/bin/monado-service"
                                ],
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )

            expected_digests = {
                p.lstrip("/"): d for p, d in guest_xr.DISK_RUNTIME.items()
            }
            expected_digests["usr/lib/systemd/systemd"] = "1" * 64
            ver = NativeBootVerification(
                passed=True,
                bundle_dir=str(bundle),
                errors=(),
                expected_guest_digests=expected_digests,
                ext4_path=str(disk),
                ext4_manifest_path=str(ext4_manifest),
                ext4_size_bytes=len(disk_bytes),
                ext4_entry_count=1,
                ext4_sha256=disk_sha,
                kernel_path=str(kernel),
                kernel_sha256="2" * 64,
                bundle_manifest_sha256="3" * 64,
                profile_capabilities={},
                ld_list_targets=(),
                static_profile_gaps=(),
                external_probe_digests={},
                bootstrap_packages=(),
            )

            # 1. --check-zink fails preflight cleanly on a plain disk BEFORE compiling or booting.
            with (
                patch.object(guest_xr, "verify_native_boot_inputs", return_value=ver),
                patch.object(guest_xr, "_build_supervisor") as mock_supervisor,
                patch.object(guest_xr, "compile_zink_probe") as mock_compile,
                patch.object(guest_xr, "_run_qemu") as mock_qemu,
            ):
                with self.assertRaisesRegex(
                    guest_xr.GuestXRError, "Gamescope-enabled native disk"
                ):
                    guest_xr.run_check(bundle, inputs, work, check_zink=True)
                mock_compile.assert_not_called()
                mock_supervisor.assert_not_called()
                mock_qemu.assert_not_called()

            # 2. Default mode (check_zink=False) remains unchanged on the plain disk.
            stereo = guest_xr._stereo_helpers()
            with (
                patch.object(guest_xr, "verify_native_boot_inputs", return_value=ver),
                patch.object(
                    guest_xr.shutil,
                    "which",
                    return_value="/usr/bin/qemu-system-aarch64",
                ),
                patch.object(guest_xr, "_decompress_gzip_kernel"),
                patch.object(guest_xr, "_build_client", return_value=b"ELF"),
                patch.object(guest_xr, "_build_supervisor", return_value=b"SUPERVISOR"),
                patch.object(guest_xr, "compile_zink_probe") as mock_compile,
                patch.object(
                    guest_xr,
                    "_build_bootstrap",
                    return_value=(
                        1234,
                        {"/run/frico-native-xr/bin/frico-xr-stereo-frame": "4" * 64},
                        [],
                    ),
                ) as mock_boot,
                patch.object(
                    guest_xr,
                    "_run_qemu",
                    return_value=(0, False, _console(self.stereo_reports)),
                ) as mock_qemu,
                patch.object(
                    stereo, "evaluate_stereo_frame_outcome", return_value=(True, [], {})
                ),
                patch.object(guest_xr, "_stereo_helpers", return_value=stereo),
            ):
                report = guest_xr.run_check(bundle, inputs, work)
            self.assertTrue(report["passed"])
            self.assertFalse(report["boot_ready"])
            self.assertFalse(report["hardware_tested"])
            self.assertEqual(report["disk_sha256_before"], disk_sha)
            self.assertEqual(report["disk_sha256_after"], disk_sha)
            self.assertNotIn("check_zink", report)
            mock_compile.assert_not_called()
            self.assertIsNone(mock_boot.call_args.kwargs["zink_probe"])
            self.assertEqual(mock_boot.call_args.args[4], b"SUPERVISOR")
            self.assertEqual(
                mock_qemu.call_args.kwargs["timeout_seconds"],
                guest_xr.GUEST_TIMEOUT_SECONDS,
            )

            # 3. With pinned Gamescope providers present, --check-zink wires probe, digests, timeout, and report.
            ext4_manifest.write_text(
                json.dumps({"entries": _gamescope_ext4_manifest_entries()}),
                encoding="utf-8",
            )
            with (
                patch.object(guest_xr, "verify_native_boot_inputs", return_value=ver),
                patch.object(
                    guest_xr.shutil,
                    "which",
                    return_value="/usr/bin/qemu-system-aarch64",
                ),
                patch.object(guest_xr, "_decompress_gzip_kernel"),
                patch.object(guest_xr, "_build_client", return_value=b"ELF1"),
                patch.object(guest_xr, "_build_supervisor", return_value=b"SUPERVISOR"),
                patch.object(
                    guest_xr, "compile_zink_probe", return_value=b"ELF2"
                ) as mock_compile,
                patch.object(
                    guest_xr,
                    "_build_bootstrap",
                    return_value=(
                        1235,
                        {"/run/frico-native-xr/bin/frico-zink-probe": "5" * 64},
                        [],
                    ),
                ) as mock_boot,
                patch.object(
                    guest_xr,
                    "_run_qemu",
                    return_value=(
                        0,
                        False,
                        _console_with_zink(self.stereo_reports, self.zink_entries),
                    ),
                ) as mock_qemu,
                patch.object(
                    stereo, "evaluate_stereo_frame_outcome", return_value=(True, [], {})
                ),
                patch.object(guest_xr, "_stereo_helpers", return_value=stereo),
            ):
                report = guest_xr.run_check(bundle, inputs, work, check_zink=True)
            self.assertTrue(report["passed"])
            self.assertTrue(report["check_zink"])
            self.assertFalse(report["boot_ready"])
            self.assertFalse(report["hardware_tested"])
            self.assertEqual(
                report["disk_zink_providers"], guest_xr.DISK_ZINK_PROVIDERS
            )
            self.assertEqual(
                tuple(report["cases"]), guest_xr.CASES + guest_xr.ZINK_CASES
            )
            mock_compile.assert_called_once()
            self.assertEqual(mock_boot.call_args.kwargs["zink_probe"], b"ELF2")
            self.assertEqual(mock_boot.call_args.args[4], b"SUPERVISOR")
            self.assertEqual(
                mock_boot.call_args.kwargs["extra_disk_digests"],
                guest_xr.DISK_ZINK_PROVIDERS,
            )
            self.assertEqual(
                mock_qemu.call_args.kwargs["timeout_seconds"],
                guest_xr.ZINK_GUEST_TIMEOUT_SECONDS,
            )

    def test_cli_parses_check_zink_flag_and_defaults_false(self) -> None:
        fake_report = {"passed": True}
        with (
            patch.object(guest_xr, "run_check", return_value=fake_report) as mock_run,
            patch("builtins.print"),
        ):
            rc_default = guest_xr.main(
                ["--bundle-dir", "/b", "--inputs-dir", "/i", "--work-dir", "/w"]
            )
            rc_zink = guest_xr.main(
                [
                    "--bundle-dir",
                    "/b",
                    "--inputs-dir",
                    "/i",
                    "--work-dir",
                    "/w",
                    "--check-zink",
                ]
            )
        self.assertEqual(rc_default, 0)
        self.assertEqual(rc_zink, 0)
        self.assertIs(mock_run.call_args_list[0].kwargs["check_zink"], False)
        self.assertIs(mock_run.call_args_list[1].kwargs["check_zink"], True)

    def test_compile_zink_probe_header_tools_and_timeout_guards(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            # Empty header dir fails cleanly regardless of zig availability.
            missing_inc = work / "empty-inc"
            missing_inc.mkdir()
            with (
                patch.object(guest_xr.shutil, "which", return_value=None),
                self.assertRaisesRegex(guest_xr.GuestXRError, "Missing Khronos header"),
            ):
                guest_xr.compile_zink_probe(
                    work / "probe", work_dir=work, include_root=missing_inc
                )

            # Partial header dirs (missing any single required header) fail cleanly without zig.
            complete_inc = work / "complete-inc"
            for subdir, header in guest_xr.ZINK_REQUIRED_HEADERS:
                path = complete_inc / subdir / header
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("/* stub */\n", encoding="utf-8")

            for omitted in (
                ("EGL", "eglplatform.h"),
                ("GLES2", "gl2platform.h"),
                ("KHR", "khrplatform.h"),
            ):
                with self.subTest(omitted=omitted):
                    partial_inc = work / f"partial-{omitted[0]}-{omitted[1]}"
                    shutil.copytree(complete_inc, partial_inc)
                    (partial_inc / omitted[0] / omitted[1]).unlink()
                    with (
                        patch.object(guest_xr.shutil, "which", return_value=None),
                        self.assertRaisesRegex(
                            guest_xr.GuestXRError,
                            f"Missing Khronos header.*{omitted[1]}",
                        ),
                    ):
                        guest_xr.compile_zink_probe(
                            work / "probe", work_dir=work, include_root=partial_inc
                        )

            # Complete headers with no zig installed fails with a clear zig error.
            with (
                patch.object(guest_xr.shutil, "which", return_value=None),
                self.assertRaisesRegex(guest_xr.GuestXRError, "zig compiler not found"),
            ):
                guest_xr.compile_zink_probe(
                    work / "probe", work_dir=work, include_root=complete_inc
                )

            for tool in ("cargo", "rustc", "readelf"):
                installed = {
                    name: f"/usr/bin/{name}"
                    for name in ("zig", "cargo", "rustc", "readelf")
                    if name != tool
                }
                with (
                    self.subTest(tool=tool),
                    patch.object(guest_xr.shutil, "which", side_effect=installed.get),
                    self.assertRaisesRegex(guest_xr.GuestXRError, f"{tool} not found"),
                ):
                    guest_xr.compile_zink_probe(
                        work / "probe", work_dir=work, include_root=complete_inc
                    )

            # A timed-out tool is reaped and temporary build state is removed.
            with (
                patch.object(guest_xr.shutil, "which", return_value="/usr/bin/zig"),
                patch.object(guest_xr.subprocess, "Popen") as popen,
                patch.object(guest_xr, "_terminate_process_group") as terminate,
            ):
                process = popen.return_value.__enter__.return_value
                process.communicate.side_effect = [
                    subprocess.TimeoutExpired(
                        cmd=["rustc", "--print", "sysroot"], timeout=5
                    ),
                    (b"", b""),
                ]
                with self.assertRaisesRegex(
                    guest_xr.GuestXRError, "timed out after 5s"
                ):
                    guest_xr.compile_zink_probe(
                        work / "probe",
                        work_dir=work,
                        include_root=complete_inc,
                        timeout_seconds=5,
                    )
                terminate.assert_called_once_with(process)
            self.assertEqual(list(work.glob("zink-build-*")), [])

    def test_zink_abi_refuses_newer_glibc_or_unexpected_linked_providers(self) -> None:
        libc = "(NEEDED) Shared library: [libc.so.6]\n"
        guest_xr._verify_zink_probe_abi(libc + "Name: GLIBC_2.34")
        for evidence in (
            libc,
            libc + "Name: GLIBC_2.35",
            libc + "Name: GLIBC_2.34.1",
            libc + "Name: GLIBC_PRIVATE",
            libc + "(NEEDED) Shared library: [libEGL.so.1]\nName: GLIBC_2.17",
        ):
            with (
                self.subTest(evidence=evidence),
                self.assertRaises(guest_xr.GuestXRError),
            ):
                guest_xr._verify_zink_probe_abi(evidence)

    def test_compile_zink_probe_builds_minimal_aarch64_elf(self) -> None:
        missing = [
            guest_xr.DEFAULT_KHRONOS_INCLUDE_DIR / subdir / header
            for subdir, header in guest_xr.ZINK_REQUIRED_HEADERS
            if not (guest_xr.DEFAULT_KHRONOS_INCLUDE_DIR / subdir / header).is_file()
        ]
        tools = [
            name
            for name in ("zig", "cargo", "rustc", "readelf")
            if not shutil.which(name)
        ]
        if missing or tools:
            self.skipTest(
                f"Zink build prerequisites unavailable: headers={missing}, tools={tools}"
            )

        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            out_bin = work / "frico-zink-probe"
            data = guest_xr.compile_zink_probe(out_bin, work_dir=work)
            self.assertGreater(len(data), 1024)
            self.assertLess(len(data), 256 * 1024)
            self.assertEqual(data[:4], b"\x7fELF")
            self.assertEqual(list(work.glob("zink-build-*")), [])
            abi = subprocess.check_output(["readelf", "-dVW", str(out_bin)], text=True)
            guest_xr._verify_zink_probe_abi(abi)

    def test_build_bootstrap_stages_zink_probe_digests_and_unit_only_when_enabled(
        self,
    ) -> None:
        import gzip

        def parse_cpio_newc(
            raw: bytes,
        ) -> tuple[dict[str, bytes], dict[str, tuple[int, int, int]]]:
            pos = 0
            out: dict[str, bytes] = {}
            meta: dict[str, tuple[int, int, int]] = {}
            while pos < len(raw):
                assert raw[pos : pos + 6] == b"070701"
                mode = int(raw[pos + 14 : pos + 22], 16)
                filesize = int(raw[pos + 54 : pos + 62], 16)
                rdev_maj = int(raw[pos + 78 : pos + 86], 16)
                rdev_min = int(raw[pos + 86 : pos + 94], 16)
                namesize = int(raw[pos + 94 : pos + 102], 16)
                pos += 110
                name = raw[pos : pos + namesize - 1].decode("utf-8")
                pos = (pos + namesize + 3) & ~3
                data = raw[pos : pos + filesize]
                pos = (pos + filesize + 3) & ~3
                if name == "TRAILER!!!":
                    break
                out[name] = data
                meta[name] = (mode, rdev_maj, rdev_min)
            return out, meta

        self.assertFalse(hasattr(guest_xr, "INIT"))

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            expected_digests = {
                p.lstrip("/"): d for p, d in guest_xr.DISK_RUNTIME.items()
            }
            expected_digests["usr/lib/systemd/systemd"] = "1" * 64
            ver = NativeBootVerification(
                passed=True,
                bundle_dir=str(root),
                kernel_path=None,
                kernel_sha256=None,
                ext4_path=None,
                ext4_manifest_path=None,
                ext4_sha256=None,
                ext4_size_bytes=0,
                ext4_entry_count=len(expected_digests),
                bundle_manifest_sha256=None,
                profile_capabilities={},
                expected_guest_digests=expected_digests,
                ld_list_targets=(),
                static_profile_gaps=(),
                external_probe_digests={},
                bootstrap_packages=(),
                errors=(),
            )

            def fake_lavapipe(
                _inputs: Path,
            ) -> tuple[list[guest_xr.CpioEntry], list[dict[str, str]]]:
                return (
                    [guest_xr._text_entry("payload/lvp_icd.aarch64.json", "{}\n")],
                    [
                        {
                            "name": "vulkan-swrast",
                            "version": "1:25.2.7-1",
                            "filename": "x",
                            "sha256": "a" * 64,
                        }
                    ],
                )

            with patch.object(guest_xr, "_lavapipe_payload", side_effect=fake_lavapipe):
                out_default = root / "default.cpio.gz"
                _, payload_def, prov_def = guest_xr._build_bootstrap(
                    out_default,
                    root,
                    ver,
                    b"STEREO",
                    b"SUPERVISOR",
                )
                def_entries, def_meta = parse_cpio_newc(
                    gzip.decompress(out_default.read_bytes())
                )
                self.assertEqual(def_entries["init"], b"SUPERVISOR")
                self.assertEqual(def_meta["init"][0], stat.S_IFREG | 0o755)
                self.assertEqual(def_meta["dev/console"], (stat.S_IFCHR | 0o600, 5, 1))
                for absent in (
                    "usr/bin/busybox",
                    "usr/lib/libc.so.6",
                    "usr/lib/ld-linux-aarch64.so.1",
                    "bin",
                    "lib",
                ):
                    self.assertNotIn(absent, def_entries)
                self.assertEqual(def_entries["payload/bin/guest-xr"], b"SUPERVISOR")
                self.assertNotIn("payload/check.sh", def_entries)
                unit = def_entries["units/frico-guest-xr.service"]
                for setting in (
                    b"ExecStart=/run/frico-native-xr/bin/guest-xr\n",
                    b"DynamicUser=yes",
                    b"RuntimeDirectoryMode=0700",
                    b"UMask=0077",
                    b"KillMode=control-group",
                    b"TimeoutStopSec=4s",
                    b"LimitCORE=0",
                ):
                    self.assertIn(setting, unit)
                supervisor_hash = hashlib.sha256(b"SUPERVISOR").hexdigest()
                self.assertEqual(
                    payload_def["/run/frico-native-xr/bin/guest-xr"], supervisor_hash
                )
                self.assertIn(
                    f"{supervisor_hash}  /run/frico-native-xr/bin/guest-xr\n".encode(),
                    def_entries["payload/SHA256SUMS"],
                )
                self.assertNotIn("payload/bin/frico-zink-probe", def_entries)
                self.assertNotIn(
                    b"FRICO_GUEST_XR_CHECK_ZINK=1",
                    def_entries["units/frico-guest-xr.service"],
                )
                self.assertIn(
                    b"TimeoutStartSec=95s", def_entries["units/frico-guest-xr.service"]
                )
                self.assertNotIn(
                    b"/usr/lib/libgallium-26.3.0-devel.so",
                    def_entries["payload/SHA256SUMS"],
                )
                self.assertNotIn(
                    "/run/frico-native-xr/bin/frico-zink-probe", payload_def
                )

                out_zink = root / "zink.cpio.gz"
                _, payload_zink, prov_zink = guest_xr._build_bootstrap(
                    out_zink,
                    root,
                    ver,
                    b"STEREO",
                    b"SUPERVISOR",
                    zink_probe=b"ZINKPROBE",
                    extra_disk_digests=guest_xr.DISK_ZINK_PROVIDERS,
                )
                zink_entries, _ = parse_cpio_newc(
                    gzip.decompress(out_zink.read_bytes())
                )
                self.assertEqual(zink_entries["init"], b"SUPERVISOR")
                self.assertEqual(prov_zink, prov_def)
                self.assertEqual(
                    zink_entries["payload/bin/frico-zink-probe"], b"ZINKPROBE"
                )
                self.assertIn(
                    b"Environment=FRICO_GUEST_XR_CHECK_ZINK=1",
                    zink_entries["units/frico-guest-xr.service"],
                )
                self.assertIn(
                    f"TimeoutStartSec={guest_xr.ZINK_SERVICE_TIMEOUT_SECONDS}s".encode(),
                    zink_entries["units/frico-guest-xr.service"],
                )
                self.assertEqual(
                    payload_zink["/run/frico-native-xr/bin/frico-zink-probe"],
                    hashlib.sha256(b"ZINKPROBE").hexdigest(),
                )
                sha_lines = zink_entries["payload/SHA256SUMS"].decode("utf-8")
                for disk_path, digest in guest_xr.DISK_ZINK_PROVIDERS.items():
                    self.assertIn(f"{digest}  {disk_path}\n", sha_lines)
                self.assertIn(
                    f"{hashlib.sha256(b'ZINKPROBE').hexdigest()}  /run/frico-native-xr/bin/frico-zink-probe\n",
                    sha_lines,
                )


if __name__ == "__main__":
    unittest.main()
