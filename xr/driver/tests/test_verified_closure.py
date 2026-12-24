# SPDX-License-Identifier: MIT
"""Exercise the XR and VM driver callers with synthetic, paired archive inputs."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
from hashlib import sha256
import io
import json
from pathlib import Path
import struct
import tarfile
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from typing import TYPE_CHECKING, NoReturn
import unittest
from unittest.mock import patch

from frico_xr_driver import smoke

if TYPE_CHECKING:
    from frico_vm.initramfs import CpioEntry

DRIVER = "usr/lib/fixture-driver.so"
SERVICE = "usr/bin/fixture-service"
PAYLOAD = b"verified fixture; never executable"


def _write_tar(path: Path, member: str, data: bytes) -> bytes:
    with tarfile.open(path, "w:xz") as archive:
        entry = tarfile.TarInfo(member)
        entry.size = len(data)
        archive.addfile(entry, io.BytesIO(data))
    return path.read_bytes()


def _pin(path: Path, member: str, archive: bytes) -> dict[str, object]:
    return {
        "name": path.name.removesuffix(".tar.xz"),
        "arch": "aarch64",
        "filename": path.name,
        "size": len(archive),
        "sha256": sha256(archive).hexdigest(),
        "verified_spdx_license": "MIT",
        "extract_files": [member],
    }


class VerifiedClosureTests(unittest.TestCase):
    def setUp(self) -> None:
        scratch = TemporaryDirectory(prefix="frico-xr-closure-test-")
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.inputs = self.root / "inputs"
        self.inputs.mkdir()
        self.driver = self.inputs / "driver.tar.xz"
        self.service = self.inputs / "service.tar.xz"
        self.driver_bytes = _write_tar(self.driver, DRIVER, PAYLOAD)
        self.service_bytes = _write_tar(self.service, SERVICE, PAYLOAD)
        self.base = self.root / "driver.json"
        self.delta = self.root / "delta.json"
        self.base.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "name": "fixture driver",
                    "driver_target": {"path": "/" + DRIVER},
                    "packages": [_pin(self.driver, DRIVER, self.driver_bytes)],
                    "expected_smoke_facts": {},
                }
            ),
            encoding="utf-8",
        )
        self.delta.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "name": "fixture delta",
                    "packages": [_pin(self.service, SERVICE, self.service_bytes)],
                    "expected_linkage_facts": {},
                }
            ),
            encoding="utf-8",
        )

    def _driver_command(self, command: str, *extra: str) -> tuple[int, str, str]:
        output, errors = io.StringIO(), io.StringIO()
        with redirect_stdout(output), redirect_stderr(errors):
            status = smoke.main(
                [
                    command,
                    "--pkg-dir",
                    str(self.inputs),
                    "--manifest",
                    str(self.base),
                    "--format",
                    "json",
                    *extra,
                ]
            )
        return status, output.getvalue(), errors.getvalue()

    def test_verify_inputs_reports_rust_digest_and_refuses_changed_or_linked_files(
        self,
    ) -> None:
        status, output, err = self._driver_command("verify-inputs")
        self.assertEqual((status, err), (0, ""))
        self.assertEqual(
            json.loads(output)["verified_packages"],
            [
                {
                    "name": "driver",
                    "filename": self.driver.name,
                    "path": str(self.driver),
                    "size": len(self.driver_bytes),
                    "sha256": sha256(self.driver_bytes).hexdigest(),
                }
            ],
        )
        for changed, diagnostic in (
            (b"x" * len(self.driver_bytes), "SHA-256 mismatch"),
            (self.driver_bytes + b"x", "Size mismatch"),
            (None, "Missing or non-regular package archive"),
        ):
            with self.subTest(diagnostic=diagnostic):
                if changed is None:
                    self.driver.unlink()
                else:
                    self.driver.write_bytes(changed)
                status, output, err = self._driver_command("verify-inputs")
                self.assertEqual((status, err), (1, ""))
                self.assertIn(diagnostic, json.loads(output)["errors"][0])
        other = self.root / self.driver.name
        other.write_bytes(self.driver_bytes)
        self.driver.symlink_to(other)
        status, output, _ = self._driver_command("verify-inputs")
        self.assertEqual(status, 1)
        self.assertIn("Missing or non-regular", json.loads(output)["errors"][0])
        self.driver.unlink()
        self.driver.write_bytes(self.driver_bytes)
        with patch.dict("os.environ", {"FRICO_RS_BIN": str(self.root / "frico-rs")}):
            status, output, err = self._driver_command("verify-inputs")
        self.assertEqual((status, err), (1, ""))
        self.assertIn(
            "Rust artifact engine is unavailable", json.loads(output)["errors"][0]
        )

    def test_run_and_service_decode_verified_closure_after_source_replacement(
        self,
    ) -> None:
        _, archive_api = smoke._import_vm_helpers()
        extract = archive_api.extract_allowlisted_entries
        decoded: list[str] = []
        snapshots: list[Path] = []
        for command, members, extra in (
            ("run", (DRIVER,), ()),
            (
                "check-service-basalt",
                (DRIVER, SERVICE),
                ("--delta-manifest", str(self.delta)),
            ),
        ):
            with self.subTest(command=command):
                self.driver.write_bytes(self.driver_bytes)
                self.service.write_bytes(self.service_bytes)
                work = self.root / command
                decoded.clear()
                snapshots.clear()

                def replace_source(
                    path: Path, allowlist: tuple[str, ...]
                ) -> list[CpioEntry]:
                    if not decoded:
                        for package in (self.driver, self.service):
                            replacement = package.with_suffix(".replacement")
                            replacement.write_bytes(b"not a tar archive")
                            replacement.replace(package)
                    self.assertNotEqual(path.parent, self.inputs)
                    self.assertIn(path.name, {self.driver.name, self.service.name})
                    snapshots.append(path)
                    decoded.extend(allowlist)
                    return extract(path, allowlist)

                with (
                    patch.object(
                        archive_api,
                        "extract_allowlisted_entries",
                        side_effect=replace_source,
                    ),
                    patch.object(
                        smoke,
                        "compile_smoke_probe",
                        side_effect=smoke.DriverSmokeError(
                            "stop before compiling the fixture probe"
                        ),
                    ) as compiler,
                ):
                    status, output, err = self._driver_command(
                        command, "--work-dir", str(work), *extra
                    )
                self.assertEqual((status, output), (2, ""))
                self.assertIn("stop before compiling", err)
                compiler.assert_called_once()
                self.assertEqual(decoded, list(members))
                for member in members:
                    self.assertEqual((work / "sysroot" / member).read_bytes(), PAYLOAD)
                self.assertTrue(all(not path.exists() for path in snapshots))

    def test_stage_refuses_changed_later_package_before_decoding_any(self) -> None:
        _, archive_api = smoke._import_vm_helpers()
        combined = smoke.compose_service_basalt_manifest(
            smoke.load_manifest(self.base), smoke.load_service_basalt_delta(self.delta)
        )
        self.assertTrue(smoke.verify_package_inputs(combined, self.inputs)["passed"])
        self.service.write_bytes(b"x" * len(self.service_bytes))
        dest = self.root / "out"
        with (
            patch.object(archive_api, "extract_allowlisted_entries") as decode,
            self.assertRaisesRegex(smoke.DriverSmokeError, "SHA-256 mismatch"),
        ):
            smoke.stage_verified_sysroot(combined, self.inputs, dest)
        decode.assert_not_called()
        self.assertFalse(dest.exists())

    def test_vm_driver_probe_cli_verifies_and_reports_the_composed_closure(
        self,
    ) -> None:
        smoke._import_vm_helpers()
        from frico_vm import cli, ext4_root
        from frico_vm.manifest import (
            DEFAULT_MANIFEST_PATH,
            InputVerificationReport,
            load_manifest,
        )

        probe = self.root / "synthetic-probe"
        header = bytearray(64)
        header[:6] = b"\x7fELF\x02\x01"
        struct.pack_into("<H", header, 18, 183)
        probe.write_bytes(header)
        sums = self.inputs / "SHA256SUMS"
        sums.write_bytes(b"synthetic sums")
        vk = self.inputs / "vulkan"
        vk.write_bytes(b"synthetic Vulkan package placeholder")
        base = smoke.load_manifest(self.base)
        delta = smoke.load_service_basalt_delta(self.delta)
        combined = smoke.compose_service_basalt_manifest(base, delta)
        args = [
            "verify-inputs",
            "--inputs-dir",
            str(self.inputs),
            "--root-mode",
            "ext4",
            "--steamframe",
            "--enable-xr",
            "--xr-driver-probe-bin",
            str(probe),
            "--format",
            "json",
        ]
        report = InputVerificationReport(
            "fixture", "fixture", True, True, None, None, (), ()
        )
        catalog = SimpleNamespace(
            resolve_package_selection=lambda *, profile: (),
            UPSTREAM_PIN={"sha256sums_sha256": sha256(sums.read_bytes()).hexdigest()},
        )
        stager = SimpleNamespace(stage_pico4_target=lambda *_args, **_kwargs: {})
        verifier = SimpleNamespace(
            verify_staged_target=lambda *_args, **_kwargs: {"verified": True}
        )
        systemd = SimpleNamespace(
            load_systemd_manifest=lambda: SimpleNamespace(packages=()),
            verified_systemd_guest_entries=lambda *_args, **_kwargs: [],
        )
        monado = SimpleNamespace(
            VULKAN_ICD_LOADER_DELTA_PIN={
                "filename": vk.name,
                "name": "vulkan",
                "version": "fixture",
                "size": vk.stat().st_size,
                "sha256": sha256(vk.read_bytes()).hexdigest(),
                "extract_files": (),
            },
            verify_inputs_dir=lambda _inputs: ({}, {}),
        )

        def stop_at_merge(entries: list[CpioEntry], _target: object) -> NoReturn:
            self.assertEqual(
                {entry.path: entry.data for entry in entries},
                {DRIVER: PAYLOAD, SERVICE: PAYLOAD},
            )
            raise ext4_root.Ext4RootError("stop before assembling a VM image")

        with (
            patch.object(ext4_root, "verify_inputs", return_value=report),
            patch.object(
                ext4_root,
                "_import_frico_target",
                return_value=(catalog, stager, verifier),
            ),
            patch.object(ext4_root, "_import_frico_steamframe", return_value=systemd),
            patch.object(
                ext4_root, "_import_frico_xr_monado_diag", return_value=monado
            ),
            patch.object(
                ext4_root,
                "_load_composed_driver_manifest",
                return_value=(base, delta, combined),
            ),
        ):
            output = io.StringIO()
            with redirect_stdout(output):
                self.assertEqual(cli.main(args), 0)
            result = json.loads(output.getvalue())
            self.assertEqual(
                {
                    item["path"]
                    for item in result["verified_inputs"]
                    if item["role"] == "xr_driver_package"
                },
                {str(self.driver), str(self.service)},
            )
            image = self.root / "unbuilt.ext4"
            with (
                patch.object(ext4_root, "JOINT_TARGET_KEY_CHECKS", ()),
                patch.object(
                    ext4_root, "_collect_vm_supplemental_entries", return_value=([], {})
                ),
                patch.object(ext4_root, "extract_allowlisted_entries", return_value=[]),
                patch.object(
                    ext4_root,
                    "reconcile_driver_entries_with_target",
                    side_effect=stop_at_merge,
                ),
                self.assertRaisesRegex(
                    ext4_root.Ext4RootError, "stop before assembling"
                ),
            ):
                ext4_root.build_ext4_rootfs(
                    load_manifest(DEFAULT_MANIFEST_PATH),
                    self.inputs,
                    image,
                    work_dir=self.root / "vm-work",
                    enable_xr=True,
                    steamframe=True,
                    init_path=ext4_root.STEAMFRAME_INIT_PATH,
                    xr_probe_bin=probe,
                    xr_mock_runtime=probe,
                    xr_driver_probe_bin=probe,
                )
            self.assertFalse(image.exists())
            self.service.write_bytes(b"x" * len(self.service_bytes))
            output = io.StringIO()
            with redirect_stdout(output):
                self.assertEqual(cli.main(args), 2)
            self.assertIn(
                "Driver closure: SHA-256 mismatch",
                json.loads(output.getvalue())["errors"][0],
            )
