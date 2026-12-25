# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Synthetic archive and lock tests using the provisioned paired Rust engine."""

from __future__ import annotations

from collections.abc import Generator, Iterator, Mapping, Sequence
from contextlib import AbstractContextManager, contextmanager
import hashlib
import io
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
from types import ModuleType, SimpleNamespace
from typing import TYPE_CHECKING, Any, BinaryIO
import unittest
from unittest.mock import patch

if TYPE_CHECKING:
    from frico_xr_driver._smoke_manifest import DriverClosureManifest

    from frico_system._file_integrity import FileCheck, FileDigest, IntegrityError

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import _monado_verified_inputs as verified_inputs
import real_monado_openxr_diag as client
import real_monado_service_diag as service


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class MonadoInputsTest(unittest.TestCase):
    def setUp(self) -> None:
        scratch = tempfile.TemporaryDirectory(prefix="frico-monado-fixture-")
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.archives = self.root / "archives"
        self.archives.mkdir()
        self.work = self.root / "scratch"
        self.work.mkdir()

    def _archive(
        self, name: str, members: dict[str, bytes], *, license_id: str = "MIT"
    ) -> dict[str, Any]:
        tar = io.BytesIO()
        with tarfile.open(fileobj=tar, mode="w") as archive:
            for rel, contents in {
                ".PKGINFO": f"license = {license_id}\n".encode(),
                **members,
            }.items():
                entry = tarfile.TarInfo(rel)
                entry.size = len(contents)
                archive.addfile(entry, io.BytesIO(contents))
        filename = f"{name}.pkg.tar.zst"
        body = subprocess.run(
            ["zstd", "-q", "-c"], input=tar.getvalue(), capture_output=True, check=True
        ).stdout
        (self.archives / filename).write_bytes(body)
        return {
            "name": name,
            "filename": filename,
            "size": len(body),
            "sha256": _sha256(body),
            "repo": "core",
            "extract_files": list(members),
            "pin_source": "synthetic",
        }

    def _client_pins(
        self, packages: list[dict[str, Any]], lock: bytes = b"", **members: bytes
    ) -> dict[str, Any]:
        return {
            "packages": packages,
            "pin_references": {"overpressure_packages_lock": {"sha256": _sha256(lock)}},
            "expected_member_digests": {
                name: {"sha256": _sha256(data)} for name, data in members.items()
            },
        }

    def test_client_uses_snapshot_after_archive_replacement(self) -> None:
        member = "usr/lib/client.so"
        pkg = self._archive("client", {member: b"verified client payload"})
        pins = self._client_pins([pkg], **{member: b"verified client payload"})
        extract = client._extract_allowlisted_from_pkg

        def replace_before_extract(
            pkg_path: Path,
            allow_files: set[str],
            verified: BinaryIO,
        ) -> tuple[list[str], dict[str, tuple[str, bytes | str]]]:
            path = self.archives / pkg["filename"]
            path.unlink()
            os.mkfifo(path)
            return extract(pkg_path, allow_files, verified)

        with (
            patch.object(client, "resolve_diagnostic_pins", return_value=pins),
            patch.object(
                client,
                "_extract_allowlisted_from_pkg",
                side_effect=replace_before_extract,
            ),
        ):
            report, files = client.verify_inputs_dir(
                self.archives, scratch_dir=self.work
            )
        self.assertEqual(report["verified_packages"][0]["sha256"], pkg["sha256"])
        self.assertEqual(files[member], ("file", b"verified client payload"))
        self.assertEqual(list(self.work.iterdir()), [])

    def test_refuses_archive_changed_between_precheck_and_snapshot(self) -> None:
        pkg = self._archive("client", {"usr/lib/client.so": b"payload"})
        pins = self._client_pins([pkg])
        snapshot = verified_inputs.package_snapshot

        def replace_then_verify(
            path: Path,
            digest: verified_inputs.PackageDigest,
            directory: Path,
        ) -> AbstractContextManager[verified_inputs.PackageSnapshot]:
            path.write_bytes(b"unverified content")
            return snapshot(path, digest, directory)

        with (
            patch.object(client, "resolve_diagnostic_pins", return_value=pins),
            patch.object(
                verified_inputs, "package_snapshot", side_effect=replace_then_verify
            ),
            patch.object(client, "_extract_allowlisted_from_pkg") as extract,
            self.assertRaisesRegex(client.DiagError, "SHA-256 mismatch"),
        ):
            client.verify_inputs_dir(self.archives, scratch_dir=self.work)
        extract.assert_not_called()

    def test_client_refusals_preserve_size_pin_and_file_type_diagnoses(self) -> None:
        pkg = self._archive("client", {"usr/lib/client.so": b"payload"})
        path = self.archives / pkg["filename"]
        original = path.read_bytes()
        for case, diagnosis in (
            ("wrong size and digest", "size mismatch"),
            ("wrong digest", "SHA-256 mismatch"),
            ("symlink", "Too many levels of symbolic links"),
            ("FIFO", "non-regular file"),
            ("oversized", "exceeds size limit"),
        ):
            with self.subTest(case=case):
                path.unlink()
                pin = dict(pkg)
                if case == "wrong size and digest":
                    path.write_bytes(b"short")
                elif case == "wrong digest":
                    path.write_bytes(bytes(len(original)))
                elif case == "symlink":
                    target = self.root / "target"
                    target.write_bytes(original)
                    path.symlink_to(target)
                elif case == "FIFO":
                    os.mkfifo(path)
                else:
                    with path.open("wb") as stream:
                        stream.truncate(verified_inputs.MAX_PACKAGE_BYTES + 1)
                with (
                    patch.object(
                        client,
                        "resolve_diagnostic_pins",
                        return_value=self._client_pins([pin]),
                    ),
                    patch.object(client, "_extract_allowlisted_from_pkg") as extract,
                    self.assertRaisesRegex(client.DiagError, diagnosis),
                ):
                    client.verify_inputs_dir(self.archives, scratch_dir=self.work)
                extract.assert_not_called()

    def test_client_checks_packages_in_order_and_keeps_member_policies(self) -> None:
        member = "usr/lib/shared.so"
        first = self._archive("first", {member: b"first"}, license_id="nonfree")
        second = self._archive("second", {member: b"second"})
        with (
            patch.object(
                client,
                "resolve_diagnostic_pins",
                return_value=self._client_pins([first, {**second, "sha256": "0" * 64}]),
            ),
            self.assertRaisesRegex(client.DiagError, "first.*non-allowlisted license"),
        ):
            client.verify_inputs_dir(self.archives, scratch_dir=self.work)
        first = self._archive("first", {member: b"first"})
        with (
            patch.object(
                client,
                "resolve_diagnostic_pins",
                return_value=self._client_pins([first, second]),
            ),
            self.assertRaisesRegex(client.DiagError, "Duplicate extracted member"),
        ):
            client.verify_inputs_dir(self.archives, scratch_dir=self.work)

    def test_lock_symlink_grammar_and_changed_source(self) -> None:
        pkg = self._archive("client", {"usr/lib/client.so": b"payload"})
        filename = pkg["filename"]
        zeros = "0" * 64
        raw = (
            f"# comment\r\nignored malformed line\r\n{zeros} {filename}\n"
            f"{pkg['sha256']} {filename} trailing comment fields\n"
            f"{zeros} ./literal\n"
        ).encode()
        lock = self.root / "packages.lock"
        target = self.root / "lock-target"
        target.write_bytes(raw)
        lock.symlink_to(target)
        verifier = verified_inputs._artifact_verifier()
        from frico_system import _file_integrity

        check_files = _file_integrity.check_files

        def replace_original(
            checks: Sequence[FileCheck],
        ) -> Iterator[FileDigest | IntegrityError]:
            if checks[0].path.name == lock.name:
                target.write_bytes(b"changed after reading")
            return check_files(checks)

        with patch.object(verifier, "check_files", side_effect=replace_original):
            entries = client._parse_packages_lock(
                lock, _sha256(raw), scratch_dir=self.work
            )
        self.assertEqual(entries, {filename: pkg["sha256"], "./literal": zeros})
        target.write_bytes(raw)
        with patch.object(
            client,
            "resolve_diagnostic_pins",
            return_value=self._client_pins([pkg], raw),
        ):
            report, _ = client.verify_inputs_dir(
                self.archives, packages_lock=lock, scratch_dir=self.work
            )
        self.assertTrue(report["packages_lock_verified"])
        with self.assertRaisesRegex(client.DiagError, "packages.lock SHA-256 mismatch"):
            client._parse_packages_lock(lock, zeros, scratch_dir=self.work)
        with target.open("wb") as stream:
            stream.truncate(client._MAX_LOCK_FILE_BYTES + 1)
        with self.assertRaisesRegex(client.DiagError, "exceeds size limit"):
            client._parse_packages_lock(lock, zeros, scratch_dir=self.work)
        target.unlink()
        os.mkfifo(target)
        with self.assertRaisesRegex(client.DiagError, "not a regular file"):
            client._parse_packages_lock(lock, zeros, scratch_dir=self.work)

    def test_missing_engine_fails_closed(self) -> None:
        pkg = self._archive("client", {"usr/lib/client.so": b"payload"})
        with (
            patch.dict(
                os.environ, {"FRICO_RS_BIN": str(self.root / "missing" / "frico-rs")}
            ),
            patch.object(
                client, "resolve_diagnostic_pins", return_value=self._client_pins([pkg])
            ),
            patch.object(client, "_extract_allowlisted_from_pkg") as extract,
            self.assertRaisesRegex(
                client.DiagError, "Rust artifact engine is unavailable"
            ),
        ):
            client.verify_inputs_dir(self.archives, scratch_dir=self.work)
        extract.assert_not_called()

    @contextmanager
    def _service_fixture(
        self, *, bad_lock: bool = False
    ) -> Generator[tuple[ModuleType, dict[str, Any], Path], None, None]:
        driver_member = "usr/lib/libxcb.so.1"
        client_member = "usr/lib/client.so"
        extra_member = "usr/lib/libxcb-dri3.so.0"
        icd_members = {rel: b"verified ICD" for rel in service.LAVAPIPE_ICD_FILES}
        xcb = self._archive(
            "libxcb",
            {
                driver_member: b"verified driver",
                client_member: b"verified client",
                extra_member: b"verified delta",
            },
        )
        vulkan = self._archive("vulkan-swrast", icd_members)
        packages = [xcb, vulkan]
        lock_sha = "0" * 64 if bad_lock else xcb["sha256"]
        lock_bytes = f"{lock_sha} {xcb['filename']}\n".encode()
        lock = self.root / "packages.lock"
        lock.write_bytes(lock_bytes)
        pins = {
            "packages": packages,
            "overpressure_packages_lock": {"sha256": _sha256(lock_bytes)},
            "lavapipe_delta_packages": ["vulkan-swrast"],
            "conflict_resolutions": {},
        }
        client_pins = self._client_pins(
            [{**xcb, "extract_files": [client_member]}],
            lock_bytes,
            **{client_member: b"verified client"},
        )
        driver = service._import_driver_smoke()
        package = SimpleNamespace(**{**xcb, "extract_files": (driver_member,)})
        manifest = SimpleNamespace(
            name="synthetic", packages=[package], expected_member_digests={}
        )
        with (
            patch.object(service, "resolve_service_closure_pins", return_value=pins),
            patch.object(client, "resolve_diagnostic_pins", return_value=client_pins),
            patch.object(driver, "load_manifest"),
            patch.object(driver, "load_service_basalt_delta"),
            patch.object(
                driver, "compose_service_basalt_manifest", return_value=manifest
            ),
        ):
            yield driver, pins, lock

    def test_service_uses_verified_bytes_for_all_three_layers(self) -> None:
        base, icd = self.root / "base", self.root / "icd"
        with self._service_fixture() as (driver, _, lock):
            from frico_xr_driver.smoke import stage_verified_sysroot

            def replace_sources(
                manifest: DriverClosureManifest,
                pkg_dir: Path,
                sysroot_dir: Path,
            ) -> Mapping[str, object]:
                for path in self.archives.iterdir():
                    path.write_bytes(b"invalid replacement")
                lock.unlink()
                return stage_verified_sysroot(manifest, pkg_dir, sysroot_dir)

            with patch.object(
                driver, "stage_verified_sysroot", side_effect=replace_sources
            ):
                report = service.verify_and_stage_service_inputs(
                    self.archives, base, icd, packages_lock=lock, scratch_dir=self.work
                )
        self.assertEqual(report["verified_package_count"], 2)
        self.assertTrue(report["packages_lock_verified"])
        self.assertEqual(
            (base / "usr/lib/libxcb.so.1").read_bytes(), b"verified driver"
        )
        self.assertEqual((base / "usr/lib/client.so").read_bytes(), b"verified client")
        self.assertEqual(
            (base / "usr/lib/libxcb-dri3.so.0").read_bytes(), b"verified delta"
        )
        for rel in service.LAVAPIPE_ICD_FILES:
            self.assertEqual((icd / rel).read_bytes(), b"verified ICD")
        self.assertEqual(list(self.work.iterdir()), [])

    def test_service_prechecks_later_archive_and_lock_before_extraction(self) -> None:
        with self._service_fixture(bad_lock=True) as (driver, pins, lock):
            pins["packages"][1]["sha256"] = "0" * 64
            with patch.object(driver, "stage_verified_sysroot") as stage:
                for lock_arg, error in (
                    (lock, "libxcb.*packages.lock mismatch"),
                    (None, "vulkan-swrast.*SHA-256 mismatch"),
                ):
                    with self.assertRaisesRegex(service.ServiceDiagError, error):
                        service.verify_and_stage_service_inputs(
                            self.archives,
                            self.root / "base",
                            self.root / "icd",
                            packages_lock=lock_arg,
                            scratch_dir=self.work,
                        )
                stage.assert_not_called()


if __name__ == "__main__":
    unittest.main()
