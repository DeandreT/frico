# SPDX-License-Identifier: MIT
"""Synthetic compatibility checks against the actual paired Rust verifier."""

from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

from tests.backup_fixtures import _write_synthetic_snapshot

from frico import _engine, backup
from frico._backup_engine import ArchiveKind
from frico._engine import (
    EngineSpec,
    EngineUnavailable,
    VerifyArchiveAt,
    VerifyExportReadbackAt,
    _pinned_engine,
    run_engine,
)
from frico.adb import SafetyStopError


class BackupEngineTests(unittest.TestCase):
    def test_strict_json_and_expected_format_through_real_engine(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source"
            (source / "DCIM").mkdir(parents=True)
            (source / "DCIM" / "asset.fixture").write_bytes(b"test")
            archive = root / "backup"
            created = backup.create_backup(from_export=source, dest=archive)
            report = backup.verify_backup(archive)
            for key in (
                "source_kind",
                "target_identity",
                "file_count",
                "total_bytes",
                "folder_summary",
            ):
                self.assertEqual(report[key], created[key])
            self.assertEqual(report["schema_version"], "frico.backup.v1")
            self.assertEqual(report["operation"], "verify")
            self.assertNotIn("asset.fixture", json.dumps(report))
            manifest = archive / backup.MANIFEST_FILENAME
            original = manifest.read_text(encoding="utf-8")
            for raw in (
                original.replace('"file_count": 1', '"file_count": 1.0', 1),
                original.replace('"total_bytes": 4', '"total_bytes": 4.0', 1),
                original.replace('"total_bytes": 4', '"total_bytes": true', 1),
                original.replace('"size": 4', '"size": 4.0', 1),
                '{"file_count":1,' + original[1:],
            ):
                self.assertNotEqual(raw, original)
                manifest.write_text(raw, encoding="utf-8")
                with self.assertRaises(SafetyStopError) as raised:
                    backup.verify_backup(archive)
                self.assertEqual(raised.exception.code, "BACKUP_MANIFEST_INVALID")
            manifest.write_text(original, encoding="utf-8")
            with self.assertRaises(SafetyStopError) as wrong_snapshot:
                backup.verify_shared_snapshot(archive)
            self.assertEqual(wrong_snapshot.exception.code, "SNAPSHOT_MANIFEST_MISSING")
            _write_synthetic_snapshot(root / "snapshot", {"data.fixture": b"test"})
            with self.assertRaises(SafetyStopError) as wrong_backup:
                backup.verify_backup(root / "snapshot")
            self.assertEqual(wrong_backup.exception.code, "BACKUP_MANIFEST_MISSING")

    def test_no_engine_fallback_and_no_untrusted_metadata_echo(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source"
            (source / "DCIM").mkdir(parents=True)
            (source / "DCIM" / "asset.fixture").write_bytes(b"test")
            archive = root / "backup"
            backup.create_backup(from_export=source, dest=archive)
            manifest = archive / backup.MANIFEST_FILENAME
            raw = json.loads(manifest.read_text(encoding="utf-8"))
            raw["source_kind"] = "PRIVATE_SCOPE_SENTINEL"
            raw["target_identity"] = {
                "status": "PRIVATE_SCOPE_SENTINEL",
                "matched_signals": [],
            }
            manifest.write_text(json.dumps(raw), encoding="utf-8")
            report = backup.verify_backup(archive)
            self.assertIsNone(report["source_kind"])
            self.assertIsNone(report["target_identity"])
            self.assertNotIn("PRIVATE_SCOPE_SENTINEL", json.dumps(report))
            exported = backup.export_backup(archive, dest=root / "metadata-export")
            self.assertIsNone(exported["source_kind"])
            self.assertNotIn("PRIVATE_SCOPE_SENTINEL", json.dumps(exported))
            with mock.patch.dict(os.environ, {"FRICO_RS_BIN": str(root / "frico-rs")}):
                with self.assertRaises(SafetyStopError) as missing:
                    backup.verify_backup(archive)
                self.assertEqual(missing.exception.code, "BACKUP_ENGINE_UNAVAILABLE")
                with self.assertRaises(SafetyStopError) as export_missing:
                    backup.export_backup(archive, dest=root / "export")
                self.assertEqual(
                    export_missing.exception.code, "BACKUP_ENGINE_UNAVAILABLE"
                )
                self.assertFalse((root / "export").exists())

            fake = root / "frico-rs"
            fake.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            fake.chmod(0o700)
            with mock.patch.dict(os.environ, {"FRICO_RS_BIN": str(fake)}):
                with (
                    mock.patch.object(
                        subprocess,
                        "Popen",
                        side_effect=AssertionError("script was started"),
                    ),
                    self.assertRaises(SafetyStopError) as script,
                ):
                    backup.export_backup(archive, dest=root / "export")
                self.assertEqual(script.exception.code, "BACKUP_ENGINE_UNAVAILABLE")
                shutil.copyfile("/usr/bin/true", fake)
                with (
                    mock.patch.object(
                        subprocess, "Popen", wraps=subprocess.Popen
                    ) as starts,
                    self.assertRaises(SafetyStopError) as incompatible,
                ):
                    backup.export_backup(archive, dest=root / "export")
                self.assertEqual(
                    incompatible.exception.code, "BACKUP_ENGINE_UNAVAILABLE"
                )
                starts.assert_called_once()
                self.assertEqual(len(starts.call_args.kwargs["pass_fds"]), 1)
                self.assertFalse((root / "export").exists())

    def test_export_uses_verified_payload_after_source_path_is_replaced(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            archive, relocated = root / "source", root / "moved"
            _write_synthetic_snapshot(archive, {"file.fixture": b"verified bytes"})
            disk_check = backup._require_sufficient_disk_space

            def replace_path(
                parent: Path | int, *, payload_bytes: int
            ) -> dict[str, int | bool]:
                self.assertIsInstance(parent, int)
                archive.rename(relocated)
                _write_synthetic_snapshot(
                    archive, {"file.fixture": b"replacement bytes"}
                )
                return disk_check(parent, payload_bytes=payload_bytes)

            with mock.patch.object(
                backup, "_require_sufficient_disk_space", side_effect=replace_path
            ):
                result = backup.export_shared_snapshot(archive, dest=root / "export")
            self.assertTrue(result["readback_verified"])
            self.assertEqual(
                (root / "export/file.fixture").read_bytes(), b"verified bytes"
            )
            self.assertEqual(
                (archive / "files/file.fixture").read_bytes(), b"replacement bytes"
            )

    def test_export_refuses_replaced_output_without_deleting_it(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            archive, destination, moved = (
                root / "source",
                root / "destination",
                root / "moved",
            )
            _write_synthetic_snapshot(archive, {"file.fixture": b"verified bytes"})
            readback = backup._verify_export_readback_at

            def swap_after_readback(
                kind: ArchiveKind,
                root_fd: int,
                output_fd: int,
                source: tuple[int, int],
                digest: str,
            ) -> dict[str, int]:
                checked = readback(kind, root_fd, output_fd, source, digest)
                destination.rename(moved)
                destination.mkdir(mode=0o700)
                (destination / "keep.fixture").write_bytes(b"unrelated")
                return checked

            with (
                mock.patch.object(
                    backup,
                    "_verify_export_readback_at",
                    side_effect=swap_after_readback,
                ),
                self.assertRaises(SafetyStopError) as raised,
            ):
                backup.export_shared_snapshot(archive, dest=destination)
            self.assertEqual(raised.exception.code, "EXPORT_VERIFICATION_FAILED")
            self.assertEqual((destination / "keep.fixture").read_bytes(), b"unrelated")
            self.assertEqual(list(moved.iterdir()), [])

    def test_replacement_at_either_directory_check_fails_closed(self) -> None:
        for gate in ("archive", "readback"):
            for replaced in ("manifest", "payload"):
                with (
                    self.subTest(gate=gate, replaced=replaced),
                    tempfile.TemporaryDirectory() as temporary,
                ):
                    self._check_replacement(Path(temporary), gate, replaced)

    def _check_replacement(self, root: Path, gate: str, replaced: str) -> None:
        archive, output = root / "archive", root / "output"
        _write_synthetic_snapshot(archive, {"file.fixture": b"verified bytes"})
        manifest = archive / backup.SNAPSHOT_MANIFEST_FILENAME
        digest = hashlib.sha256(manifest.read_bytes()).hexdigest()

        def swap() -> None:
            if replaced == "manifest":
                new = archive / "new-manifest"
                new.write_bytes(manifest.read_bytes() + b" ")
                new.chmod(0o600)
                new.replace(manifest)
            else:
                payload = archive / "files"
                payload.rename(root / "original-payload")
                payload.mkdir(mode=0o700)

        archive_at = backup._verify_archive_at
        readback = backup._verify_export_readback_at

        def check_archive(
            kind: ArchiveKind,
            root_fd: int,
            payload_fd: int,
            fingerprint: str,
            count: int,
            size: int,
        ) -> None:
            if gate == "archive":
                swap()
            archive_at(kind, root_fd, payload_fd, fingerprint, count, size)

        def check_readback(
            kind: ArchiveKind,
            root_fd: int,
            output_fd: int,
            source: tuple[int, int],
            fingerprint: str,
        ) -> dict[str, int]:
            if gate == "readback":
                swap()
            return readback(kind, root_fd, output_fd, source, fingerprint)

        with (
            mock.patch.object(backup, "_verify_archive_at", side_effect=check_archive),
            mock.patch.object(
                backup, "_verify_export_readback_at", side_effect=check_readback
            ),
            self.assertRaises(SafetyStopError) as caught,
        ):
            backup.export_shared_snapshot(archive, dest=output)
        self.assertEqual(caught.exception.code, "SNAPSHOT_TAMPER_DETECTED")
        self.assertNotIn(digest, json.dumps(caught.exception.to_dict()))
        self.assertFalse(output.exists())

    def test_directory_roles_rejected_by_python_and_native_bridge(self) -> None:
        arguments = ("--format", "json", "device", "python-v1")
        format_name = "owner_shared_snapshot_v1"
        with tempfile.TemporaryDirectory() as temporary, ExitStack() as stack:
            archive = Path(temporary) / "archive"
            _write_synthetic_snapshot(archive, {"file.fixture": b"bytes"})
            manifest = archive / backup.SNAPSHOT_MANIFEST_FILENAME
            root = os.open(archive, os.O_RDONLY | os.O_DIRECTORY)
            stack.callback(os.close, root)
            alias = os.dup(root)
            stack.callback(os.close, alias)
            file = os.open(manifest, os.O_RDONLY)
            stack.callback(os.close, file)
            path_only = os.open(archive / "files", os.O_DIRECTORY | os.O_PATH)
            stack.callback(os.close, path_only)
            digest = hashlib.sha256(manifest.read_bytes()).hexdigest()

            for invalid in (0, 999_999, root, alias, file, path_only):
                with (
                    self.subTest(fd=invalid),
                    mock.patch.object(subprocess, "Popen") as starts,
                ):
                    with self.assertRaises(EngineUnavailable):
                        run_engine(
                            arguments,
                            timeout=1,
                            output_limit=4096,
                            directory_verification=VerifyArchiveAt(
                                format_name, root, invalid, digest
                            ),
                        )
                    starts.assert_not_called()

            executable = stack.enter_context(_pinned_engine(EngineSpec.FRICO_RS))
            for invalid in (1, 999_999, root, alias, file, path_only):
                with self.subTest(native_fd=invalid):
                    request = {
                        "operation": "verify_archive_at",
                        "inputs": {
                            "format": format_name,
                            "archive_root": root,
                            "archive_payload": invalid,
                            "manifest_sha256": digest,
                        },
                    }
                    fds = (executable, root)
                    if invalid in (alias, file, path_only):
                        fds += (invalid,)
                    result = subprocess.run(
                        ("frico-rs", *arguments),
                        executable=f"/proc/self/fd/{executable}",
                        pass_fds=fds,
                        env={"LC_ALL": "C"},
                        capture_output=True,
                        input=json.dumps(request).encode("utf-8"),
                        check=False,
                        timeout=5,
                    )
                    self.assertEqual(result.returncode, 2)
                    self.assertEqual(
                        json.loads(result.stdout)["stop_code"],
                        "INVALID_BACKUP_DIRECTORY_FDS",
                    )
                    self.assertNotIn(digest.encode(), result.stdout + result.stderr)

    def test_directory_transport_rejects_other_roles_commands_and_raw_payload(
        self,
    ) -> None:
        bridge = ("--format", "json", "device", "python-v1")
        format_name = "owner_shared_snapshot_v1"
        digest = "0" * 64
        for request in (
            VerifyArchiveAt(format_name, 3, 4, digest),
            VerifyExportReadbackAt(format_name, 3, 4, 1, 2, digest),
        ):
            for spec, arguments, raw in (
                (EngineSpec.BOOT_IMAGE, bridge, None),
                (EngineSpec.FRICO_RS, ("--format", "json", "backup", "verify"), None),
                (EngineSpec.FRICO_RS, (*bridge, "extra"), None),
                (EngineSpec.FRICO_RS, bridge, b'{"operation":"probe"}'),
                (EngineSpec.FRICO_RS, bridge, b""),
            ):
                with (
                    self.subTest(
                        request=type(request).__name__,
                        spec=spec,
                        arguments=arguments,
                        raw=raw,
                    ),
                    mock.patch.object(_engine, "_directory_request") as descriptors,
                    mock.patch.object(_engine, "_pinned_engine") as pairing,
                    mock.patch.object(subprocess, "Popen") as launches,
                    self.assertRaises(EngineUnavailable),
                ):
                    run_engine(
                        arguments,
                        spec=spec,
                        payload=raw,
                        timeout=1,
                        output_limit=4096,
                        directory_verification=request,
                    )
                descriptors.assert_not_called()
                pairing.assert_not_called()
                launches.assert_not_called()

    def test_boot_image_role_has_separate_pairing_and_executable_only(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            frico_bin, boot_bin = root / "frico-rs", root / "boot-image"
            shutil.copyfile("/usr/bin/false", frico_bin)
            shutil.copyfile("/usr/bin/true", boot_bin)
            frico_bin.chmod(0o700)
            boot_bin.chmod(0o700)
            with (
                mock.patch.dict(
                    os.environ,
                    {
                        "FRICO_RS_BIN": str(frico_bin),
                        "FRICO_BOOT_IMAGE_BIN": str(boot_bin),
                    },
                ),
                mock.patch.object(
                    subprocess, "Popen", wraps=subprocess.Popen
                ) as starts,
            ):
                self.assertEqual(
                    run_engine(
                        ("--help",),
                        spec=EngineSpec.BOOT_IMAGE,
                        timeout=5,
                        output_limit=4096,
                    ).returncode,
                    0,
                )
                self.assertEqual(
                    run_engine(("--help",), timeout=5, output_limit=4096).returncode, 1
                )
                self.assertEqual(
                    [call.args[0] for call in starts.call_args_list],
                    [
                        ("boot-image", "--help"),
                        ("frico-rs", "--help"),
                    ],
                )
                self.assertEqual(
                    [len(call.kwargs["pass_fds"]) for call in starts.call_args_list],
                    [1, 1],
                )
                starts.reset_mock()
                with (
                    mock.patch.dict(
                        os.environ, {"FRICO_BOOT_IMAGE_BIN": str(frico_bin)}
                    ),
                    self.assertRaises(EngineUnavailable),
                ):
                    run_engine(
                        ("--help",),
                        spec=EngineSpec.BOOT_IMAGE,
                        timeout=5,
                        output_limit=4096,
                    )
                starts.assert_not_called()

    def test_directory_probe_and_run_keep_the_same_frozen_arguments_and_executable(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary, ExitStack() as stack:
            archive = Path(temporary) / "archive"
            _write_synthetic_snapshot(archive, {"file.fixture": b"bytes"})
            root_fd = os.open(archive, os.O_RDONLY | os.O_DIRECTORY)
            stack.callback(os.close, root_fd)
            payload_fd = os.open(archive / "files", os.O_RDONLY | os.O_DIRECTORY)
            stack.callback(os.close, payload_fd)
            manifest = archive / backup.SNAPSHOT_MANIFEST_FILENAME
            digest = hashlib.sha256(manifest.read_bytes()).hexdigest()
            arguments = ["--format", "json", "device", "python-v1"]
            expected_argv = ("frico-rs", *arguments)
            real_request = _engine._directory_request

            def mutate_arguments(
                request: VerifyArchiveAt | VerifyExportReadbackAt,
            ) -> tuple[bytes, tuple[int, int]]:
                arguments[:] = ["backup", "verify"]
                return real_request(request)

            with (
                mock.patch.object(
                    _engine, "_directory_request", side_effect=mutate_arguments
                ),
                mock.patch.object(
                    subprocess, "Popen", wraps=subprocess.Popen
                ) as starts,
            ):
                result = run_engine(
                    arguments,
                    timeout=5,
                    output_limit=4096,
                    directory_verification=VerifyArchiveAt(
                        "owner_shared_snapshot_v1", root_fd, payload_fd, digest
                    ),
                )
            self.assertEqual(result.returncode, 0)
            self.assertEqual(json.loads(result.stdout)["result"]["status"], "verified")
            self.assertEqual(starts.call_count, 2)
            probe, check = starts.call_args_list
            self.assertEqual(probe.args[0], expected_argv)
            self.assertEqual(check.args[0], expected_argv)
            self.assertEqual(probe.kwargs["executable"], check.kwargs["executable"])
            (executable_fd,) = probe.kwargs["pass_fds"]
            self.assertEqual(
                check.kwargs["pass_fds"], (executable_fd, root_fd, payload_fd)
            )
            self.assertNotIn(digest.encode(), result.stdout)
