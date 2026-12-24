# SPDX-License-Identifier: MIT
"""Synthetic black-box cases for the offline backup authoring transaction."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from frico import _backup_author as author
from frico import backup
from frico._engine import EngineResult
from frico.adb import SafetyStopError
from frico.cli import main


def _fixture(root: Path) -> tuple[Path, dict[str, bytes]]:
    source = root / "source-private-sentinel"
    files = {
        "DCIM/Camera/image-private-sentinel": b"\0ordinary\0bytes\xff",
        "Documents/\u00e9-private-sentinel": b"",
        "download/two/private-sentinel": b"x" * 65537,
        "download/other/private-sentinel": b"last",
    }
    for rel, data in files.items():
        path = source / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    skipped = source / "Android" / "data"
    skipped.mkdir(parents=True)
    (skipped / "excluded-private-sentinel").write_bytes(b"excluded")
    (source / "extra-private-sentinel").symlink_to(skipped)
    return source, files


def _cli(args: list[str]) -> tuple[int, str, str]:
    output, errors = io.StringIO(), io.StringIO()
    with redirect_stdout(output), redirect_stderr(errors):
        status = main(args)
    return status, output.getvalue(), errors.getvalue()


class BackupAuthorTests(unittest.TestCase):
    def test_plan_without_dest_never_looks_at_destination(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source, files = _fixture(root)
            with (
                patch.object(backup, "_validate_new_dest_readonly") as preflight,
                patch.object(backup, "_get_free_bytes") as space,
                patch.object(backup, "_create_exclusive_private_dest") as create,
            ):
                result = backup.plan_backup(from_export=source)
            preflight.assert_not_called()
            space.assert_not_called()
            create.assert_not_called()
            self.assertEqual(result["operation"], "plan")
            self.assertTrue(result["dry_run"])
            self.assertTrue(result["ready_for_backup"])
            self.assertIsNone(result["destination_preflight"])
            self.assertEqual(result["excluded_top_level_count"], 2)
            self.assertEqual(result["total_bytes"], sum(map(len, files.values())))
            self.assertEqual(set(root.iterdir()), {source})
            self.assertNotIn("private-sentinel", json.dumps(result))

    def test_create_once_with_only_executable_fd_and_independent_readback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source, files = _fixture(root)
            target = root / "destination-private-sentinel"
            with (
                patch.object(
                    author.subprocess, "Popen", wraps=subprocess.Popen
                ) as launch,
                patch.object(
                    backup,
                    "_verify_backup_internal",
                    wraps=backup._verify_backup_internal,
                ) as readback,
            ):
                created = backup.create_backup(from_export=source, dest=target)
            launch.assert_called_once()
            call = launch.call_args
            assert call is not None
            self.assertEqual(call.args, (("frico-rs", "backup", "author-python-v1"),))
            self.assertEqual(len(call.kwargs["pass_fds"]), 1)
            self.assertEqual(call.kwargs["stderr"], subprocess.DEVNULL)
            self.assertEqual(call.kwargs["env"], {"LC_ALL": "C"})
            readback.assert_called_once()
            assert readback.call_args is not None
            self.assertIs(type(readback.call_args.kwargs["pinned_root_fd"]), int)
            self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o700)
            manifest = target / backup.MANIFEST_FILENAME
            self.assertEqual(stat.S_IMODE(manifest.stat().st_mode), 0o600)
            data = json.loads(manifest.read_bytes())
            self.assertEqual(data["schema_version"], "frico.backup.manifest.v1")
            self.assertEqual(data["source_kind"], "offline_export_dir")
            self.assertIsNone(data["target_identity"])
            self.assertEqual(data["coverage"], backup.backup_coverage_statement())
            self.assertEqual(
                data["files"],
                [
                    {
                        "relpath": rel,
                        "size": len(value),
                        "sha256": hashlib.sha256(value).hexdigest(),
                    }
                    for rel, value in sorted(files.items())
                ],
            )
            for directory, dirs, names in os.walk(target / "files"):
                self.assertEqual(stat.S_IMODE(Path(directory).stat().st_mode), 0o700)
                for name in names:
                    file = Path(directory) / name
                    self.assertEqual(stat.S_IMODE(file.stat().st_mode), 0o600)
                    self.assertEqual(file.stat().st_nlink, 1)
                    self.assertEqual(
                        file.read_bytes(),
                        files[file.relative_to(target / "files").as_posix()],
                    )
                self.assertNotIn("Android", dirs)
            self.assertTrue(created["readback_verified"])
            self.assertNotIn("private-sentinel", json.dumps(created))
            verified = backup.verify_backup(target)
            self.assertEqual(verified["folder_summary"], created["folder_summary"])

    def test_empty_exclusions_and_bad_source_entries(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "source-private-sentinel"
            source.mkdir()
            pictures = source / "Pictures"
            pictures.mkdir()
            target = root / "never-created"
            self.assertEqual(
                backup.plan_backup(from_export=source)["selection_status"], "empty"
            )
            with self.assertRaises(SafetyStopError) as stopped:
                backup.create_backup(from_export=source, dest=target)
            self.assertEqual(stopped.exception.code, "EMPTY_BACKUP_SELECTION")
            bad = pictures / "private-sentinel"
            for kind in ("symlink", "fifo"):
                if kind == "symlink":
                    bad.symlink_to(root / "unused")
                else:
                    os.mkfifo(bad)
                with self.assertRaises(SafetyStopError) as stopped:
                    backup.plan_backup(from_export=source)
                self.assertEqual(
                    stopped.exception.code, "UNSAFE_SYMLINK_OR_SPECIAL_FILE"
                )
                bad.unlink()
            (pictures / "bidi\u202e-private-sentinel").write_bytes(b"bad")
            with self.assertRaises(SafetyStopError) as stopped:
                backup.plan_backup(from_export=source)
            self.assertEqual(stopped.exception.code, "UNSAFE_FILENAME")
            if os.geteuid() != 0:
                (pictures / "bidi\u202e-private-sentinel").unlink()
                bad.write_bytes(b"unreadable")
                bad.chmod(0)
                plan = backup.plan_backup(from_export=source)
                self.assertEqual(plan["unreadable_count"], 1)
                self.assertFalse(plan["ready_for_backup"])
                with self.assertRaises(SafetyStopError) as stopped:
                    backup.create_backup(from_export=source, dest=target)
                self.assertEqual(stopped.exception.code, "SOURCE_UNREADABLE")
            self.assertFalse(target.exists())

    def test_invalid_destination_and_free_space_refusals(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source, _ = _fixture(root)
            target = root / "never-created"
            for dest, code in (
                (source / "overlap", "OVERLAPPING_PATHS"),
                (root / "missing" / "dest", "PATH_NOT_FOUND"),
                (root, "OVERLAPPING_PATHS"),
            ):
                with self.assertRaises(SafetyStopError) as stopped:
                    backup.create_backup(from_export=source, dest=dest)
                self.assertEqual(stopped.exception.code, code)
            with patch.object(backup, "_get_free_bytes", return_value=0):
                plan = backup.plan_backup(from_export=source, dest=target)
                self.assertFalse(plan["ready_for_backup"])
                self.assertFalse(plan["destination_preflight"]["disk_space_sufficient"])
                with self.assertRaises(SafetyStopError) as stopped:
                    backup.create_backup(from_export=source, dest=target)
                self.assertEqual(stopped.exception.code, "INSUFFICIENT_DISK_SPACE")
            with patch.object(
                backup, "_get_free_bytes", side_effect=OSError("private-sentinel")
            ):
                for command in (backup.plan_backup, backup.create_backup):
                    with self.assertRaises(SafetyStopError) as stopped:
                        command(from_export=source, dest=target)
                    self.assertEqual(stopped.exception.code, "DISK_SPACE_CHECK_FAILED")
                    self.assertNotIn(
                        "private-sentinel", json.dumps(stopped.exception.to_dict())
                    )
            self.assertFalse(target.exists())

    def test_worker_refuses_replacement_and_mutation_after_inventory(self) -> None:
        original = author.OfflineAuthor.write
        for mutation in ("same-size", "replacement", "new-directory-entry", "mode"):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                source, files = _fixture(root)
                path = source / next(iter(files))
                target = root / "never-committed"

                def change(
                    worker: author.OfflineAuthor,
                    dest: Path,
                    identity: os.stat_result,
                    date: str,
                    path: Path = path,
                    mutation: str = mutation,
                ) -> str:
                    old = path.stat()
                    if mutation == "same-size":
                        path.write_bytes(b"z" * old.st_size)
                        os.utime(path, ns=(old.st_atime_ns, old.st_mtime_ns))
                    elif mutation == "replacement":
                        replacement = path.with_name("replacement-private-sentinel")
                        replacement.write_bytes(path.read_bytes())
                        os.utime(replacement, ns=(old.st_atime_ns, old.st_mtime_ns))
                        replacement.replace(path)
                    elif mutation == "mode":
                        path.chmod(0o444)
                    else:
                        path.with_name("added-private-sentinel").write_bytes(b"new")
                    return original(worker, dest, identity, date)

                with (
                    patch.object(author.OfflineAuthor, "write", change),
                    self.assertRaises(SafetyStopError) as stopped,
                ):
                    backup.create_backup(from_export=source, dest=target)
                self.assertEqual(
                    stopped.exception.code, "SOURCE_MODIFIED_DURING_BACKUP"
                )
                self.assertFalse(target.exists())

    def test_replaced_destination_is_not_written_or_removed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source, _ = _fixture(root)
            target, moved = root / "destination", root / "moved-destination"
            original = author.OfflineAuthor.write

            def swap(
                worker: author.OfflineAuthor,
                dest: Path,
                identity: os.stat_result,
                date: str,
            ) -> str:
                dest.rename(moved)
                dest.mkdir(mode=0o700)
                (dest / "keep").write_bytes(b"keep")
                return original(worker, dest, identity, date)

            with (
                patch.object(author.OfflineAuthor, "write", swap),
                self.assertRaises(SafetyStopError) as stopped,
            ):
                backup.create_backup(from_export=source, dest=target)
            self.assertEqual(stopped.exception.code, "DESTINATION_WRITE_FAILED")
            self.assertEqual(list(moved.iterdir()), [])
            self.assertEqual(list(target.iterdir()), [target / "keep"])
            self.assertEqual((target / "keep").read_bytes(), b"keep")

    def test_leaf_open_failure_removes_only_the_fresh_directory(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source, _ = _fixture(root)
            target = root / "destination-private-sentinel"
            open_original = os.open

            def fail(
                path: str | bytes | Path,
                flags: int,
                mode: int = 0o777,
                *,
                dir_fd: int | None = None,
            ) -> int:
                if path == target.name and dir_fd is not None:
                    raise PermissionError("inject failure opening fresh leaf")
                return open_original(path, flags, mode, dir_fd=dir_fd)

            with (
                patch.object(os, "open", fail),
                self.assertRaises(SafetyStopError) as stopped,
            ):
                backup.create_backup(from_export=source, dest=target)
            self.assertEqual(stopped.exception.code, "DESTINATION_CREATE_FAILED")
            self.assertFalse(target.exists())
            self.assertTrue(source.is_dir())

    def test_worker_death_or_bad_readback_leaves_no_partial_archive(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source, files = _fixture(root)
            target = root / "never-committed"
            original = author.OfflineAuthor.write

            def kill(
                worker: author.OfflineAuthor,
                dest: Path,
                identity: os.stat_result,
                date: str,
            ) -> str:
                (dest / "partial").write_bytes(b"simulated partial write")
                worker._process.kill()
                worker._process.wait(timeout=5)
                return original(worker, dest, identity, date)

            with (
                patch.object(author.OfflineAuthor, "write", kill),
                self.assertRaises(SafetyStopError) as stopped,
            ):
                backup.create_backup(from_export=source, dest=target)
            self.assertEqual(stopped.exception.code, "BACKUP_ENGINE_UNAVAILABLE")
            self.assertFalse(target.exists())

            def corrupt(
                worker: author.OfflineAuthor,
                dest: Path,
                identity: os.stat_result,
                date: str,
            ) -> str:
                digest = original(worker, dest, identity, date)
                first = next(iter(files))
                (dest / "files" / first).write_bytes(b"!" * len(files[first]))
                return digest

            with (
                patch.object(author.OfflineAuthor, "write", corrupt),
                self.assertRaises(SafetyStopError) as stopped,
            ):
                backup.create_backup(from_export=source, dest=target)
            self.assertEqual(stopped.exception.code, "BACKUP_TAMPER_DETECTED")
            self.assertFalse(target.exists())

    def test_malformed_or_refused_worker_responses_are_controlled(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source, _ = _fixture(root)
            target = root / "never-committed"
            for body, code in (
                (
                    EngineResult(0, b'{"protocol":"private-sentinel"}\n'),
                    "BACKUP_ENGINE_UNAVAILABLE",
                ),
                (
                    EngineResult(
                        2,
                        b'{"protocol":"frico.backup.author.bridge.v1","status":"refused","code":"INSUFFICIENT_DISK_SPACE"}\n',
                    ),
                    "INSUFFICIENT_DISK_SPACE",
                ),
            ):

                def corrupt(
                    *_: object, stdout_sink: object, body: EngineResult = body
                ) -> EngineResult:
                    self.assertIsNone(stdout_sink)
                    (target / "partial").write_bytes(b"partial")
                    return body

                with (
                    patch.object(author, "_exchange", corrupt),
                    self.assertRaises(SafetyStopError) as stopped,
                ):
                    backup.create_backup(from_export=source, dest=target)
                self.assertEqual(stopped.exception.code, code)
                self.assertNotIn(
                    "private-sentinel", json.dumps(stopped.exception.to_dict())
                )
                self.assertFalse(target.exists())
            for raw in (
                b'{"protocol":"frico.backup.author.bridge.v1","protocol":"frico.backup.author.bridge.v1"}\n',
                b'{"protocol":"frico.backup.author.bridge.v1","status":"inventory","summary":{"file_count":true}}\n',
                b'{"protocol":"frico.backup.author.bridge.v1","status":"inventory","summary":{"file_count":1,"total_bytes":0,"folders":{"private-sentinel":{"file_count":1,"total_bytes":0}},"excluded_top_level_count":0,"unreadable_count":0}}\n',
            ):
                with (
                    patch.object(
                        author, "run_engine", return_value=EngineResult(0, raw)
                    ),
                    self.assertRaises(SafetyStopError) as stopped,
                ):
                    backup.plan_backup(from_export=source)
                self.assertEqual(stopped.exception.code, "BACKUP_ENGINE_UNAVAILABLE")
            with (
                patch.object(
                    author, "_preflight", side_effect=ValueError("private-sentinel")
                ),
                self.assertRaises(SafetyStopError) as stopped,
            ):
                backup.create_backup(from_export=source, dest=target)
            self.assertEqual(stopped.exception.code, "BACKUP_ENGINE_UNAVAILABLE")
            self.assertFalse(target.exists())

    def test_native_stdio_frame_limit_and_privacy(self) -> None:
        bad = (b"private-sentinel" * 8192) + b"\n"
        result = subprocess.run(
            [os.environ["FRICO_RS_BIN"], "backup", "author-python-v1"],
            input=bad,
            capture_output=True,
            check=False,
            timeout=5,
        )
        self.assertEqual((result.returncode, result.stderr), (2, b""))
        self.assertEqual(
            json.loads(result.stdout),
            {
                "protocol": "frico.backup.author.bridge.v1",
                "status": "refused",
                "code": "INVALID_BACKUP_AUTHOR_REQUEST",
            },
        )

    def test_help_and_controlled_cli_refusal_without_a_paired_binary(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source, _ = _fixture(root)
            target = root / "destination-private-sentinel"
            for binary in ("frico-rs", str(root / "frico-rs")):
                with patch.dict(os.environ, {"FRICO_RS_BIN": binary}):
                    help_output = io.StringIO()
                    with (
                        self.assertRaises(SystemExit) as help_exit,
                        redirect_stdout(help_output),
                    ):
                        main(["backup", "create", "--help"])
                    self.assertEqual(help_exit.exception.code, 0)
                    self.assertIn("--from-export", help_output.getvalue())
                    status, out, err = _cli(
                        [
                            "backup",
                            "create",
                            "--from-export",
                            str(source),
                            "--dest",
                            str(target),
                            "--format",
                            "json",
                        ]
                    )
                    self.assertEqual(status, 2)
                    self.assertEqual(
                        json.loads(out)["stop_code"], "BACKUP_ENGINE_UNAVAILABLE"
                    )
                    self.assertNotIn("private-sentinel", out + err)
                    self.assertFalse(target.exists())
            incompatible = root / "frico-rs"
            shutil.copyfile("/usr/bin/true", incompatible)
            incompatible.chmod(0o700)
            with patch.dict(os.environ, {"FRICO_RS_BIN": str(incompatible)}):
                with self.assertRaises(SafetyStopError) as stopped:
                    backup.create_backup(from_export=source, dest=target)
                self.assertEqual(stopped.exception.code, "BACKUP_ENGINE_UNAVAILABLE")
            self.assertFalse(target.exists())


if __name__ == "__main__":
    unittest.main()
