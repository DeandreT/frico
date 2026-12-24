# SPDX-License-Identifier: MIT
"""Power archive admission tests with fabricated members and an inert dry-run adapter."""

from __future__ import annotations

from collections.abc import Generator
from contextlib import AbstractContextManager, redirect_stderr, redirect_stdout
from dataclasses import replace
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
from tempfile import TemporaryDirectory
from typing import BinaryIO
import unittest
from unittest.mock import patch

import check_power_prereqs as power
import overlay_capture
from power_sandbox import DryRunProcessResult

from frico_system.integrity import FileCheck, IntegrityError, verified_package_snapshot

_MEMBERS = {
    name: f"fabricated inert helper {index}\n".encode()
    for index, name in enumerate(power.PICO4_POWER_STAGED_HELPER_SHA256)
}
_EXECUTABLES = {
    "pico4-fan": _MEMBERS["usr/bin/pico4-fan"],
    "battery-guard": _MEMBERS["usr/libexec/pico4/battery-guard"],
}
_PINNED = {name: hashlib.sha256(data).hexdigest() for name, data in _MEMBERS.items()}


def _package(path: Path) -> bytes:
    with tarfile.open(path, "w") as archive:
        for name, data in {
            ".PKGINFO": b"pkgname = pico4-power\ndepend = python\ndepend = systemd\n",
            **_MEMBERS,
        }.items():
            entry = tarfile.TarInfo(name)
            entry.size = len(data)
            archive.addfile(entry, io.BytesIO(data))
    return path.read_bytes()


def _cli(*args: str) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = power.main([*args, "--format", "json"])
    return code, out.getvalue(), err.getvalue()


class PowerArchiveIntakeTests(unittest.TestCase):
    def test_check_overlay_reads_same_snapshot_with_or_without_pins(self) -> None:
        with TemporaryDirectory() as temporary:
            source = Path(temporary) / "fabricated.tar"
            data = _package(source)
            selection = replace(
                power.CURATED_BY_NAME["pico4-power"],
                sha256=hashlib.sha256(data).hexdigest(),
            )
            decode = power._decompress_pkg_tar_bounded

            def swap_before_decode(path: Path, snapshot: BinaryIO) -> bytes:
                self.assertEqual(path, source)
                substitute = source.with_name("not-a-tar")
                substitute.write_bytes(b"this is not the verified archive")
                substitute.replace(source)
                return decode(path, snapshot)

            with patch.dict(power.CURATED_BY_NAME, {"pico4-power": selection}):
                for unpinned in (False, True):
                    with self.subTest(unpinned=unpinned):
                        source.write_bytes(data)
                        args = ["check-overlay", "--pkg", str(source)]
                        if unpinned:
                            args.append("--no-verify-hashes")
                        unchanged = _cli(*args)
                        with patch.object(
                            power,
                            "_decompress_pkg_tar_bounded",
                            side_effect=swap_before_decode,
                        ):
                            self.assertEqual(_cli(*args), unchanged)
                        code, raw, stderr = unchanged
                        self.assertEqual(
                            code, 0 if unpinned else 1, raw + stderr
                        )  # Inert helpers never match the real independent executable pins.
                        report = json.loads(raw)
                        package = report["observed"]["package"]
                        self.assertEqual(package["path"], str(source))
                        self.assertEqual(package["sha256"], selection.sha256)
                        self.assertEqual(package["member_count"], len(_MEMBERS))
                        self.assertEqual(
                            any(
                                "Pin verification skipped" in text
                                for text in report["warnings"]
                            ),
                            unpinned,
                        )

    def test_external_zstd_reads_verified_stdin_and_keeps_output_cap(self) -> None:
        codec = shutil.which("zstd") or "/usr/bin/zstd"
        if not os.access(codec, os.X_OK):
            self.skipTest("host zstd codec is not installed")
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "fabricated.pkg.tar.zst"
            raw = _package(root / "fabricated.tar")
            source.write_bytes(
                subprocess.run(
                    [codec, "-c"], input=raw, capture_output=True, check=True, timeout=5
                ).stdout
            )
            decode = power._decompress_pkg_tar_bounded

            def limited(path: Path, snapshot: BinaryIO) -> bytes:
                return decode(path, snapshot, max_bytes=len(raw) - 1)

            args = ("check-overlay", "--pkg", str(source), "--no-verify-hashes")
            with (
                patch.object(power, "_stdlib_zstd", None),
                patch.object(power.shutil, "which", return_value=codec),
            ):
                code, stdout, stderr = _cli(*args)
                self.assertEqual((code, stderr), (0, ""))
                self.assertEqual(
                    json.loads(stdout)["observed"]["package"]["member_count"],
                    len(_MEMBERS),
                )
                with patch.object(
                    power, "_decompress_pkg_tar_bounded", side_effect=limited
                ):
                    code, stdout, stderr = _cli(*args)
                self.assertEqual((code, stdout), (2, ""))
                self.assertIn(f"Decompression of {source.name} exceeded", stderr)

    def test_unpinned_inspection_refuses_replacement_between_plan_and_snapshot(
        self,
    ) -> None:
        with TemporaryDirectory() as temporary:
            source = Path(temporary) / "fabricated.tar"
            _package(source)
            check_files = overlay_capture.check_files

            def swap_after_plan(
                checks: list[FileCheck],
            ) -> Generator[tuple[str, int] | IntegrityError, None, None]:
                result = next(check_files(checks))
                source.write_bytes(b"unadmitted replacement")
                yield result

            with (
                patch.object(
                    overlay_capture, "check_files", side_effect=swap_after_plan
                ),
                patch.object(power, "_decompress_pkg_tar_bounded") as decode,
            ):
                code, out, error = _cli(
                    "check-overlay", "--pkg", str(source), "--no-verify-hashes"
                )
            self.assertEqual((code, out), (2, ""))
            self.assertIn("SHA-256 mismatch", error)
            decode.assert_not_called()

    def test_power_admission_refuses_bad_pin_missing_size_and_links(self) -> None:
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            parent = root / "source"
            parent.mkdir()
            source = parent / "fabricated.tar"
            data = _package(source)
            selection = replace(
                power.CURATED_BY_NAME["pico4-power"],
                sha256=hashlib.sha256(data).hexdigest(),
            )
            args = ["check-overlay", "--pkg", str(source)]
            alias = root / "alias.tar"
            alias.symlink_to(source)

            def swap_ancestor(
                path: Path, pin: str, **kwargs: object
            ) -> AbstractContextManager[tuple[BinaryIO, tuple[str, int]]]:
                renamed = parent.with_name("renamed")
                parent.rename(renamed)
                parent.symlink_to(renamed, target_is_directory=True)
                return verified_package_snapshot(
                    path,
                    pin,
                    max_bytes=power.MAX_PKG_COMPRESSED_BYTES,
                    directory=root,
                    label=selection.filename,
                    reject_symlink_ancestry=kwargs.get("reject_symlink_ancestry")
                    is True,
                )

            with (
                patch.dict(power.CURATED_BY_NAME, {"pico4-power": selection}),
                patch.object(power, "_decompress_pkg_tar_bounded") as decoder,
            ):
                source.write_bytes(b"tampered before admission")
                code, raw, error = _cli(
                    *args, "--overlay-dir", str(root / "missing-overlay")
                )
                self.assertEqual((code, error), (1, ""))
                self.assertIn(f"SHA-256 mismatch for {selection.filename}", raw)
                self.assertIsNone(json.loads(raw)["observed"]["overlay_dir"])
                source.write_bytes(data)
                with patch.object(
                    overlay_capture, "MAX_PKG_COMPRESSED_BYTES", len(data) - 1
                ):
                    code, raw, error = _cli(*args)
                    self.assertEqual((code, error), (1, ""))
                    self.assertIn("exceeds size limit", raw)
                code, out, error = _cli(
                    "check-overlay", "--pkg", str(root / "missing.tar")
                )
                self.assertEqual((code, out), (2, ""))
                self.assertIn("does not exist", error)
                code, out, error = _cli("check-overlay", "--pkg", str(alias))
                self.assertEqual((code, out), (2, ""))
                self.assertIn("Unsafe symlink ancestry", error)
                with patch.object(
                    overlay_capture,
                    "verified_package_snapshot",
                    side_effect=swap_ancestor,
                ):
                    code, raw, error = _cli(*args)
                self.assertEqual((code, error), (1, ""))
                self.assertIn("Cannot safely open", raw)
                decoder.assert_not_called()

    def test_dry_run_package_snapshot_feeds_the_existing_adapter(self) -> None:
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            source, work = root / "fabricated.tar", root / "work"
            data = _package(source)
            selection = replace(
                power.CURATED_BY_NAME["pico4-power"],
                sha256=hashlib.sha256(data).hexdigest(),
            )
            decode = power._decompress_pkg_tar_bounded

            def swap_before_decode(path: Path, snapshot: BinaryIO) -> bytes:
                self.assertEqual(path, source)
                source.write_bytes(b"source overwritten after admission")
                return decode(path, snapshot)

            def fake_run(
                *,
                bwrap_bin: str,
                synthetic_sys: Path,
                helpers_dir: Path,
                argv: list[str],
                stdin_bytes: bytes | None = None,
                **_: object,
            ) -> DryRunProcessResult:
                self.assertEqual(bwrap_bin, "/unused/fake-bwrap")
                self.assertTrue(synthetic_sys.is_relative_to(work))
                self.assertTrue(helpers_dir.is_relative_to(work))
                self.assertTrue(argv[1].startswith("/work/helpers/"))
                for name, expected in _EXECUTABLES.items():
                    self.assertEqual((helpers_dir / name).read_bytes(), expected)
                stdout = {
                    "s6_bg_overtemp": "59.5 charging: powering off",
                    "s7_bg_empty": "battery at 0 %, charging: powering off",
                    "s8_bg_missing_cap": "62.0 notice only",
                }.get(synthetic_sys.name, "")
                stderr = {
                    "s1_fan_normal": "14 sensors: fixture; duty 30 % (table; [dry run]",
                    "s2_fan_hot": "duty 100 % (boost; gpu-top-thermal [dry run]",
                    "s3_fan_missing": "0 sensors: none (failsafe); duty 100 % (failsafe;",
                }.get(synthetic_sys.name, "")
                if stdin_bytes is not None:
                    stdout = "late" if b"Z" in stdin_bytes else "early"
                return {
                    "returncode": 0,
                    "stdout": stdout,
                    "stderr": stderr,
                    "stopped_by_signal": False,
                }

            args = ("verify-dry-run", "--pkg", str(source), "--work-dir", str(work))
            with (
                patch.dict(power.CURATED_BY_NAME, {"pico4-power": selection}),
                patch.dict(power.PICO4_POWER_STAGED_HELPER_SHA256, _PINNED),
                patch.object(power.shutil, "which", return_value="/unused/fake-bwrap"),
                patch.object(
                    power, "_run_in_isolated_bwrap", side_effect=fake_run
                ) as adapter,
            ):
                unchanged = _cli(*args)
                self.assertEqual((unchanged[0], unchanged[2]), (0, ""))
                self.assertIn("early_token->'early', late_token->'late'", unchanged[1])
                with patch.object(
                    power, "_decompress_pkg_tar_bounded", side_effect=swap_before_decode
                ):
                    self.assertEqual(_cli(*args), unchanged)
                self.assertEqual(adapter.call_count, 20)
                adapter.reset_mock()
                code, out, error = _cli(*args)
                self.assertEqual((code, out), (2, ""))
                self.assertIn("SHA-256 mismatch", error)
                adapter.assert_not_called()
                source.write_bytes(data)
                for member in ("usr/bin/pico4-fan", "usr/libexec/pico4/battery-guard"):
                    with (
                        self.subTest(member=member),
                        patch.dict(
                            power.PICO4_POWER_STAGED_HELPER_SHA256, {member: "0" * 64}
                        ),
                    ):
                        code, out, error = _cli(*args)
                        self.assertEqual((code, out), (2, ""))
                        self.assertIn(f"Digest mismatch extracting {member}", error)
                adapter.assert_not_called()
            self.assertEqual(list(work.iterdir()), [])

    def test_missing_pair_never_decodes_a_package(self) -> None:
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "fabricated.tar"
            _package(source)
            with (
                patch.dict(os.environ, FRICO_RS_BIN=str(root / "missing" / "frico-rs")),
                patch.object(power.shutil, "which", return_value="/unused/fake-bwrap"),
                patch.object(power, "_decompress_pkg_tar_bounded") as decoder,
                patch.object(power, "_run_in_isolated_bwrap") as runner,
            ):
                commands = (
                    ("check-overlay", "--pkg", str(source)),
                    ("check-overlay", "--pkg", str(source), "--no-verify-hashes"),
                    (
                        "verify-dry-run",
                        "--pkg",
                        str(source),
                        "--work-dir",
                        str(root / "work"),
                    ),
                )
                for args in commands:
                    code, stdout, stderr = _cli(*args)
                    self.assertEqual((code, stdout), (2, ""))
                    self.assertIn("engine is unavailable", stderr)
                decoder.assert_not_called()
                runner.assert_not_called()
