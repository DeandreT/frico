# SPDX-License-Identifier: MIT
"""Offline coverage of Gamescope package decisions through plan and build."""

from __future__ import annotations

from contextlib import AbstractContextManager, redirect_stderr, redirect_stdout
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
from typing import TYPE_CHECKING, Any, BinaryIO
import unittest
from unittest import mock

from frico_system_gamescope import _archives, builder
from frico_system_gamescope._imports import import_frico_system
from frico_system_gamescope.cli import main

if TYPE_CHECKING or __package__:
    from ._gamescope_fixtures import _create_synthetic_manifest_and_pkgs
else:
    from _gamescope_fixtures import _create_synthetic_manifest_and_pkgs


class TestGamescopeArchiveIntake(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="frico-gs-archive-")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.inputs = self.root / "inputs"
        self.manifest = self.root / "delta.json"
        self.packages = _create_synthetic_manifest_and_pkgs(self.inputs, self.manifest)
        import_frico_system()

    def _cli(
        self, command: str, *extra: str, inputs: Path | None = None
    ) -> tuple[int, dict[str, Any], str]:
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            status = main(
                [
                    command,
                    "--inputs-dir",
                    str(inputs or self.inputs),
                    "--manifest",
                    str(self.manifest),
                    "--format",
                    "json",
                    *extra,
                ]
            )
        return status, json.loads(out.getvalue() or "{}"), err.getvalue()

    def _refuse_build(self, expected: str, *, inputs: Path | None = None) -> None:
        destination = self.root / "refused-output"
        with mock.patch.object(_archives, "_open_verified_archive") as opener:
            status, _, err = self._cli(
                "build", "--output", str(destination), inputs=inputs
            )
        self.assertEqual(status, 2, err)
        self.assertIn(expected, err)
        opener.assert_not_called()
        self.assertFalse(destination.exists())

    def test_plan_reports_observed_sha_and_size_and_build_rechecks_the_catalog_pin(
        self,
    ) -> None:
        from frico_system import native_boundary

        path = self.packages["sdl3"]
        initial = path.read_bytes()
        with mock.patch.object(
            native_boundary, "_run_request", wraps=native_boundary._run_request
        ) as engine:
            status, report, err = self._cli("plan")
        self.assertEqual((status, err), (0, ""))
        self.assertEqual(report["verified_package_count"], len(self.packages))
        requests = [json.loads(call.args[0]) for call in engine.call_args_list]
        self.assertEqual([r["operation"] for r in requests], ["hash_files"])
        self.assertEqual(len(requests[0]["files"]), len(self.packages))
        for record in requests[0]["files"]:
            self.assertFalse(record["follow_symlinks"])
            self.assertTrue(record["reject_symlink_ancestry"])

        substitute = self.root / "replacement"
        tampered = bytes([initial[0] ^ 1]) + initial[1:]
        substitute.write_bytes(tampered)
        substitute.replace(path)
        status, report, err = self._cli("plan")
        self.assertEqual((status, err), (1, ""))
        (mismatch,) = report["mismatched_packages"]
        self.assertEqual(mismatch["name"], "sdl3")
        self.assertEqual(mismatch["actual_size"], mismatch["expected_size"])
        self.assertEqual(
            mismatch["expected_sha256"], hashlib.sha256(initial).hexdigest()
        )
        self.assertEqual(
            mismatch["actual_sha256"], hashlib.sha256(tampered).hexdigest()
        )
        self._refuse_build("SHA-256 mismatch")

        path.write_bytes(initial)
        doc = json.loads(self.manifest.read_bytes())
        for pin in doc["packages"]:
            if pin["name"] == "sdl3":
                pin["size_bytes"] += 1
        self.manifest.write_text(json.dumps(doc), encoding="utf-8")
        status, report, err = self._cli("plan")
        self.assertEqual((status, err), (1, ""))
        (mismatch,) = report["mismatched_packages"]
        self.assertEqual(mismatch["expected_sha256"], mismatch["actual_sha256"])
        self._refuse_build("Digest/size mismatch")

    def test_build_uses_the_accepted_snapshot_after_source_replacement(self) -> None:
        from frico_system import native_boundary

        path = self.packages["sdl3"]
        original = path.read_bytes()
        open_archive = _archives._open_verified_archive

        def replace_after_intake(
            source: BinaryIO,
            pin: builder._ResolvedPin,
            *,
            max_archive_bytes: int,
            max_uncompressed_bytes: int,
            thirdparty_zstd: _archives._ThirdPartyZstd | None,
        ) -> AbstractContextManager[Any]:
            if pin.filename == path.name:
                replacement = self.root / "replacement"
                replacement.write_bytes(b"x" * len(original))
                replacement.replace(path)
            return open_archive(
                source,
                pin,
                max_archive_bytes=max_archive_bytes,
                max_uncompressed_bytes=max_uncompressed_bytes,
                thirdparty_zstd=thirdparty_zstd,
            )

        output = self.root / "accepted-output"
        with (
            mock.patch.object(
                native_boundary, "_run_request", wraps=native_boundary._run_request
            ) as engine,
            mock.patch.object(
                _archives,
                "_open_verified_archive",
                side_effect=replace_after_intake,
            ),
        ):
            status, report, err = self._cli("build", "--output", str(output))
        self.assertEqual((status, err), (0, ""))
        self.assertTrue(report["built"])
        operations = [
            json.loads(call.args[0])
            for call in engine.call_args_list
            if call.kwargs.get("command", "python-v1") == "python-v1"
        ]
        self.assertNotIn("hash_files", [r["operation"] for r in operations])
        snapshots = [r for r in operations if r["operation"] == "stage_pinned_package"]
        self.assertEqual(len(snapshots), len(self.packages))
        sdl_snapshot = next(
            r for r in snapshots if bytes.fromhex(r["path_hex"]) == os.fsencode(path)
        )
        self.assertEqual(
            sdl_snapshot["expected_sha256"], hashlib.sha256(original).hexdigest()
        )
        self.assertEqual(path.read_bytes(), b"x" * len(original))
        self.assertEqual(
            os.readlink(output / "overlay/usr/lib/libSDL3.so.0"), "libSDL3.so.0.2.26"
        )
        self.assertTrue(
            (output / "overlay/usr/lib/libSDL3.so.0.2.26")
            .read_bytes()
            .startswith(b"\x7fELF")
        )

    def test_missing_oversized_alias_and_unpaired_inputs_refuse_before_decode(
        self,
    ) -> None:
        from frico_system import native_boundary

        path = self.packages["sdl3"]
        original = path.read_bytes()
        size_cap = max(item.stat().st_size for item in self.packages.values())
        alias = self.root / "input-alias"
        alias.symlink_to(self.inputs, target_is_directory=True)
        self._refuse_build("Refusing symlink component", inputs=alias)
        nested = self.root / "nested"
        nested.mkdir()
        (nested / "packages").symlink_to(self.inputs, target_is_directory=True)
        self._refuse_build("Cannot safely open", inputs=nested)

        path.unlink()
        status, report, _ = self._cli("plan")
        self.assertEqual(status, 1)
        self.assertEqual(report["missing_package_count"], 1)
        with mock.patch.object(
            native_boundary, "_run_request", wraps=native_boundary._run_request
        ) as engine:
            self._refuse_build("Missing pinned archive")
        engine.assert_not_called()

        outside = self.root / "outside.tar"
        outside.write_bytes(original)
        path.symlink_to(outside)
        self._refuse_build("Missing pinned archive")
        path.unlink()
        path.write_bytes(original)
        with path.open("r+b") as file:
            file.truncate(size_cap + 1)
        with mock.patch.object(builder, "MAX_ARCHIVE_FILE_BYTES", size_cap):
            status, report, _ = self._cli("plan")
            self.assertEqual(status, 1)
            self.assertIn(
                "exceeds size limit", report["mismatched_packages"][0]["reason"]
            )
            self._refuse_build("exceeds size limit")

        path.write_bytes(original)
        with mock.patch.dict(
            os.environ, {"FRICO_RS_BIN": str(self.root / "absent-engine")}
        ):
            status, report, err = self._cli("plan")
            self.assertEqual((status, err), (1, ""))
            self.assertEqual(report["missing_package_count"], 0)
            self.assertIn(
                "offline Rust artifact engine is unavailable", report["errors"][0]
            )
            self._refuse_build("offline Rust artifact engine is unavailable")

        # A new symlink created after selection is still refused by the paired open.
        verified = _archives._verified_archive_input

        def swap_before_snapshot(
            candidate: Path, pin: builder._ResolvedPin, *, max_archive_bytes: int
        ) -> AbstractContextManager[BinaryIO]:
            if candidate == path:
                path.unlink()
                path.symlink_to(outside)
            return verified(candidate, pin, max_archive_bytes=max_archive_bytes)

        with mock.patch.object(
            _archives, "_verified_archive_input", side_effect=swap_before_snapshot
        ):
            self._refuse_build("Cannot safely open")

    def test_zstd_decoders_use_verified_bytes_and_enforce_the_output_cap(self) -> None:
        from frico_system import _archive_codec

        zstd = _archive_codec.find_system_binary("zstd")
        if zstd is None:
            self.skipTest("local system zstd executable unavailable")
        path = self.packages["sdl3"]
        raw = path.read_bytes()
        compressed = subprocess.run(
            [str(zstd), "-q", "-c"], input=raw, capture_output=True, check=True
        ).stdout
        packed = path.with_suffix(".tar.zst")
        packed.write_bytes(compressed)
        doc = json.loads(self.manifest.read_bytes())
        for record in doc["packages"]:
            if record["name"] == "sdl3":
                record.update(
                    filename=packed.name,
                    size_bytes=len(compressed),
                    sha256=hashlib.sha256(compressed).hexdigest(),
                )
        self.manifest.write_text(json.dumps(doc), encoding="utf-8")

        stdlib_mod = _archive_codec.load_stdlib_zstd()
        thirdparty_mod: Any = builder._thirdparty_zstd
        if thirdparty_mod is None and stdlib_mod is not None:
            stdlib_zstd = stdlib_mod

            class _CompatFrame:
                def __init__(self) -> None:
                    self._inner = stdlib_zstd.ZstdDecompressor(
                        options={stdlib_zstd.DecompressionParameter.window_log_max: 28}
                    )

                @property
                def eof(self) -> bool:
                    return self._inner.eof

                @property
                def unused_data(self) -> bytes:
                    return self._inner.unused_data

                @property
                def unconsumed_tail(self) -> bytes:
                    return b""

                def decompress(self, data: bytes, /) -> bytes:
                    return self._inner.decompress(data, -1)

                def flush(self, length: int = 0, /) -> bytes:
                    _ = length
                    return b""

            class _CompatDecoder:
                def decompressobj(
                    self, write_size: int = 65_536, read_across_frames: bool = False
                ) -> _CompatFrame:
                    if read_across_frames or write_size <= 0:
                        raise AssertionError("unexpected decompressobj options")
                    return _CompatFrame()

            class _CompatThirdParty:
                ZstdError = stdlib_zstd.ZstdError

                def ZstdDecompressor(
                    self, *, max_window_size: int = 0
                ) -> _CompatDecoder:
                    if max_window_size != _archives._ZSTD_WINDOW_BYTES:
                        raise AssertionError("missing window cap")
                    return _CompatDecoder()

            thirdparty_mod = _CompatThirdParty()

        backends: list[tuple[str, Any, Any, Any]] = [
            ("stdio", None, _archive_codec.find_system_binary, None),
        ]
        if stdlib_mod is not None:
            backends.append(
                ("stdlib", stdlib_mod, _archive_codec.find_system_binary, None)
            )
        if thirdparty_mod is not None:
            backends.append(("thirdparty", None, lambda _name: None, thirdparty_mod))

        for label, stdlib, finder, thirdparty in backends:
            with (
                self.subTest(codec=label),
                mock.patch.object(
                    _archive_codec, "load_stdlib_zstd", return_value=stdlib
                ),
                mock.patch.object(
                    _archive_codec, "find_system_binary", side_effect=finder
                ),
                mock.patch.object(builder, "_thirdparty_zstd", thirdparty),
            ):
                output = self.root / label
                status, _, err = self._cli("build", "--output", str(output))
                self.assertEqual((status, err), (0, ""))
                self.assertTrue((output / "overlay/usr/lib/libSDL3.so.0").is_symlink())
                with mock.patch.object(
                    builder, "MAX_PKG_UNCOMPRESSED_BYTES", len(raw) - 1
                ):
                    self._refuse_build_limit()

        with (
            mock.patch.object(_archive_codec, "load_stdlib_zstd", return_value=None),
            mock.patch.object(_archive_codec, "find_system_binary", return_value=None),
            mock.patch.object(builder, "_thirdparty_zstd", None),
        ):
            output = self.root / "no-zstd-backend"
            status, _, err = self._cli("build", "--output", str(output))
            self.assertEqual(status, 2, err)
            self.assertIn("Cannot decompress .zst archive", err)
            self.assertFalse(output.exists())

    def _refuse_build_limit(self) -> None:
        output = self.root / "above-decoder-limit"
        status, _, err = self._cli("build", "--output", str(output))
        self.assertEqual(status, 2, err)
        self.assertIn("exceeds decoded limit", err)
        self.assertFalse(output.exists())
