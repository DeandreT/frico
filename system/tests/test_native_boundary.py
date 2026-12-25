# SPDX-License-Identifier: MIT
"""Exercise the overlay bridge through the paired production executable."""

from __future__ import annotations

from collections.abc import Callable
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from frico_system import native_boundary
from frico_system.integrity import IntegrityError, verify_overlay_manifest
from frico_system.vfs import VirtualRootFS

_PROTOCOL = "frico.artifact.bridge.v1"
_UNAVAILABLE = "offline Rust artifact engine is unavailable or incompatible"
_SOURCE_ROOT = Path(__file__).resolve().parents[1] / "src"
_FILE = "templates/example.conf"


class TestOverlayBoundary(unittest.TestCase):
    def setUp(self) -> None:
        scratch = tempfile.TemporaryDirectory(prefix="frico-artifact-")
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.overlay = self.root / "overlay"
        self.manifest = self.overlay / "manifest.json"
        self.listed = self.overlay / _FILE
        self.listed.parent.mkdir(parents=True)
        self.listed.write_bytes(b"fixture\n")
        self.pin = self.write_manifest()

    def write_manifest(self, **fields: object) -> str:
        item = {
            "relative_path": _FILE,
            "sha256": hashlib.sha256(b"fixture\n").hexdigest(),
            "size_bytes": 8,
            **fields,
        }
        raw = json.dumps(
            {"staged_files": [item], "skeleton_kind": {"kind": "fixture"}}
        ).encode()
        self.manifest.write_bytes(raw)
        return hashlib.sha256(raw).hexdigest()

    def test_report_and_vfs_preserve_evidence_and_reject_tampering(self) -> None:
        report = verify_overlay_manifest(
            self.overlay, expected_manifest_sha256=f" {self.pin.upper()} "
        )
        self.assertEqual(
            report,
            {
                "manifest_sha256": self.pin,
                "verified_files": [_FILE],
                "implied_dirs": ["templates"],
                "allowed_files": {"manifest.json", _FILE},
                "skeleton_kind": {"kind": "fixture"},
            },
        )
        vfs = VirtualRootFS(self.root / "blobs")
        summary = vfs.add_local_directory(
            self.overlay,
            target_prefix="usr/share/frico",
            manifest_sha256=self.pin,
        )
        self.assertTrue(summary["overlay_manifest_verified"])
        self.assertIn("usr/share/frico/manifest.json", vfs.entries)
        self.listed.write_text("tampered", encoding="utf-8")
        with self.assertRaisesRegex(
            IntegrityError, "SHA-256 mismatch for overlay file"
        ):
            VirtualRootFS(self.root / "blobs-bad").add_local_directory(
                self.overlay, manifest_sha256=self.pin
            )

    def test_types_confinement_and_size_refusals(self) -> None:
        with self.assertRaisesRegex(
            IntegrityError, "SHA-256 mismatch for overlay manifest.json"
        ):
            verify_overlay_manifest(self.overlay, expected_manifest_sha256="0" * 64)
        self.write_manifest(relative_path="../outside")
        with self.assertRaisesRegex(IntegrityError, "Unsafe relative_path"):
            verify_overlay_manifest(self.overlay)
        self.write_manifest(relative_path="templates/a\\b")
        with self.assertRaisesRegex(IntegrityError, "Unsafe character"):
            verify_overlay_manifest(self.overlay)
        self.write_manifest(size_bytes=True)
        with self.assertRaisesRegex(IntegrityError, "Invalid size_bytes True"):
            verify_overlay_manifest(self.overlay)
        self.write_manifest(size_bytes=1)
        with self.assertRaisesRegex(IntegrityError, "Size mismatch"):
            verify_overlay_manifest(self.overlay)
        self.write_manifest()
        self.listed.unlink()
        os.mkfifo(self.listed)
        with self.assertRaisesRegex(IntegrityError, "Refusing non-regular file"):
            verify_overlay_manifest(self.overlay)
        self.listed.unlink()
        self.listed.symlink_to(self.manifest)
        with self.assertRaisesRegex(IntegrityError, "Cannot safely open"):
            verify_overlay_manifest(self.overlay)
        self.listed.unlink()
        self.listed.parent.rmdir()
        self.listed.parent.symlink_to(self.root, target_is_directory=True)
        with self.assertRaisesRegex(IntegrityError, "traverses symlink directory"):
            verify_overlay_manifest(self.overlay)
        self.listed.parent.unlink()
        self.manifest.unlink()
        with self.assertRaisesRegex(IntegrityError, "Overlay manifest not found"):
            verify_overlay_manifest(self.overlay)
        with self.manifest.open("wb") as out:
            out.truncate(4 * 1024 * 1024 + 1)
        with self.assertRaisesRegex(IntegrityError, "exceeds size limit"):
            verify_overlay_manifest(self.overlay)

    def test_filesystem_path_bytes_round_trip(self) -> None:
        odd_root = self.root / os.fsdecode(b"overlay-\xff")
        self.overlay.rename(odd_root)
        self.assertEqual(verify_overlay_manifest(odd_root)["manifest_sha256"], self.pin)
        odd_name = os.fsdecode(b"unlisted-\xff")
        (odd_root / odd_name).touch()
        with self.assertRaises(IntegrityError) as failure:
            verify_overlay_manifest(odd_root)
        self.assertEqual(
            str(failure.exception),
            f"Verified overlay contains unlisted file: {odd_name!r}",
        )

    def test_invalid_request_and_bounded_output(self) -> None:
        for payload in (b"{", b" " * (64 * 1024 + 1), b'{"operation":"unknown"}'):
            with self.subTest(length=len(payload)):
                returncode, stdout = native_boundary._run_request(payload)
                self.assertEqual(returncode, 2)
                self.assertEqual(
                    json.loads(stdout),
                    {"protocol": _PROTOCOL, "error": {"code": "INVALID_REQUEST"}},
                )
        with (
            patch.object(native_boundary, "_RESPONSE_LIMIT", 32),
            self.assertRaisesRegex(IntegrityError, _UNAVAILABLE),
        ):
            verify_overlay_manifest(self.overlay)
        with self.assertRaisesRegex(IntegrityError, _UNAVAILABLE):
            verify_overlay_manifest(Path("x" * (64 * 1024)))

    def test_raw_request_refuses_symlink_root_even_with_directory_suffix(self) -> None:
        link = self.root / "link"
        link.symlink_to(self.overlay, target_is_directory=True)
        for suffix in ("", "/", "/."):
            with self.subTest(suffix=suffix):
                payload = {
                    "operation": "verify_overlay_manifest",
                    "overlay_dir_hex": os.fsencode(f"{link}{suffix}").hex(),
                    "expected_manifest_sha256": self.pin,
                }
                returncode, stdout = native_boundary._run_request(
                    json.dumps(payload).encode()
                )
                self.assertEqual(returncode, 2)
                self.assertNotIn(os.fsencode(link), stdout)
                self.assertEqual(
                    json.loads(stdout),
                    {"protocol": _PROTOCOL, "error": {"code": "OVERLAY_DIR_SYMLINK"}},
                )

    def test_missing_unpaired_and_untrusted_engine(self) -> None:
        trusted = Path(
            os.environ.get("FRICO_RS_BIN", Path(sys.prefix) / "bin/frico-rs")
        )
        substitute = self.root / "frico-rs"
        for configured in ("frico-rs", str(substitute)):
            with (
                patch.dict(os.environ, FRICO_RS_BIN=configured),
                self.assertRaisesRegex(IntegrityError, _UNAVAILABLE),
            ):
                verify_overlay_manifest(self.overlay)
        with patch.dict(os.environ, FRICO_RS_BIN=str(substitute)):
            substitute.symlink_to(trusted)
            with self.assertRaisesRegex(IntegrityError, _UNAVAILABLE):
                verify_overlay_manifest(self.overlay)
            substitute.unlink()
            shutil.copyfile(trusted, substitute)
            substitute.chmod(0o777)
            with self.assertRaisesRegex(IntegrityError, _UNAVAILABLE):
                verify_overlay_manifest(self.overlay)

    def test_unknown_response_fails_closed(self) -> None:
        cases = [
            (0, b""),
            (0, b"not JSON"),
            (0, b'{"protocol":"frico.artifact.bridge.v2","result":{}}'),
            (0, b'{"protocol":"frico.artifact.bridge.v1","result":{}}'),
            (
                0,
                b'{"protocol":"frico.artifact.bridge.v1","protocol":"frico.artifact.bridge.v1","result":{}}',
            ),
            (
                2,
                b'{"protocol":"frico.artifact.bridge.v1","error":{"code":"NEW_REFUSAL"}}',
            ),
            (
                0,
                b'{"protocol":"frico.artifact.bridge.v1","error":{"code":"MANIFEST_EMPTY"}}',
            ),
            (
                2,
                b'{"protocol":"frico.artifact.bridge.v1","error":{"code":"FILE_NOT_REGULAR","file":"manifest"}}',
            ),
            (
                2,
                b'{"protocol":"frico.artifact.bridge.v1","error":{"code":"UNLISTED_FILE","path":" z"}}',
            ),
        ]
        for status, stdout in cases:
            with (
                self.subTest(status=status, stdout=stdout),
                self.assertRaises(native_boundary.ArtifactEngineUnavailable),
            ):
                native_boundary._decode_response(status, stdout, self.overlay)

    def test_standalone_cli_plan_uses_sibling_engine_and_keeps_relative_input(
        self,
    ) -> None:
        shadow = self.root / "frico"
        shadow.mkdir()
        (shadow / "__init__.py").write_text(
            "raise AssertionError('cwd import')\n", encoding="utf-8"
        )
        argv = (
            sys.executable,
            "-m",
            "frico_system",
            "plan",
            "--verified-overlay-dir",
            "overlay:usr/share/frico",
            "--format",
            "json",
        )
        env = {**os.environ, "PYTHONPATH": str(_SOURCE_ROOT)}
        good = subprocess.run(
            argv, cwd=self.root, env=env, capture_output=True, timeout=10, check=False
        )
        self.assertEqual(good.returncode, 0, good.stderr)
        overlay = json.loads(good.stdout)["overlays"][0]
        self.assertTrue(overlay["manifest_verified"])
        self.assertEqual(overlay["manifest_sha256"], self.pin)
        self.assertEqual(overlay["verified_file_count"], 1)
        (self.overlay / "unexpected").touch()
        bad = subprocess.run(
            argv, cwd=self.root, env=env, capture_output=True, timeout=10, check=False
        )
        self.assertEqual(bad.returncode, 2, bad.stderr)
        overlay = json.loads(bad.stdout)["overlays"][0]
        self.assertFalse(overlay["manifest_verified"])
        self.assertIn("Verified overlay contains unlisted file", overlay["error"])


def _synthetic_static_elf(
    *, elf_type: int = 2, entry: int = 0x400078, size: int = 128
) -> bytearray:
    total = max(size, 120)
    image = bytearray(total)
    image[:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into(
        "<HHIQQQIHHHHHH",
        image,
        16,
        elf_type,
        183,
        1,
        entry,
        64,
        0,
        0,
        64,
        56,
        1,
        0,
        0,
        0,
    )
    struct.pack_into(
        "<IIQQQQQQ", image, 64, 1, 5, 0, 0x400000, 0x400000, total, total, 4096
    )
    return image


class TestStaticElfBoundary(unittest.TestCase):
    def test_accepts_static_exec_all_roles_and_static_et_dyn_only_for_gamescope(
        self,
    ) -> None:
        exec_elf = bytes(_synthetic_static_elf(elf_type=2))
        exec_sha = hashlib.sha256(exec_elf).hexdigest()
        for role in ("exec_512k", "exec_2m", "exec_4m", "gamescope_guest_run"):
            verdict = native_boundary.verify_static_aarch64_elf(role, exec_elf)
            self.assertEqual(verdict.role, role)
            self.assertEqual(verdict.size_bytes, len(exec_elf))
            self.assertEqual(verdict.elf_type, 2)
            self.assertEqual(verdict.entry, 0x400078)
            self.assertEqual(verdict.sha256, exec_sha)

        static_pie = bytes(_synthetic_static_elf(elf_type=3))
        pie_verdict = native_boundary.verify_static_aarch64_elf(
            "gamescope_guest_run", static_pie
        )
        self.assertEqual(pie_verdict.elf_type, 3)
        self.assertEqual(pie_verdict.sha256, hashlib.sha256(static_pie).hexdigest())

        for role in ("exec_512k", "exec_2m", "exec_4m"):
            with (
                self.subTest(role=role),
                self.assertRaises(native_boundary.StaticElfRefusal) as raised,
            ):
                native_boundary.verify_static_aarch64_elf(role, static_pie)
            self.assertEqual(raised.exception.code, "INVALID_HEADER")

    def test_rejects_caps_malformed_unaligned_truncated_and_non_elf(self) -> None:
        for role, cap in (
            ("exec_512k", 512 * 1024),
            ("exec_2m", 2 * 1024 * 1024),
            ("exec_4m", 4 * 1024 * 1024),
            ("gamescope_guest_run", 512 * 1024),
        ):
            at_cap = bytes(_synthetic_static_elf(size=cap))
            self.assertEqual(
                native_boundary.verify_static_aarch64_elf(role, at_cap).size_bytes, cap
            )
            with (
                self.subTest(role=role, oversize=True),
                self.assertRaises(native_boundary.StaticElfRefusal) as raised,
            ):
                native_boundary.verify_static_aarch64_elf(role, at_cap + b"\x00")
            self.assertEqual(raised.exception.code, "INVALID_SIZE")

        base = _synthetic_static_elf()
        bad_cases: list[tuple[str, bytes, str]] = [
            ("empty", b"", "INVALID_SIZE"),
            ("short_script", b"#!/bin/sh\n", "INVALID_SIZE"),
            ("long_script", b"#!/bin/sh\n" * 8, "INVALID_HEADER"),
            ("truncated_phdr", bytes(base[:119]), "INVALID_HEADER"),
            ("truncated_load", bytes(base[:-1]), "INVALID_LOAD_SEGMENT"),
        ]

        def mutated(fn: Callable[[bytearray], object]) -> bytes:
            buf = bytearray(base)
            fn(buf)
            return bytes(buf)

        bad_cases.extend(
            [
                (
                    "ident_version_0",
                    mutated(lambda b: b.__setitem__(6, 0)),
                    "INVALID_HEADER",
                ),
                (
                    "e_version_0",
                    mutated(lambda b: struct.pack_into("<I", b, 20, 0)),
                    "INVALID_HEADER",
                ),
                (
                    "ehsize_60",
                    mutated(lambda b: struct.pack_into("<H", b, 52, 60)),
                    "INVALID_HEADER",
                ),
                (
                    "phentsize_64",
                    mutated(lambda b: struct.pack_into("<H", b, 54, 64)),
                    "INVALID_HEADER",
                ),
                (
                    "phnum_0",
                    mutated(lambda b: struct.pack_into("<H", b, 56, 0)),
                    "INVALID_HEADER",
                ),
                (
                    "phoff_60",
                    mutated(lambda b: struct.pack_into("<Q", b, 32, 60)),
                    "INVALID_HEADER",
                ),
                (
                    "entry_zero",
                    mutated(lambda b: struct.pack_into("<Q", b, 24, 0)),
                    "INVALID_HEADER",
                ),
                (
                    "entry_unaligned",
                    mutated(lambda b: struct.pack_into("<Q", b, 24, 0x400079)),
                    "INVALID_HEADER",
                ),
                (
                    "filesz_gt_memsz",
                    mutated(lambda b: struct.pack_into("<Q", b, 104, 120)),
                    "INVALID_LOAD_SEGMENT",
                ),
                (
                    "non_exec_load",
                    mutated(lambda b: struct.pack_into("<I", b, 68, 4)),
                    "ENTRY_NOT_EXECUTABLE",
                ),
                (
                    "partial_4byte_entry",
                    mutated(
                        lambda b: (
                            struct.pack_into("<Q", b, 24, 0x400078),
                            struct.pack_into("<Q", b, 96, 122),
                        )
                    ),
                    "ENTRY_NOT_EXECUTABLE",
                ),
            ]
        )
        for seg_kind in (2, 3):
            dyn_pie = _synthetic_static_elf(elf_type=3) + bytearray(56)
            struct.pack_into("<H", dyn_pie, 56, 2)
            struct.pack_into("<I", dyn_pie, 120, seg_kind)
            bad_cases.append(
                (f"et_dyn_seg_{seg_kind}", bytes(dyn_pie), "DYNAMIC_LOADER_SEGMENT")
            )

        for label, payload, expected_code in bad_cases:
            with (
                self.subTest(case=label),
                self.assertRaises(native_boundary.StaticElfRefusal) as raised,
            ):
                native_boundary.verify_static_aarch64_elf(
                    "gamescope_guest_run", payload
                )
            self.assertEqual(raised.exception.code, expected_code)

    def test_requires_paired_engine_and_rejects_forged_responses(self) -> None:
        valid = bytes(_synthetic_static_elf())
        digest = hashlib.sha256(valid).hexdigest()

        with (
            patch.dict(os.environ, FRICO_RS_BIN="/nonexistent/frico-rs"),
            self.assertRaises(native_boundary.ArtifactEngineUnavailable),
        ):
            native_boundary.verify_static_aarch64_elf("exec_2m", valid)

        forged_responses = [
            (0, b""),
            (0, b"not json"),
            (0, b'{"protocol":"frico.artifact.bridge.v2","result":{}}'),
            (
                0,
                json.dumps(
                    {
                        "protocol": _PROTOCOL,
                        "result": {
                            "role": "gamescope_guest_run",
                            "bytes": len(valid),
                            "elf_type": 2,
                            "entry": 0x400078,
                            "sha256": digest,
                        },
                    }
                ).encode(),
            ),
            (
                0,
                json.dumps(
                    {
                        "protocol": _PROTOCOL,
                        "result": {
                            "role": "exec_2m",
                            "bytes": len(valid),
                            "elf_type": 3,
                            "entry": 0x400078,
                            "sha256": digest,
                        },
                    }
                ).encode(),
            ),
            (
                0,
                json.dumps(
                    {
                        "protocol": _PROTOCOL,
                        "result": {
                            "role": "exec_2m",
                            "bytes": len(valid),
                            "elf_type": 2,
                            "entry": 0x400079,
                            "sha256": digest,
                        },
                    }
                ).encode(),
            ),
            (
                0,
                json.dumps(
                    {
                        "protocol": _PROTOCOL,
                        "result": {
                            "role": "exec_2m",
                            "bytes": len(valid),
                            "elf_type": 2,
                            "entry": 0x400078,
                            "sha256": "0" * 64,
                        },
                    }
                ).encode(),
            ),
            (
                0,
                json.dumps(
                    {
                        "protocol": _PROTOCOL,
                        "result": {
                            "role": "exec_2m",
                            "bytes": True,
                            "elf_type": 2,
                            "entry": 0x400078,
                            "sha256": digest,
                        },
                    }
                ).encode(),
            ),
            (
                0,
                json.dumps(
                    {
                        "protocol": _PROTOCOL,
                        "result": {
                            "role": "exec_2m",
                            "bytes": len(valid),
                            "elf_type": 2,
                            "entry": 0x400078,
                            "sha256": digest,
                            "extra": 1,
                        },
                    }
                ).encode(),
            ),
            (
                2,
                b'{"protocol":"frico.artifact.bridge.v1","error":{"code":"INVALID_REQUEST"}}',
            ),
            (
                2,
                b'{"protocol":"frico.artifact.bridge.v1","error":{"code":"UNKNOWN_CODE"}}',
            ),
            (
                1,
                b'{"protocol":"frico.artifact.bridge.v1","error":{"code":"INVALID_HEADER"}}',
            ),
        ]
        for rc, raw in forged_responses:
            with (
                self.subTest(rc=rc, raw=raw),
                patch.object(native_boundary, "_run_request", return_value=(rc, raw)),
                self.assertRaises(native_boundary.ArtifactEngineUnavailable),
            ):
                native_boundary.verify_static_aarch64_elf("exec_2m", valid)

        # Even unknown roles or non-bytes fail closed before invocation.
        for bad_role, bad_data in (("unknown", valid), ("exec_2m", bytearray(valid))):
            self.assertRaises(
                native_boundary.ArtifactEngineUnavailable,
                native_boundary.verify_static_aarch64_elf,
                bad_role,
                bad_data,
            )
