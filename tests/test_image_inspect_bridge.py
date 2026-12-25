# SPDX-License-Identifier: MIT
"""Synthetic CLI, privacy, and stable diagnostics across the paired boundary."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
import zlib

from test_image_inspect import _build_fdt_blob, _build_gpt_image

from frico.image_inspect import ImageInspectionError, inspect_local_artifact


class ImageBridgeTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory(prefix="frico-inspection-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def fixture(self, name: str, data: bytes | bytearray) -> Path:
        path = self.root / name
        path.write_bytes(data)
        return path

    def cli(self, path: Path, output: str) -> subprocess.CompletedProcess[str]:
        cmd = [sys.executable, "-m", "frico", "inspect-image", str(path)]
        return subprocess.run(
            [*cmd, "--format", output],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )

    def test_text_and_json_redact_and_recognize(self) -> None:
        path = self.fixture(
            "from-office.dtb",
            _build_fdt_blob(
                "Board /home/synthetic/private sample@example.invalid 12:34:56:78:9a:bc",
                ["pico,phoenix", "192.0.2.10"],
            ),
        )
        for output in ("json", "text"):
            run = self.cli(path, output)
            self.assertEqual(run.returncode, 0, run.stderr)
            for secret in (
                "/home/synthetic/private",
                "sample@example.invalid",
                "12:34:56:78:9a:bc",
                "192.0.2.10",
            ):
                self.assertNotIn(secret, run.stdout + run.stderr)
            self.assertIn("[REDACTED_PATH]", run.stdout)
        self.assertEqual(
            json.loads(self.cli(path, "json").stdout)["artifact_name"], path.name
        )

    def test_leaf_ancestor_fifo_and_missing_fail_without_leaking_names(self) -> None:
        image = self.fixture("valid", b"ANDROID!\0")
        leaf = self.root / "literal-leaf-name"
        leaf.symlink_to(image)
        ancestor = self.root / "literal-parent-name"
        ancestor.symlink_to(self.root, target_is_directory=True)
        fifo = self.root / "literal-fifo-name"
        os.mkfifo(fifo)
        for path in (
            leaf,
            ancestor / image.name,
            fifo,
            self.root / "literal-missing-name",
        ):
            run = self.cli(path, "json")
            self.assertEqual(run.returncode, 2)
            self.assertEqual(json.loads(run.stdout)["status"], "SAFETY_STOP")
            self.assertNotIn("literal-", run.stdout + run.stderr)
            with self.assertRaises(ImageInspectionError):
                inspect_local_artifact(path)

    def test_header_diagnostics(self) -> None:
        image = bytearray(64)
        image[56:60] = b"ARM\x64"
        struct.pack_into("<QQQ", image, 8, 0x80000, 16 << 20, 2)
        arm = inspect_local_artifact(self.fixture("Image", image))["inspection"]
        self.assertEqual(
            (arm["text_offset"], arm["declared_image_size"]), (0x80000, 16 << 20)
        )
        self.assertEqual((arm["page_size_hint"], arm["warnings"]), ("4K", []))
        dtb = _build_fdt_blob(
            "board sample@example.invalid", ["vendor,board", "192.0.2.1"]
        )
        good = inspect_local_artifact(self.fixture("test.dtb", dtb))["inspection"]
        self.assertEqual(good["root_model"], "board [REDACTED_EMAIL]")
        self.assertEqual(good["root_compatible"], ["vendor,board", "[REDACTED_IP]"])
        short = inspect_local_artifact(self.fixture("short.dtb", dtb[:-3]))[
            "inspection"
        ]
        self.assertEqual(
            (short["format"], short["totalsize"]), ("flattened_device_tree", len(dtb))
        )
        self.assertIsNone(short["root_model"])
        self.assertIn("partial parse", str(short["warnings"]))
        unknown = inspect_local_artifact(self.fixture("unknown", b"\x1f\x8b\0"))[
            "inspection"
        ]
        self.assertEqual(unknown["format"], "unknown_or_compressed")
        self.assertIn("Unrecognized uncompressed header", str(unknown["warnings"]))

    def test_android_partial_and_unknown_versions(self) -> None:
        early = inspect_local_artifact(self.fixture("boot-early", b"ANDROID!\0"))[
            "inspection"
        ]
        self.assertIsNone(early["header_version"])
        self.assertIn("44 bytes", str(early["warnings"]))
        for version in range(6):
            boot = bytearray(44)
            boot[:8] = b"ANDROID!"
            struct.pack_into("<III", boot, 8, 4000, 200, 200)
            struct.pack_into("<II", boot, 36, 4096, version)
            with self.subTest(version=version):
                result = inspect_local_artifact(self.fixture(f"boot-{version}", boot))[
                    "inspection"
                ]
                self.assertEqual(
                    (result["header_version"], result["kernel_size"]), (version, 4000)
                )
                expected = (
                    "header is truncated"
                    if version < 5
                    else "Unrecognized Android boot"
                )
                self.assertIn(expected, str(result["warnings"]))

    def test_sparse_gpt_table_and_full_hash(self) -> None:
        gpt = bytearray(_build_gpt_image(root_name="sample@example.invalid"))
        header = memoryview(gpt)[512:604]
        struct.pack_into("<Q", header, 72, (1 << 64) - 1)
        malformed = inspect_local_artifact(self.fixture("malformed.img", gpt))[
            "inspection"
        ]
        self.assertIsNone(malformed["partition_array_crc32_valid"])
        self.assertIn("out of bounds", str(malformed["warnings"]))
        farther = (65 << 20) // 512
        struct.pack_into("<Q", header, 72, farther)
        struct.pack_into("<I", header, 16, 0)
        struct.pack_into("<I", header, 16, zlib.crc32(header))
        sparse = self.fixture("sparse.img", gpt[:1024])
        with sparse.open("r+b") as handle:
            handle.seek(farther * 512)
            handle.write(gpt[1024:17408])
        without = inspect_local_artifact(sparse)
        whole = inspect_local_artifact(sparse, full_hash=True)
        self.assertEqual(without["file_size_bytes"], (65 << 20) + 16384)
        self.assertFalse(without["hash"]["computed"])
        self.assertIsNone(without["hash"]["sha256"])
        self.assertEqual(whole["inspection"], without["inspection"])
        self.assertTrue(whole["inspection"]["partition_array_crc32_valid"])
        self.assertEqual(whole["inspection"]["partition_count"], 2)
        self.assertIn("[REDACTED_EMAIL]", str(whole["inspection"]["partitions"]))
        digest = hashlib.sha256()
        with sparse.open("rb") as handle:
            for chunk in iter(lambda: handle.read(65536), b""):
                digest.update(chunk)
        self.assertEqual(whole["hash"]["sha256"], digest.hexdigest())
