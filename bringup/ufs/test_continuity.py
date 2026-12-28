# SPDX-License-Identifier: MIT
"""Only small generated files, synthetic comparisons and invented LUN links."""

from dataclasses import replace
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch

import continuity as host
import preserve

GEOMETRY = (
    b"sda 1 2048 2056 userdata\n"
    b"sdb 1 2048 16 boot\n"
    b"sdb 2 2064 8 recovery\n"
    b"sdc 1 2048 8 dtbo\n"
    b"sdd 1 2048 8 vbmeta\n"
    b"sde 1 2048 8 other\n"
    b"sdf 1 2048 8 other\n"
)
REFS = {
    "boot": b"ANDROID!".ljust(8192, b"\0"),
    "recovery": b"r" * 4096,
    "dtbo": b"d" * 4096,
    "vbmeta": b"v" * 4096,
}
PREFIX = b"u" * (1 << 20)
TAIL = b"z" * 4096
DATA = PREFIX + TAIL
LINKS = tuple(("sd" + letter, lun) for lun, letter in enumerate("abcdef"))
FIRST = host.Correlation(b"s" * 16, b"b" * 32, b"u" * 32, LINKS)


def measured(data: bytes) -> host.Extent:
    return host.Extent(len(data), sha256(data).hexdigest())


class Continuity(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.images = self.root / "images"
        self.images.mkdir(mode=0o700)
        (self.images / "geometry.txt").write_bytes(GEOMETRY)
        for role, data in REFS.items():
            (self.images / f"{role}.img").write_bytes(data)
        manifest = json.dumps(
            {
                role: {"bytes": len(data), "sha256": sha256(data).hexdigest()}
                for role, data in REFS.items()
            },
            indent=2,
        ).encode()
        (self.images / "installed.json").write_bytes(manifest)
        stream = iter(
            (GEOMETRY, b"userdata", PREFIX, TAIL, sha256(DATA).digest(), b"complete")
        )
        pin = preserve.preserve(self.root, GEOMETRY, stream.__next__)
        self.saved = self.root / "preserved"
        self.expected = host.Expected(
            sha256(manifest).hexdigest(), pin, GEOMETRY, FIRST
        )
        self.live = host.Observation(
            FIRST,
            sha256(GEOMETRY).hexdigest(),
            host.Measurements(
                measured(REFS["boot"]),
                measured(REFS["recovery"]),
                measured(REFS["dtbo"]),
                measured(REFS["vbmeta"]),
                measured(DATA),
            ),
        )

    def publish(self, receipt: host.Receipt = host.Receipt.QUEUED) -> Path:
        return host.publish(
            self.root, self.images, self.saved, self.expected, self.live, receipt
        )

    def unchanged(self) -> None:
        self.assertEqual(set(self.root.iterdir()), {self.images, self.saved})
        self.assertEqual(
            host.compare(self.images, self.saved, self.expected, self.live),
            self.live.measured,
        )

    def test_receipt_failure_does_not_discard_verified_files(self) -> None:
        path = self.publish(host.Receipt.FAILED)
        self.assertEqual(path.stat().st_mode & 0o777, 0o400)
        self.assertEqual(path.parent.stat().st_mode & 0o777, 0o700)
        record = json.loads(path.read_bytes())
        self.assertEqual(record["stream_receipt"], "send_failed")
        self.assertEqual(record["geometry"].encode(), GEOMETRY)
        self.assertEqual(record["installed_pin"], self.expected.installed_pin)
        self.assertEqual(record["preserved_pin"], self.expected.preserved_pin)
        self.assertEqual(
            record["measurements"]["userdata"]["sha256"], sha256(DATA).hexdigest()
        )
        self.assertEqual((self.saved / "userdata.img").read_bytes(), DATA)

    def test_missing_and_mixed(self) -> None:
        for field in ("installed_pin", "preserved_pin"):
            with self.subTest(field=field), self.assertRaises(ValueError):
                host.compare(
                    self.images,
                    self.saved,
                    replace(self.expected, **{field: "0" * 64}),
                    self.live,
                )
        for role in (*REFS, "userdata"):
            other = replace(
                self.live.measured,
                **{role: measured(b"x" * getattr(self.live.measured, role).bytes)},
            )
            with (
                self.subTest(role=role),
                self.assertRaisesRegex(ValueError, "measurements"),
            ):
                host.compare(
                    self.images,
                    self.saved,
                    self.expected,
                    replace(self.live, measured=other),
                )
        (self.images / "recovery.img").unlink()
        with self.assertRaises(FileNotFoundError):
            self.publish()
        self.assertFalse((self.root / "continuity").exists())

    def test_file_changes(self) -> None:
        for path in (
            self.images / "boot.img",
            self.saved / "userdata.img",
            self.images / "geometry.txt",
            self.saved / "geometry.txt",
            self.images / "installed.json",
            self.saved / "manifest.json",
        ):
            with self.subTest(file=path):
                original = path.read_bytes()
                path.chmod(0o600)
                path.write_bytes(original[:-1] + b"!")
                with self.assertRaises(ValueError):
                    self.publish()
                path.write_bytes(original[:-1])
                with self.assertRaises(ValueError):
                    self.publish()
                path.write_bytes(original)
        self.unchanged()

    def test_equal_byte_twins_and_stale_session(self) -> None:
        # Exchanging identical files is invisible if observations are reused.
        with tempfile.TemporaryDirectory(dir=self.root) as temp:
            twin_images = shutil.copytree(self.images, Path(temp) / "images")
            twin_saved = shutil.copytree(self.saved, Path(temp) / "preserved")
            host.compare(twin_images, self.saved, self.expected, self.live)
            host.compare(self.images, twin_saved, self.expected, self.live)
        for label, twin in (
            ("session", replace(FIRST, session=b"t" * 16)),
            ("board", replace(FIRST, board_comparison=b"a" * 32)),
            ("storage", replace(FIRST, storage_comparison=b"c" * 32)),
            ("board", replace(FIRST, board_comparison=None)),
            ("storage", replace(FIRST, storage_comparison=None)),
        ):
            with self.subTest(label=label), self.assertRaisesRegex(ValueError, label):
                host.compare(
                    self.images,
                    self.saved,
                    self.expected,
                    replace(self.live, correlation=twin),
                )
        self.unchanged()

    def test_preserve_exact_geometry_and_private_boundaries(self) -> None:
        for geometry in (
            GEOMETRY.replace(b"sdb 2 2064", b"sdb 2 2056"),
            GEOMETRY.replace(b"sdb 2", b"sdb 1"),
            GEOMETRY.replace(b"sde 1", b"sde 01"),
            GEOMETRY.replace(b"sde 1 2048", b"sde 1 4096"),
        ):
            with self.assertRaises(ValueError):
                host.compare(
                    self.images,
                    self.saved,
                    replace(self.expected, geometry=geometry),
                    self.live,
                )
        with self.assertRaises(ValueError):
            host.publish(
                self.saved,
                self.images,
                self.saved,
                self.expected,
                self.live,
                host.Receipt.QUEUED,
            )
        boot = self.images / "boot.img"
        boot.rename(self.images / "copy")
        boot.symlink_to("copy")
        with self.assertRaises(OSError):
            self.publish()
        self.assertFalse((self.root / "continuity").exists())

    def test_identical_other_groups_need_concrete_links(self) -> None:
        for links in (
            LINKS[:-1],
            LINKS[:-1] + (("sdf", 4),),
            LINKS[:-2] + (("sde", 5), ("sdf", 4)),
        ):
            changed = replace(FIRST, links=links)
            with self.assertRaisesRegex(ValueError, "grouping"):
                host.compare(
                    self.images,
                    self.saved,
                    self.expected,
                    replace(self.live, correlation=changed),
                )
        missing = replace(FIRST, links=())
        with self.assertRaisesRegex(ValueError, "grouping"):
            host.compare(
                self.images,
                self.saved,
                replace(self.expected, correlation=missing),
                replace(self.live, correlation=missing),
            )
        with self.assertRaisesRegex(ValueError, "observed geometry"):
            host.compare(
                self.images,
                self.saved,
                self.expected,
                replace(self.live, geometry_sha256=sha256(GEOMETRY[::-1]).hexdigest()),
            )
        self.unchanged()

    def test_no_clobber(self) -> None:
        path = self.publish()
        original = path.read_bytes()
        self.assertEqual(json.loads(original)["stream_receipt"], "queued_only")
        with self.assertRaises(FileExistsError):
            self.publish(host.Receipt.CONFIRMED)
        self.assertEqual(path.read_bytes(), original)
        self.assertEqual(len(list(self.root.iterdir())), 3)
        host.compare(self.images, self.saved, self.expected, self.live)

    def test_interruption(self) -> None:
        with patch.object(os, "fsync", side_effect=OSError), self.assertRaises(OSError):
            self.publish()
        self.unchanged()
        with (
            patch.object(host, "_publish", side_effect=KeyboardInterrupt),
            self.assertRaises(KeyboardInterrupt),
        ):
            self.publish()
        self.unchanged()
        # Failure after rename leaves a complete record with uncertain durability.
        with (
            patch.object(preserve, "_sync", side_effect=[None, OSError]),
            self.assertRaises(OSError),
        ):
            self.publish()
        path = self.root / "continuity/record.json"
        self.assertEqual(json.loads(path.read_bytes())["session"], FIRST.session.hex())
        host.compare(self.images, self.saved, self.expected, self.live)
