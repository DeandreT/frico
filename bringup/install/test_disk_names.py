# SPDX-License-Identifier: MIT
"""Invented disk groups shared with tests/disk_names.rs. No device inputs."""

from collections import Counter
import json
from pathlib import Path
import sys
import tempfile
import unittest

from installer import plan, sha
from restore import LIMITS, restore_plan

# Partition number, start and length in sectors, role. Keep each group intact.
STATE = ("1 128 8 userdata", "2 256 8 other")
BOOT = ("1 128 16 boot", "2 256 8 dtbo")
REFERENCES = ("1 128 8 recovery", "2 256 8 vbmeta")
OTHER = ("1 512 8 other",)
SPARE = ("2 640 8 other",)
BASE = (STATE, BOOT, REFERENCES, OTHER, OTHER, SPARE)
CASES = {
    "rename": (BOOT, STATE, *BASE[2:]),
    "role": ((STATE[0], BOOT[1]), (BOOT[0], STATE[1]), *BASE[2:]),
    "extent": ((STATE[0], "2 256 16 other"), *BASE[1:]),
    "split": ((STATE[0],), (STATE[1],), *BASE[1:]),
    "merge": (*BASE[:4], OTHER + SPARE),
    "missing": BASE[:-1],
    "extra": (*BASE, ("1 768 8 other",)),
    "multiplicity": (*BASE[:4], SPARE, SPARE),
}


def geometry(groups: tuple[tuple[str, ...], ...]) -> bytes:
    return "".join(
        f"sd{letter} {row}\n"
        for letter, group in zip("abcdefg"[: len(groups)], groups, strict=True)
        for row in group
    ).encode()


def plans(root: Path) -> tuple[bytes, bytes, bytes]:
    images = root / "images"
    images.mkdir()
    original = geometry(BASE)
    (images / "geometry.txt").write_bytes(original)
    records = {}
    for role in LIMITS:
        data = b"ANDROID!" + bytes(8184) if role == "boot" else bytes(4096)
        (images / f"{role}.img").write_bytes(data)
        records[role] = {"bytes": len(data), "sha256": sha(data).hex()}
    manifest = json.dumps(records, indent=2).encode()
    (images / "installed.json").write_bytes(manifest)
    identity = bytes(range(16))
    (root / "state.spec").write_text(identity.hex() + "\n")
    boot = root / "boot.img"
    boot.write_bytes(b"ANDROID!" + b"B" * 4088)
    state = root / "state.ext4"
    state.write_bytes(bytes(4096))
    install = plan(boot, True, original, identity)
    restore = restore_plan(images, sha(manifest).hex(), root, sha(install).hex())
    return plan(state, False, original, identity), install, restore


class DiskNames(unittest.TestCase):
    def test_geometry_and_original_receipt(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _, install, restore = plans(root)
            images = root / "images"
            pin = sha((images / "installed.json").read_bytes()).hex()
            receipt = sha(install).hex()
            self.assertEqual(set(CASES["multiplicity"]), set(BASE))
            for name, groups in CASES.items():
                with self.subTest(case=name):
                    self.assertEqual(Counter(groups) == Counter(BASE), name == "rename")
                    (images / "geometry.txt").write_bytes(geometry(groups))
                    with self.assertRaisesRegex(
                        ValueError, "wrong final boot installation receipt"
                    ):
                        restore_plan(images, pin, root, receipt)
            (images / "geometry.txt").write_bytes(geometry(BASE))
            self.assertEqual(restore_plan(images, pin, root, receipt), restore)

    def test_preservation_checks_first_record(self) -> None:
        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "ufs"))
        try:
            from preserve import preserve  # ty: ignore[import-not-found]
        finally:
            sys.path.pop(0)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            expected = geometry(BASE)
            for name, groups in CASES.items():
                with self.subTest(case=name):
                    record = iter([geometry(groups)])
                    with self.assertRaisesRegex(
                        ValueError, "unexpected geometry or role"
                    ):
                        preserve(root, expected, record.__next__)
                    self.assertFalse((root / "preserved").exists())
            payload = bytes(4096)
            ok = iter([expected, b"userdata", payload, sha(payload), b"complete"])
            preserve(root, expected, ok.__next__)
            self.assertEqual((root / "preserved/geometry.txt").read_bytes(), expected)
