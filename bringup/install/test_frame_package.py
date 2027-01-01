# SPDX-License-Identifier: MIT
"""Generated verifier boundaries and private temporary files only."""

from dataclasses import replace
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import patch

import frame_package
import frame_plan
import frame_wire
from frico_vm.initramfs import CpioEntry, encode_cpio_newc
from installer import sha
import measure
import preserve
from state_spec import StateSpec
from storage import verity_digest
from test_frame_plan import FULL, GEOMETRY, LINKS, REFS, SOURCE


class Package(unittest.TestCase):
    def setUp(self) -> None:
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.images = root / "images"
        self.media = root / "media"
        self.out = root / "private" / "records"
        self.old = root / "roots" / "installed"
        self.path = root / "selection" / "candidate"
        for d in (
            self.images,
            self.media,
            self.out.parent,
            self.old.parent,
            self.path.parent,
        ):
            d.mkdir(mode=0o700)
        for name in (
            "geometry.txt",
            "installed.json",
            "boot.img",
            "recovery.img",
            "dtbo.img",
            "vbmeta.img",
        ):
            (self.images / name).touch()
        for name in ("boot.img", "initramfs.gz"):
            (self.media / name).touch()
        self.old.write_bytes(b"O" * 8192)
        self.path.write_bytes(b"C" * 4096)
        self.spec = StateSpec(
            bytes(range(16)).hex(), verity_digest(self.old), 106 << 30
        ).encode()
        (self.media / "state.spec").write_bytes(self.spec)
        self.pins = frame_plan.Predecessor(
            sha(GEOMETRY).hex(),
            sha(b"capture").hex(),
            sha(self.spec).hex(),
            sha(b"acknowledged").hex(),
            sha(self.old.read_bytes()).hex(),
            LINKS,
            False,
        )
        self.candidate = frame_plan.Candidate(
            SOURCE,
            frame_wire.Expected(
                4096,
                sha(self.path.read_bytes()),
                bytes.fromhex(verity_digest(self.path)),
            ),
        )
        # Model verified capture and guarded restore results, including a boot
        # digest different from the original capture. No boot files are built.
        self.refs = self.enterContext(
            patch.object(
                measure.backup_pack,
                "references",
                return_value=(GEOMETRY, REFS[:8] + sha(b"stock") + REFS[40:]),
            )
        )
        context = b"".join(REFS[i + 8 : i + 40] for i in range(0, 160, 40))
        self.restore = self.enterContext(
            patch.object(
                measure, "restore_plan", return_value=b"FRICOR02" + context + self.spec
            )
        )
        self.reviewed = self.plan()

    def plan(self) -> bytes:
        return frame_plan.prepare(
            self.path,
            self.candidate,
            images=self.images,
            media=self.media,
            frame=self.old,
            pins=self.pins,
        )

    def prepare(self) -> frame_package.Claim:
        return frame_package.prepare(
            self.path,
            self.candidate,
            reviewed=self.reviewed,
            images=self.images,
            media=self.media,
            frame=self.old,
            pins=self.pins,
            output=self.out,
        )

    def test_contract(self) -> None:
        for suffix in (False, True):
            self.pins = replace(self.pins, stock_suffix=suffix)
            self.reviewed = self.plan()
            self.refs.reset_mock()
            self.restore.reset_mock()
            self.out = self.out.parent / str(suffix)
            claim = self.prepare()
            self.refs.assert_called_once_with(
                self.images, self.pins.geometry, self.pins.installed
            )
            self.restore.assert_called_once_with(
                self.images,
                self.pins.installed,
                self.media,
                self.pins.final,
                root=self.old,
                state_spec_sha256=self.pins.spec,
                stock_suffix=suffix,
            )
            self.assertEqual(
                set(os.listdir(self.out)), {"frame.plan", "frame.key", "frame.trust"}
            )
            self.assertEqual(stat.S_IMODE(self.out.stat().st_mode), 0o700)
            entries: list[CpioEntry] = []
            claim(entries.extend)
            self.assertEqual(len(entries), 3)
            for entry in entries:
                member = self.out / entry.path
                self.assertEqual(stat.S_IMODE(member.stat().st_mode), 0o400)
                self.assertTrue(entry.data == member.read_bytes())
                header = encode_cpio_newc([entry])[:110]
                self.assertEqual(
                    [int(header[i : i + 8], 16) for i in range(14, 46, 8)],
                    [stat.S_IFREG | 0o400, 0, 0, 1],
                )
            self.assertEqual((self.out / "frame.plan").read_bytes(), self.reviewed)
            expected = (
                b"FRICOT01"
                + (8192).to_bytes(8, "little")
                + (4096).to_bytes(8, "little")
                + sha(self.reviewed)
                + sha(b"C" * 4096)
                + bytes.fromhex(verity_digest(self.path))
                + sha(GEOMETRY)
                + SOURCE
                + sha(b"O" * 8192)
                + sha(b"acknowledged")
                + sha(FULL)
                + sha(b"R" * 4096)
                + sha(b"T" * 4096)
                + sha(b"V" * 4096)
                + preserve.CAPACITY.to_bytes(8, "little")
                + bytes([4, 0, 3, 5, 1, 2, suffix])
                + self.spec
            )
            self.assertEqual((self.out / "frame.trust").read_bytes(), expected)
            key = (self.out / "frame.key").read_bytes()
            self.assertTrue(len(key) == 32 and any(key))
            with self.assertRaises(ValueError):
                claim(entries.extend)
        self.assertTrue((self.out.parent / "False/frame.key").read_bytes() != key)

    def refused(self) -> None:
        with self.assertRaises(ValueError):
            self.prepare()
        self.assertFalse(self.out.exists())

    def test_mixed_reviews(self) -> None:
        raw = self.reviewed
        for wrong in (
            raw[:-1],
            raw + b"x",
            b"FRICOI02" + raw[8:],
            b"FRICOR02" + raw[8:],
            raw[:65] + bytes(32) + raw[97:],
        ):
            self.reviewed = wrong
            self.refused()
        self.reviewed = raw
        pins = self.pins
        for other in (
            replace(pins, final=sha(b"other").hex()),
            replace(pins, stock_suffix=True),
            replace(pins, links=tuple((name, (lun + 1) % 6) for name, lun in LINKS)),
            replace(pins, root=sha(b"other").hex()),
            replace(pins, spec=sha(b"other").hex()),
        ):
            self.pins = other
            self.refused()
        self.pins = pins
        self.restore.side_effect = ValueError("unverified pair")
        self.refused()

    def test_mixed_references(self) -> None:
        original = self.restore.return_value
        for offset in (8, 40, 72, 104):
            other = sha(b"different partition")
            self.restore.return_value = (
                original[:offset] + other + original[offset + 32 :]
            )
            self.refused()

    def test_selection(self) -> None:
        candidate = self.candidate
        expected = candidate.expected
        for other in (
            replace(candidate, provenance=sha(b"another source")),
            replace(candidate, expected=replace(expected, measurement=sha(b"other"))),
            replace(
                candidate, expected=replace(expected, size=frame_wire.LARGE + 4096)
            ),
            replace(candidate, expected=replace(expected, sha256=sha(b"other"))),
        ):
            self.candidate = other
            self.refused()
        self.candidate = candidate
        self.path.write_bytes(b"X" * 4096)
        self.refused()
        self.path.unlink()
        self.path.hardlink_to(self.old)
        self.refused()

    def test_changed_evidence(self) -> None:
        def change(n: int) -> bytes:
            (self.images / "installed.json").write_bytes(b"changed")
            return bytes([1]) * n

        with patch.object(os, "urandom", side_effect=change):
            self.refused()
        self.assertFalse(list(self.out.parent.iterdir()))

    def test_private_separate_output(self) -> None:
        self.out.parent.chmod(0o755)
        self.refused()
        for parent in (self.images, self.media, self.path.parent, self.old.parent):
            self.out = parent / "kit"
            self.refused()

    def test_no_clobber(self) -> None:
        publish = preserve._publish

        def compete(stage: Path, dest: Path) -> None:
            dest.mkdir()
            publish(stage, dest)

        with (
            patch.object(preserve, "_publish", compete),
            self.assertRaises(FileExistsError),
        ):
            self.prepare()
        self.assertFalse(list(self.out.iterdir()))
        self.assertEqual(list(self.out.parent.iterdir()), [self.out])
        with self.assertRaises(FileExistsError):
            self.prepare()

    def test_tamper(self) -> None:
        for name in (
            "frame.plan",
            "frame.key",
            "frame.trust",
            "install.key",
            "claimed",
        ):
            self.out = self.out.parent / name
            claim = self.prepare()
            member = self.out / name
            if member.exists():
                size = member.stat().st_size
                member.unlink()
                member.write_bytes(bytes(size))
                member.chmod(0o400)
            else:
                member.touch()
            with self.assertRaises((ValueError, FileExistsError)):
                claim(lambda _: self.fail("accepted mixed package"))

    def test_consumed_on_error(self) -> None:
        def fail_pack(_: list[CpioEntry]) -> None:
            raise OSError("packing failed")

        claim = self.prepare()
        with self.assertRaises(OSError):
            claim(fail_pack)
        self.assertTrue((self.out / "claimed").is_file())
        with self.assertRaises(ValueError):
            claim(lambda _: self.fail("retried failed packing"))

    def test_recheck_at_claim(self) -> None:
        claim = self.prepare()
        self.path.write_bytes(b"D" * 4096)
        with self.assertRaisesRegex(ValueError, "changed Frame package evidence"):
            claim(lambda _: self.fail("stale selection"))

    def test_replaced_directory(self) -> None:
        claim = self.prepare()
        self.out.rename(self.out.with_name("original"))
        self.out.mkdir(mode=0o700)
        with self.assertRaisesRegex(ValueError, "replaced"):
            claim(lambda _: self.fail("replaced directory"))
        self.assertFalse(list(self.out.iterdir()))

    def test_invalid_key_source(self) -> None:
        with patch.object(os, "urandom", return_value=bytes(32)):
            self.refused()
