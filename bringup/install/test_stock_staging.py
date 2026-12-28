# SPDX-License-Identifier: MIT
"""Detached initial-staging loss model. Only self-generated regular files."""

from dataclasses import dataclass, replace
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch

from installer import BLOCK, HEADER, plan, sha
from interrupted_guest import PAGE, disks
from lun_guest import MIB, ROLES
from state_spec import GUARD, StateSpec

PREFIX = 3 * BLOCK
FULL = PREFIX + MIB
BOOT = ROLES.index("boot")
REFS = ("boot", "recovery", "dtbo", "vbmeta")
# Selected surviving writes, not a prediction of flush order. A partial
# received chunk is buffered; it does not add any bytes to the first cut.
STAGE_CUTS = (0, 512, BLOCK, BLOCK + PAGE, 2 * BLOCK, PREFIX - PAGE, PREFIX)
RETURN_CUTS = (0, 512, PAGE, BLOCK, PREFIX - PAGE, PREFIX - 512, FULL)


@dataclass(frozen=True)
class Record:
    operation: bytes
    geometry: str
    installed: str
    manifest: str
    stage: bytes
    # Simulated observer outcomes only. No receipt is reconstructed on loss.
    stage_receipt: bytes | None = None
    ack: bool = False
    final_receipt: bytes | None = None
    entry: str = "independent"


class StockStaging(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.paths = disks(self.root, b"A" * PREFIX)
        # Synthetic stock header and distinct nonzero padding in the boot LUN.
        with self.paths[BOOT].open("r+b") as f:
            f.seek(MIB)
            f.write(b"ANDROID!" + b"B" * (PAGE - 8))
        self.baseline = tuple(p.read_bytes() for p in self.paths)
        self.metadata = self.root / "external-state"
        self.metadata.write_bytes(b"original")
        self.boot_attempts = 0
        self.writes = 0
        self.images = self.root / "images"
        self.saved = self.root / "preserved"
        geometry = "".join(
            f"sd{chr(97 + i)} 1 2048 {(len(raw) - 2 * MIB) // 512} {role if role != 'bootbak' else 'other'}\n"
            for i, (raw, role) in enumerate(zip(self.baseline, ROLES, strict=True))
        ).encode()
        for folder in (self.images, self.saved):
            folder.mkdir(mode=0o700)
            (folder / "geometry.txt").write_bytes(geometry)
        refs = {}
        for role in REFS:
            data = self.baseline[ROLES.index(role)][MIB:-MIB]
            (self.images / f"{role}.img").write_bytes(data)
            refs[role] = {"bytes": len(data), "sha256": sha(data).hex()}
        installed = json.dumps(refs, indent=2).encode()
        (self.images / "installed.json").write_bytes(installed)
        original = self.baseline[0][MIB:-MIB]
        self.assertEqual(original[PREFIX:], b"T" * MIB)
        self.source = self.saved / "userdata.img"
        self.source.write_bytes(original)
        manifest = json.dumps(
            {
                "role": "userdata",
                "bytes": FULL,
                "sha256": sha(original).hex(),
                "geometry_sha256": sha(geometry).hex(),
            },
            sort_keys=True,
        ).encode()
        (self.saved / "manifest.json").write_bytes(manifest)
        self.capture = {
            p: (sha(p.read_bytes()), p.stat().st_ctime_ns)
            for folder in (self.saved, self.images)
            for p in folder.iterdir()
        }

        # Actual guarded chunk planner, generated payload (not mountable).
        identity = bytes(range(16))
        spec = StateSpec(identity.hex(), "a" * 64, PREFIX).encode()
        header = bytearray(b"L" * BLOCK)
        header[1080:1082] = b"\x53\xef"
        header[1128:1144] = identity
        self.stage = bytes(header) + bytes(BLOCK) + b"S" * (BLOCK - PAGE) + GUARD
        image = self.root / "state.ext4"
        image.write_bytes(self.stage)
        raw = plan(image, False, geometry, identity, spec=spec)
        self.assertEqual(
            raw[HEADER.size :],
            sha(bytes(header)) + bytes(32) + sha(self.stage[-BLOCK:]) + spec,
        )
        self.retained = Record(
            os.urandom(16),
            sha(geometry).hex(),
            sha(installed).hex(),
            sha(manifest).hex(),
            sha(raw),
        )
        self.verify_capture()

    def verify_capture(self) -> None:
        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "ufs"))
        try:
            import preserve  # ty: ignore[import-not-found]
            import verify_backup  # ty: ignore[import-not-found]
        finally:
            sys.path.pop(0)
        self.assertEqual(preserve.CAPACITY, 113_885_650_944)
        with patch.object(preserve, "CAPACITY", FULL):
            verify_backup.verify(
                self.images,
                self.saved,
                installed_sha256=self.retained.installed,
                manifest_sha256=self.retained.manifest,
                geometry_sha256=self.retained.geometry,
            )

    def tearDown(self) -> None:
        self.assertEqual(self.boot_attempts, 0)
        self.assertEqual(
            self.capture,
            {
                p: (sha(p.read_bytes()), p.stat().st_ctime_ns)
                for folder in (self.saved, self.images)
                for p in folder.iterdir()
            },
        )

    def write(self, index: int, start: int, data: bytes) -> None:
        # Every modeled staging/return write goes through this counter,
        # including a same-byte attempt. No boot write is permitted.
        if index == BOOT:
            self.boot_attempts += 1
        self.assertEqual(index, 0)
        self.assertTrue(0 <= start < start + len(data) <= FULL)
        self.writes += 1
        with self.paths[index].open("r+b") as disk:
            disk.seek(MIB + start)
            self.assertEqual(disk.write(data), len(data))
            disk.flush()
            os.fsync(disk.fileno())

    def observe(self) -> bytes:
        # Independent fresh reads; no receipt, write count or progress input.
        for path, expected in zip(self.paths[1:], self.baseline[1:], strict=True):
            if path.read_bytes() != expected:
                raise ValueError("boot, companion or GPT")
        raw = self.paths[0].read_bytes()
        before = self.baseline[0]
        if (
            len(raw) != len(before)
            or raw[:MIB] != before[:MIB]
            or raw[-MIB:] != before[-MIB:]
        ):
            raise ValueError("userdata GPT or length")
        return raw[MIB:-MIB]

    def admit(self, record: Record) -> tuple[bytes, bytes]:
        if record.entry != "independent" or self.metadata.read_bytes() != b"original":
            raise ValueError("entry or external state")
        if replace(record, stage_receipt=None, ack=False) != self.retained:
            raise ValueError("operation, capture or final boot history")
        if record.stage_receipt not in (None, record.stage) or (
            record.ack and not record.stage_receipt
        ):
            raise ValueError("receipt history")
        self.verify_capture()
        return self.observe(), self.source.read_bytes()

    def resume(self, record: Record, stop: int) -> None:
        data, original = self.admit(record)
        # stop injects the NEXT interruption only. Reconstruct the surviving
        # ranges from bytes, even when the Linux identity has disappeared.
        if data == original:
            return
        ends = (PREFIX,) if record.stage_receipt else STAGE_CUTS
        for end in ends:
            for start in RETURN_CUTS:
                if (
                    start < end
                    and data
                    == original[:start] + self.stage[start:end] + original[end:]
                ):
                    if not start < stop <= FULL:
                        raise ValueError("invalid simulated cut")
                    self.write(0, start, original[start:stop])
                    return
        raise ValueError("unknown surviving bytes")

    def complete(self, record: Record) -> None:
        data, original = self.admit(record)
        if data != original:
            raise ValueError("incomplete userdata")

    def test_staging_losses(self) -> None:
        for end in STAGE_CUTS:
            with self.subTest(end=end):
                if end:
                    self.write(0, 0, self.stage[:end])
                    saved = self.source.read_bytes()
                    self.assertEqual(self.observe(), self.stage[:end] + saved[end:])
                    with self.assertRaisesRegex(ValueError, "incomplete"):
                        self.complete(self.retained)
                    if end > PAGE:
                        self.resume(self.retained, PAGE)
                        self.assertEqual(
                            self.observe(),
                            saved[:PAGE] + self.stage[PAGE:end] + saved[end:],
                        )
                self.resume(self.retained, FULL)
                self.complete(self.retained)
                self.assertEqual(
                    tuple(p.read_bytes() for p in self.paths), self.baseline
                )

    def test_return_losses(self) -> None:
        for receipt, ack in (
            (None, False),
            (self.retained.stage, False),
            (self.retained.stage, True),
        ):
            record = replace(self.retained, stage_receipt=receipt, ack=ack)
            self.write(0, 0, self.stage)
            for stop in RETURN_CUTS[1:]:
                with self.assertRaisesRegex(ValueError, "incomplete"):
                    self.complete(record)
                self.resume(record, stop)
                self.assertEqual(
                    self.observe(),
                    self.source.read_bytes()[:stop] + self.stage[stop:] + b"T" * MIB
                    if stop < PREFIX
                    else self.source.read_bytes(),
                )
            self.complete(record)
            count = self.writes
            self.resume(record, FULL)
            self.assertEqual(self.writes, count)

    def test_history_does_not_follow_from_equality(self) -> None:
        for bad in (
            replace(self.retained, operation=os.urandom(16)),
            replace(self.retained, stage=sha(b"different stage plan")),
            replace(self.retained, manifest="0" * 64),
            replace(self.retained, installed="0" * 64),
            replace(self.retained, geometry="0" * 64),
            replace(self.retained, stage_receipt=b"other"),
            replace(self.retained, ack=True),
            replace(self.retained, final_receipt=sha(b"completed paired boot")),
            *(
                replace(self.retained, entry=e)
                for e in ("missing", "unknown activity", "Android first")
            ),
        ):
            self.assertEqual(self.observe(), self.source.read_bytes())
            with self.assertRaises(ValueError):
                self.complete(bad)
            with self.assertRaises(ValueError):
                self.resume(bad, FULL)
        self.metadata.write_bytes(b"changed independently")
        with self.assertRaisesRegex(ValueError, "external"):
            self.complete(self.retained)
        self.assertEqual(self.writes, 0)

    def test_android_first_or_uncertain_restart(self) -> None:
        self.write(0, 0, self.stage[:BLOCK])
        for history in ("Android first", "unknown activity", "missing"):
            with self.assertRaisesRegex(ValueError, "entry"):
                self.resume(replace(self.retained, entry=history), FULL)
        # Proxy for an intervening change outside the saved five extents.
        self.metadata.write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "external"):
            self.resume(self.retained, FULL)
        self.assertEqual(self.writes, 1)

    def test_substituted_capture(self) -> None:
        self.write(0, 0, self.stage[:BLOCK])
        # Even a self-consistent replacement cannot supply the retained pin.
        other = self.root / "different"
        shutil.copytree(self.saved, other)
        data = b"?" + self.source.read_bytes()[1:]
        (other / "userdata.img").write_bytes(data)
        manifest = other / "manifest.json"
        fields = json.loads(manifest.read_bytes())
        fields["sha256"] = sha(data).hex()
        manifest.write_text(json.dumps(fields, sort_keys=True))
        with (
            patch.object(self, "saved", other),
            patch.object(self, "source", other / "userdata.img"),
            self.assertRaisesRegex(ValueError, "capture metadata"),
        ):
            self.resume(self.retained, FULL)
        self.assertEqual(self.writes, 1)

    def test_drift(self) -> None:
        self.write(0, 0, self.stage[:BLOCK])
        count = self.writes
        # Separate fault copies simulate external survivors, never boot writes
        # by the model. Include an intact header with damaged boot padding.
        for index, offset in (
            (BOOT, MIB),
            (BOOT, -MIB - 1),
            (1, MIB),
            (2, MIB),
            (3, MIB),
            (0, 512),
            (0, -512),
            (0, MIB + BLOCK + 17),
            (0, -MIB - 1),
        ):
            path = self.paths[index]
            fault = self.root / "fault"
            changed = bytearray(path.read_bytes())
            if index == BOOT and offset == MIB:
                changed[MIB : MIB + 512] = b"ANDROID!" + b"L" * 504
            else:
                changed[offset] ^= 1
            fault.write_bytes(changed)
            self.paths[index] = fault
            try:
                with self.assertRaises(ValueError):
                    self.resume(self.retained, FULL)
                with self.assertRaises(ValueError):
                    self.complete(self.retained)
            finally:
                self.paths[index] = path
        with self.assertRaisesRegex(ValueError, "unknown surviving"):
            self.resume(replace(self.retained, stage_receipt=self.retained.stage), FULL)
        self.assertEqual(count, self.writes)
        self.resume(self.retained, FULL)
        self.complete(self.retained)
        # A previous readback cannot cover a subsequent last-byte change.
        self.write(0, FULL - 1, b"?")
        with self.assertRaisesRegex(ValueError, "incomplete"):
            self.complete(self.retained)
        with self.assertRaisesRegex(ValueError, "unknown surviving"):
            self.resume(self.retained, FULL)

    def test_production_accounting(self) -> None:
        capacity = 222_432_912 * 512
        prefix = 106 << 30
        self.assertEqual(capacity, 113_885_650_944)
        self.assertEqual(capacity - prefix, 69_017_600)
        self.assertEqual(prefix - len(GUARD), 113_816_629_248)
        self.assertEqual(divmod(capacity, BLOCK), (27152, 1_908_736))
