# SPDX-License-Identifier: MIT
"""Detached ordering comparison for #972 and #953. No executable boot bytes.

Assume ordinary selection follows this boot record, independent entry is
available, custody excludes other writers and reopened bytes survive loss.
None implies the others. STOP stands for a separately tested no-storage
start. A torn boot has unknown behavior, never credit it with exclusion.
"""

from pathlib import Path
import tempfile
import unittest

from state_spec import GUARD

PAGE = len(GUARD)
TAIL = b"T" * PAGE
STOCK = b"A" * (3 * PAGE) + TAIL
# As in the unprotected #953 tear, the first 512 bytes precede the identity.
LINUX = b"L" * PAGE + b"U" * PAGE + GUARD + TAIL
ANDROID = b"a" * PAGE + b"P" * PAGE
PAIRED = b"l" * PAGE + b"P" * PAGE
STOP = b"s" * PAGE + b"Q" * PAGE
COMPANIONS = (b"R" * PAGE, b"D" * PAGE, b"V" * PAGE)
STAGE = (ANDROID, STOCK, PAIRED, LINUX)
RETURN = (PAIRED, LINUX, ANDROID, STOCK)
DATA_CUTS = (0, 512, PAGE, 2 * PAGE, 3 * PAGE - 512, 3 * PAGE)


def ordinary(boot: bytes, data: bytes) -> str:
    # Separate from the observer: no access to its record or admission checks.
    if boot == STOP:
        return "no storage"
    if boot == ANDROID:
        return "stock" if data == STOCK else "mismatch"
    if boot == PAIRED:
        if data[1128:1144] != LINUX[1128:1144] or data[2 * PAGE : 3 * PAGE] != GUARD:
            return "excluded"
        return "linux" if data == LINUX else "mismatch"
    return "unknown boot"


class Transition(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.files = tuple(Path(tmp.name) / str(i) for i in range(5))

    def begin(self, direction: tuple[bytes, bytes, bytes, bytes]) -> None:
        self.old, self.source, self.new, self.target = direction
        for path, value in zip(
            self.files, (self.old, self.source, *COMPANIONS), strict=True
        ):
            path.write_bytes(value)
        self.writes = [0, 0]
        self.entry = True
        self.intervened = False
        self.reply: tuple[bytes, ...] | None = None

    def observe(self) -> tuple[bytes, ...]:
        return tuple(path.read_bytes() for path in self.files)

    def require_state(self, boot: bytes, data: bytes) -> None:
        if not self.entry or self.intervened:
            raise ValueError("entry or custody")
        expected = (boot, data, *COMPANIONS)
        if self.reply is not None and self.reply != expected:
            raise ValueError("conflicting reply")
        if self.observe() != expected:
            raise ValueError("unexpected bytes")

    def write(self, index: int, value: bytes, surviving: int) -> None:
        # Count attempts even if the whole write is lost. No progress journal.
        self.writes[index] += 1
        self.reply = None
        with self.files[index].open("r+b") as f:
            self.assertEqual(f.write(value[:surviving]), surviving)

    def intermediate(self, surviving: int = len(STOP)) -> None:
        self.require_state(self.old, self.source)
        self.write(0, STOP, surviving)

    def transition(self, surviving: int = len(STOCK)) -> None:
        self.require_state(STOP, self.source)
        self.write(1, self.target, surviving)

    def commit(self, surviving: int = len(STOP)) -> None:
        self.require_state(STOP, self.target)
        self.write(0, self.new, surviving)

    def start(self) -> str:
        # Observer classification only; neither OS nor the stand-in executes.
        return ordinary(*self.observe()[:2])

    def test_direct_witness(self) -> None:
        for direction in (STAGE, RETURN):
            self.begin(direction)
            self.write(1, self.target, 512)
            self.assertEqual(self.start(), "mismatch")
            self.write(1, self.target, len(self.target))
            self.require_state(self.old, self.target)
            self.write(0, self.new, len(self.new))
            self.require_state(self.new, self.target)
            self.assertEqual(self.writes[0], 1)

    def test_boot_losses(self) -> None:
        for direction in (STAGE, RETURN):
            for final in (False, True):
                for cut in (0, 512, PAGE, len(STOP) - 1):
                    self.begin(direction)
                    if final:
                        self.intermediate()
                        self.transition()
                        self.commit(cut)
                        before, after, data = STOP, self.new, self.target
                    else:
                        self.intermediate(cut)
                        before, after, data = self.old, STOP, self.source
                    self.require_state(after[:cut] + before[cut:], data)
                    self.assertEqual(
                        self.start(), "unknown boot" if cut else ordinary(before, data)
                    )
                    with self.assertRaises(ValueError):
                        self.transition()
                    with self.assertRaises(ValueError):
                        self.require_state(self.new, self.target)
                    if cut or not final:
                        with self.assertRaises(ValueError):
                            self.commit()
                    self.assertEqual(self.writes, [2, 1] if final else [1, 0])

    def test_data_losses(self) -> None:
        for direction in (STAGE, RETURN):
            for cut in DATA_CUTS:
                self.begin(direction)
                self.intermediate()
                self.transition(cut)
                mixed = self.target[:cut] + self.source[cut:]
                self.require_state(STOP, mixed)
                self.assertEqual(self.start(), "no storage")
                if mixed != self.target:
                    with self.assertRaises(ValueError):
                        self.commit()
                    self.assertEqual(self.writes, [1, 1])
                else:
                    # The untouched nonzero tail already matches.
                    self.commit()
                    self.require_state(self.new, self.target)
                    self.assertEqual(self.writes, [2, 1])

    def test_ack_loss(self) -> None:
        for direction, first, last in (
            (STAGE, "stock", "linux"),
            (RETURN, "linux", "stock"),
        ):
            for lost in (None, 0, 1, 2):
                self.begin(direction)
                self.assertEqual(self.start(), first)
                for i, (action, boot, data) in enumerate(
                    (
                        (self.intermediate, STOP, self.source),
                        (self.transition, STOP, self.target),
                        (self.commit, self.new, self.target),
                    )
                ):
                    action()
                    # Simulated verified reply, possibly lost before delivery.
                    readback = self.observe()
                    self.assertEqual(readback, (boot, data, *COMPANIONS))
                    if i != lost:
                        self.reply = readback
                    self.assertEqual(self.start(), last if i == 2 else "no storage")
                self.require_state(self.new, self.target)
                self.assertEqual(self.reply is None, lost == 2)
                self.assertEqual(self.writes, [2, 1])

    def test_entry_and_conflicting_reply(self) -> None:
        for direction in (STAGE, RETURN):
            self.begin(direction)
            self.entry = False
            with self.assertRaisesRegex(ValueError, "entry"):
                self.intermediate()
            self.assertEqual(self.writes, [0, 0])
            self.entry = True
            stale = self.observe()
            self.intermediate()
            self.reply = stale
            with self.assertRaisesRegex(ValueError, "conflicting"):
                self.transition()
            self.assertEqual(self.writes, [1, 0])

    def test_stale_observation(self) -> None:
        for direction in (STAGE, RETURN):
            for final in (False, True):
                for fault in (
                    "entry",
                    "activity",
                    "padding",
                    "body",
                    "guard",
                    "tail",
                    "R",
                    "D",
                    "V",
                ):
                    self.begin(direction)
                    self.intermediate()
                    if final:
                        self.transition()
                    self.reply = self.observe()
                    self.require_state(STOP, self.target if final else self.source)
                    if fault == "entry":
                        self.entry = False
                    elif fault == "activity":
                        self.intervened = True
                    else:
                        index = {"padding": 0, "R": 2, "D": 3, "V": 4}.get(fault, 1)
                        offset = {"guard": 3 * PAGE - 1, "tail": -1, "padding": -1}.get(
                            fault, 0
                        )
                        path = self.files[index]
                        changed = bytearray(path.read_bytes())
                        changed[offset] ^= 1
                        path.write_bytes(changed)
                    with self.assertRaises(ValueError):
                        if final:
                            self.commit()
                        else:
                            self.transition()
                    self.assertEqual(self.writes, [1, int(final)])
