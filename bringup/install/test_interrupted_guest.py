# SPDX-License-Identifier: MIT
"""Host-only controls for the optional installed interruption fixture."""

import unittest

from interrupted_guest import MIB, PAGE, SIZE, changes, verdict


class InterruptedGuest(unittest.TestCase):
    def test_phase(self) -> None:
        start = "Run /guest-start as init process\n" + "".join(
            f" sd{x}: sd{x}1\n" for x in "abcdef"
        )
        mount = (
            "EXT4-fs (sdb1): mounted filesystem example r/w with ordered data mode\n"
        )
        stop = "phoenix-root: stopped: "
        end = "reboot: Power down"
        early = stop + "state partition unavailable\n" + end
        late = stop + "Frame image length\n" + end
        self.assertTrue(verdict(start + early, True, "example"))
        self.assertTrue(verdict(start + mount + late, False, "example"))
        self.assertFalse(verdict(start + mount + late, False, "other"))
        self.assertFalse(verdict(start.replace("sdb", "sda") + early, True, "example"))
        self.assertFalse(verdict(start + mount + early, True, "example"))
        self.assertFalse(verdict(start + late, False, "example"))
        self.assertFalse(
            verdict(start + mount.replace("r/w", "ro") + late, False, "example")
        )
        self.assertFalse(verdict(start + early.removesuffix(end), True, "example"))
        self.assertFalse(
            verdict(start + "phoenix-root: exec systemd\n" + early, True, "example")
        )

    def test_extent_boundaries(self) -> None:
        before = bytes(SIZE + 3 * MIB)
        after = bytearray(before)
        for pos in (
            MIB - 1,
            MIB,
            MIB + PAGE,
            MIB + 2 * PAGE,
            MIB + 3 * PAGE,
            MIB + SIZE - 1,
            MIB + SIZE,
            SIZE + 2 * MIB - 1,
            SIZE + 2 * MIB,
        ):
            after[pos] = 1
        n = SIZE // PAGE
        self.assertEqual(
            changes(before, bytes(after), {1}, {2}, {0, 1, 2, 3}),
            {
                "guard": [-1, n + MIB // PAGE],
                "header": [0],
                "journal": [1],
                "body": [2],
                "allocated": [3],
                "free": [n - 1],
                "tail": [n, n + MIB // PAGE - 1],
            },
        )
        with self.assertRaises(RuntimeError):
            changes(before, b"", set(), set(), set())
