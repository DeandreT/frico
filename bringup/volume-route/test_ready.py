# SPDX-License-Identifier: MIT
import subprocess as sp
import unittest
from unittest.mock import Mock, patch

import ready
import supervisor


class Readiness(unittest.TestCase):
    def setUp(self) -> None:
        self.clock = 0.0
        self.game = Mock(pid=23)
        self.surface = Mock(pid=24)
        self.game.poll.return_value = self.surface.poll.return_value = None
        self.pair = (31, 32)
        self.starts = (81, 82)
        self.enterContext(patch.object(supervisor, "servers", return_value=self.pair))
        self.identity = self.enterContext(
            patch.object(supervisor.scanout, "servers", return_value=self.starts)
        )
        self.enterContext(patch.object(supervisor, "ticks", return_value=99))
        self.enterContext(
            patch.object(supervisor.time, "monotonic", side_effect=lambda: self.clock)
        )
        self.enterContext(
            patch.object(supervisor.time, "sleep", side_effect=self.advance)
        )
        self.run_mock = self.enterContext(
            patch.object(sp, "run", side_effect=self.attempt)
        )
        self.displays = [Mock(root=1), Mock(root=2)]
        self.enterContext(
            patch.object(ready, "Display", side_effect=self.displays.__getitem__)
        )
        for i, x in enumerate(self.displays):
            x.selection.return_value = 71
            x.owner.side_effect = {71: 23, 89: 24}.__getitem__
            properties = {
                (i + 1, b"_NET_SUPPORTING_WM_CHECK", 33): 71,
                (71, b"_NET_SUPPORTING_WM_CHECK", 33): 71,
                (i + 1, b"GAMESCOPE_PID", 6): 23,
                (i + 1, b"GAMESCOPE_XWAYLAND_SERVER_ID", 6): i,
            }
            x.property32.side_effect = lambda *key, table=properties: table[key]
            x.attributes.side_effect = self.attrs
            x.children.return_value = [89]
        self.mapping = 2
        self.redirect = True

    def advance(self, delta: float) -> None:
        self.clock += delta

    def attrs(self, window: int) -> list[int]:
        attr = [0] * 25
        if window == 89:
            attr[2], attr[3], attr[10], attr[23] = 1024, 768, 1, self.mapping
        elif self.redirect:
            attr[24] = 1 << 20
        return attr

    def attempt(
        self, args: list[str], *, timeout: float, **_: object
    ) -> sp.CompletedProcess[bytes]:
        self.assertGreater(timeout, 0)
        try:
            ready.probe(*map(int, args[-3:]))
        except ready.Pending:
            return sp.CompletedProcess(args, 75)
        return sp.CompletedProcess(args, 0)

    def wait(self, *, once: bool = False) -> None:
        supervisor.wait_x(
            self.game,
            self.pair,
            self.starts,
            self.clock + 2,
            self.surface,
            89,
            99,
            once=once,
        )

    def test_delayed_managers_and_mapping(self) -> None:
        self.displays[1].selection.side_effect = [0, 71, 71, 71, 71, 71]
        self.displays[0].selection.side_effect = [0, 71, 71, 71, 71]
        supervisor.wait_x(self.game, self.pair, self.starts, 2)
        self.assertEqual(self.clock, 1)
        self.displays[0].children.assert_not_called()
        states = iter((0, 1, 2))

        def children() -> list[int]:
            self.mapping = next(states)
            return [89]

        self.displays[0].children.side_effect = children
        self.wait()
        self.assertEqual(self.clock, 2)
        self.assertEqual(self.run_mock.call_count, 6)

    def test_bounded_failure(self) -> None:
        self.redirect = False
        with self.assertRaises(TimeoutError):
            self.wait()
        self.assertEqual(self.clock, 2)
        self.redirect = True
        self.mapping = 0
        with self.assertRaises(TimeoutError):
            self.wait()
        self.assertEqual(self.clock, 4)
        with self.assertRaises(sp.CalledProcessError):
            self.wait(once=True)
        self.assertEqual(self.clock, 4)
        self.run_mock.side_effect = sp.TimeoutExpired("generated", 2)
        with self.assertRaises(sp.TimeoutExpired):
            self.wait()

    def test_wrong_identity_is_terminal(self) -> None:
        self.displays[1].selection.return_value = 72
        with self.assertRaises(ValueError):
            self.wait()
        self.displays[1].selection.return_value = 71
        self.displays[0].owner.side_effect = {71: 23, 89: 25}.__getitem__
        with self.assertRaises(ValueError):
            self.wait()
        self.displays[0].owner.side_effect = {71: 23, 89: 24}.__getitem__
        self.identity.side_effect = [self.starts, (81, 83)]
        with self.assertRaises(ValueError):
            self.wait()
        self.assertEqual(self.clock, 0)
