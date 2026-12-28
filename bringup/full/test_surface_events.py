# SPDX-License-Identifier: MIT
"""Use only private Xvfb displays and windows owned by this control."""

from contextlib import redirect_stdout
import ctypes as c
import io
import os
import select
import shutil
import subprocess as sp
import unittest
from unittest.mock import patch

import seat_welcome as vis
import welcome_observer as observer


class Continuity(unittest.TestCase):
    def test_original_only(self) -> None:
        self.assertFalse(observer.original_pass(89.999, 1))
        self.assertTrue(observer.original_pass(90, 1))
        self.assertFalse(observer.original_pass(89, 2))
        with self.assertRaisesRegex(RuntimeError, "original-discontinuity"):
            observer.original_pass(90, 2)

    def test_inventory(self) -> None:
        surfaces = object.__new__(vis.Surfaces)
        seq = vis.Sequence(b"")
        with (
            patch.object(surfaces, "barrier", return_value=False),
            patch.object(surfaces, "candidates", return_value=[]) as found,
        ):
            self.assertEqual(surfaces.capture(seq), 0)
            self.assertEqual(seq.generation, 1)
            seq.bind((":0", 7))
            self.assertEqual(surfaces.capture(seq), 0)
            self.assertEqual(seq.generation, 2)
            found.return_value = [(":0", 7), (":1", 7)]
            with self.assertRaisesRegex(RuntimeError, "multiple-windows"):
                surfaces.capture(seq)

    def test_successor_retains_stale_history(self) -> None:
        frame = (bytes(range(218)) * 384, bytes(range(132)) * 55)
        old = (frame[0], bytes(x + 1 for x in frame[1]))
        seq = vis.Sequence(b"".join(frame))
        seq.bind((":0", 5))
        seq.sample([old] * 3, 0)
        seq.reset("configure")
        seq.bind((":0", 5))
        seq.sample([frame] * 3, 10)
        self.assertEqual(seq.sample([frame, frame, old], 20), 0)
        for t in range(30, 121, 15):
            self.assertEqual(seq.sample([frame] * 3, t), t - 30)
        self.assertEqual(seq.generation, 2)


@unittest.skipUnless(shutil.which("Xvfb"), "requires private Xvfb")
class Events(unittest.TestCase):
    def server(self) -> str:
        read, write = os.pipe()
        try:
            vm = sp.Popen(
                [
                    "Xvfb",
                    "-displayfd",
                    str(write),
                    "-nolisten",
                    "tcp",
                    "-noreset",
                    "-screen",
                    "0",
                    "1280x800x24",
                ],
                pass_fds=(write,),
                stderr=sp.DEVNULL,
            )
            self.addCleanup(vm.wait, 5)
            self.addCleanup(vm.terminate)
            os.close(write)
            self.assertTrue(select.select([read], [], [], 5)[0])
            with os.fdopen(os.dup(read), "rb") as ready:
                display = int(ready.readline(32))
            self.assertIsNone(vm.poll())
            return ":" + str(display)
        finally:
            os.close(read)

    def test_structure_and_errors(self) -> None:
        out = self.enterContext(redirect_stdout(io.StringIO()))
        self.enterContext(patch.dict(os.environ, XAUTHORITY=os.devnull))
        a, b = self.server(), self.server()
        x = vis.Surfaces((a, b))
        lib = c.CDLL("libX11.so.6")
        close = vis.function(lib, "XCloseDisplay", vis.I, vis.P)
        for ptr in x.connections.values():
            self.addCleanup(close, ptr)
        conn = x.connections[a]
        create = vis.function(
            lib,
            "XCreateSimpleWindow",
            vis.U,
            vis.P,
            vis.U,
            vis.I,
            vis.I,
            vis.I,
            vis.I,
            vis.I,
            vis.U,
            vis.U,
        )
        move = vis.function(
            lib, "XMoveResizeWindow", vis.I, vis.P, vis.U, vis.I, vis.I, vis.I, vis.I
        )
        destroy = vis.function(lib, "XDestroyWindow", vis.I, vis.P, vis.U)
        win = create(conn, x.roots[conn], 0, 0, 1280, 800, 0, 0, 0)
        x.watched = a, win
        x.watch(conn, win, 1 << 17)
        self.assertFalse(x.barrier("watch"))
        move(conn, win, 0, 0, 1280, 800)
        self.assertFalse(x.barrier("unchanged"))
        queue = vis.function(lib, "XPutBackEvent", vis.I, vis.P, c.POINTER(vis.Event))
        event = vis.Event(kind=34, display=conn)
        queue(conn, c.byref(event))
        self.assertTrue(x.barrier("queued"))
        self.assertIn("pending-event queued " + a + " 34", out.getvalue())
        self.assertFalse(x.barrier("drained"))
        for geometry in ((4, 8, 1280, 800), (4, 8, 900, 600)):
            move(conn, win, *geometry)
            self.assertTrue(x.barrier("change"))
            self.assertIn(" ".join(map(str, geometry)), out.getvalue())
            self.assertFalse(x.barrier("drained"))
        destroy(conn, win)
        self.assertTrue(x.barrier("destroy"))
        self.assertIn("structure destroy " + a + " destroy", out.getvalue())
        self.assertIsNone(x.watched)
        other = create(conn, x.roots[conn], 0, 0, 1280, 800, 0, 0, 0)
        self.assertNotEqual(win, other)
        x.watched = a, other
        x.watched = a, win
        x.watch(conn, win, 1 << 17)
        self.assertTrue(x.barrier("watch"))
        self.assertIn("x-error watch " + a, out.getvalue())
        x.watch(x.connections[b], win, 1 << 17)
        with self.assertRaisesRegex(RuntimeError, "unattributed-x"):
            x.barrier("cross")
        self.assertIn("target-display False", out.getvalue())
        x.errors.clear()
        x.errors.append((conn, x.first[conn] - 1, win, 3, 2, 0))
        with self.assertRaisesRegex(RuntimeError, "unattributed-x"):
            x.barrier("stale")
        self.assertIn("current False", out.getvalue())
