# SPDX-License-Identifier: MIT
"""Synthetic final-output controls; no display or guest is started."""

from __future__ import annotations

import json
import unittest

from frico_vm import guest_wine_visible as win
from frico_vm.guest_gamescope import SmokeError

from tests.test_guest_fex_visible import NONCE, tiles
from tests.test_guest_xr_visible import Image, packet, png

SECOND = bytes.fromhex("4b2d833c15f0db28")


def transcript(image: bytes) -> bytes:
    report = {
        "frames": 35,
        "switch": 16,
        "skipped": 1,
        "first": 100,
        "last": 200,
        "separation_um": 63000,
        "rotation_mdeg": 4200,
        "words": [*win.output.words(NONCE), *win.output.words(SECOND)],
    }
    observation = b"WX live 23 21 00:19 3\nFRICO_VISIBLE_XCB verified\n"
    return (
        b"FRICO_VISIBLE_IDENTITY 12345 992 0 0660\n"
        + packet("BASELINE", png("neutral"))
        + b"WX absent XR_ERROR_RUNTIME_FAILURE\n"
        + observation
        + b"FRICO_VISIBLE_FRONT 8\n"
        + packet("CAPTURE", tiles())
        + b"FRICO_VISIBLE_PROGRESS 9 12 14\n"
        + observation
        + b"FRICO_VISIBLE_FRONT 25\n"
        + packet("CAPTURE", image)
        + b"FRICO_VISIBLE_PROGRESS 26 29 32\nMonado frame diagnostics 0 0 0\nSX reaped\n"
        + packet("CLIENT", json.dumps(report).encode())
        + b"FRICO_VISIBLE_CLEAN monado 0 gamescope 143\nFRICO_VISIBLE_SHUTDOWN poweroff\n[ 50.0] reboot: Power down\n"
    )


@unittest.skipIf(Image is None, "Pillow required")
class VisibleWindows(unittest.TestCase):
    def test_changing_stereo(self) -> None:
        log = transcript(tiles(SECOND))
        self.assertTrue(win.evaluate(0, log, NONCE, SECOND)["clean_shutdown"])
        for src, dst in [
            (b"FRICO_VISIBLE_FRONT 25", b"FRICO_VISIBLE_FRONT 23"),
            (b"26 29 32", b"26 29 29"),
            (b"9 12 14", b"9 12 17"),
            (b"WX absent", b"WX success"),
            (b"monado 0", b"monado 1"),
            (b"SX reaped", b"SX forced"),
            (b"FRICO_VISIBLE_CAPTURE", b"APP_READBACK"),
        ]:
            with self.subTest(src=src), self.assertRaises(SmokeError):
                win.evaluate(0, log.replace(src, dst), NONCE, SECOND)
        with self.assertRaises(SmokeError):
            win.evaluate(0, log.replace(b"WX live 23", b"WX live 24", 1), NONCE, SECOND)

    def test_stale_or_swapped_final_image(self) -> None:
        for image in (
            tiles(),
            tiles(NONCE[:4] + SECOND[4:]),
            tiles(SECOND[:4] + NONCE[4:]),
            tiles(SECOND, "swapped"),
            tiles(SECOND, "duplicate"),
            png("neutral"),
        ):
            with self.assertRaises(SmokeError):
                win.evaluate(0, transcript(image), NONCE, SECOND)
