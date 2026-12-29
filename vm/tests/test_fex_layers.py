# SPDX-License-Identifier: MIT
"""CPU reference for the simulated, undistorted Monado graphics path.

Optional NumPy is used only by this synthetic optical test. No OpenXR,
Vulkan, X11 or guest process is involved.
"""

from __future__ import annotations

from importlib import import_module
import io
import math
from typing import TYPE_CHECKING, cast
import unittest

from frico_vm.guest_fex_visible import screenshot, words
from frico_vm.guest_gamescope import SmokeError

from tests.test_guest_fex_visible import NONCE
from tests.test_guest_xr_visible import Image

if TYPE_CHECKING:
    # NumPy is optional and outside the portable quality lock.
    import numpy as numpy_types  # ty: ignore[import-not-found]
    from numpy.typing import NDArray  # ty: ignore[import-not-found]

try:
    np = import_module("numpy")
except ImportError:
    np = None

A = math.tan(math.radians(42.5))
B = A * 14 / 13


def rotation(t: float) -> NDArray[numpy_types.float64]:
    assert np is not None
    x = math.sin(math.pi * t / 6) / 64
    y = math.sin(math.pi * t / 8) / 16
    z = y / 4
    skew = np.array([[0, -z, y], [z, 0, -x], [-y, x, 0]])
    return np.eye(3) + 2 * (skew + skew @ skew) / (1 + x * x + y * y + z * z)


def encode(linear: NDArray[numpy_types.float64]) -> NDArray[numpy_types.uint8]:
    assert np is not None
    return np.rint(
        255
        * np.where(
            linear <= 0.0031308, 12.92 * linear, 1.055 * linear ** (1 / 2.4) - 0.055
        )
    ).astype(np.uint8)


def sample(
    image: NDArray[numpy_types.uint8],
    u: NDArray[numpy_types.float64],
    v: NDArray[numpy_types.float64],
) -> NDArray[numpy_types.uint8]:
    # Texel centres, four linear-light taps. Assert the complete footprint.
    assert np is not None
    i = np.floor(u - 0.5).astype(np.int32)
    j = np.floor(v - 0.5).astype(np.int32)
    assert (
        np.min(i) >= 0
        and np.min(j) >= 0
        and np.max(i) + 1 < image.shape[1]
        and np.max(j) + 1 < image.shape[0]
    )
    dx = (u - 0.5 - i)[..., None]
    dy = (v - 0.5 - j)[..., None]
    values = np.arange(256) / 255
    lut = np.where(values <= 0.04045, values / 12.92, ((values + 0.055) / 1.055) ** 2.4)
    top = lut[image[j, i]] * (1 - dx) + lut[image[j, i + 1]] * dx
    bottom = lut[image[j + 1, i]] * (1 - dx) + lut[image[j + 1, i + 1]] * dx
    return encode(top * (1 - dy) + bottom * dy)


def render(
    nonce: bytes, start: float, scan: float, phase: float = 0.0, fault: str = ""
) -> bytes:
    assert np is not None and Image is not None
    # Scratch samples are identical for both eyes after subtracting each
    # eye's own VIEW offset. Rotate only LOCAL rays into the older frame.
    y, x = np.mgrid[0:1007, 0:896]
    x = (x + 0.5 - 448) * A / 448
    y = (503.5 - y - 0.5) * B / 503.5
    r = rotation(start).T @ rotation(scan)
    z = r[2, 2] - r[2, 0] * x - r[2, 1] * y
    assert z.min() > 0
    rx = (r[0, 0] * x + r[0, 1] * y - r[0, 2]) / z
    ry = (r[1, 0] * x + r[1, 1] * y - r[1, 2]) / z
    u = 448 + rx * 448 / 1.900538731
    v = 496 * (2.068112538 - ry) / (2.068112538 + 2.068300364)
    assert u.min() > 15 and u.max() < 896 - 15 and v.min() > 14 and v.max() < 496 - 14
    if fault == "world":
        x, y = rx, ry
    s = x / A + 0.5
    t = (505 * B / 1007 - y) / (1006 * B / 1007)
    mask = (s >= 0) & (s < 1) & (t >= 0) & (t < 1)
    oy, ox = np.mgrid[0:240, 0:320]
    halves = []
    for eye, word in enumerate(words(nonce)):
        bg, low, high = ((1, 4, 6), (2, 3, 5))[eye]
        atlas = np.full((1007, 896), bg, dtype=np.uint8)
        for i in range(32):
            row, col = divmod(i, 8)
            atlas[
                500 + row * 503 // 4 : 500 + (row + 1) * 503 // 4,
                224 + col * 56 : 280 + col * 56,
            ] = high if word & (1 << i) else low
        atlas[496:, 220:676] = np.pad(atlas[500:1003, 224:672], 4, mode="edge")
        source = np.stack([((atlas >> c) & 1) * 188 for c in range(3)], axis=-1).astype(
            np.uint8
        )
        scratch = sample(source, u, v)
        if fault == "background":
            scratch[:] = 0
        if fault != f"omit{eye}":
            # Additional subtexel phases stress both filters without moving
            # the submitted geometry or using any captured displacement.
            scratch[mask] = sample(
                source, 224 + 448 * s[mask] + phase, 500 + 503 * t[mask] - phase
            )
        half = sample(
            scratch, (ox + 0.5) * 896 / 320 - phase, (oy + 0.5) * 1007 / 240 + phase
        )
        if fault == "gamma":
            half = np.rint(255 * (half / 255) ** 2.2).astype(np.uint8)
        if fault == "mirror":
            half = half[:, ::-1]
        if fault == "flip":
            half = half[::-1]
        halves.append(half)
    if fault == "swap":
        halves.reverse()
    out = io.BytesIO()
    Image.fromarray(np.concatenate(halves, axis=1)).convert("RGBA").save(
        out, format="PNG"
    )
    return out.getvalue()


@unittest.skipIf(
    np is None or Image is None, "NumPy and Pillow required for optical model"
)
class LayerModel(unittest.TestCase):
    def test_phase_envelope(self) -> None:
        assert np is not None
        corners = np.array([[x, y, -1.0] for x in (-A, A) for y in (-B, B)])
        # Positive depth makes each projected extremum a corner extremum.
        for start in range(48):
            for scan in range(48):
                rays = corners @ rotation(scan).T @ rotation(start)
                self.assertTrue((rays[:, 2] < 0).all())
                self.assertTrue(
                    (np.abs(rays[:, :2] / rays[:, 2:]) < [1.833, 1.948]).all()
                )

    def test_two_pass(self) -> None:
        patterns = [
            NONCE,
            bytes.fromhex("55aa552a2b55aa54"),
            bytes.fromhex("010000007fffff7e"),
        ]
        for nonce in patterns:
            for start, scan, phase in (
                (0, 0, 0.0),
                (4, 12, 0.49),
                (12, 4, -0.49),
                (23.25, 38.75, 0.25),
            ):
                result = screenshot(render(nonce, start, scan, phase), nonce)
                self.assertEqual(
                    result["region_matches"],
                    ([6912, 6912, 3360, 3360] + [128] * 32) * 2,
                )
                for eye in cast(list[dict[str, int]], result["eyes"]):
                    self.assertEqual((eye["wrong"], eye["border_black"]), (0, 0))
                    self.assertGreaterEqual(eye["background"] + eye["grid"], 72000)

    def test_visible_dependencies(self) -> None:
        for fault in (
            "background",
            "omit0",
            "omit1",
            "swap",
            "mirror",
            "flip",
            "world",
            "gamma",
        ):
            image = render(NONCE, 4, 12, fault=fault)
            with self.subTest(fault=fault), self.assertRaises(SmokeError):
                screenshot(image, NONCE)
        with self.assertRaises(SmokeError):
            screenshot(render(NONCE, 0, 0), bytes([NONCE[0] ^ 2]) + NONCE[1:])
