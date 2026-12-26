# SPDX-License-Identifier: MIT
"""Export x64 DXVK D3D11 and DXGI or qualify the Windows shader path."""

from __future__ import annotations

import math
from pathlib import Path
import secrets
import tarfile

from . import guest_gamescope as g
from . import guest_wine_d3d9 as dxvk
from . import guest_wine_desktop as desktop
from .guest_gamescope import require

SOURCE = desktop.SOURCE.parent / "guest-wine-d3d11"
MARKER = b"FRICO_WINE_D3D11=DXGI,DXVK,WineVulkan,FEX,X11,Lavapipe"
DLLS = {
    "dxgi.dll": "eeada6e931a810333c8888dc7eea7195c7ed735ec8f7cebbbbb9ff6eac26e401",
    "d3d11.dll": "6ddc278ea2cab3bc86ccbc82d3d71f38a8c9acc5f5068e3cce8b5ec0f7db761a",
}


def stage(inputs: Path, src: Path, archive: g.Initrd) -> None:
    dxvk.verify_release(inputs, src)
    with tarfile.open(src / dxvk.RELEASE, "r:gz") as tar:
        for name, digest in DLLS.items():
            archive.file("usr/lib/frico/dxvk/" + name, dxvk.read_dll(tar, name, digest))
    archive.file(
        "usr/share/licenses/dxvk-d3d11/LICENSE", (src / dxvk.NOTICE).read_bytes()
    )
    archive.file(
        "usr/bin/frico-wine-d3d11", (SOURCE / "frico-wine-d3d11").read_bytes(), 0o755
    )


def export_layer(inputs: Path, work: Path) -> dict[str, str]:
    return desktop.write_layer(
        work, "wine-d3d11.cpio.gz", lambda src, archive: stage(inputs, src, archive)
    )


def check_pixels(raw: bytes, challenge: bytes) -> None:
    require(len(raw) == 320 * 240 * 4 and len(challenge) == 3, "frame_dimensions")
    for y in range(3, 240, 6):
        for x in range(3, 320, 6):
            u, v = (x + 0.5 - 160) / 76, (y + 0.5 - 120) / 76
            radius = u * u + v * v
            slope = v + 0.32 * u
            band = u * u + 10.24 * slope * slope
            if (
                abs(radius - 1) < 0.03
                or min(abs(band - k) for k in (1.65, 2.7, 3.2)) < 0.02
            ):
                continue
            if 1.65 < band < 3.2 and (slope > 0 or radius > 1):
                gain = 1 if band < 2.7 else 0.6
                expected = tuple(challenge[c] * gain for c in (2, 0, 1))
            elif radius < 1:
                light = max(0, 0.6 * math.sqrt(1 - radius) - 0.48 * u - 0.64 * v)
                expected = tuple(c * (0.18 + 0.82 * light) for c in challenge)
            else:
                expected = (7.65, 12.75, 255 * (0.09 + (y + 0.5) / 2400))
            i = 4 * (320 * y + x)
            require(
                all(abs(expected[c] - raw[i + c]) <= 4 for c in range(3)),
                "shader_pixels",
            )


def smoke(gamescope: Path, wine: Path, inputs: Path, work: Path) -> dict[str, str]:
    challenge = bytes(base + secrets.randbelow(64) for base in (80, 144, 192))
    code, console = desktop.boot(
        gamescope,
        work,
        challenge,
        lambda src, archive: stage(inputs, src, archive),
        wine_layer=wine,
        d3d11=True,
    )
    png = desktop.capture(code, console, MARKER)
    check_pixels(g.decode_png_rgba(png, g.FRAME_SIZE).tobytes(), challenge)
    return {"challenge": challenge.hex(), "png_sha256": g.sha256(png)}


if __name__ == "__main__":
    dxvk.cli(__doc__, export_layer, smoke)
