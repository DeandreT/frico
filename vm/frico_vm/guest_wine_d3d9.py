# SPDX-License-Identifier: MIT
"""Stage x64 DXVK for the Wine desktop or run a fixed D3D9 swapchain."""

from __future__ import annotations

import argparse
from collections.abc import Callable
import json
from pathlib import Path
import secrets
import tarfile

from . import guest_gamescope as g
from . import guest_wine_desktop as desktop
from .guest_compose import directory
from .guest_gamescope import require

SOURCE = desktop.SOURCE.parent / "guest-wine-d3d9"
RELEASE = "dxvk-3.2.1.tar.gz"
NOTICE = "dxvk-3.2.1.LICENSE"
DLL = "usr/lib/frico/dxvk/d3d9.dll"
MARKER = b"FRICO_WINE_D3D9=DXVK,WineVulkan,FEX,X11,Lavapipe"


def verify_release(inputs: Path, src: Path) -> None:
    with directory(inputs) as fd:
        g.verified_copy(
            fd,
            RELEASE,
            18671440,
            "18798917339c189a6b310f7f72a52fb85bbffc3b2c947b7934b5d271e522405c",
            src / RELEASE,
        )
        g.verified_copy(
            fd,
            NOTICE,
            1074,
            "a5cb1a6ded7d2d7e92d550ba28edd21be2d1d4044662b399887351023e30ce64",
            src / NOTICE,
        )


def read_dll(tar: tarfile.TarFile, name: str, digest: str) -> bytes:
    member = tar.getmember("dxvk-3.2.1/x64/" + name)
    require(member.isfile() and member.size < 16 << 20, "dxvk_member")
    stream = tar.extractfile(member)
    if stream is None:
        raise g.SmokeError("dxvk_dll")
    dll = stream.read()
    require(g.sha256(dll) == digest, "dxvk_digest")
    return dll


def stage(inputs: Path, src: Path, archive: g.Initrd) -> None:
    verify_release(inputs, src)
    with tarfile.open(src / RELEASE, "r:gz") as tar:
        dll = read_dll(
            tar,
            "d3d9.dll",
            "4dfa75535232d7197e20d03a04e4929883d0c8090338cd3d6a9d611d9bedb3db",
        )
    archive.file(DLL, dll)
    archive.file("usr/share/licenses/dxvk/LICENSE", (src / NOTICE).read_bytes())
    archive.file(
        "usr/bin/frico-wine-d3d9", (SOURCE / "frico-wine-d3d9").read_bytes(), 0o755
    )


def smoke(gamescope: Path, wine: Path, inputs: Path, work: Path) -> dict[str, str]:
    challenge = bytes(secrets.randbelow(144) for _ in range(3)) + bytes(
        128 + secrets.randbelow(128) for _ in range(3)
    )
    code, console = desktop.boot(
        gamescope,
        work,
        challenge,
        lambda src, archive: stage(inputs, src, archive),
        wine_layer=wine,
    )
    png = desktop.capture(code, console, MARKER)
    check_pixels(g.decode_png_rgba(png, g.FRAME_SIZE).tobytes(), challenge)
    return {"challenge": challenge.hex(), "png_sha256": g.sha256(png)}


def check_pixels(raw: bytes, challenge: bytes) -> None:
    require(len(raw) == 320 * 240 * 4 and len(challenge) == 6, "frame_dimensions")
    for y in range(4, 240, 8):
        for x in range(4, 320, 8):
            top = (216 - y) / 192
            right = ((1 - top) + (x - 160) / 128) / 2
            left = 1 - top - right
            near = min(top, left, right)
            far = min((y - 54) / 174, (228 - y) / 174 - abs(x - 160) / 144)
            if abs(near) < 0.03 or abs(far) < 0.03:
                continue
            if near > 0:
                expected = (
                    255 * top + challenge[2] * right,
                    255 * left + challenge[0] * top,
                    255 * right + challenge[1] * left,
                )
            elif far > 0:
                expected = (challenge[3], challenge[4], challenge[5])
            else:
                expected = (12, 18, 32)
            i = (y * 320 + x) * 4
            require(
                all(abs(raw[i + c] - expected[c]) <= 6 for c in range(3)),
                "triangle_pixels",
            )


def export_layer(inputs: Path, work: Path) -> dict[str, str]:
    return desktop.write_layer(
        work, "wine-d3d9.cpio.gz", lambda src, archive: stage(inputs, src, archive)
    )


def cli(
    description: str | None,
    export: Callable[[Path, Path], dict[str, str]],
    run: Callable[[Path, Path, Path, Path], dict[str, str]],
) -> None:
    parser = argparse.ArgumentParser(description=description, allow_abbrev=False)
    parser.add_argument("--inputs", type=Path, required=True)
    parser.add_argument("--work", type=Path, required=True)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--layer-only", action="store_true")
    action.add_argument("--gamescope", type=Path)
    parser.add_argument(
        "--wine", type=Path, help="Directory containing wine-desktop.cpio.gz"
    )
    args = parser.parse_args()
    if args.layer_only:
        if args.wine:
            parser.error("--wine only applies to --gamescope")
        result = export(args.inputs, args.work)
    else:
        if not args.wine:
            parser.error("--gamescope requires --wine")
        result = run(args.gamescope, args.wine, args.inputs, args.work)
    print(json.dumps(result))


if __name__ == "__main__":
    cli(__doc__, export_layer, smoke)
