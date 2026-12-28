# SPDX-License-Identifier: MIT
"""Host half of the regular-file return-order test. No device or CLI paths."""

import json
from pathlib import Path
import sys

from installer import feed, plan, sha
from restore import LIMITS, restore_plan


def prepare() -> None:
    images = Path.cwd() / "images"
    media = Path.cwd()
    geometry = (images / "geometry.txt").read_bytes()
    identity = (media / "state.spec").read_text().splitlines()[0]
    boot = media / "boot.img"
    raw = plan(boot, True, geometry, bytes.fromhex(identity))
    records = {}
    for role in LIMITS:
        data = (images / f"{role}.img").read_bytes()
        records[role] = {"bytes": len(data), "sha256": sha(data).hex()}
    manifest = json.dumps(records, indent=2).encode()
    (images / "installed.json").write_bytes(manifest)
    Path("capture.pin").write_text(sha(manifest).hex())
    Path("boot.plan").write_bytes(raw)
    for name in ("prefix", "full", "linux"):
        Path(name + ".plan").write_bytes(
            plan(Path(name), False, geometry, bytes.fromhex(identity))
        )


def install() -> None:
    media = Path.cwd()
    images = media / "images"
    pin = Path("capture.pin").read_text()
    raw = Path("boot.plan").read_bytes()
    feed(0, Path("boot.img"), raw, bytes([11]) * 32, True)
    receipt = sha(raw).hex()
    Path("boot.receipt").write_text(receipt)
    for capture, result in ((pin, ""), ("", receipt)):
        try:
            restore_plan(images, capture, media, result)
        except ValueError:
            continue
        raise AssertionError("accepted missing capture pin or boot receipt")
    Path("return.plan").write_bytes(restore_plan(images, pin, media, receipt))


if __name__ == "__main__" and Path("fixture-only").is_file():
    if sys.argv[1:] == ["prepare"]:
        prepare()
    elif sys.argv[1:] == ["entry"]:
        assert (
            restore_plan(
                Path.cwd() / "images",
                Path("capture.pin").read_text(),
                Path.cwd(),
                Path("boot.receipt").read_text(),
            )
            == Path("return.plan").read_bytes()
        )
    elif sys.argv[1:] == ["install"]:
        install()
    elif sys.argv[1:] == ["return"]:
        feed(
            0,
            Path("images/boot.img"),
            Path("return.plan").read_bytes(),
            bytes([11]) * 32,
            True,
            restore=True,
        )
