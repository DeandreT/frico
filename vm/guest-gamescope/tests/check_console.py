# SPDX-License-Identifier: MIT
"""Exercise the guest's synthetic serial output against the host validator."""

import argparse
import hashlib
from pathlib import Path

from frico_vm.guest_gamescope import evaluate_guest
from tests.test_guest_gamescope import client_pixels, image_bytes, transcript


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("prepare", "check"))
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    root = args.directory
    png = root / "synthetic.png"
    if args.action == "prepare":
        frame = image_bytes(client_pixels())
        with png.open("xb") as output:
            output.write(frame)
        with (root / "synthetic.sha256").open("x", encoding="ascii") as output:
            output.write(hashlib.sha256(frame).hexdigest() + "\n")
        return
    expected = transcript(png.read_bytes())
    start = expected.index(b"FRICO_PNG_SIZE=")
    end = expected.index(b"FRICO_GAMESCOPE_REAPED=")
    serial = (root / "capture.serial").read_bytes()
    if serial != expected[start:end]:
        raise SystemExit("synthetic capture wire mismatch")
    report = evaluate_guest(0, expected[:start] + serial + expected[end:])
    if report["pattern"] != "xlogo":
        raise SystemExit("synthetic host capture proof failed")
    print(
        "Synthetic capture passed the unchanged host evaluator with byte-identical serial."
    )


if __name__ == "__main__":
    main()
