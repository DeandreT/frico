# SPDX-License-Identifier: MIT
"""Inventory or stage owner-approved PICO 4 firmware with the paired Rust engine."""

import argparse
from collections.abc import Sequence
import json
from pathlib import Path
import sys
from typing import NoReturn, cast

_CHECKOUT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(_CHECKOUT / "src"))

from frico._firmware_image import (
    ComponentPin,
    ComponentSet,
    FirmwareEngineError,
    Input,
    WholePin,
    encode_path,
    firmware,
)


class _QuietParser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        super().error("Invalid arguments; use --help")


def main(argv: Sequence[str] | None = None) -> int:
    parser = _QuietParser(
        description=__doc__,
        epilog=(
            "Requires the trusted prebuilt firmware-image. Use FRICO_FIRMWARE_IMAGE_BIN or "
            "the paired sys.prefix/bin/firmware-image."
        ),
    )
    parser.add_argument("mode", choices=("inventory", "stage"))
    parser.add_argument("--ota", required=True, help="absolute path to the owner-approved stock ZIP")
    pin = parser.add_mutually_exclusive_group(required=True)
    pin.add_argument("--expected-sha256", help="independently recorded whole ZIP SHA-256")
    pin.add_argument("--expected-component-set", choices=("b10102", "b10113"),
                     help="verify a published set of three firmware component hashes")
    parser.add_argument("--expected-target", required=True, help="expected OTA product (phoenix_ovs)")
    parser.add_argument("--expected-version", required=True, help="expected OTA version (5.13.8)")
    parser.add_argument("--bluetooth", action="store_true", help="include the optional QCA6390 UART firmware")
    parser.add_argument("--output", help="new absolute private destination, required only for stage")
    args = parser.parse_args(argv)
    try:
        if bool(args.output) != (args.mode == "stage"):
            raise FirmwareEngineError("--output is required only for stage")
        if args.output and Path(args.output).is_relative_to(_CHECKOUT):
            raise FirmwareEngineError("Output must be outside the Frico checkout.")
        verification: WholePin | ComponentPin
        if args.expected_component_set is None:
            verification = {"kind": "whole-archive", "sha256": args.expected_sha256}
        else:
            verification = {"kind": "component-set", "set": cast(ComponentSet, args.expected_component_set)}
        request: Input = {
            "ota_hex": encode_path(args.ota),
            "target": args.expected_target,
            "version": args.expected_version,
            "bluetooth": args.bluetooth,
            "verification": verification,
        }
        if args.mode == "stage":
            result = firmware({"operation": "stage", "input": request, "output_hex": encode_path(args.output)})
        else:
            result = firmware({"operation": "inventory", "input": request})
        print(json.dumps(result, sort_keys=True))
        return 0
    except FirmwareEngineError as exc:
        print(f"Firmware staging refused: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("Firmware staging interrupted", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
