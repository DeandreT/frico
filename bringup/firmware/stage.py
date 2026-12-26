# SPDX-License-Identifier: MIT
"""Inventory, stage or compare owner-approved PICO 4 firmware with the paired Rust engine."""

from __future__ import annotations

import argparse
from collections.abc import Sequence
from dataclasses import dataclass
import json
from pathlib import Path
import sys
from typing import NoReturn

_CHECKOUT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(_CHECKOUT / "src"))

from frico._firmware_image import (
    ComponentPin,
    ComponentSet,
    FirmwareEngineError,
    Input,
    Mode,
    WholePin,
    encode_path,
    firmware,
)


class _QuietParser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        super().error("Invalid arguments; use --help")


@dataclass
class _Parsed(argparse.Namespace):
    mode: Mode = "inventory"
    ota: str = ""
    expected_sha256: str | None = None
    expected_component_set: ComponentSet | None = None
    expected_target: str = ""
    expected_version: str = ""
    bluetooth: bool = False
    output: str | None = None
    firmware_stage: str | None = None


def main(argv: Sequence[str] | None = None) -> int:
    parser = _QuietParser(
        description=__doc__,
        epilog=(
            "Requires the trusted prebuilt firmware-image. Use FRICO_FIRMWARE_IMAGE_BIN or "
            "the paired sys.prefix/bin/firmware-image."
        ),
    )
    parser.add_argument("mode", choices=("inventory", "stage", "compare"))
    parser.add_argument(
        "--ota", required=True, help="absolute path to the owner-approved stock ZIP"
    )
    pin = parser.add_mutually_exclusive_group(required=True)
    pin.add_argument(
        "--expected-sha256", help="independently recorded whole ZIP SHA-256"
    )
    pin.add_argument(
        "--expected-component-set",
        choices=("b10102", "b10113"),
        help="verify a published set of three firmware component hashes",
    )
    parser.add_argument(
        "--expected-target", required=True, help="expected OTA product (phoenix_ovs)"
    )
    parser.add_argument(
        "--expected-version", required=True, help="expected OTA version (5.13.8)"
    )
    parser.add_argument(
        "--bluetooth",
        action="store_true",
        help="include the optional QCA6390 UART firmware",
    )
    parser.add_argument(
        "--output", help="new absolute private destination, required only for stage"
    )
    parser.add_argument(
        "--firmware-stage", help="existing absolute private directory, only for compare"
    )
    args = parser.parse_args(argv, namespace=_Parsed())
    try:
        output = args.output
        existing = args.firmware_stage
        if args.mode == "compare":
            if not existing or Path(existing).is_relative_to(_CHECKOUT):
                raise FirmwareEngineError("Firmware comparison refused")
        elif existing is not None:
            raise FirmwareEngineError("--firmware-stage is required only for compare")
        if args.mode == "stage":
            if not output:
                raise FirmwareEngineError("--output is required only for stage")
            if Path(output).is_relative_to(_CHECKOUT):
                raise FirmwareEngineError("Output must be outside the Frico checkout.")
        elif output is not None:
            raise FirmwareEngineError("--output is required only for stage")
        verification: WholePin | ComponentPin
        if args.expected_component_set is not None:
            verification = {
                "kind": "component-set",
                "set": args.expected_component_set,
            }
        elif args.expected_sha256 is not None:
            verification = {"kind": "whole-archive", "sha256": args.expected_sha256}
        else:
            raise FirmwareEngineError("An explicit verification pin is required.")
        request: Input = {
            "ota_hex": encode_path(args.ota),
            "target": args.expected_target,
            "version": args.expected_version,
            "bluetooth": args.bluetooth,
            "verification": verification,
        }
        if args.mode == "compare" and existing:
            result = firmware(
                {
                    "operation": "compare",
                    "input": request,
                    "firmware_stage_hex": encode_path(existing),
                }
            )
        elif output:
            result = firmware(
                {
                    "operation": "stage",
                    "input": request,
                    "output_hex": encode_path(output),
                }
            )
        else:
            result = firmware({"operation": "inventory", "input": request})
        print(json.dumps(result, sort_keys=True))
        return 0
    except FirmwareEngineError as exc:
        if args.mode == "compare":
            print("Firmware comparison refused", file=sys.stderr)
            return 1
        print(f"Firmware staging refused: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("Firmware staging interrupted", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
