# SPDX-License-Identifier: MIT
"""Verify ARM64 guest-xr-visible serial framing against the unchanged host evaluator."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from unittest.mock import Mock

from frico_vm.guest_xr_visible_evidence import qualify
from tests.test_guest_xr_visible import console, png


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("prepare", "check"))
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    root = args.directory

    if args.action == "prepare":
        (root / "baseline.png").write_bytes(png("neutral"))
        (root / "capture.png").write_bytes(png("stereo"))
        report = {
            "rendered_frames_submitted": 66,
            "recommended_view_size": [896, 1007],
            "frames": [
                {
                    "left_eye": {"width": 896, "height": 1007},
                    "right_eye": {"width": 896, "height": 1007},
                }
            ]
            * 66,
        }
        (root / "client.json").write_bytes(json.dumps(report).encode("ascii"))
        return

    serial = (root / "visible.serial").read_bytes()
    expected = console().replace(b"gamescope 0", b"gamescope 143")
    if serial != expected:
        raise SystemExit("visible XR serial parity mismatch")

    stereo = Mock()
    stereo.evaluate_stereo_frame_outcome.return_value = (True, [], {})
    receipt = qualify(0, serial, stereo)
    if (
        receipt["window_submission"] != 36
        or receipt["capture_between_submissions"] != [43, 65]
        or receipt["image_complete_submission"] != 63
        or receipt["post_image_submission"] != 65
        or receipt["frames"] != 66
        or receipt["monado_exit_status"] != 0
        or receipt["gamescope_exit_status"] != 143
        or receipt["clean_shutdown"] is not True
    ):
        raise SystemExit("visible XR host qualification receipt mismatch")
    print(
        "Synthetic visible XR transcript passed the unchanged host evaluator byte-for-byte."
    )


if __name__ == "__main__":
    main()
