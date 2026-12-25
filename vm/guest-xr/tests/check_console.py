# SPDX-License-Identifier: MIT
"""Drive the synthetic Rust console matrix through the production host validator."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import runpy

from frico_vm import guest_xr
from tests.guest_xr_console_fixtures import _default_zink_entries


def prepare(directory: Path) -> None:
    # Reuse the existing valid report structures; only the Rust fixture
    # launches children, waits for readiness and emits the protocol framing.
    root = Path(__file__).resolve().parents[3]
    stereo = runpy.run_path(str(root / "xr/driver/tests/test_stereo_frame.py"))
    render = stereo["_sample_render_report"]()
    failed = dict(
        render,
        create_session_result=None,
        rendered_frames_submitted=0,
        frames=[],
        session_lifecycle_ok=False,
    )
    rows = [
        (guest_xr.CASES[0], render, "PRIVATE_LOADER_DEBUG_FIXTURE"),
        (
            guest_xr.CASES[1],
            dict(failed, create_instance_result="XR_ERROR_RUNTIME_FAILURE"),
            "",
        ),
        (
            guest_xr.CASES[2],
            dict(
                failed,
                get_system_result="XR_ERROR_RUNTIME_FAILURE",
                swapchains_created=0,
            ),
            "",
        ),
        (
            guest_xr.CASES[3],
            dict(
                failed,
                software_renderer_rejected=True,
                emulation_boundaries=dict(
                    render["emulation_boundaries"], allow_software_gpu=False
                ),
            ),
            "",
        ),
    ]
    rows.extend(
        (name, body, stderr) for name, _rc, body, stderr in _default_zink_entries()
    )
    for name, body, stderr in rows:
        (directory / f"{name}.json").write_text(
            json.dumps(body) + "\n", encoding="utf-8"
        )
        (directory / f"{name}.stderr").write_text(stderr, encoding="utf-8")


def check(directory: Path) -> None:
    console = (directory / "console").read_bytes()
    if b"PRIVATE_LOADER_DEBUG_FIXTURE" in console:
        raise AssertionError(
            "successful client loader debug escaped the Rust redaction boundary"
        )
    if b"XRT_ERROR_VULKAN" not in console:
        raise AssertionError("negative service evidence was dropped")
    stereo = guest_xr._stereo_helpers()
    observed, errors = guest_xr.evaluate_console(
        console, 0, False, stereo, check_zink=True
    )
    assert not errors, errors
    assert tuple(observed) == guest_xr.CASES + guest_xr.ZINK_CASES
    plain = console.split(b"FRICO_GUEST_XR_ZINK_MAPPED_RUNTIME_OK\n", 1)[0] + (
        b"FRICO_GUEST_XR_DONE\n[ 10.0] reboot: Power down\n"
    )
    observed, errors = guest_xr.evaluate_console(plain, 0, False, stereo)
    assert not errors, errors
    assert tuple(observed) == guest_xr.CASES
    assert guest_xr.evaluate_console(console, 0, False, stereo)[1]
    assert guest_xr.evaluate_console(console, 1, False, stereo, check_zink=True)[1]
    print("Host accepted the Rust-framed synthetic stereo and optional-Zink matrices.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("prepare", "check"))
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    (prepare if args.action == "prepare" else check)(args.directory)
