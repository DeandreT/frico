# SPDX-License-Identifier: MIT
"""Stage the physical PICO-only OpenVR plugin or check both source-built pins."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import tempfile

from frico_xr_driver._smoke_manifest import DriverSmokeError
from frico_xr_driver._smoke_sysroot import _validate_fresh_output_dir
from frico_xr_driver.openvr_lifecycle import (
    DRIVER_GUEST_REL,
    STOCK_41_DRIVER_SHA256,
    DriverVariant,
    RunResult,
    _case_passed,
    _driver_pin,
    _int_triple,
    _prepare_guest,
    _run_case,
    _verified_sdk,
    _verify_pinned_driver_file,
)


def stage_driver(
    stock_root: Path, pico_driver: Path, output: Path, *, frame: bool = False
) -> str:
    """Produce a separate, single-file final layer for frico_system --inject-file."""
    root = stock_root.resolve(strict=True)
    stock = root / DRIVER_GUEST_REL
    if root == Path("/") or stock.resolve(strict=True) != stock:
        raise DriverSmokeError(
            "Expected a staged stock tree without driver path aliases"
        )
    predecessor: DriverVariant = "pico-only" if frame else "stock"
    variant: DriverVariant = "frame-pico" if frame else "pico-only"
    _verify_pinned_driver_file(stock, predecessor, label="Stock predecessor")
    data = _verify_pinned_driver_file(pico_driver, variant, label="PICO-only plugin")
    out = _validate_fresh_output_dir(output, [root, pico_driver], label="output")
    if ":" in str(out):
        raise DriverSmokeError("Injection paths cannot contain ':'")
    out.mkdir(mode=0o700, parents=True, exist_ok=True)
    dest = out / DRIVER_GUEST_REL
    dest.parent.mkdir(parents=True)
    with dest.open("xb") as stream:
        stream.write(data)
        os.fchmod(stream.fileno(), 0o755)
    _verify_pinned_driver_file(dest, variant, label="Staged PICO-only plugin")
    return f"{dest}:/{DRIVER_GUEST_REL}:0755:{_driver_pin(variant)[1]}"


def _apply_guest_layer(stage: Path, sysroot: Path, spec: str) -> None:
    """Resolve the actual frico_system injection over a stock plugin and load its blob."""
    from frico_system.cli import _parse_inject_spec
    from frico_system.vfs import VirtualRootFS

    target = sysroot / DRIVER_GUEST_REL
    vfs = VirtualRootFS(stage / "blobs")
    vfs.add_injected_file(
        target, DRIVER_GUEST_REL, expected_sha256=STOCK_41_DRIVER_SHA256
    )
    inj = _parse_inject_spec(spec)
    vfs.add_injected_file(inj.src, inj.dest, mode=inj.mode, expected_sha256=inj.sha256)
    selected = vfs.entries[DRIVER_GUEST_REL]
    if (
        selected.content_path is None
        or selected.mode != 0o755
        or selected.sha256 != _driver_pin("pico-only")[1]
    ):
        raise DriverSmokeError("Assembly did not select the staged PICO-only plugin")
    data = _verify_pinned_driver_file(
        selected.content_path, "pico-only", label="Assembled plugin"
    )
    target.write_bytes(data)


_HANDS = {
    "hmd-only": [True, False, False],
    "left-only": [True, True, False],
    "right-only": [True, False, True],
    "simulated": [True, True, True],
}


def _passed(result: RunResult, case: str, variant: DriverVariant) -> bool:
    probe = result["probe"]
    if (
        not _case_passed(result, case, variant)
        or probe.get("dlclose_returned") is not True
    ):
        return False
    if case in ("missing-settings", "no-hardware"):
        return (
            probe.get("init_result") == (105 if case == "missing-settings" else 108)
            and probe.get("devices") == []
            and probe.get("activation_verified") is False
            and probe.get("pose_callbacks") == [0, 0, 0]
        )
    devices = _HANDS[case]
    poses = _int_triple(probe.get("pose_callbacks"))
    updates = probe.get("input_updates")
    return (
        variant == "controller-fixture"
        and probe.get("init_result") == 0
        and probe.get("activation_verified") is True
        and probe.get("activated") == devices
        and probe.get("deactivated") == devices
        and probe.get("hmd_moved") is True
        and probe.get("eye_transform") is True
        and poses is not None
        and poses[0] >= 3
        and [n > 0 for n in poses] == devices
        and (case == "hmd-only" or (isinstance(updates, int) and updates > 0))
        and probe.get("cleanup_returned") is True
    )


def check_driver(
    pkg_dir: Path, openvr_header: Path, pico_driver: Path, fixture: Path, work_dir: Path
) -> dict[str, object]:
    """Run each case in a fresh isolated process with an independently pinned guest."""
    sdk = _verified_sdk(openvr_header)
    _verify_pinned_driver_file(pico_driver, "pico-only", label="PICO-only plugin")
    simulated = _verify_pinned_driver_file(
        fixture, "controller-fixture", label="Controller fixture"
    )
    work = _validate_fresh_output_dir(
        work_dir, [pkg_dir, openvr_header, pico_driver, fixture]
    )
    work.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=work) as temp:
        stage = Path(temp)
        sysroot, _ = _prepare_guest(stage, pkg_dir, sdk)
        layer = stage / "pico-only"
        spec = stage_driver(sysroot, pico_driver, layer)
        target = sysroot / DRIVER_GUEST_REL
        # Only the disposable guest tree changes. Load the staged file at the
        # canonical SteamVR path before swapping to the separately pinned fixture.
        _apply_guest_layer(stage, sysroot, spec)
        production = ("missing-settings", "no-hardware")
        checks = [_run_case(sysroot, case, "pico-only") for case in production]
        passed = all(
            _passed(r, c, "pico-only") for r, c in zip(checks, production, strict=True)
        )
        target.write_bytes(simulated)
        cases = ("missing-settings", *_HANDS)
        runs = [_run_case(sysroot, case, "controller-fixture") for case in cases]
        fixture_passed = all(
            _passed(r, c, "controller-fixture")
            for r, c in zip(runs, cases, strict=True)
        )
    return {
        "passed": passed and fixture_passed,
        "pico_only_cases": checks,
        "controller_fixture_cases": runs,
        "stock_activation_verified": False,
        "physical_activation_verified": False,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    stage = commands.add_parser("stage")
    stage.add_argument("--stock-root", type=Path, required=True)
    stage.add_argument(
        "--frame",
        action="store_true",
        help="Layer frame-pico over a pico-only board export",
    )
    stage.add_argument("--output", type=Path, required=True)
    check = commands.add_parser("check")
    check.add_argument("--pkg-dir", type=Path, required=True)
    check.add_argument("--openvr-header", type=Path, required=True)
    check.add_argument("--controller-fixture", type=Path, required=True)
    check.add_argument("--work-dir", type=Path, required=True)
    for cmd in (stage, check):
        cmd.add_argument("--pico-only-driver", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "stage":
            spec = stage_driver(
                args.stock_root, args.pico_only_driver, args.output, frame=args.frame
            )
            report: dict[str, object] = {
                "passed": True,
                "stock_predecessor_sha256": _driver_pin(
                    "pico-only" if args.frame else "stock"
                )[1],
                "frico_system_args": ["--inject-file", spec],
            }
        else:
            report = check_driver(
                args.pkg_dir,
                args.openvr_header,
                args.pico_only_driver,
                args.controller_fixture,
                args.work_dir,
            )
    except (OSError, ValueError, RuntimeError) as exc:
        report = {"passed": False, "error": str(exc)}
    print(json.dumps(report))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
