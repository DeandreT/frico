# SPDX-License-Identifier: MIT
"""Synthetic manual publication and lookup only; no filter or pose measurement."""

import json
from pathlib import Path
import stat
import subprocess
import sys


def table(bins: int) -> bytes:
    return b"[0.001,0,0]\n" * bins + b"[0,0,0]\n" * (100 - bins)


def main(work: Path, helper: Path) -> None:
    root = work / "fixture"
    factory = root / "var/mnt/vendor/persist/pvr"
    factory.mkdir(parents=True)
    (root / "mnt").symlink_to("var/mnt")
    (root / "synthetic").touch()
    dt = root / "proc/device-tree/compatible"
    dt.parent.mkdir(parents=True)
    dt.write_bytes(b"pico,phoenix\0qcom,sm8250\0")
    run = root / "run"
    run.mkdir()
    left, right, unknown = ("TestControllerXX" + n for n in "123")
    pair = {left: table(7), right: table(13)}
    for serial, data in pair.items():
        (factory / f"{serial}.txt").write_bytes(data)

    # Both programs run with the same ordinary UID. No host /run, persist or devices.
    box = [
        "bwrap",
        "--unshare-all",
        "--die-with-parent",
        "--clearenv",
        "--uid",
        "1000",
        "--gid",
        "1000",
        "--cap-drop",
        "ALL",
        "--ro-bind",
        "/usr/lib",
        "/usr/lib",
        "--symlink",
        "usr/lib",
        "/lib64",
    ]

    def invoke(*args: str | Path) -> bytes:
        result = subprocess.run(
            [*box, *args], check=False, capture_output=True, timeout=15
        )
        if result.returncode == 90:
            raise RuntimeError("private descriptor preflight failed")
        assert result.returncode == 0 and not result.stderr, (
            f"isolated command failed ({result.returncode})"
        )
        return result.stdout

    report = json.loads(
        invoke(
            # The helper reopens pinned descriptors via /proc/self/fd.
            # Mount procfs for the isolated PID namespace only.
            "--proc",
            "/proc",
            "--bind",
            root,
            "/fixture",
            "--ro-bind",
            helper,
            "/publisher",
            "--ro-bind",
            "/usr/bin/qemu-aarch64",
            "/qemu",
            "--ro-bind",
            "/usr/bin/bash",
            "/bash",
            "/bash",
            "-c",
            "exec 3</fixture/synthetic; [[ /proc/self/fd/3 -ef /fixture/synthetic ]] "
            '&& : </proc/self/fd/3 || exit 90; exec 3<&-; exec "$@"',
            "preflight",
            "/qemu",
            "/publisher",
            "prepare-controller-tables",
            "--root",
            "/fixture",
            "--session-uid",
            "1000",
            "--format=json",
        )
    )
    assert report["ok"] and report["tables"] == 2 and not report["hardware_verified"]
    dest = run / "pico4-controllers"
    assert stat.S_IMODE(dest.stat().st_mode) == 0o700
    for serial, data in pair.items():
        copy = dest / f"{serial}.txt"
        assert stat.S_IMODE(copy.stat().st_mode) == 0o400 and copy.read_bytes() == data

    def lookup(serial: str, bins: int | None) -> None:
        # The second lookup must still work after a miss on the first hand.
        lines = (
            invoke(
                "--ro-bind",
                root,
                "/fixture",
                "--ro-bind",
                run,
                "/run",
                "--symlink",
                "/fixture/mnt",
                "/mnt",
                "--symlink",
                "/mnt/vendor/persist/pvr",
                "/usr/share/qcom/pico4/calibration/pvr",
                "--ro-bind",
                work / "lookup",
                "/lookup",
                "/lookup",
                serial,
                right,
            )
            .decode()
            .splitlines()
        )
        expected = (
            "no gyro bias table for its serial"
            if bins is None
            else f"gyro bias table ({bins} bins)"
        )
        assert lines == [
            "Controller left: no calibration record from the station",
            f"Controller left: {expected}",
            "Controller right: no calibration record from the station",
            "Controller right: gyro bias table (13 bins)",
        ], "unexpected consumer outcome"

    first = factory / f"{left}.txt"
    (factory / f"{right}.txt").unlink()
    first.write_bytes(table(23))
    lookup(left, 23)
    first.chmod(0)
    lookup(left, 7)
    first.unlink()
    lookup(left, 7)
    lookup(unknown, None)
    (dest / f"{left}.txt").unlink()
    lookup(left, None)
    print(
        "Private publication, factory precedence, runtime fallback and nonfatal misses passed"
    )


if __name__ == "__main__":
    main(*map(Path, sys.argv[1:]))
