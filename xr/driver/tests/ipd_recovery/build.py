# SPDX-License-Identifier: MIT
"""Build a test-only IPD provider after verifying the original Frame binary."""

import os
from pathlib import Path
import subprocess
import sys
import tempfile

from frico_xr_driver import reproduce_repaired_driver as recipe

HERE = Path(__file__).resolve().parent
RECIPE = "4f777a0a6162ee4d9b0314dbd5bfc075a28449f3495fb304e365f60c6f129d3d"
BEFORE = "aeca6cd249617e8078a0daa646c0fa4a34a9dbc3a2468fbf4bd4489b66564c22"
AFTER = "9321fe9b0816860a9af278d8647d7b0492cbf60df64dd616a57190219478765c"


def main(packages: Path, monado: Path, phoenix: Path, parent: Path) -> None:
    import hashlib

    path = Path(recipe.__file__)
    if hashlib.sha256(path.read_bytes()).hexdigest() != RECIPE:
        raise ValueError("review changed Frame recipe")
    # As in pico_logger, reuse the pinned build and strip steps in private scratch.
    source = path.read_text()
    start = source.index(
        '        _run_checked(\n            [\n                tools["cmake"],\n                "--build",'
    )
    build = source[
        start : source.index("        # Fail cleanly without creating --output")
    ]
    source = source[: source.index('        with resolved_output.open("xb")')]
    source += """
        from pico_logger.check import digest, compare
        baseline = candidate
        hmd = pico4_dst / "pico4_hmd.c"
        if digest(hmd) != BEFORE:
            raise ValueError("unexpected HMD source")
        subprocess.run([tools["patch"], "--batch", "--fuzz=0", "-p1"], cwd=pico4_dst,
                       input=patch.read_bytes(), check=True)
        if digest(hmd) != AFTER:
            raise ValueError("unexpected patched source")
"""
    source += build.replace("driver_monado.repaired.so", "ipd-test.so")
    source += """
        compare(baseline, candidate)
        with resolved_output.open("xb") as stream:
            stream.write(candidate.read_bytes())

import sys
pkg, monado, phoenix, root, patch = map(Path, sys.argv[1:6])
BEFORE, AFTER = sys.argv[6:]
reproduce_repaired_driver(pkg_dir=pkg, monado_tarball=monado, overpressure_tarball=phoenix,
                         work_dir=root / "work", output=root / "ipd-test.so", variant="frame-pico")
"""
    with tempfile.TemporaryDirectory(dir=parent) as tmp:
        fork = Path(tmp) / "comparison.py"
        fork.write_text(source)
        env = dict(
            os.environ,
            PYTHONPATH=str(HERE.parent) + os.pathsep + os.environ["PYTHONPATH"],
            TMPDIR=tmp,
        )
        subprocess.run(
            [
                sys.executable,
                "-B",
                fork,
                packages,
                monado,
                phoenix,
                parent,
                HERE / "monitor.patch",
                BEFORE,
                AFTER,
            ],
            env=env,
            check=True,
        )


if __name__ == "__main__":
    os.umask(0o077)
    main(*(Path(arg).resolve(strict=True) for arg in sys.argv[1:]))
