# SPDX-License-Identifier: MIT
"""Disposable frame-pico comparison. No staging, installation or driver execution."""

import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from frico_xr_driver import reproduce_repaired_driver as recipe

HERE = Path(__file__).resolve().parent
RECIPE = "4f777a0a6162ee4d9b0314dbd5bfc075a28449f3495fb304e365f60c6f129d3d"
BEFORE = "9614a90fd016289adbd21dfba7e2c1da57345e594a851c218bc2f358b1c41fca"
AFTER = "537dd308ee2382cc74fb4bf0939daf1f7f1665064fa7716df37657f3d15c52d6"
APPROVED = "77a401432c8a0f2d176b2259b3d65113593f24ff140abc0dc825d53cf3716f1a"


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def controls(monado: Path, stage: Path, fixed: bool) -> None:
    src = monado / "src"
    driver = src / "xrt/state_trackers/steamvr_drv"
    unit = driver / "ovrd_driver.cpp"
    if digest(unit) != BEFORE:
        raise ValueError("unexpected frame-pico source")
    if fixed:
        subprocess.run(
            ["patch", "--batch", "--fuzz=0", "-p1"],
            cwd=driver,
            input=(HERE / "retire.patch").read_bytes(),
            check=True,
        )
        if digest(unit) != AFTER:
            raise ValueError("unexpected patched source")
    # Keep the complete real methods, including their failure exits.
    text = unit.read_text()
    start = text.index("vr::EVRInitError\nCServerDriver_Monado::Init(")
    end = text.index("void\nCServerDriver_Monado::HandleHapticEvent(", start)
    factory = text.index("void *\novrd_hmd_driver_impl(")
    stop = text.index("\n}", factory) + 2
    (stage / "methods.inc").write_text(
        text[: text.index("/*!")] + text[start:end] + text[factory:stop]
    )
    headers = src / "external/openvr_includes"
    if not fixed:
        (stage / "openvr").symlink_to(headers, target_is_directory=True)
    exe = stage / ("fixed" if fixed else "baseline")
    subprocess.run(
        [
            "c++",
            "-std=c++17",
            "-O2",
            "-UNDEBUG",
            f"-DFIXED={int(fixed)}",
            f"-I{stage}",
            f"-I{headers}",
            f"-I{driver}",
            f"-I{src}/xrt/include",
            HERE / "lifetime.cpp",
            "-o",
            exe,
        ],
        check=True,
        timeout=90,
    )
    subprocess.run([exe], check=True, timeout=10)


def compare(baseline: Path, candidate: Path) -> None:
    def metadata(path: Path) -> tuple[list[str], set[str]]:
        def read(*args: str) -> str:
            return subprocess.check_output(["readelf", "-W", *args, path], text=True)

        if "AArch64" not in read("-h"):
            raise ValueError("wrong machine")
        deps = [
            line.split("]", 1)[0].split("[")[-1]
            for line in read("-d").splitlines()
            if "(NEEDED)" in line
        ]
        exports = {
            row[7]
            for line in read("--dyn-syms").splitlines()
            if len(row := line.split()) >= 8
            and row[6] != "UND"
            and row[4] in ("GLOBAL", "WEAK")
        }
        if "HmdDriverFactory" not in exports or not deps:
            raise ValueError("missing provider interface")
        return deps, exports

    if (
        digest(baseline) != APPROVED
        or digest(candidate) == APPROVED
        or metadata(baseline) != metadata(candidate)
    ):
        raise ValueError("unexpected baseline, dependencies or dynamic exports")
    print("frame-pico", digest(baseline), "test-only", digest(candidate), flush=True)


def main(packages: Path, monado: Path, phoenix: Path, parent: Path) -> None:
    # As in frame_elapsed.py, compose a test-only recipe in fresh scratch.
    # Retain the original baseline verifier and omit all output publication.
    path = Path(recipe.__file__)
    if digest(path) != RECIPE or recipe._driver_pin("frame-pico")[1] != APPROVED:
        raise ValueError("review changed recipe or baseline")
    source = path.read_text()
    start = source.index(
        '        _run_checked(\n            [\n                tools["cmake"],\n                "--build",'
    )
    build = source[
        start : source.index("        # Fail cleanly without creating --output")
    ]
    source = source[: source.index('        with resolved_output.open("xb")')]
    source += """
        from check import controls, compare
        baseline = candidate
        controls(monado_dir, stage, False)
        controls(monado_dir, stage, True)
"""
    source += build.replace("driver_monado.repaired.so", "logger-test.so")
    source += """
        compare(baseline, candidate)

import sys
pkg, monado, phoenix, root = map(Path, sys.argv[1:])
reproduce_repaired_driver(pkg_dir=pkg, monado_tarball=monado, overpressure_tarball=phoenix,
                         work_dir=root / "work", output=root / "unused", variant="frame-pico")
"""
    with tempfile.TemporaryDirectory(dir=parent) as tmp:
        fork = Path(tmp) / "comparison.py"
        fork.write_text(source)
        env = dict(
            os.environ,
            PYTHONPATH=str(HERE) + os.pathsep + os.environ["PYTHONPATH"],
            TMPDIR=tmp,
        )
        subprocess.run(
            [sys.executable, "-B", fork, packages, monado, phoenix, tmp],
            env=env,
            check=True,
        )


if __name__ == "__main__":
    os.umask(0o077)
    main(*(Path(arg).resolve(strict=True) for arg in sys.argv[1:]))
