# SPDX-License-Identifier: MIT
"""Build-only test fork of the Frame recipe. Never stage a board overlay."""

import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys

from frico_xr_driver import reproduce_repaired_driver as recipe
from frico_xr_driver.openvr_lifecycle import _driver_pin, _extract_elf_build_id_bytes

HERE = Path(__file__).resolve().parent
COMBINED = {
    "hpp": "27d9838533eb6825f7edf863bffb11fd764e09342d0ce781d68bf6a97a472b21",
    "cpp": "64bb073f7be91f6608637925ad992090559eeda5752111a2cd97b32f13b92341",
}
SOURCES = {
    "hpp": "b8faee2d10cdfce984adf2a99a444578b0cabf4d7d984859ba8e7d60a21b4775",
    "cpp": "83d2f04fbd4fc79d265fb215887f0e2f51b3aee8a7f02611af397514f18a9c7b",
}


def apply_delta(pico: Path, patch: str, expected_files: dict[str, str]) -> None:
    subprocess.run(
        ["patch", "--batch", "--fuzz=0", "-p1", "-d", pico],
        input=(HERE / patch).read_bytes(),
        check=True,
    )
    for suffix, expected in expected_files.items():
        data = (pico / f"pico4_ctrack_imu.{suffix}").read_bytes()
        if hashlib.sha256(data).hexdigest() != expected:
            raise ValueError(f"unexpected candidate {suffix}")


def verify_tree(pico: Path) -> None:
    digest = hashlib.sha256()
    for path in sorted(pico.glob("pico4_ctrack*")):
        digest.update(
            path.name.encode() + b"\0" + hashlib.sha256(path.read_bytes()).digest()
        )
    if (
        digest.hexdigest()
        != "a20f1f70e2ad5f63067448cbd507f5e442b6eb73d3b9ee9808ede1bfa69be5f3"
    ):
        raise ValueError("CTrack tree differs from the combined fixture")


def transition(pico: Path, combined: bool) -> None:
    apply_delta(pico, "frame_elapsed.patch", SOURCES)
    if combined:
        apply_delta(pico, "frame_combined.patch", COMBINED)
        verify_tree(pico)


def collect(
    stage: Path, candidate: Path, pico: Path, out: Path, combined: bool
) -> None:
    data = candidate.read_bytes()
    print(
        "ARM candidate",
        len(data),
        hashlib.sha256(data).hexdigest(),
        _extract_elf_build_id_bytes(data),
        flush=True,
    )
    out.mkdir(mode=0o700)
    shutil.copyfile(candidate, out / "driver_monado.so")
    (imu,) = (stage / "build").rglob("pico4_ctrack_imu.cpp.o")
    sdk = out / "openvr"
    sdk.mkdir()
    shutil.copyfile(
        stage / "monado/src/external/openvr_includes/openvr_driver.h",
        sdk / "openvr_driver.h",
    )
    cxx = stage / "bin/aarch64-cxx"
    probes = [
        ("controls", ["-I", pico, "-isystem", "/usr/include/eigen3", imu]),
        ("provider", ["-I", out, "-ldl"]),
    ]
    if combined:
        verify_tree(pico)
        for cpp in pico.glob("pico4_ctrack*.cpp"):
            (obj,) = (stage / "build").rglob(cpp.name + ".o")
            if not obj.stat().st_size:
                raise ValueError(cpp.name)
        probes.append(
            ("combined", ["-I", pico, "-isystem", "/usr/include/eigen3", imu])
        )
    for name, flags in probes:
        subprocess.run(
            [
                cxx,
                "-std=c++17",
                "-O2",
                HERE / f"frame_elapsed_{name}.cpp",
                *flags,
                "-o",
                out / name,
            ],
            check=True,
            timeout=120,
        )


def build(root: Path, combined: bool) -> None:
    if (
        _driver_pin("frame-pico")[1]
        != "77a401432c8a0f2d176b2259b3d65113593f24ff140abc0dc825d53cf3716f1a"
    ):
        raise ValueError("unexpected Frame baseline")
    # Use the recipe up to and including strip. Keep the default output
    # verifier and all deployment paths outside this private build.
    source = Path(recipe.__file__).read_text()
    hook = '        if variant == "frame-pico":\n            _register_frame_prober('
    stop = "        # Fail cleanly without creating --output"
    if source.count(hook) != 1 or source.count(stop) != 1:
        raise ValueError("review changed recipe boundaries")
    source = source.split(stop)[0].replace(
        hook, "        transition(pico4_dst, combined)\n" + hook
    )
    source += (
        "        collect(stage, candidate, pico4_dst, resolved_output, combined)\n"
    )
    if combined and os.environ.get("FRAME_CALIBRATION") == "1":
        # Reuse the same private build and exact build/strip commands only
        # after the untouched combined driver passes its full identity check.
        start = '        _run_checked(\n            [\n                tools["cmake"],\n                "--build",'
        if source.count(start) != 1:
            raise ValueError("review build boundary")
        rebuild = source[source.index(start) : source.index("        collect(stage,")]
        source += """
        from frame_elapsed_check import verify, COMBINED_PIN
        from frame_calibrate import instrument
        verify(candidate, COMBINED_PIN)
        instrument(pico4_dst)
"""
        source += rebuild.replace("driver_monado.repaired.so", "observed.so")
        source += '        shutil.copyfile(candidate, root / "observed.so")\n'
    source += f"combined = {combined!r}\n"
    source += """
from frame_elapsed import transition, collect
import sys
root = Path(sys.argv[1])
reproduce_repaired_driver(
    pkg_dir=root / "pkg", monado_tarball=root / "monado.tar.gz",
    overpressure_tarball=root / "packages.tar.gz", work_dir=root / "build",
    output=root / "test-only", variant="frame-pico",
)
"""
    fork = root / "build_elapsed.py"
    with fork.open("x") as f:
        f.write(source)
    env = dict(os.environ, PYTHONPATH=str(HERE) + os.pathsep + os.environ["PYTHONPATH"])
    subprocess.run([sys.executable, "-B", fork, root], env=env, check=True)


if __name__ == "__main__":
    os.umask(0o077)
    if sys.argv[2:] not in ([], ["--combined"]):
        raise SystemExit("expected WORK [--combined]")
    build(Path(sys.argv[1]).resolve(strict=True), bool(sys.argv[2:]))
