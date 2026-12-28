# SPDX-License-Identifier: MIT
"""Compile the actual methods from the combined Frame recipe in a native harness."""

import hashlib
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile

from frame_elapsed import recipe, verify_tree

SRC = Path("src")
PIN = "a78867170d00cbc4cfc6854eb6968813da10eaf3"


def prepare(packages: str, archive: str) -> None:
    verify_tree(SRC)
    with tarfile.open(archive) as tar:
        tar.extractall(filter="data")
    (root,) = Path.cwd().glob("monado-*/")
    for name in recipe._PKGBUILD_PATCHES:
        delta = subprocess.check_output(
            ["git", "-C", packages, "show", f"{PIN}:phoenix/pico4-monado/{name}"]
        )
        subprocess.run(
            ["patch", "--batch", "-s", "-p1"], cwd=root, input=delta, check=True
        )
    provider = SRC / "ovrd_driver.cpp"
    shutil.copyfile(
        root / "src/xrt/state_trackers/steamvr_drv/ovrd_driver.cpp", provider
    )
    recipe._repair_controller_cleanup(provider)
    assert hashlib.sha256(provider.read_bytes()).hexdigest() == (
        "9614a90fd016289adbd21dfba7e2c1da57345e594a851c218bc2f358b1c41fca"
    )
    shutil.copyfile(root / "src/xrt/include/xrt/xrt_defines.h", "sdk/xrt/xrt_defines.h")


def extract() -> None:
    # Test-only friendship supplies generated fits to the real per-hand fusion
    # after stopping the worker. It changes neither layout nor dispatch code.
    for name in ("runner", "engine"):
        path = SRC / f"pico4_ctrack_{name}.hpp"
        text = path.read_text()
        if "friend struct Drive;" not in text:
            assert text.count("private:") == 1
            path.write_text(
                text.replace("private:", "private:\n\tfriend struct Drive;")
            )
    provider = (SRC / "ovrd_driver.cpp").read_text()
    aim = (SRC / "pico4_ctrack.cpp").read_text()
    controller = (SRC / "pico4_controller.c").read_text()

    def section(text: str, start: str, stop: str, name: str) -> None:
        i = text.index(start)
        (SRC / name).write_text(text[i : text.index(stop, i)])

    section(
        provider, "static void\ncopy_vec3(", "#define OPENVR_BONE_COUNT", "apply.inc"
    )
    section(
        provider, "\tvr::DriverPose_t\n\tGetPose()", "\n\tvoid\n\tRunFrame()", "get.inc"
    )
    section(aim, "xrt_vec3\nto_xrt(", "} // namespace", "vec.inc")
    section(
        aim,
        'extern "C" bool\npico4_ctrack_get_aim(',
        'extern "C" void\npico4_ctrack_set_unit',
        "tracker.inc",
    )
    section(
        (SRC / "pico4_hmd.c").read_text(),
        "bool moving = !pico4_ctrack_still(",
        "\n\t}\n}\n\nstatic void *\nstation_thread",
        "station.inc",
    )
    section(
        controller,
        "//! 3DoF orientation at",
        "static xrt_result_t\npico4_controller_set_output",
        "controller.inc",
    )


if __name__ == "__main__":
    if sys.argv[1:] == ["extract"]:
        extract()
    else:
        prepare(*sys.argv[1:])
