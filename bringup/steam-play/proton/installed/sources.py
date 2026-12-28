# SPDX-License-Identifier: MIT
"""Export only public, pinned source files into an empty private directory."""
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
PROTON = HERE.parent
BRINGUP = PROTON.parents[1]
REPAIR = "6df22a491655554c15c76726e9b45503cce693b6"
CAPTURE = "44987bc32d6a3ad7c9fe2ce61196cb685ca3a556"
OBSERVE = "75edcc3207843746cfc9772167392396776e3011"
PAUSED = "4fc0aeac4978aea3f8ab813950053d39e3f79783"
CALLER = "9be05e89db5953fbd941f7eb9257db3cf292fceb"


def export(dest):
    dest.mkdir(mode=0o700)
    for revision, directory, names in (
        (REPAIR, "steam-repair", ("stage.py", "repair.py")),
        (CAPTURE, "full", ("seat_capture.py", "seat_capture.c")),
        (OBSERVE, "full", ("welcome_observer.py", "seat_memory.py", "seat_foreground.py")),
        (PAUSED, "full", ("installed_release.py", "installed_witness.py",
                         "release-fixture/usr/lib/frico/state_refs.py")),
        (CALLER, "root-status", ("client.py",)),
        (CALLER, "steam-play/proton", ("seat_identity.py", "seat_swap.py", "seat_pixels.py",
                                       "seat_swap.sh", "d3d12.py", "swap12.c")),
    ):
        for name in names:
            data = subprocess.check_output(["git", "show", f"{revision}:bringup/{directory}/{name}"],
                                           cwd=HERE)
            (dest / Path(name).name).write_bytes(data)


if __name__ == "__main__":
    export(Path(sys.argv[1]))
