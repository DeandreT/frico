# SPDX-License-Identifier: MIT
"""Build a separate diagnostic overlay in a new directory."""

import argparse
from pathlib import Path
import re
import shutil

HERE = Path(__file__).resolve().parent
FIXTURE = HERE.parent / "tests/crash-association"


def stage(root: Path, mode: str, pair: str, pin: str) -> None:
    if (
        mode not in ("capture", "read")
        or not re.fullmatch("[0-9a-f]{32}", pair)
        or not int(pair, 16)
        or not re.fullmatch("[0-9a-f]{64}", pin)
    ):
        raise ValueError("invalid trial selection")
    root.mkdir()
    lib = root / "usr/lib/frico/late"
    units = root / "etc/systemd/system"
    wants = units / "sysinit.target.wants"
    lib.mkdir(parents=True)
    wants.mkdir(parents=True)
    for src in (
        HERE / "observe.py",
        HERE / "receipt.py",
        FIXTURE / "association.py",
        FIXTURE / "late_result.py",
        HERE.parents[1] / "full/state_spec.py",
    ):
        shutil.copyfile(src, lib / src.name)
    (lib / "selection").write_text(f"{mode} {pair} {pin}\n")
    name = "frico-late.service"
    shutil.copyfile(HERE / name, units / name)
    (wants / name).symlink_to("../" + name)
    for path in root.rglob("*"):
        if not path.is_symlink():
            path.chmod(0o755 if path.is_dir() else 0o644)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("mode", choices=["capture", "read"])
    parser.add_argument("pair")
    parser.add_argument("state_spec_sha256")
    args = parser.parse_args()
    stage(args.root, args.mode, args.pair, args.state_spec_sha256)
