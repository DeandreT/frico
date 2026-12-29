# SPDX-License-Identifier: MIT
"""Offline maintenance PID 1 for the reviewed Frame recovery image only."""

import ctypes
import gzip
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import time

CV = "opt/steamvr/drivers/cv"
PACKAGE = "deckard-steamvr-rel-r25358740+28b72a4f-1"
DB = Path("usr/lib/holo/pacmandb/local") / PACKAGE
ROOT = Path("/mnt")
DEVICE = Path("/dev/vda")


def sha256(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def inventory(root: Path) -> dict[str, tuple[str, str]]:
    """The pinned package uses simple paths, file defaults and explicit link targets."""
    db = root / DB
    for name, pin in (
        ("desc", "a09ca57ce48e0bca4dcf731ea3a711070ce7d301cf01a3026d79e030e8898732"),
        ("files", "e7331adc20865bc9f8be8bfbf15e24b161ccce1673f6acb1359a007c883f27f8"),
        ("mtree", "3d8985c46bf32e2cb66ac5e77a3db9963545ea9e64594deba89707b649ae6199"),
    ):
        if sha256(db / name) != pin:
            raise ValueError(f"unexpected installed {PACKAGE} {name}")
    files = (db / "files").read_text().strip().splitlines()
    result: dict[str, tuple[str, str]] = {}
    with gzip.open(db / "mtree", "rt") as stream:
        for line in stream:
            path, *values = line.split()
            if path in {"#mtree", "/set", "./.BUILDINFO", "./.PKGINFO"}:
                continue
            attrs = dict(value.split("=", 1) for value in values)
            kind = attrs.get("type", "file")
            result[path.removeprefix("./")] = (
                kind,
                attrs.get("sha256digest", attrs.get("link", "")),
            )
    expected = {p + ("/" if k == "dir" else "") for p, (k, _) in result.items()}
    if files[0] != "%FILES%" or set(files[1:]) != expected:
        raise ValueError("installed files and mtree disagree")
    return result


def measure(root: Path, package: dict[str, tuple[str, str]], *, selected: bool) -> str:
    """Hash the retained namespace, including inode relationships and binary xattrs."""
    remaining = {p for p in package if not (selected and p.startswith(CV + "/"))}
    tree = hashlib.sha256()

    def visit(path: Path, name: str) -> None:
        st = path.lstat()
        if stat.S_ISDIR(st.st_mode):
            kind, value = "dir", ""
        elif stat.S_ISREG(st.st_mode):
            kind, value = "file", sha256(path)
        elif stat.S_ISLNK(st.st_mode):
            kind, value = "link", os.readlink(path)
        else:
            raise ValueError(f"unexpected special entry: {name}")
        if name in remaining:
            if package[name] != (kind, value):
                raise ValueError(f"installed entry mismatch: {name}")
            remaining.remove(name)
        elif name.startswith(CV + "/"):
            raise ValueError(f"unexpected CV entry: {name}")
        if not name.startswith(CV + "/"):
            attrs = sorted(
                (key, os.getxattr(path, key, follow_symlinks=False).hex())
                for key in os.listxattr(path, follow_symlinks=False)
            )
            # Unlinking the children changes only this directory's size and times.
            changed = () if name == CV else (st.st_size, st.st_mtime_ns, st.st_ctime_ns)
            record = (
                name,
                st.st_ino,
                st.st_nlink,
                st.st_uid,
                st.st_gid,
                st.st_mode,
                changed,
                attrs,
                value,
            )
            tree.update(json.dumps(record, separators=(",", ":")).encode() + b"\n")
        if kind == "dir":
            for child in sorted(path.iterdir()):
                visit(child, child.relative_to(root).as_posix())

    visit(root, ".")
    if remaining:
        raise ValueError(f"missing installed entry: {min(remaining)}")
    return tree.hexdigest()


def exclude(root: Path, package: dict[str, tuple[str, str]]) -> None:
    # Only after complete validation of the pinned original, in a single-process VM.
    for name in sorted(package, reverse=True):
        if name.startswith(CV + "/"):
            if package[name][0] == "dir":
                (root / name).rmdir()
            else:
                (root / name).unlink()


def mounted(*, create: bool) -> str:
    options = "rw" if create else "ro,rescue=nologreplay"
    subprocess.run(
        [
            "mount",
            "-t",
            "btrfs",
            "-o",
            options + ",noatime,nodev,nosuid,noexec,subvolid=5",
            DEVICE,
            ROOT,
        ],
        check=True,
    )
    try:
        prop = ["btrfs", "property"]
        if (
            subprocess.check_output(prop + ["get", "-ts", "/mnt", "ro"]).strip()
            != b"ro=true"
        ):
            raise ValueError("expected read-only subvolume 5")
        package = inventory(ROOT)
        before = measure(ROOT, package, selected=not create)
        print("Retained tree", before, flush=True)
        if create:
            subprocess.run(prop + ["set", "-ts", "/mnt", "ro", "false"], check=True)
            try:
                exclude(ROOT, package)
            finally:
                subprocess.run(prop + ["set", "-ts", "/mnt", "ro", "true"], check=True)
        return before
    finally:
        subprocess.run(["umount", ROOT], check=True)


def main() -> None:
    if os.getpid() != 1:
        raise RuntimeError("maintenance guest only")
    os.environ.update(PATH="/usr/bin", LC_ALL="C")
    for fs, dest in (("devtmpfs", "/dev"), ("proc", "/proc"), ("sysfs", "/sys")):
        subprocess.run(["mount", "-t", fs, fs, dest], check=True)
    for _ in range(100):
        if DEVICE.is_block_device():
            break
        time.sleep(0.05)
    expected = None
    if "cv.create" in Path("/proc/cmdline").read_text().split():
        expected = mounted(create=True)
    actual = mounted(create=False)
    if expected is not None and expected != actual:
        raise ValueError("retained filesystem changed")
    print("FRICO_CV_TREE", actual, flush=True)


if __name__ == "__main__":
    if os.getpid() != 1:
        raise SystemExit("run cv_root.py on the host")
    try:
        main()
    except (OSError, ValueError, subprocess.SubprocessError):
        import traceback

        traceback.print_exc()
    finally:
        ctypes.CDLL(None).reboot(0x4321FEDC)
