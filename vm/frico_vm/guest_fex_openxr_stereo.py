# SPDX-License-Identifier: MIT
"""Separate, opt-in Linux x86-64 stereo application in the FEX OpenXR guest."""

from __future__ import annotations

import gzip
import os
from pathlib import Path
import pwd
import re
import stat
import subprocess
import tempfile

from . import guest_fex as f
from . import guest_fex_openxr as xr
from ._fex_stereo_evidence import Report, evaluate
from ._guest_gamescope_init import build_guest_gamescope_init, validate_init_elf
from .guest_compose import directory
from .guest_gamescope import Initrd, require, run_bounded
from .manifest import sha256_file
from .runner import _decompress_gzip_kernel

SOURCE = xr.VM / "guest-fex-openxr-stereo" / "supervisor.rs"
CRATE = xr.VM.parent / "xr/driver/stereo-frame"
TARGET = "x86_64-unknown-linux-gnu"
BRIDGE = "usr/share/frico-bridge/libvulkan.so.1"
SEARCH = "/lib64:/run/gfx/bridge"


class StereoInitrd(Initrd):
    """The only guest Vulkan provider is outside both default lookup paths."""

    def file(self, name: str, data: bytes, mode: int = 0o644) -> None:
        super().file(
            BRIDGE if name == "rootfs/lib64/libvulkan.so.1" else name, data, mode
        )


def _build_environment(tmp: Path) -> dict[str, str]:
    home = Path(pwd.getpwuid(os.getuid()).pw_dir)
    return {
        "PATH": "/usr/bin:/bin",
        "HOME": str(home),
        "LANG": "C",
        "TMPDIR": str(tmp),
        "RUSTUP_AUTO_INSTALL": "0",
        "CARGO_NET_OFFLINE": "true",
        "STEREO_FRAME_HEADERS": "/usr/include",
        "RUSTFLAGS": "-Zthreads=4 -Clink-arg=-fuse-ld=mold",
    }


def build_client(tmp: Path, *, visible: bool = False) -> None:
    """Only compile the x86 executable; never invoke it on the build host."""
    target = tmp / "target"
    env = _build_environment(tmp)
    subprocess.run(
        [
            "cargo",
            "+nightly",
            "rustc",
            "--locked",
            "--offline",
            "--release",
            "--manifest-path",
            str(CRATE / "Cargo.toml"),
            "--target-dir",
            str(target),
            "--target",
            TARGET,
            "-j",
            "4",
            "--features",
            "fex-visible" if visible else "fex-stereo",
            "--bin",
            "stereo-frame",
            "--",
            f"-Clink-arg=-Wl,--disable-new-dtags,-rpath,{SEARCH}",
        ],
        cwd=tmp,
        env=env,
        timeout=150,
        check=True,
    )
    (target / TARGET / "release/stereo-frame").rename(tmp / "probe")


def build(tmp: Path) -> None:
    build_client(tmp)
    env = _build_environment(tmp)
    subprocess.run(
        [
            "rustc",
            "+nightly",
            "--edition=2021",
            "--target",
            "aarch64-unknown-linux-musl",
            "-Zthreads=4",
            "-Cpanic=abort",
            "-Copt-level=2",
            "-Clinker=rust-lld",
            "-Clinker-flavor=ld.lld",
            "-Crelocation-model=static",
            "-Cstrip=symbols",
            str(SOURCE),
            "-o",
            "guest-run",
        ],
        cwd=tmp,
        env=env,
        timeout=90,
        check=True,
    )
    (tmp / "init").write_bytes(build_guest_gamescope_init(tmp))


def check_probe(path: Path) -> None:
    f.elf(path.read_bytes(), 62, f.INTERP.encode())
    dynamic = f.tool("readelf", "-Wd", str(path))
    needed = set(re.findall(rb"\(NEEDED\).*?\[(.*?)\]", dynamic))
    require(
        b"libc.so.6" in needed
        and needed
        <= {b"libgcc_s.so.1", b"libc.so.6", b"libm.so.6", b"ld-linux-x86-64.so.2"},
        "probe_import",
    )
    require(
        re.findall(rb"\(RPATH\).*?\[(.*?)\]", dynamic) == [SEARCH.encode()]
        and b"RUNPATH" not in dynamic,
        "probe_search",
    )


def assemble(tmp: Path, runtime: Path, archive: StereoInitrd) -> None:
    xr.stage(tmp, archive)
    require(
        [
            n
            for n in archive.entries
            if n.startswith("rootfs/") and Path(n).name.startswith("libvulkan.so")
        ]
        == []
        and BRIDGE in archive.entries
        and "run/gfx/bridge" not in archive.entries,
        "bridge_isolation",
    )
    check_probe(tmp / "probe")
    for exe in ("init", "guest-run", "probe"):
        data = (tmp / exe).read_bytes()
        if exe != "probe":
            validate_init_elf(data)
        archive.file(exe, data, 0o755)
    archive.file("rootfs/lib64/" + xr.RUNTIME, xr.runtime_bytes(runtime))
    xr.check_abi(tmp, runtime / xr.RUNTIME)
    xr.check_launch_paths(archive)
    archive.put("TRAILER!!!", 0)


def prepare(inputs: Path, arm: Path, tmp: Path) -> None:
    xr.signed_inputs(inputs, tmp)
    xr.service(arm.absolute(), tmp)
    with directory(arm) as fd:
        f.snapshot(fd, f.IMAGE, tmp)
    guest = tmp / "guest"
    guest.mkdir()
    _decompress_gzip_kernel(tmp / f.IMAGE, guest / "Image")
    require(
        sha256_file(guest / "Image")
        == (
            142133256,
            "0a8024d8bec4719f307618d3ea1e2e97e5c6ff01734499c12abc1b87320175dc",
        ),
        "kernel",
    )


def smoke(inputs: Path, arm: Path, runtime: Path, work: Path) -> Report:
    with directory(work) as wd:
        st = os.fstat(wd)
        require(
            st.st_uid == os.getuid() and stat.S_IMODE(st.st_mode) == 0o700,
            "private_work",
        )
        with tempfile.TemporaryDirectory(
            dir=work.absolute(), prefix="frico-stereo-"
        ) as temp:
            tmp = Path(temp)
            prepare(inputs, arm, tmp)
            build(tmp)
            guest = tmp / "guest"
            with gzip.open(guest / "initrd.gz", "wb", compresslevel=1) as stream:
                assemble(tmp, runtime, StereoInitrd(stream))
            args = f.command(guest)
            args[args.index("-m") + 1] = "2304"
            args[args.index("-smp") + 1] = "4"
            return evaluate(
                *run_bounded(args, timeout=320, limit=256 << 10, label="guest")
            )
