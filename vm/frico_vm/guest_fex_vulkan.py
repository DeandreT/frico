# SPDX-License-Identifier: MIT
"""Offline Linux FEX Vulkan bridge test. No user executable or GPU inputs."""

from __future__ import annotations

import argparse
import gzip
import io
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import shutil
import stat
import subprocess
import tarfile
import tempfile

from . import guest_fex as f
from .guest_compose import ComposeError, directory, regular_at
from .guest_gamescope import (
    Initrd,
    SmokeError,
    decompress_zstd,
    require,
    run_bounded,
    sha256,
)
from .manifest import sha256_file
from .runner import RunnerError, _decompress_gzip_kernel

VM = Path(__file__).resolve().parents[1]
SRC = VM / "guest-fex-vulkan"
ASH = "ash-0.38.0+1.3.281"
GCC = "libgcc-16.2.1+r23+gd564253eb6c8-1-x86_64.pkg.tar.zst"
CXX = "libstdc++-16.2.1+r23+gd564253eb6c8-1-x86_64.pkg.tar.zst"
EXTRA: dict[str, tuple[int, str]] = {
    ASH + ".crate": (
        457775,
        "0bb44936d800fea8f016d7f2311c6a4f97aebd5dc86f09906139ec848cf3a46f",
    ),
    GCC: (81949, "7367dad49fc3229bde804816d412ab77306d433b1f92e4126b8b3ba3502c67d6"),
    GCC + ".sig": (
        215,
        "46cc24a39bec852df9b2047c57c47947b6bf15ecb1b11dcbe2740c308d04efba",
    ),
    CXX: (883125, "15dc6bd2f3a2ee17fcd79a14325e9e0037722a592b2bdc55e1665d92112eaa51"),
    CXX + ".sig": (
        215,
        "2b33cf5ff95d0a669aceae8bb88abd2c3374f2e4ee4ea4402b771df4c483f719",
    ),
}
NATIVE = [
    "ld-linux-aarch64.so.1",
    "libLLVM.so.23.1",
    "libSPIRV-Tools.so",
    "libX11-xcb.so.1",
    "libX11.so.6",
    "libXau.so.6",
    "libXdmcp.so.6",
    "libc.so.6",
    "libdisplay-info.so.4",
    "libdrm.so.2",
    "libedit.so.0",
    "libexpat.so.1",
    "libffi.so.8",
    "libgcc_s.so.1",
    "libicudata.so.78",
    "libicuuc.so.78",
    "libm.so.6",
    "libncursesw.so.6",
    "libstdc++.so.6",
    "libudev.so.1",
    "libvulkan.so.1",
    "libvulkan_lvp.so",
    "libwayland-client.so.0",
    "libxcb-dri3.so.0",
    "libxcb-keysyms.so.1",
    "libxcb-present.so.0",
    "libxcb-randr.so.0",
    "libxcb-shm.so.0",
    "libxcb-sync.so.1",
    "libxcb-xfixes.so.0",
    "libxcb.so.1",
    "libxml2.so.16",
    "libxshmfence.so.1",
    "libz.so.1",
    "libzstd.so.1",
]
HOST = "usr/lib/aarch64-linux-gnu/fex-emu/HostThunks/libvulkan-host.so"
GUEST = "usr/share/fex-emu/GuestThunks/libvulkan-guest.so"
ICD = "usr/share/vulkan/icd.d/lvp_icd.json"


def copy(fd: int, src: Path, name: str, size: int, digest: str) -> None:
    require(Path(name).name == name and 0 < size <= 64 << 20, "pin")
    with regular_at(fd, name, failure="input_type") as stream:
        st = os.fstat(stream.fileno())
        require(st.st_nlink == 1 and st.st_size == size, "input_metadata")
        data = stream.read(size + 1)
    require(len(data) == size and sha256(data) == digest, "input_pin")
    with (src / name).open("xb") as out:
        out.write(data)


def authenticate(fd: int, src: Path) -> None:
    for name in f.PINS:
        if name not in (f.GLIBC, f.GCC):
            f.snapshot(fd, name, src)
    f.publisher(src)
    f.verify_arch(src)
    for name, (size, digest) in EXTRA.items():
        copy(fd, src, name, size, digest)
    for name in (GCC, CXX):
        status = f.tool(
            "gpgv",
            "--homedir",
            str(src),
            "--keyring",
            str(src / "arch.gpg"),
            "--status-fd",
            "1",
            str(src / (name + ".sig")),
            str(src / name),
        )
        require(
            [
                line.split()[2]
                for line in status.splitlines()
                if line.startswith(b"[GNUPG:] VALIDSIG ")
            ]
            == [f.ARCH_SIGNER],
            "x86_signer",
        )


def machine(data: bytes, arch: int) -> None:
    require(
        data[:7] == b"\x7fELF\x02\x01\x01"
        and int.from_bytes(data[18:20], "little") == arch,
        "wrong_library_arch",
    )


def native(fd: int, src: Path, archive: Initrd) -> None:
    # Only the Vulkan closure, at its exact SONAMEs. Never extract arbitrary trees.
    pins = json.loads((VM / "manifests/gamescope_software_smoke.json").read_text())
    links: dict[str, str] = pins["runtime_links"]
    wanted = {
        links.get(path, "/" + path).lstrip("/"): path
        for path in ("usr/lib/" + n for n in NATIVE)
    }
    wanted["usr/lib/libvulkan.so.1.4.370"] = wanted.pop("usr/lib/libvulkan.so.1")
    wanted[ICD] = ICD
    for pkg in pins["packages"]:
        members = sorted(set(pkg["files"]).intersection(wanted))
        if not members:
            continue
        require(
            pkg["source"] == "alarm" and pkg["arch"] == "aarch64" and pkg["licenses"],
            "mesa_origin",
        )
        name = pkg["filename"]
        copy(fd, src, name, pkg["size"], pkg["sha256"])
        with tarfile.open(src / name, "r:xz") as tar:
            for path in members:
                entry = tar.getmember(path)
                require(entry.isfile() and 0 < entry.size <= 256 << 20, "native_member")
                stream = tar.extractfile(entry)
                if stream is None:
                    raise SmokeError("native_file")
                with stream:
                    data = stream.read()
                if path != ICD:
                    machine(data, 183)
                archive.file(wanted.pop(path), data, 0o755 if path != ICD else 0o644)
    require(not wanted, "native_closure")
    archive.link("lib", "usr/lib")


def stage(src: Path, archive: Initrd) -> None:
    payload = src / "data.tar.zst"
    payload.write_bytes(f.tool("ar", "p", str(src / f.DEB), "data.tar.zst"))
    with tarfile.open(fileobj=io.BytesIO(decompress_zstd(payload)), mode="r:") as tar:
        for name, digest in f.TOOLS.items():
            data = f.member(tar, "./usr/bin/" + name)
            require(sha256(data) == digest, "fex")
            f.elf(data, 183, b"/lib/ld-linux-aarch64.so.1")
            archive.file("usr/bin/" + name, data, 0o755)
        notice = "usr/share/doc/fex-emu-armv8.2/copyright"
        archive.file(notice, f.member(tar, "./" + notice))
        for path, digest, arch in (
            (
                HOST,
                "92c2d8f1e7ba878e48fc7c5122cdf54c60896039a58ac97d353eaf64273a3aa3",
                183,
            ),
            (
                GUEST,
                "342b72fbba4761e45f11429c891c37983190ce48a19d8c64a50e3b30150289ee",
                62,
            ),
        ):
            data = f.member(tar, "./" + path)
            require(sha256(data) == digest, "thunk")
            machine(data, arch)
            if path == GUEST:
                (src / "libvulkan.so.1").write_bytes(data)
                archive.file("rootfs/lib64/libvulkan.so.1", data, 0o755)
            else:
                archive.file(path, data, 0o755)
    for package, names in (
        (f.X86, ("crt1.o", "ld-linux-x86-64.so.2", "libc.so.6", "libm.so.6")),
        (GCC, ("libgcc_s.so.1",)),
        (CXX, ("libstdc++.so.6.0.36",)),
    ):
        with tarfile.open(
            fileobj=io.BytesIO(decompress_zstd(src / package)), mode="r:"
        ) as tar:
            for name in names:
                data = f.member(tar, "usr/lib/" + name)
                machine(data, 62)
                (src / name).write_bytes(data)
                if name != "crt1.o":
                    archive.file(
                        "rootfs/lib64/" + name.removesuffix(".0.36"), data, 0o755
                    )


def build(src: Path, archive: Initrd, *, present: bool = False) -> None:
    rustc = (
        Path(pwd.getpwuid(os.getuid()).pw_dir)
        / ".rustup/toolchains/nightly-x86_64-unknown-linux-gnu/bin/rustc"
    )

    def compile_for(target: str, *args: str) -> None:
        subprocess.run(
            [
                str(rustc),
                "--target",
                target,
                "-Zthreads=4",
                "-Cpanic=abort",
                "-Copt-level=1",
                *args,
            ],
            cwd=src,
            env={"TMPDIR": str(src), "PATH": "/usr/bin:/bin"},
            timeout=90,
            check=True,
        )

    if not present:
        compile_for(
            "aarch64-unknown-linux-musl",
            "--edition=2024",
            "-Clinker=rust-lld",
            "-Clinker-flavor=ld.lld",
            "-Crelocation-model=static",
            str(SRC / "init.rs"),
            "-o",
            "init",
        )
        init = (src / "init").read_bytes()
        f.elf(init, 183)
        archive.file("init", init, 0o755)
    with tarfile.open(src / (ASH + ".crate"), "r:gz") as tar:
        for entry in tar:
            if entry.name.startswith(ASH + "/src/") and entry.name.endswith(".rs"):
                path = src / entry.name
                require(".." not in path.parts, "binding_path")
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(f.member(tar, entry.name))
        archive.file(
            "usr/share/licenses/ash/LICENSE-MIT", f.member(tar, ASH + "/LICENSE-MIT")
        )
    target = "x86_64-unknown-linux-gnu"
    compile_for(
        target,
        "--edition=2021",
        "--crate-type=rlib",
        "--cap-lints=allow",
        "--crate-name=ash",
        "--cfg",
        'feature="std"',
        "--cfg",
        'feature="linked"',
        ASH + "/src/lib.rs",
        "-o",
        "libash.rlib",
    )
    if present:
        shutil.copyfile(VM / "guest-fex-present/client.rs", src / "probe.rs")
    else:
        for shader in ("triangle.vert", "color.frag"):
            f.tool(
                "glslc",
                "--target-env=vulkan1.0",
                str(SRC / shader),
                "-o",
                str(src / (shader.split(".")[1] + ".spv")),
            )
        shutil.copyfile(SRC / "probe.rs", src / "probe.rs")
    compile_for(
        target,
        "--edition=2021",
        "--crate-type=staticlib",
        "--extern",
        "ash=libash.rlib",
        "probe.rs",
        "-o",
        "probe.a",
    )
    exe = src / "probe"
    f.tool(
        "mold",
        "--gc-sections",
        "-m",
        "elf_x86_64",
        "--dynamic-linker",
        f.INTERP,
        # The guest thunk's indirect C++ dependencies share this guest-only path.
        "--disable-new-dtags",
        "-rpath",
        "/lib64",
        "-o",
        str(exe),
        *(
            str(src / n)
            for n in (
                "crt1.o",
                "probe.a",
                *(["libxcb.so.1"] if present else []),
                "libvulkan.so.1",
                "libgcc_s.so.1",
                "libc.so.6",
                "libm.so.6",
            )
        ),
    )
    data = exe.read_bytes()
    f.elf(data, 62, f.INTERP.encode())
    require(b"[libvulkan.so.1]" in f.tool("readelf", "-Wd", str(exe)), "vulkan_import")
    if present:
        require(b"[libxcb.so.1]" in f.tool("readelf", "-Wd", str(exe)), "xcb_import")
    archive.file("present" if present else "probe", data, 0o755)


def evaluate(code: int, log: bytes, colors: bytes) -> dict[str, str]:
    lines = log.splitlines()
    records = [line for line in lines if line.startswith(b"VK:")]
    require(
        code == 0
        and len(records) == 5
        and re.fullmatch(rb"\[\s*\d+\.\d+\] reboot: Power down", lines[-1]),
        "poweroff",
    )
    require(
        records[0] == b"VK: 7.2.0-pico4 aarch64 4096 ENOEXEC"
        and records[1]
        == b"VK: mapped FEX x86-64 guest-thunk arm64-host-thunk arm64-loader arm64-lavapipe",
        "bridge",
    )
    require(
        records[3:]
        == [b"VK: missing-ICD incompatible-driver", b"VK: missing-thunk dlopen-failed"],
        "negatives",
    )
    require(len(colors) == 8 and colors[:4] != colors[4:], "challenge")
    expected = (colors[4:] * 8 + colors[:4] * 8) * 8
    require(records[2] == b"VK: pixels " + expected.hex().encode(), "pixels")
    return {
        "renderer": "AArch64 Lavapipe via FEX",
        "challenge": colors.hex(),
        "pixels_sha256": sha256(expected),
        "controls": "ENOEXEC, missing ICD, missing host thunk",
        "shutdown": "poweroff",
    }


def smoke(inputs: Path, work: Path) -> dict[str, str]:
    with directory(inputs) as fd, directory(work) as wd:
        st = os.fstat(wd)
        require(st.st_uid == os.getuid() and st.st_mode & 0o077 == 0, "private_work")
        with tempfile.TemporaryDirectory(
            dir=work.absolute(), prefix="frico-fex-vk-"
        ) as tmp:
            src = Path(tmp)
            authenticate(fd, src)
            guest = src / "guest"
            guest.mkdir()
            _decompress_gzip_kernel(src / f.IMAGE, guest / "Image")
            require(
                sha256_file(guest / "Image")
                == (
                    142133256,
                    "0a8024d8bec4719f307618d3ea1e2e97e5c6ff01734499c12abc1b87320175dc",
                ),
                "kernel",
            )
            colors = secrets.token_bytes(8)
            if colors[:4] == colors[4:]:
                colors = colors[:7] + bytes([colors[7] ^ 1])
            with gzip.open(guest / "initrd.gz", "wb", compresslevel=1) as stream:
                archive = Initrd(stream)
                for name in ("proc", "sys", "dev", "rootfs", "run", "tmp"):
                    archive.put(name, stat.S_IFDIR | 0o755)
                archive.put("tmp/run", stat.S_IFDIR | 0o700)
                archive.file("etc/passwd", b"probe:x:1000:1000::/tmp:/bin/false\n")
                archive.file("challenge", colors, 0o400)
                native(fd, src, archive)
                stage(src, archive)
                build(src, archive)
                archive.put("TRAILER!!!", 0)
            args = f.command(guest)
            args[args.index("-m") + 1] = "2304"
            code, log = run_bounded(args, timeout=150, limit=256 << 10, label="guest")
            return evaluate(code, log, colors)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inputs-dir", type=Path, required=True)
    parser.add_argument("--work-dir", type=Path, required=True)
    args = parser.parse_args()
    try:
        result = smoke(args.inputs_dir, args.work_dir)
    except (
        SmokeError,
        ComposeError,
        RunnerError,
        OSError,
        subprocess.SubprocessError,
    ) as exc:
        print(str(exc) if isinstance(exc, SmokeError) else "fixture_error")
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
