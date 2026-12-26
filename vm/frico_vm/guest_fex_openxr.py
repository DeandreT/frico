# SPDX-License-Identifier: MIT
"""Opt-in offline Linux x86-64 Khronos loader / ARM64 Monado IPC fixture."""

from __future__ import annotations

import gzip
import importlib
import io
import os
from pathlib import Path
import pwd
import re
import stat
import subprocess
import sys
import tarfile
import tempfile
from typing import Protocol, cast

from . import guest_fex as f
from . import guest_fex_vulkan as vk
from ._guest_gamescope_init import build_guest_gamescope_init, validate_init_elf
from .guest_compose import directory, regular_at
from .guest_gamescope import Initrd, decompress_zstd, require, run_bounded, sha256
from .manifest import sha256_file
from .runner import _decompress_gzip_kernel

VM = Path(__file__).resolve().parents[1]
SOURCE = VM / "guest-fex-openxr"
XR = "openxr-1.1.60-2-x86_64.pkg.tar.zst"
JSON = "jsoncpp-1.9.8-1-x86_64.pkg.tar.zst"
PINS = {
    XR: (2020338, "6b00b0be7390d7518c44fc79b25323d8c62f0dd64b03226cf4e55c2420fec9f1"),
    XR + ".sig": (
        310,
        "aa5fbb88f0ff21d38e191442d2b2c2e014a6a3dc7d97edf695ed8c6450da51b7",
    ),
    JSON: (184519, "2b13a7ebfe92e2a7b98475acca628d0a0281fa08360cff2f27ec7337b0d909c6"),
    JSON + ".sig": (
        310,
        "716d718989bd9d9e2dca6f839ce42a758df2328259453d5a853a12718ce3049d",
    ),
}
ROJAS = (
    b"1519D5ABA65BF6FC2B73C7567A4E76095D8A52E4",
    b"9D74DF6F91B7BDABD5815CA84AC5588F941C2A25",
)
LOADER = "libopenxr_loader.so.1"
RUNTIME = "libopenxr_monado.so"
RUNTIME_PIN = (
    1212544,
    "9b351fc3b7552c0dcbb7676bcc8904378b8f8251042086d7e4999b895d670eb0",
)
LIBS = {
    XR: (
        LOADER + ".1.60",
        LOADER,
        321608,
        "1b289dbbcb8ce7231ffff60618ea6ddf40c5f1066ae38539402ecd0753e5aadd",
    ),
    JSON: (
        "libjsoncpp.so.27",
        "libjsoncpp.so.27",
        280688,
        "dea8064ec318af63e0ee53880b54c5061c81ced71e1f5ac671566602dbef951c",
    ),
}


class Service(Protocol):
    def verify_and_stage_service_inputs(
        self, inputs_dir: Path, base_root: Path, icd_root: Path, *, scratch_dir: Path
    ) -> dict[str, object]: ...


def service(inputs: Path, tmp: Path) -> None:
    sys.path.insert(0, str(VM.parent / "xr/tools"))
    try:
        diag = cast(Service, importlib.import_module("real_monado_service_diag"))
        report = diag.verify_and_stage_service_inputs(
            inputs, tmp / "base", tmp / "icd", scratch_dir=tmp
        )
        require(
            report["verified_package_count"] == 51
            and report["total_compressed_bytes"] == 197409859,
            "service_inputs",
        )
    finally:
        sys.path.remove(str(VM.parent / "xr/tools"))


def signed_inputs(inputs: Path, tmp: Path) -> None:
    with directory(inputs) as fd:
        for name in f.PINS:
            if name not in (f.IMAGE, f.GLIBC, f.GCC):
                f.snapshot(fd, name, tmp)
        for name, pin in (vk.EXTRA | PINS).items():
            if name != vk.ASH + ".crate":
                vk.copy(fd, tmp, name, *pin)
    f.publisher(tmp)
    f.verify_arch(tmp)
    for name in (vk.GCC, vk.CXX, XR, JSON):
        status = f.tool(
            "gpgv",
            "--homedir",
            str(tmp),
            "--keyring",
            str(tmp / "arch.gpg"),
            "--status-fd",
            "1",
            str(tmp / (name + ".sig")),
            str(tmp / name),
        )
        valid = [
            line.split()
            for line in status.splitlines()
            if line.startswith(b"[GNUPG:] VALIDSIG ")
        ]
        require(
            len(valid) == 1
            and (
                (valid[0][2], valid[0][-1]) == ROJAS
                if name in LIBS
                else valid[0][2] == f.ARCH_SIGNER
            ),
            "arch_signer",
        )


ARM_INTERP = "usr/lib/ld-linux-aarch64.so.1"
SERVICE = "usr/bin/monado-service"


def native_mode(rel: str) -> int:
    return 0o755 if rel in (SERVICE, ARM_INTERP) else 0o644


def check_launch_paths(archive: Initrd) -> None:
    """UID 12345 uses other permissions on root-owned newc members."""
    require(stat.S_ISLNK(archive.entries.get("lib", 0)), "native_lib_link")
    for name in (
        ARM_INTERP,
        SERVICE,
        "usr/bin/FEX",
        "usr/bin/FEXServer",
        "rootfs" + f.INTERP,
        "probe",
        "guest-run",
        "init",
    ):
        require(archive.entries.get(name) == stat.S_IFREG | 0o755, f"executable:{name}")
        for parent in Path(name).parents:
            if parent != Path("."):
                mode = archive.entries.get(str(parent), 0)
                require(stat.S_ISDIR(mode) and mode & stat.S_IXOTH, f"search:{parent}")


def stage_native(tmp: Path, archive: Initrd) -> None:
    for name in ("dev", "proc", "sys", "run", "tmp", "var", "home", "rootfs"):
        archive.put(name, stat.S_IFDIR | 0o755)
    archive.link("lib", "usr/lib")
    archive.file("etc/passwd", b"fricogfx:x:12345:992::/run/gfx/home:/bin/false\n")
    archive.file("etc/group", b"kvm:x:992:fricogfx\n")
    for root in (tmp / "base", tmp / "icd"):
        for path in sorted(root.rglob("*")):
            rel = path.relative_to(root).as_posix()
            # Never expose an alternate native OpenXR manifest, loader or runtime.
            if "openxr" in rel or rel.startswith("usr/lib/libjsoncpp"):
                continue
            if path.is_symlink():
                archive.link(rel, os.readlink(path))
            elif path.is_file():
                data = path.read_bytes()
                if rel == SERVICE:
                    f.elf(data, 183, b"/lib/ld-linux-aarch64.so.1")
                archive.file(rel, data, native_mode(rel))


def stage_loader(tmp: Path, archive: Initrd, directory_name: str) -> None:
    for package, (member, soname, size, digest) in LIBS.items():
        with tarfile.open(
            fileobj=io.BytesIO(decompress_zstd(tmp / package)), mode="r:"
        ) as tar:
            data = f.member(tar, "usr/lib/" + member)
            require((len(data), sha256(data)) == (size, digest), "xr_member")
            vk.machine(data, 62)
            (tmp / soname).write_bytes(data)
        archive.file(directory_name + soname, data)


def stage(tmp: Path, archive: Initrd) -> None:
    stage_native(tmp, archive)
    vk.stage(tmp, archive)
    stage_loader(tmp, archive, "rootfs/lib64/")
    archive.file(
        "runtime.json",
        b'{"file_format_version":"1.0.0","runtime":{"library_path":"/lib64/libopenxr_monado.so"}}\n',
    )


def build(tmp: Path, archive: Initrd) -> None:
    rustc = (
        Path(pwd.getpwuid(os.getuid()).pw_dir)
        / ".rustup/toolchains/nightly-x86_64-unknown-linux-gnu/bin/rustc"
    )

    def compile_for(target: str, stem: str, *args: str) -> None:
        subprocess.run(
            [
                str(rustc),
                "--target",
                target,
                "-Zthreads=4",
                "-Cpanic=abort",
                "-Copt-level=2",
                "--edition=2021",
                str(SOURCE / (stem + ".rs")),
                *args,
            ],
            cwd=tmp,
            env={"TMPDIR": str(tmp), "PATH": "/usr/bin:/bin"},
            timeout=90,
            check=True,
        )

    compile_for(
        "aarch64-unknown-linux-musl",
        "supervisor",
        "-Clinker=rust-lld",
        "-Clinker-flavor=ld.lld",
        "-Crelocation-model=static",
        "-Cstrip=symbols",
        "-o",
        "guest-run",
    )
    data = (tmp / "guest-run").read_bytes()
    validate_init_elf(data)
    archive.file("guest-run", data, 0o755)
    archive.file("init", build_guest_gamescope_init(tmp), 0o755)
    compile_for(
        "x86_64-unknown-linux-gnu", "client", "--crate-type=staticlib", "-o", "client.a"
    )
    exe = tmp / "probe"
    f.tool(
        "mold",
        "--gc-sections",
        "-m",
        "elf_x86_64",
        "--dynamic-linker",
        f.INTERP,
        "--disable-new-dtags",
        "-rpath",
        "/lib64",
        "-o",
        str(exe),
        *(
            str(tmp / n)
            for n in (
                "crt1.o",
                "client.a",
                LOADER,
                "libgcc_s.so.1",
                "libc.so.6",
                "libm.so.6",
            )
        ),
    )
    data = exe.read_bytes()
    f.elf(data, 62, f.INTERP.encode())
    require(
        b"[libopenxr_loader.so.1]" in f.tool("readelf", "-Wd", str(exe)), "loader_link"
    )
    archive.file("probe", data, 0o755)


def imports(paths: list[Path]) -> None:
    """Compare strong dynamic imports, preserving exact GNU version suffixes."""
    definitions: set[bytes] = set()
    needed: set[bytes] = set()
    for path in paths:
        for line in f.tool("readelf", "-W", "--dyn-syms", str(path)).splitlines():
            fields = line.split()
            if len(fields) < 8 or fields[4] not in (b"GLOBAL", b"WEAK", b"UNIQUE"):
                continue
            name = fields[7]
            if fields[6] == b"UND":
                if fields[4] != b"WEAK":
                    needed.add(name)
            elif fields[5] in (b"DEFAULT", b"PROTECTED"):
                definitions.add(name.replace(b"@@", b"@"))
                if b"@@" in name:
                    definitions.add(name.split(b"@")[0])
    require(not needed - definitions, "unresolved_guest_imports")


def check_abi(tmp: Path, runtime: Path) -> None:
    libs = [
        "ld-linux-x86-64.so.2",
        "libc.so.6",
        "libm.so.6",
        "libgcc_s.so.1",
        "libstdc++.so.6.0.36",
        "libvulkan.so.1",
        LOADER,
        "libjsoncpp.so.27",
        "probe",
    ]
    imports([runtime, *(tmp / name for name in libs)])
    native = tmp / "base/usr/lib"
    providers = [
        native / n
        for n in (
            "ld-linux-aarch64.so.1",
            "libc.so.6",
            "libm.so.6",
            "libgcc_s.so.1",
            "libstdc++.so.6.0.34",
        )
    ]
    with tarfile.open(
        fileobj=io.BytesIO(decompress_zstd(tmp / "data.tar.zst")), mode="r:"
    ) as tar:
        for name in ("FEX", "FEXServer", vk.HOST):
            path = tmp / Path(name).name
            path.write_bytes(
                f.member(tar, "./" + (name if "/" in name else "usr/bin/" + name))
            )
            imports([*providers, path])


def evaluate(code: int, log: bytes) -> dict[str, int]:
    require(log.count(b"reboot: Power down") == 1, "shutdown_count")
    require(
        len(log) <= 256 << 10
        and re.search(rb"\[\s*\d+\.\d+\] reboot: Power down\s*\Z", log),
        "guest_shutdown",
    )
    lines = [s for s in log.splitlines() if s.startswith((b"FXR ", b"FRICO_"))]
    require(
        code == 0
        and len(lines) == 8
        and lines[:3]
        == [
            b"FRICO_KERNEL=7.2.0-pico4",
            b"FRICO_NO_NETWORK_OR_GPU=yes",
            b"FRICO_UDMABUF_NODE=0:992:660",
        ]
        and lines[3] == b"FXR ENOEXEC absent XR_ERROR_RUNTIME_FAILURE"
        and lines[5:]
        == [
            b"FXR Monado v25.1.0 Simulated HMD READY BEGIN LOCAL VIEW stereo STOPPING END destroyed",
            b"FRICO_INIT_RESULT=0",
            b"FRICO_SHUTDOWN=poweroff",
        ],
        "guest_evidence",
    )
    match = re.fullmatch(
        rb"FXR live ([1-9]\d*) ([1-9]\d*) [a-f0-9]+:[a-f0-9]+ ([1-9]\d*) ([1-9]\d*) ([1-9]\d*)",
        lines[4],
    )
    if match is None:
        raise f.SmokeError("live_evidence")
    client, service_pid, inode, time, separation = map(int, match.groups())
    require(
        client != service_pid and min(client, service_pid) > 1 and separation < 250000,
        "association",
    )
    return {
        "client": client,
        "service": service_pid,
        "shared_inode": inode,
        "xr_time": time,
        "separation_um": separation,
    }


def runtime_bytes(root: Path) -> bytes:
    with directory(root) as fd, regular_at(fd, RUNTIME, failure="runtime") as stream:
        st = os.fstat(stream.fileno())
        require(
            st.st_nlink == 1
            and st.st_size == RUNTIME_PIN[0]
            and st.st_mode == stat.S_IFREG | 0o444,
            "runtime_metadata",
        )
        data = stream.read(st.st_size + 1)
        require((len(data), sha256(data)) == RUNTIME_PIN, "runtime_pin")
        vk.machine(data, 62)
        require(b"v25.1.0\0" in data, "runtime_tag")
        return data


def smoke(inputs: Path, arm: Path, runtime: Path, work: Path) -> dict[str, int]:
    """Explicit integrated run only. No automatic boot during offline admission."""
    with directory(work) as wd, directory(arm) as fd:
        st = os.fstat(wd)
        require(st.st_uid == os.getuid() and st.st_mode & 0o077 == 0, "private_work")
        with tempfile.TemporaryDirectory(
            dir=work.absolute(), prefix="frico-fex-openxr-"
        ) as temp:
            tmp = Path(temp)
            f.snapshot(fd, f.IMAGE, tmp)
            signed_inputs(inputs, tmp)
            service(arm.absolute(), tmp)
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
            with gzip.open(guest / "initrd.gz", "wb", compresslevel=1) as stream:
                archive = Initrd(stream)
                stage(tmp, archive)
                build(tmp, archive)
                archive.file("rootfs/lib64/" + RUNTIME, runtime_bytes(runtime))
                check_abi(tmp, runtime / RUNTIME)
                check_launch_paths(archive)
                archive.put("TRAILER!!!", 0)
            args = f.command(guest)
            args[args.index("-m") + 1] = "2304"
            args[args.index("-smp") + 1] = "4"
            code, log = run_bounded(args, timeout=320, limit=256 << 10, label="guest")
            return evaluate(code, log)
