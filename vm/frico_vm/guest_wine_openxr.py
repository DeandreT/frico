# SPDX-License-Identifier: MIT
"""Windows x64 OpenXR through Wine's Unix library ABI to Monado IPC."""

from __future__ import annotations

import argparse
import gzip
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import zipfile

from . import guest_fex_openxr as xr
from . import guest_gamescope as g
from .guest_compose import directory
from .guest_gamescope import require
from .runner import _decompress_gzip_kernel

SOURCE = xr.VM / "guest-wine-openxr"
PACKAGE = "OpenXR.Loader.1.1.65.nupkg"


def dispatch(headers: Path) -> str:
    """Build checked, typed PE and Unix calls from the same Khronos headers."""
    reflection = (headers / "openxr_reflection.h").read_text()
    core = reflection.split("#define XR_LIST_FUNCTIONS_XR_VERSION_1_0(_)")[1].split(
        "\n\n"
    )[0]
    names = ["xr" + n for n in re.findall(r"_\((\w+), VERSION_1_0\)", core)]
    require(len(names) == 55 and names[0] == "xrGetInstanceProcAddr", "xr_core")
    names.extend(
        [
            "xrGetVulkan" + n + "KHR"
            for n in (
                "InstanceExtensions",
                "DeviceExtensions",
                "GraphicsDevice",
                "GraphicsRequirements",
            )
        ]
    )
    signatures = dict(
        re.findall(
            r"typedef XrResult \(XRAPI_PTR \*PFN_(xr\w+)\)\(([^;]+)\);",
            (headers / "openxr.h").read_text()
            + (headers / "openxr_platform.h").read_text(),
        )
    )
    lines = []
    for index, name in enumerate(names[1:], 1):
        signature = re.sub(r"char buffer\[\w+\]", "char* buffer", signatures[name])
        fields = signature.split(", ")
        args = [field.rsplit(" ", 1)[1] for field in fields]
        require(all(a.isidentifier() for a in args), "xr_parameter")
        host = ", ".join("p->" + a for a in args)
        lines.append(
            f"struct params_{name} {{ {'; '.join(fields)}; XrResult result; }};"
        )
        lines.append(
            f"FORWARD({name}, {index}, ({signature}), ({host}), ((struct params_{name}){{{', '.join(args)},XR_ERROR_RUNTIME_FAILURE}}))"
        )
    lines.extend(
        [
            "#ifdef _WIN32",
            "static const struct { const char *name; PFN_xrVoidFunction fn; } table[] = {",
        ]
    )
    lines.extend(f'{{"{n}",(PFN_xrVoidFunction)pe_{n}}},' for n in names[1:])
    lines.extend(
        [
            "};",
            "#else",
            '__attribute__((visibility("default"))) int (*const __wine_unix_call_funcs[])(void *) = {lookup_host,',
        ]
    )
    lines.extend("host_" + n + "," for n in names[1:])
    return "\n".join([*lines, "};", "#endif", ""])


def windows(inputs: Path, tmp: Path) -> None:
    with directory(inputs) as fd:
        g.verified_copy(
            fd,
            PACKAGE,
            1928301,
            "05638c526f07ba3a5f1084bbc3308d654d5167f844ffa1e35515325cb72e0c34",
            tmp / PACKAGE,
        )
    headers = tmp / "openxr"
    headers.mkdir()
    with zipfile.ZipFile(tmp / PACKAGE) as pkg:
        loader = pkg.read("native/x64/release/bin/openxr_loader.dll")
        require(
            g.sha256(loader)
            == "b0d0eed4e2b6aeb3ce529d82daf3daa5db104857d65c872884b4661142366ce2",
            "windows_loader",
        )
        (tmp / "openxr_loader.dll").write_bytes(loader)
        for name in (
            "openxr.h",
            "openxr_platform_defines.h",
            "openxr_reflection.h",
            "openxr_loader_negotiation.h",
            "openxr_platform.h",
        ):
            (headers / name).write_bytes(pkg.read("include/openxr/" + name))
    (tmp / "dispatch.h").write_text(dispatch(headers))


def build(tmp: Path, *, visible: bool = False) -> None:
    env = {
        "PATH": os.environ["PATH"],
        "HOME": os.environ["HOME"],
        "TMPDIR": str(tmp),
        "RUSTUP_AUTO_INSTALL": "0",
        "RUSTFLAGS": "-Zthreads=4 -Clinker=rust-lld -Clinker-flavor=ld.lld -Ctarget-feature=+crt-static -Crelocation-model=static",
    }

    def run(*args: str) -> None:
        subprocess.run(args, cwd=tmp, env=env, timeout=120, check=True)

    common = ["-Os", "-I.", "-Wall", "-Werror"]
    pe = [
        g.trusted_tool("x86_64-w64-mingw32-gcc"),
        *common,
        "-idirafter",
        "/usr/include",
        "-Wl,--no-insert-timestamp",
    ]
    vulkan = "/usr/lib/wine/x86_64-windows/libvulkan-1.a"
    run(
        *pe,
        *(["-DWINXR_VISIBLE"] if visible else []),
        str(SOURCE / "client.c"),
        "openxr_loader.dll",
        vulkan,
        "-o",
        "winxr.exe",
    )
    run(
        *pe,
        "-shared",
        str(SOURCE / "bridge.c"),
        vulkan,
        "/usr/lib/wine/x86_64-windows/libwinecrt0.a",
        "/usr/lib/wine/x86_64-windows/libntdll.a",
        "-o",
        "fricoxr.dll",
    )
    run(
        g.trusted_tool("gcc"),
        *common,
        "-fPIC",
        "-shared",
        "-fvisibility=hidden",
        "-fuse-ld=mold",
        "-Wl,-z,defs",
        str(SOURCE / "bridge.c"),
        "-lopenxr_loader",
        "-o",
        "fricoxr.so",
    )
    if visible:
        return
    target = "aarch64-unknown-linux-musl"
    run(
        "rustc",
        "+nightly",
        "-Zthreads=4",
        "--edition=2021",
        "--target",
        target,
        "-Cpanic=abort",
        "-Copt-level=2",
        "-Cstrip=symbols",
        "-Clinker=rust-lld",
        "-Clinker-flavor=ld.lld",
        "-Crelocation-model=static",
        str(SOURCE / "supervisor.rs"),
        "-o",
        "guest-run",
    )
    run(
        "cargo",
        "+nightly",
        "build",
        "--offline",
        "--locked",
        "--release",
        "--manifest-path",
        str(xr.VM / "guest-gamescope/Cargo.toml"),
        "--features",
        "wine-desktop",
        "--bin",
        "guest-gamescope-init",
        "--target",
        target,
        "--target-dir",
        str(tmp / "target"),
    )
    shutil.copyfile(
        tmp / "target" / target / "release/guest-gamescope-init", tmp / "init"
    )


def prepare(
    tmp: Path, archive: g.Initrd, runtime: Path, *, visible: bool = False
) -> None:
    xr.stage_native(tmp, archive)
    archive.link("bin", "usr/bin")
    xr.stage_loader(tmp, archive, "rootfs/usr/lib/")
    archive.file("rootfs/usr/lib/" + xr.RUNTIME, xr.runtime_bytes(runtime))
    for name, lib in (
        ("etc/frico/windows.json", r"Z:\usr\lib\frico\fricoxr.dll"),
        ("etc/openxr/1/active_runtime.json", "/usr/lib/libopenxr_monado.so"),
    ):
        archive.file(
            name,
            json.dumps(
                {"file_format_version": "1.0.0", "runtime": {"library_path": lib}}
            ).encode(),
        )
    for path in (
        "usr/lib/wine/x86_64-unix/fricoxr.so",
        "usr/lib/frico/fricoxr.dll",
        "openxr_loader.dll",
        "winxr.exe",
        "guest-run",
        "init",
    ):
        if visible and path in ("init", "guest-run"):
            continue
        data = (tmp / Path(path).name).read_bytes()
        if path in ("init", "guest-run"):
            xr.validate_init_elf(data)
        archive.file(path, data, 0o755)


def evaluate(code: int, log: bytes) -> dict[str, int]:
    require(
        code == 0
        and len(log) <= 256 << 10
        and log.count(b"reboot: Power down") == 1
        and re.search(rb"\[\s*\d+\.\d+\] reboot: Power down\s*\Z", log),
        "windows_shutdown",
    )
    lines = [s for s in log.splitlines() if s.startswith((b"WINXR ", b"FRICO_"))]
    require(
        len(lines) == 9
        and lines[:4]
        == [
            b"FRICO_KERNEL=7.2.0-pico4",
            b"FRICO_NO_NETWORK_OR_GPU=yes",
            b"FRICO_UDMABUF_NODE=0:992:660",
            b"WINXR absent XR_ERROR_RUNTIME_FAILURE",
        ]
        and lines[6:]
        == [
            b"WINXR destroyed drained stopped",
            b"FRICO_INIT_RESULT=0",
            b"FRICO_SHUTDOWN=poweroff",
        ],
        "windows_evidence",
    )

    def observation(
        line: bytes, frames: bytes
    ) -> tuple[int, int, bytes, int, int, int]:
        match = re.fullmatch(
            rb"WINXR live ([1-9]\d*) ([1-9]\d*) ([a-f0-9]+:[a-f0-9]+) ([1-9]\d*) 0 2 ([1-9]\d*) ([1-9]\d*) "
            + frames,
            line,
        )
        if not match:
            raise g.SmokeError("windows_ipc")
        c, s, d, i, t, p = match.groups()
        require(
            c != s and min(int(c), int(s)) > 1 and int(p) < 250000,
            "windows_association",
        )
        return int(c), int(s), bytes(d), int(i), int(t), int(p)

    first = observation(lines[4], b"0")
    client, service, device, inode, time, separation = observation(lines[5], b"2")
    require(first[0] != client and first[1:3] == (service, device), "windows_service")
    require(
        b"Using builder simulated: Simulated devices builder" in log
        and b"head: Simulated HMD (Simulated HMD), view count: 2" in log,
        "windows_driver",
    )
    return {
        "client": client,
        "headless_client": first[0],
        "headless_shared_inode": first[3],
        "projection_frames": 2,
        "service": service,
        "shared_inode": inode,
        "xr_time": time,
        "separation_um": separation,
    }


def copy_layer(layers: int, saved: Path) -> None:
    g.verified_copy(
        layers,
        saved.name,
        148113170,
        "f31cdee566295c75cdd82e6f7a2e446336a7d924a44d863687d383df235cf24a",
        saved,
    )


def smoke(
    inputs: Path, arm: Path, runtime: Path, windows_inputs: Path, wine: Path, work: Path
) -> dict[str, int]:
    with directory(work) as wd, directory(arm) as fd, directory(wine) as layers:
        st = os.fstat(wd)
        require(
            st.st_uid == os.getuid()
            and st.st_mode & 0o077 == 0
            and work.is_absolute()
            and work.resolve() == work
            and not work.is_relative_to(g.REPO),
            "private_work",
        )
        with tempfile.TemporaryDirectory(dir=work) as temp:
            tmp = Path(temp)
            windows(windows_inputs, tmp)
            build(tmp)
            xr.f.snapshot(fd, xr.f.IMAGE, tmp)
            xr.signed_inputs(inputs, tmp)
            xr.service(arm, tmp)
            guest = tmp / "guest"
            guest.mkdir()
            _decompress_gzip_kernel(tmp / xr.f.IMAGE, guest / "Image")
            require(
                xr.sha256_file(guest / "Image")
                == (
                    142133256,
                    "0a8024d8bec4719f307618d3ea1e2e97e5c6ff01734499c12abc1b87320175dc",
                ),
                "kernel",
            )
            saved = tmp / "wine-desktop.cpio.gz"
            copy_layer(layers, saved)
            with gzip.open(guest / "initrd.gz", "wb", compresslevel=1) as stream:
                archive = g.Initrd(stream)
                prepare(tmp, archive, runtime)
                archive.put("TRAILER!!!", 0)
            with saved.open("rb") as data, (guest / "initrd.gz").open("ab") as output:
                shutil.copyfileobj(data, output)
            args = xr.f.command(guest)
            args[args.index("-m") + 1] = "3584"
            args[args.index("-smp") + 1] = "4"
            return evaluate(
                *g.run_bounded(args, timeout=600, limit=256 << 10, label="guest")
            )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for key in ("inputs", "arm", "runtime", "windows-inputs", "wine", "work"):
        parser.add_argument("--" + key, type=Path, required=True)
    print(json.dumps(smoke(**vars(parser.parse_args()))))
