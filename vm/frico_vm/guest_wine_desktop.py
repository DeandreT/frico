# SPDX-License-Identifier: MIT
"""Compose an x86-64 Wine desktop layer and present a fixed Win32 window."""

from __future__ import annotations

import argparse
from collections.abc import Callable
import gzip
import io
import json
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
import tarfile
import tempfile
from typing import TypedDict

from . import _wine_vulkan_archive as inventory
from . import guest_fex as f
from . import guest_fex_vulkan as vk
from . import guest_fex_wine as w
from . import guest_fex_wine_vulkan as wine
from . import guest_gamescope as g
from ._guest_gamescope_init import validate_init_elf
from ._static_elf import verify_static_aarch64_elf
from .guest_compose import directory
from .guest_gamescope import require
from .manifest import load_manifest

SOURCE = vk.VM / "guest-wine-desktop"
DRIVER = "usr/lib/wine/x86_64-unix/winex11.so"
FONT = "usr/share/fonts/TTF/DejaVuSans.ttf"
CONFIG = b"""<fontconfig>
  <dir>/usr/share/fonts/TTF</dir>
  <cachedir prefix="xdg">fontconfig</cachedir>
  <alias><family>sans-serif</family><prefer><family>DejaVu Sans</family></prefer></alias>
</fontconfig>
"""


class Package(TypedDict):
    filename: str
    size: int
    sha256: str
    sig_size: int
    sig_sha256: str
    signer: str
    files: dict[str, str]


def packages() -> list[Package]:
    pins: list[Package] = json.loads(
        (vk.VM / "manifests/wine_desktop.json").read_bytes()
    )
    return pins


def package_files(fd: int, src: Path, archive: g.Initrd, pins: list[Package]) -> None:
    for pin in pins:
        name = pin["filename"]
        sig = name + ".sig"
        vk.copy(fd, src, name, pin["size"], pin["sha256"])
        vk.copy(fd, src, sig, pin["sig_size"], pin["sig_sha256"])
        status = f.tool(
            "gpgv",
            "--homedir",
            str(src),
            "--keyring",
            str(src / "arch.gpg"),
            "--status-fd",
            "1",
            str(src / sig),
            str(src / name),
        )
        require(
            [
                row.split()[2]
                for row in status.splitlines()
                if row.startswith(b"[GNUPG:] VALIDSIG ")
            ]
            == [pin["signer"].encode()],
            "desktop_signer",
        )
        data = g.decompress_zstd(src / name, limit=64 << 20)
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as tar:
            for member, dest in pin["files"].items():
                payload = f.member(tar, member)
                if dest.startswith("rootfs/usr/lib/"):
                    vk.machine(payload, 62)
                else:
                    require(
                        dest == FONT or dest.startswith("usr/share/licenses/"),
                        "desktop_member",
                    )
                archive.file(dest, payload)


def desktop_files(fd: int, src: Path, archive: g.Initrd) -> None:
    package_files(fd, src, archive, packages())
    archive.file("etc/fonts/wine-desktop.conf", CONFIG)


def stage(
    base: int, extra: int, desktop: int, host: int, src: Path, archive: g.Initrd
) -> None:
    """Add the Wine layer independently of the test client and challenge."""
    wine.authenticate(base, extra, src)
    layer = wine.Stock()
    vk.stage(src, layer)
    with tarfile.open(
        fileobj=io.BytesIO(g.decompress_zstd(src / f.X86)), mode="r:"
    ) as tar:
        data = f.member(tar, "usr/lib/libresolv.so.2")
        require(g.sha256(data) == w.GNU["libresolv.so.2"], "libresolv")
        layer.file("rootfs/usr/lib/libresolv.so.2", data, 0o755)
    wine.wine(src, layer)
    require(
        {
            name
            for name, mode in layer.entries.items()
            if name.startswith("rootfs/") and stat.S_ISREG(mode)
        }
        == {wine.X86_INTERPRETER, *("rootfs/usr/lib/" + n for n in wine.X86_LIBRARIES)},
        "wine_search_paths",
    )
    layer.data[vk.HOST] = wine.pinned(host, "libvulkan-host.so", inventory.HOST_PIN)
    for name, mode in layer.entries.items():
        if stat.S_ISREG(mode):
            archive.file(name, layer.data.pop(name), stat.S_IMODE(mode))
    driver = f.tool("tar", "-xOf", str(src / w.WINE), DRIVER)
    vk.machine(driver, 62)
    archive.file(DRIVER, driver)
    desktop_files(desktop, src, archive)
    archive.file("usr/bin/frico-wine", (SOURCE / "frico-wine").read_bytes(), 0o755)


def export_layer(
    base: Path, extra: Path, desktop: Path, host: Path, work: Path
) -> dict[str, str]:
    """Write a private supplemental initramfs for a compatible ARM64 base."""

    def prepare(src: Path, archive: g.Initrd) -> None:
        with (
            directory(base) as b,
            directory(extra) as x,
            directory(desktop) as d,
            directory(host) as h,
        ):
            stage(b, x, d, h, src, archive)

    return write_layer(work, "wine-desktop.cpio.gz", prepare)


def write_layer(
    work: Path, name: str, prepare: Callable[[Path, g.Initrd], None]
) -> dict[str, str]:
    require(
        name
        in (
            "wine-desktop.cpio.gz",
            "wine-d3d9.cpio.gz",
            "wine-d3d11.cpio.gz",
            "wine-openvr.cpio.gz",
        ),
        "layer_name",
    )
    require(
        work.is_absolute()
        and work.resolve() == work
        and not work.is_relative_to(g.REPO),
        "work",
    )
    with directory(work) as wd:
        st = os.fstat(wd)
        require(
            st.st_uid == os.getuid() and stat.S_IMODE(st.st_mode) == 0o700,
            "private_work",
        )
        with tempfile.TemporaryDirectory(dir=work) as tmp:
            src = Path(tmp)
            output = src / name
            with (
                output.open("xb") as stream,
                gzip.GzipFile(
                    filename="", fileobj=stream, mode="wb", compresslevel=2, mtime=0
                ) as gz,
            ):
                archive = g.Initrd(gz)
                prepare(src, archive)
                archive.put("TRAILER!!!", 0)
            output.chmod(0o400)
            digest = g.sha256_file(output)[1]
            os.link(output, output.name, dst_dir_fd=wd)
            return {"layer": output.name, "sha256": digest}


def build(src: Path, *, d3d9: bool = False, d3d11: bool = False) -> dict[str, bytes]:
    target = "aarch64-unknown-linux-musl"
    env = {
        "PATH": os.environ["PATH"],
        "HOME": os.environ["HOME"],
        "TMPDIR": str(src),
        "RUSTUP_AUTO_INSTALL": "0",
        "RUSTFLAGS": "-Zthreads=4 -Clinker=rust-lld -Clinker-flavor=ld.lld -Ctarget-feature=+crt-static -Crelocation-model=static",
    }
    subprocess.run(
        [
            "cargo",
            "+nightly",
            "build",
            "--locked",
            "--offline",
            "--release",
            "--manifest-path",
            str(vk.VM / "guest-gamescope/Cargo.toml"),
            "--target-dir",
            str(src / "target"),
            "--target",
            target,
            "--bins",
            "--features",
            "wine-d3d11" if d3d11 else "wine-d3d9" if d3d9 else "wine-desktop",
            "-j",
            "4",
        ],
        cwd=src,
        env=env,
        check=True,
        timeout=120,
    )
    client = vk.VM / "guest-wine-d3d9/triangle.c" if d3d9 else SOURCE / "window.c"
    if d3d11:
        client = vk.VM / "guest-wine-d3d11/orbit.c"
        with (src / "shaders.h").open("x") as header:
            for entry, profile in (("vertex", "vs_5_0"), ("pixel", "ps_5_0")):
                code = subprocess.run(
                    [
                        g.trusted_tool("vkd3d-compiler"),
                        "-x",
                        "hlsl",
                        "-b",
                        "dxbc-tpf",
                        "-p",
                        profile,
                        "-e",
                        entry,
                        "-o",
                        "-",
                        str(client.with_suffix(".hlsl")),
                    ],
                    cwd=src,
                    env=env,
                    check=True,
                    timeout=30,
                    stdout=subprocess.PIPE,
                ).stdout
                require(
                    code.startswith(b"DXBC") and len(code) < 65536, "shader_bytecode"
                )
                header.write(
                    "static const unsigned char "
                    + entry
                    + "[] = {"
                    + ",".join(map(str, code))
                    + "};\n"
                )
    subprocess.run(
        [
            g.trusted_tool("x86_64-w64-mingw32-gcc"),
            "-Os",
            "-Werror",
            "-Wall",
            "-nostdlib",
            "-Wl,--entry,desktop_entry,--no-insert-timestamp",
            "-o",
            "desktop.exe",
            str(client),
            *(["-I.", "-ld3d11", "-ldxguid"] if d3d11 else []),
            "-luser32",
            "-lgdi32",
            "-lkernel32",
        ],
        cwd=src,
        env=env,
        check=True,
        timeout=30,
    )
    release = src / "target" / target / "release"
    scripts = {
        "init": (release / "guest-gamescope-init").read_bytes(),
        "guest-run": (release / "guest-gamescope").read_bytes(),
    }
    validate_init_elf(scripts["init"])
    verify_static_aarch64_elf("gamescope_guest_run", scripts["guest-run"])
    return scripts


def check_pixels(raw: bytes, challenge: bytes) -> None:
    require(len(raw) == 320 * 240 * 4 and len(challenge) == 5, "frame_dimensions")
    # A scalable white label on black must be visible above the challenge.
    text = raw[: 320 * 40 * 4]
    require(
        100 < sum(min(text[i : i + 3]) > 180 for i in range(0, len(text), 4)) < 2400,
        "desktop_text",
    )
    for y, row in enumerate(challenge, 1):
        for x in range(8):
            matches = 0
            for j in range(8, 32):
                for k in range(8, 32):
                    i = 4 * ((40 * y + j) * 320 + 40 * x + k)
                    r, green, b, a = raw[i : i + 4]
                    on, off = (r, b) if row & (1 << x) else (b, r)
                    matches += a == 255 and on >= 210 and max(green, off) <= 55
            require(matches >= 560, "desktop_tile")


def capture(code: int, console: bytes, marker: bytes) -> bytes:
    lines = console.replace(b"\r\n", b"\n").splitlines()
    protocol = [l for l in lines if l.startswith(b"FRICO_")]
    require(code == 0 and len(protocol) == 16, "desktop_protocol")
    size = re.fullmatch(rb"FRICO_PNG_SIZE=([1-9][0-9]{0,5})", protocol[8])
    digest = re.fullmatch(rb"FRICO_PNG_SHA256=([0-9a-f]{64})", protocol[9])
    if not size or not digest or int(size[1]) > g.MAX_CAPTURE_BYTES:
        raise g.SmokeError("capture_metadata")
    require(
        protocol
        == [
            b"FRICO_KERNEL=7.2.0-pico4",
            b"FRICO_NO_NETWORK_OR_GPU=yes",
            b"FRICO_UDMABUF_NODE=0:992:660",
            b"FRICO_IDENTITY=12345:992:0000000000000000",
            b"FRICO_UDMABUF_RW=yes",
            b"FRICO_STOCK_MEMBERS=yes",
            marker,
            b"FRICO_WINE_EXIT=0,drained",
            protocol[8],
            protocol[9],
            b"FRICO_PNG_BEGIN",
            b"FRICO_PNG_END",
            b"FRICO_GAMESCOPE_REAPED=yes",
            b"FRICO_GUEST_SUCCESS=yes",
            b"FRICO_INIT_RESULT=0",
            b"FRICO_SHUTDOWN=poweroff",
        ]
        and re.fullmatch(rb"\[\s*\d+\.\d+\] reboot: Power down", lines[-1]),
        "desktop_result",
    )
    return g.decode_transfer(
        lines[lines.index(protocol[10]) + 1 : lines.index(protocol[11])],
        int(size[1]),
        digest[1],
    )


def evaluate(code: int, console: bytes, challenge: bytes) -> dict[str, str]:
    png = capture(code, console, b"FRICO_WINE_DESKTOP=FEX,X11,FreeType,Fontconfig")
    check_pixels(g.decode_png_rgba(png, g.FRAME_SIZE).tobytes(), challenge)
    return {
        "status": "passed",
        "challenge": challenge.hex(),
        "png_sha256": g.sha256(png),
    }


def smoke(
    gamescope: Path, base: Path, extra: Path, desktop: Path, host: Path, work: Path
) -> dict[str, str]:
    def prepare(src: Path, archive: g.Initrd) -> None:
        with (
            directory(base) as b,
            directory(extra) as x,
            directory(desktop) as d,
            directory(host) as h,
        ):
            stage(b, x, d, h, src, archive)

    challenge = secrets.token_bytes(5)
    code, console = boot(gamescope, work, challenge, prepare)
    return evaluate(code, console, challenge)


def boot(
    gamescope: Path,
    work: Path,
    challenge: bytes,
    prepare: Callable[[Path, g.Initrd], None],
    *,
    wine_layer: Path | None = None,
    d3d11: bool = False,
) -> tuple[int, bytes]:
    pins: g._GamescopePins = json.loads(g.PINS.read_text())
    vm = load_manifest()
    kernel = vm.select_kernel(pins["bootstrap"]["kernel_profile"])
    box = next(p for p in vm.packages if p.name == pins["bootstrap"]["package"])
    pins["expected_members"]["usr/bin/busybox"] = vm.expected_member_digests[
        "usr/bin/busybox"
    ].sha256
    native: list[g._PackageMembers] = [
        *pins["packages"],
        {
            "filename": box.filename,
            "size": box.size,
            "sha256": box.sha256,
            "files": ["usr/bin/busybox"],
        },
    ]
    require(
        work.is_absolute()
        and work.resolve() == work
        and not work.is_relative_to(g.REPO),
        "work",
    )
    with (
        directory(work) as wd,
        directory(gamescope) as fd,
    ):
        st = os.fstat(wd)
        require(
            st.st_uid == os.getuid() and stat.S_IMODE(st.st_mode) == 0o700,
            "private_work",
        )
        with tempfile.TemporaryDirectory(dir=work) as tmp:
            src = Path(tmp)
            scripts = build(src, d3d9=wine_layer is not None and not d3d11, d3d11=d3d11)
            pinned = src / "pinned"
            pinned.mkdir(mode=0o700)
            for p in native:
                g.verified_copy(
                    fd, p["filename"], p["size"], p["sha256"], pinned / p["filename"]
                )
            g.verified_copy(
                fd,
                kernel.filename,
                kernel.size,
                kernel.sha256,
                pinned / kernel.filename,
            )

            def extend(archive: g.Initrd) -> None:
                require(
                    all(
                        n in archive.entries
                        for n in (
                            vk.ICD,
                            "usr/lib/libvulkan.so.1",
                            "usr/lib/libvulkan_lvp.so",
                        )
                    ),
                    "native_graphics",
                )
                prepare(src, archive)
                archive.file("challenge", challenge)
                archive.file("desktop.exe", (src / "desktop.exe").read_bytes(), 0o755)

            guest = g.assemble(
                src, pins, native, kernel, guest_scripts=scripts, extend=extend
            )
            if wine_layer is not None:
                with directory(wine_layer) as layers:
                    saved = src / "wine-desktop.cpio.gz"
                    g.verified_copy(
                        layers,
                        saved.name,
                        148113170,
                        "f31cdee566295c75cdd82e6f7a2e446336a7d924a44d863687d383df235cf24a",
                        saved,
                    )
                with (
                    saved.open("rb") as data,
                    (guest / "initrd.gz").open("ab") as initrd,
                ):
                    while chunk := data.read(1 << 20):
                        initrd.write(chunk)
            args = g.qemu_command(guest)
            args[args.index("-cpu") + 1] = "cortex-a76"
            args[args.index("-m") + 1] = "3584"
            return g.run_bounded(
                args, timeout=600, limit=g.MAX_CONSOLE_BYTES, label="wine_desktop"
            )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument(
        "--gamescope",
        type=Path,
        help="Boot a fixed Windows client on this Gamescope package set",
    )
    action.add_argument(
        "--layer-only",
        action="store_true",
        help="Write a supplemental Wine runtime without booting",
    )
    for flag in ("base", "extra", "desktop", "host", "work"):
        parser.add_argument("--" + flag, type=Path, required=True)
    args = parser.parse_args()
    inputs = (args.base, args.extra, args.desktop, args.host, args.work)
    print(
        json.dumps(
            export_layer(*inputs) if args.layer_only else smoke(args.gamescope, *inputs)
        )
    )
