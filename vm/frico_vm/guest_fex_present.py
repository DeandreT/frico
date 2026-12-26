# SPDX-License-Identifier: MIT
"""Offline x86-64 Vulkan presentation into native Gamescope."""

from __future__ import annotations

import argparse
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

from . import guest_fex as f
from . import guest_fex_vulkan as vk
from . import guest_gamescope as g
from ._static_elf import verify_static_aarch64_elf
from .guest_compose import directory
from .guest_gamescope import require
from .manifest import load_manifest

SIGNER = "ADC8A1FCC15E01D45310419E94657AB20F2A092B"
PACKAGES = (
    (
        "libxcb-1.17.0-1",
        1019918,
        "2b2e7ac64b1d56c08a227c10bcab179605f2773f31db0a8c89f49f4e5b2f1292",
        310,
        "e6a8cef99027f32595301710a49d9e3a1fb0ed7284ba1e1da0150d98c9e6889a",
        SIGNER,
        "libxcb.so.1",
        "1.0",
    ),
    (
        "libxau-1.0.12-1",
        11633,
        "605c8b059c36792f4e0cc235acadf39d0762df6c7878825a1be01a00ae7ea21e",
        310,
        "d0fc4f60d3a25addaf7ce78b5d7eb5fe5d46b6c6a3086e6946dbf98b0ecead77",
        SIGNER,
        "libXau.so.6",
        "0.0",
    ),
    (
        "libxdmcp-1.1.5-2",
        27949,
        "623c957c2fd4b427a0f5a531da44931f9f66521391ee0bd0e635479947036b65",
        566,
        "cf2b3f2bd0f4c0329c3fa929304bf9566bb7d935f994baa0fda6b2aba507b328",
        "F00B96D15228013FFC9C9D0393B11DAA4C197E3D",
        "libXdmcp.so.6",
        "0.0",
    ),
)


def stage(fd: int, src: Path, archive: g.Initrd, challenge: bytes) -> None:
    vk.authenticate(fd, src)
    vk.stage(src, archive)
    for package, size, digest, n, sig, key, soname, version in PACKAGES:
        name = package + "-x86_64.pkg.tar.zst"
        vk.copy(fd, src, name, size, digest)
        vk.copy(fd, src, name + ".sig", n, sig)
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
            == [key.encode()],
            "xcb_signer",
        )
        with tarfile.open(
            fileobj=io.BytesIO(g.decompress_zstd(src / name)), mode="r:"
        ) as tar:
            data = f.member(tar, "usr/lib/" + soname + "." + version)
        vk.machine(data, 62)
        (src / soname).write_bytes(data)
        archive.file("rootfs/lib64/" + soname, data, 0o755)
    archive.file("challenge", challenge, 0o444)
    vk.build(src, archive, present=True)


def supervisor(src: Path) -> bytes:
    target = "aarch64-unknown-linux-musl"
    env = {k: os.environ[k] for k in ("PATH", "HOME")}
    env.update(
        TMPDIR=str(src),
        RUSTUP_AUTO_INSTALL="0",
        RUSTFLAGS="-Zthreads=4 -Clinker=rust-lld -Clinker-flavor=ld.lld -Ctarget-feature=+crt-static -Crelocation-model=static",
    )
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
            "--bin",
            "guest-gamescope",
            "--features",
            "fex-present",
            "-j",
            "4",
        ],
        env=env,
        cwd=src,
        timeout=90,
        check=True,
    )
    data = (src / "target" / target / "release/guest-gamescope").read_bytes()
    verify_static_aarch64_elf("gamescope_guest_run", data)
    return data


def frame(png: bytes, challenge: bytes) -> dict[str, str]:
    require(len(challenge) == 6 and 0 < len(png) <= g.MAX_CAPTURE_BYTES, "frame_size")
    raw = g.decode_png_rgba(png, g.FRAME_SIZE).tobytes()
    for y, row in enumerate(challenge):
        for x in range(8):
            red = bool(row & (1 << x))
            matches = 0
            for j in range(8, 32):
                for i in range(8, 32):
                    offset = 4 * ((40 * y + j) * 320 + 40 * x + i)
                    r, green, b, a = raw[offset : offset + 4]
                    high, low = (r, b) if red else (b, r)
                    matches += a == 255 and high >= 210 and max(low, green) <= 55
            require(matches >= 560, "challenge_mismatch")
    return {"challenge": challenge.hex(), "png_sha256": g.sha256(png)}


def evaluate(code: int, console: bytes, challenge: bytes) -> dict[str, str]:
    lines = console.replace(b"\r\n", b"\n").split(b"\n")
    protocol = [line for line in lines if line.startswith(b"FRICO_")]
    require(code == 0 and len(protocol) == 18, "guest_protocol")
    xid = re.fullmatch(rb"FRICO_PRESENTED_XID=([1-9][0-9]{0,9})", protocol[7])
    require(xid and int(xid[1]) < 0xFFFFFFFF, "window")
    size = re.fullmatch(rb"FRICO_PNG_SIZE=([1-9][0-9]{0,5})", protocol[10])
    digest = re.fullmatch(rb"FRICO_PNG_SHA256=([0-9a-f]{64})", protocol[11])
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
            b"FRICO_DRIVER_WITHHELD=42",
            protocol[7],
            b"FRICO_FEX_XCB_LAVAPIPE=live",
            b"FRICO_PRESENT_CLIENT_EXIT=0",
            protocol[10],
            protocol[11],
            b"FRICO_PNG_BEGIN",
            b"FRICO_PNG_END",
            b"FRICO_GAMESCOPE_REAPED=yes",
            b"FRICO_GUEST_SUCCESS=yes",
            b"FRICO_INIT_RESULT=0",
            b"FRICO_SHUTDOWN=poweroff",
        ],
        "guest_protocol",
    )
    tail = [line for line in lines[lines.index(protocol[-1]) + 1 :] if line.strip()]
    require(
        tail and re.fullmatch(rb"\[\s*\d+\.\d+\] reboot: Power down", tail[-1]),
        "guest_shutdown",
    )
    png = g.decode_transfer(
        lines[lines.index(protocol[12]) + 1 : lines.index(protocol[13])],
        int(size[1]),
        digest[1],
    )
    return frame(png, challenge)


def smoke(inputs: Path, work: Path) -> dict[str, str]:
    inputs, work = inputs.absolute(), work.absolute()
    require(
        not (
            work.is_relative_to(g.REPO)
            or work.is_relative_to(inputs)
            or inputs.is_relative_to(work)
        ),
        "work",
    )
    pins: g._GamescopePins = json.loads(g.PINS.read_text())
    vm = load_manifest()
    kernel = vm.select_kernel(pins["bootstrap"]["kernel_profile"])
    box = next(p for p in vm.packages if p.name == pins["bootstrap"]["package"])
    pins["expected_members"]["usr/bin/busybox"] = vm.expected_member_digests[
        "usr/bin/busybox"
    ].sha256
    packages: list[g._PackageMembers] = [
        *pins["packages"],
        {
            "filename": box.filename,
            "size": box.size,
            "sha256": box.sha256,
            "files": ["usr/bin/busybox"],
        },
    ]
    require(
        len(packages) == 96
        and pins["schema_version"] == 1
        and all(
            any(p["name"] == name and p["version"] == version for p in pins["packages"])
            for name, version in g.VERSIONS.items()
        ),
        "manifest",
    )
    with directory(inputs) as fd, directory(work) as wd:
        st = os.fstat(wd)
        require(
            st.st_uid == os.getuid() and stat.S_IMODE(st.st_mode) == 0o700,
            "private_work",
        )
        with tempfile.TemporaryDirectory(dir=work) as tmp:
            src = Path(tmp)
            pinned = src / "pinned"
            pinned.mkdir(mode=0o700)
            for p in packages:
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
            challenge = secrets.token_bytes(6)
            guest = g.assemble(
                src,
                pins,
                packages,
                kernel,
                guest_run=supervisor(src),
                extend=lambda archive: stage(fd, src, archive, challenge),
            )
            args = g.qemu_command(guest)
            args[args.index("-cpu") + 1] = "cortex-a76"
            code, console = g.run_bounded(
                args, timeout=g.GUEST_TIMEOUT, limit=g.MAX_CONSOLE_BYTES, label="guest"
            )
            return evaluate(code, console, challenge)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inputs", type=Path, required=True)
    parser.add_argument("--work", type=Path, required=True)
    options = parser.parse_args()
    print(json.dumps(smoke(options.inputs, options.work)))
