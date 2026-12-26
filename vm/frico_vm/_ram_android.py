# SPDX-License-Identifier: MIT
"""Internal VM-only proof. Requires separately approved, read-only input bindings."""

from __future__ import annotations

from dataclasses import dataclass
import fcntl
import json
import os
from pathlib import Path
import re
import secrets
import socket
import subprocess
import time
from typing import BinaryIO

from bringup.image import virt_boot

from frico_steamframe._systemd_manifest import load_systemd_manifest
from frico_steamframe.systemd_vm import verified_systemd_guest_entries

from . import _native_android as transport
from ._board_layer import F_ADD_SEALS, REQUIRED_SEALS
from ._ram_root import MAX_GZIP, Report, assemble, page, require, sha
from .guest_compose import read_at
from .runner import MAX_CONSOLE_BYTES

HERE = Path(__file__).resolve().parents[1]
ARGS = (HERE / "ram-verify/args.txt").read_text("ascii").removesuffix("\n")
MANIFEST = HERE.parent / "steamframe/manifests/steamframe_systemd_257_foss.json"
MANIFEST_PIN = "8cada5cdad9097f8d6f9bf5d335664bef57ec69ee14411b15b7744168ac7044b"
RAW = (80_967_688, "e8b4ccc6cb3581c77aeeea477f77ce7dcfe0f1e71645bfabe62c3d77f3736745")
CONFIG = "d9295bbc46b406923a3c8d1ee7a8a03732243ea6eb36f7457bf693ff05bfe5b9"
INPUT = Path("/inputs")


@dataclass(frozen=True)
class Approved:
    """Independent build receipts, never inferred from the files being checked."""

    verifier_size: int
    verifier_sha256: str
    init_sha256: str
    engine_sha256: str


def config(data: bytes) -> None:
    require(sha(data) == CONFIG, "wrong no-block configuration")
    lines = set(data.splitlines())
    require(
        b"# CONFIG_BLOCK is not set" in lines and b"CONFIG_BLOCK=y" not in lines,
        "block enabled",
    )
    for option in (
        "ARM64",
        "ARM64_4K_PAGES",
        "BLK_DEV_INITRD",
        "RD_GZIP",
        "BINFMT_ELF",
        "TMPFS",
        "DEVTMPFS",
        "PROC_FS",
        "SYSFS",
        "CGROUPS",
        "INOTIFY_USER",
        "SIGNALFD",
        "TIMERFD",
        "EPOLL",
        "UNIX",
        "FHANDLE",
        "SERIAL_AMBA_PL011_CONSOLE",
    ):
        require(f"CONFIG_{option}=y".encode() in lines, option)


def command(loader: int, image: int, peer: int) -> list[str]:
    return [
        *transport._platform(transport._MACHINE),
        "-serial",
        "stdio",
        "-chardev",
        f"socket,id=control,fd={peer}",
        "-mon",
        "chardev=control,mode=control",
        "-action",
        "reboot=shutdown,shutdown=poweroff,panic=exit-failure",
        "-bios",
        transport._path(loader),
        "-device",
        f"loader,file={transport._path(image)},addr=0x43fff000,force-raw=on",
    ]


def verify(fd: int, args: list[str], source: bytes | BinaryIO) -> str:
    result = subprocess.run(
        transport._isolated([transport._path(fd), *args]),
        pass_fds=(fd,),
        input=source if isinstance(source, bytes) else None,
        stdin=None if isinstance(source, bytes) else source,
        stdout=subprocess.PIPE,
        env=transport._ENV,
        cwd="/",
        check=True,
        timeout=10,
    )
    return result.stdout.decode("ascii").removesuffix("\n")


def boot(c: transport.AndroidCapture, loader: int, image: int) -> None:
    control, peer = socket.socketpair()
    with control, peer:
        c.launched_ns = time.time_ns()
        deadline = time.monotonic() + 120
        with subprocess.Popen(
            command(loader, image, peer.fileno()),
            pass_fds=(loader, image, peer.fileno()),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd="/",
            env=transport._ENV,
        ) as guest:
            try:
                c.pid = guest.pid
                peer.close()
                transport._collect(guest, control, c, deadline)
            finally:
                if guest.poll() is None:
                    guest.kill()
                c.exit_code = guest.wait(timeout=5)
                c.completed_ns = time.time_ns()


def completion(c: transport.AndroidCapture) -> None:
    require(
        c.pid is not None
        and c.pid > 0
        and not c.layout
        and re.fullmatch("[0-9a-f]{32}", c.nonce) is not None
        and 0 < c.initrd_bytes <= MAX_GZIP
        and c.image_bytes == 4096 + page(RAW[0]) + page(c.initrd_bytes) + (1 << 20)
        and all(
            re.fullmatch("[0-9a-f]{64}", pin)
            for pin in (c.initrd_sha256, c.image_sha256)
        ),
        "unready or stale capture",
    )
    start, end = c.launched_ns, c.completed_ns
    if start is None or end is None or not 0 < end - start <= 120_000_000_000:
        raise ValueError("guest deadline")
    require(
        c.exit_code == 0
        and c.sent
        and max(map(len, (c.qmp, c.console, c.stderr))) <= MAX_CONSOLE_BYTES,
        "guest failed",
    )
    virt_boot.shutdown(bytes(c.qmp), bytes(c.stderr))
    ts = json.loads(c.qmp.splitlines()[-1])["timestamp"]
    require(
        start <= ts["seconds"] * 10**9 + ts["microseconds"] * 1000 <= end,
        "QMP interval",
    )
    prompts = [line for line in c.console.splitlines() if line.startswith(b"=> ")]
    require(
        prompts == [b"=> " + cmd for cmd in transport._SETUP]
        and 0
        <= c.console.find(b"Hit any key to stop autoboot:")
        < c.console.find(prompts[0]),
        "U-Boot dialogue",
    )


def qualify(pins: Approved, c: transport.AndroidCapture) -> Report:
    """One transaction inside the offline sandbox; the caller keeps only evidence."""
    require(c == transport.AndroidCapture(), "consumed capture")
    c.nonce = secrets.token_hex(16)
    require(0 < pins.verifier_size <= 8 << 20, "verifier bound")
    config(read_at(-100, str(INPUT / "config"), 2 << 20)[0])
    init = read_at(-100, str(INPUT / "ram-init"), 4 << 20)[0]
    require(
        sha(init) == pins.init_sha256 and sha(MANIFEST.read_bytes()) == MANIFEST_PIN,
        "assembly pin",
    )
    engine = os.environ.get("FRICO_RS_BIN", "")
    require(
        engine == "/inputs/frico-rs"
        and sha(read_at(-100, engine, 32 << 20)[0]) == pins.engine_sha256,
        "host pairing",
    )
    for path, pin in transport._TOOLS.items():
        if path != transport._VERIFY:
            with Path(path).open("rb") as tool:
                require(transport._sha(tool) == pin, "tool mismatch")
    with transport._snapshot(
        INPUT / "ram-verify", pins.verifier_size, pins.verifier_sha256
    ) as verifier:
        manifest = load_systemd_manifest(MANIFEST)
        require(len(manifest.packages) == 19, "selector count")
        base = verified_systemd_guest_entries(
            manifest,
            INPUT / "packages",
            include_smoke_units=False,
            include_test_machine_id=False,
        )
        data, report = assemble(base, init, lambda b: verify(verifier, ["elf"], b))
        c.initrd_bytes = len(data)
        c.initrd_sha256 = sha(data)
        with (
            transport._snapshot(INPUT / "Image", *RAW) as kernel,
            transport._generated(transport._dump(), (), 1 << 20) as dt,
            os.fdopen(
                os.memfd_create("ram-proof", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING),
                "wb",
            ) as ram,
        ):
            require(transport._sha(dt) == transport._DT, "unexpected virtual DT")
            ram.write(data)
            ram.flush()
            fcntl.fcntl(ram, F_ADD_SEALS, REQUIRED_SEALS)
            fds = (kernel, ram.fileno(), dt.fileno())
            args = transport._pack(*fds)
            args[args.index("--cmdline") + 1] = ARGS
            limit = 4096 + page(RAW[0]) + MAX_GZIP + (1 << 20)
            with transport._generated(args, fds, limit) as image:
                c.image_bytes = os.fstat(image.fileno()).st_size
                c.image_sha256 = transport._sha(image)
                require(
                    verify(verifier, [c.initrd_sha256], image) == c.image_sha256,
                    "sealed image mismatch",
                )
                image.seek(0)
                with transport._snapshot(
                    INPUT / "u-boot.bin", *virt_boot.LOADER
                ) as loader:
                    boot(c, loader, image.fileno())
        completion(c)
        layout = verify(
            verifier, ["serial", str(c.initrd_bytes), c.nonce], bytes(c.console)
        )
        require(layout.startswith("loader=0x6f47b000 "), "missing layout")
    c.layout = layout
    return report
