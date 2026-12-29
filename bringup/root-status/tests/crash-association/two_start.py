# SPDX-License-Identifier: MIT
"""Private generated ext4 only. Use the real guest responder over a second PL011."""

import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import subprocess as sp
import sys
import tempfile

HERE = Path(__file__).resolve().parent
STATUS = HERE.parents[1]
sys.path[:0] = [str(HERE), str(STATUS / "late_trial"), str(STATUS.parent / "full")]
from query_late import client, query
import run
from stage import stage
from state_spec import StateSpec


def extend(d: Path, mode: str, pair: str, spec: bytes) -> None:
    root = d / "tree"
    units = root / "etc/systemd/system"
    extra = sorted(Path("extra").iterdir())
    manifest = "".join(f"{run.digest(p)}  {p.name}\n" for p in extra)
    assert (
        hashlib.sha256(manifest.encode()).hexdigest()
        == "84a082f95715ded056b9fbed86e09e7a93fe010a8871dc3593715a01ea388ecb"
    )
    for p in extra:
        shutil.copy(
            p, d if p.suffix == ".ko" else root / "usr/lib/python3.12/lib-dynload"
        )
    shutil.copyfile(HERE / "volume-init", d / "init")
    (d / "spec").write_bytes(spec)
    (root / "usr/bin/python3").symlink_to("python3.12")
    with tempfile.TemporaryDirectory(dir=d.parent) as tmp:
        overlay = Path(tmp) / "layer"
        stage(overlay, mode, pair, hashlib.sha256(spec).hexdigest())
        shutil.copytree(overlay, root, dirs_exist_ok=True, symlinks=True)
    binary = root / "usr/lib/frico/root-status"
    shutil.copy("frico-root-status", binary)
    binary.chmod(0o755)
    (units / "frico-root-status.service").write_text(
        "[Service]\nExecStart=/usr/lib/frico/root-status --allow-bootloader --guest-tty /dev/ttyAMA1\n"
    )
    (units / "check.service").write_text(
        "[Unit]\nWants=user@1000.service systemd-journald.service frico-root-status.service\n"
        "After=user@1000.service systemd-journald.service frico-root-status.service\n"
        "[Service]\nType=oneshot\nStandardOutput=tty\nTTYPath=/dev/console\n"
        "ExecStart=/usr/bin/python3 -IBu /fixture/volume_check.py\n"
    )
    shutil.copy(HERE / "volume_check.py", root / "fixture")
    root.chmod(0o755)
    if mode == "capture":
        (root / "fixture/capture").touch()
        for unit, case in (("steam", "main"), ("steamvr", "stop")):
            service = root / f"etc/systemd/user/{unit}.service"
            service.write_text((HERE / "late@.service").read_text().replace("%i", case))
            service.chmod(0o644)
    for path in root.rglob("*"):
        if path.is_dir():
            path.chmod(0o755)


def start(d: Path, mode: str, disk: Path) -> None:
    cmd = run.command(d)
    cmd[-1] = cmd[-1].replace("panic=-1", "panic=0")
    control, peer = socket.socketpair()
    with control, peer:
        cmd += [
            "-drive",
            f"file={disk},format=raw,if=virtio",
            "-serial",
            "pty",
            "-chardev",
            f"socket,id=qmp,fd={peer.fileno()}",
            "-mon",
            "chardev=qmp,mode=control",
        ]
        with sp.Popen(
            cmd,
            pass_fds=(peer.fileno(),),
            stdin=sp.DEVNULL,
            stdout=sp.PIPE,
            stderr=sp.STDOUT,
        ) as vm:
            peer.close()
            control.settimeout(5)
            control.sendall(b'{"execute":"qmp_capabilities"}\n')
            assert vm.stdout is not None
            port = None
            result = None
            for line in vm.stdout:
                if re.fullmatch(
                    rb"VOLUME (?:storage|manager|services|check|failed [0-9]{1,3}|absent)",
                    line.strip(),
                ):
                    print(mode, line.strip().decode(), flush=True)
                if b"Kernel panic" in line:
                    raise RuntimeError("guest panic")
                match = re.search(rb"char device redirected to (/dev/pts/[0-9]+)", line)
                if match:
                    port = match[1]
                if line.strip() not in (
                    b"VOLUME ready",
                    b"VOLUME anchored",
                    b"VOLUME unavailable",
                ):
                    continue
                assert port and result is None
                fd = os.open(port, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
                try:
                    value = query(fd)
                    print(mode, value, flush=True)
                    if mode == "capture" and line.strip() == b"VOLUME ready":
                        continue
                    result = value
                    client.reboot_bootloader(fd)
                finally:
                    os.close(fd)
            rc = vm.wait()
            with control.makefile("rb") as stream:
                events = [json.loads(line) for line in stream.read(65536).splitlines()]
    assert rc == 0 and [e["data"] for e in events if e.get("event") == "SHUTDOWN"] == [
        {"guest": True, "reason": "guest-reset"}
    ]
    assert not any(
        e.get("event") in ("RESET", "STOP", "GUEST_PANICKED") for e in events
    )
    print(mode, "guest-reset", flush=True)
    assert result == ("armed" if mode == "capture" else "main-37 stop-255")


if __name__ == "__main__":
    assert __debug__ and os.getuid() != 0 and not Path.cwd().stat().st_mode & 0o077
    os.umask(0o077)
    Path("launch-once").mkdir()
    pair = secrets.token_hex(16)
    spec = StateSpec(secrets.token_hex(16), secrets.token_hex(32), 64 << 20).encode()
    with tempfile.TemporaryDirectory(dir=Path.cwd()) as tmp:
        disk = Path(tmp) / "private.ext4"
        with disk.open("xb") as output:
            output.truncate(64 << 20)
        sp.run(["mkfs.ext4", "-q", disk], check=True)
        for mode in ("capture", "read"):
            with tempfile.TemporaryDirectory(dir=tmp) as work:
                run.pack(
                    Path(work),
                    reboot=True,
                    extend=lambda d, mode=mode: extend(d, mode, pair, spec),
                )
                start(Path(work), mode, disk)
