# SPDX-License-Identifier: MIT
"""One diskless boot. Accept only fixed labels and bounded counters."""

from collections.abc import Callable
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess as sp
import sys
import tempfile

HERE = Path(__file__).resolve().parent


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def pack(
    d: Path,
    late: bool = False,
    reboot: bool = False,
    extend: Callable[[Path], None] | None = None,
) -> None:
    assert (
        digest(Path("Image"))
        == "0c57da85c644612106cba32d3528151c73b752ad72eb0f20b898f677406e5e65"
    )
    assert (
        digest(Path("busybox"))
        == "7d93682be37cf6ed46699f6fff546b80bf133cf8ec342c2d04bc23387f78bc34"
    )
    root = d / "tree"
    shutil.copytree("runtime", root, symlinks=True)
    records = []
    for p in sorted(root.rglob("*"), key=str):
        assert not p.is_symlink()
        if p.is_dir():
            p.chmod(0o755)
        else:
            records.append(f"{digest(p)}  {p.relative_to(root)}\n")
    assert (
        hashlib.sha256("".join(records).encode()).hexdigest()
        == "99a337726737c652c8cd59ced8029c73d029c6292cb461ccec67f56d5097b696"
    )
    for name in ("root", "dev", "proc", "sys"):
        (d / name).mkdir()
    for name in ("etc/systemd/system", "etc/systemd/user", "fixture"):
        (root / name).mkdir(parents=True)
    root.chmod(0o755)
    for path in root.rglob("*"):
        if path.is_dir():
            path.chmod(0o755)
    for dest in (d, root / "usr/bin"):
        shutil.copy("busybox", dest)
        (dest / "busybox").chmod(0o755)
    shutil.copy(HERE / "init", d)
    (d / "init").chmod(0o755)
    for name, target in {
        "bin": "usr/bin",
        "lib": "usr/lib",
        "sbin": "usr/bin",
        "usr/bin/sh": "busybox",
        "usr/bin/umount": "busybox",
    }.items():
        (root / name).symlink_to(target)
    files = {
        "etc/machine-id": "e93658aa4bd04366a8b30aa503376eb2\n",
        "etc/os-release": "ID=association\n",
        "etc/passwd": "root:x:0:0:root:/root:/bin/sh\ntest:x:1000:1000:test:/home/test:/bin/sh\n",
        "etc/group": "root:x:0:\ntty:x:5:\ntest:x:1000:\nsystemd-journal:x:190:\n",
        "etc/systemd/coredump.conf": "[Coredump]\nStorage=none\nProcessSizeMax=0\n",
        "etc/systemd/journald.conf": "[Journal]\nStorage=volatile\nForwardToConsole=no\nForwardToKMsg=no\n",
        "fixture/test-only": "",
        **{
            f"fixture/{n}": (HERE / n).read_text()
            for n in ("guest.py", "association.py")
        },
        **{
            f"etc/systemd/system/{n}": (HERE / n).read_text()
            for n in ("user@.service", "check.service")
        },
        "etc/systemd/user/association.service": (
            HERE / "association.service"
        ).read_text(),
    }
    if late or reboot:
        files["etc/systemd/system/check.service"] = files[
            "etc/systemd/system/check.service"
        ].replace("/fixture/guest.py", "/fixture/late.py")
        files["etc/systemd/user/late@.service"] = (HERE / "late@.service").read_text()
        for name in ("late.py", "late.sh", "late_result.py"):
            files["fixture/" + name] = (HERE / name).read_text()
    if reboot:
        vendor = {}
        for name in (
            "reboot.target",
            "systemd-reboot.service",
            "persistent-store.conf",
            "system-max-use.conf",
        ):
            vendor[name] = Path(name).read_bytes()
        manifest = "".join(
            f"{hashlib.sha256(data).hexdigest()}  {name}\n"
            for name, data in vendor.items()
        )
        assert (
            hashlib.sha256(manifest.encode()).hexdigest()
            == "340c86862c65e73e95cd79d79b6a356d4efd78ef333ac9babe331b88739f44eb"
        )
        (root / "usr/lib/systemd/journald.conf.d").mkdir(mode=0o755)
        for name, data in vendor.items():
            directory = "journald.conf.d" if name.endswith(".conf") else "system"
            files[f"usr/lib/systemd/{directory}/{name}"] = data.decode()
        del files["etc/systemd/journald.conf"]
        manager = "etc/systemd/system/user@.service"
        files[manager] = (
            files[manager]
            .replace(" --log-target=journal", "")
            .replace("Requires=systemd-journald.service\n", "")
            .replace("TimeoutSec=25", "TimeoutStopSec=120")
        )
        files["etc/systemd/system/check.service"] = (
            HERE / "request.service"
        ).read_text()
        files["etc/systemd/system/observe.service"] = (
            HERE / "observe.service"
        ).read_text()
        files["fixture/reboot_probe.py"] = (HERE / "reboot_probe.py").read_text()
    for path, text in files.items():
        (root / path).write_text(text)
        (root / path).chmod(0o644)
    if extend:
        extend(d)
    names = "".join(f"{p.relative_to(d)}\n" for p in sorted(d.rglob("*")))
    with (d / "boot.cpio").open("xb") as out:
        sp.run(
            ["cpio", "--quiet", "-o", "-H", "newc", "--owner=0:0"],
            cwd=d,
            stdout=out,
            input=names.encode(),
            check=True,
        )


def reboot_once(cmd: list[str]) -> None:
    control, peer = socket.socketpair()
    with control, peer:
        cmd += [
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
            seen = []
            for raw in vm.stdout:
                line = raw.decode(errors="replace").strip()
                if re.fullmatch(
                    r"RETURN (?:logging (?:auto|journal|journal-or-kmsg|console|kmsg|other) (?:info|notice|warning|debug|other)|armed|inactive|main-zero|pair-255|unknown|error \d{1,3})",
                    line,
                ):
                    print(line, flush=True)
                    seen.append(line)
            rc = vm.wait()
            with control.makefile("rb") as stream:
                events = [json.loads(line) for line in stream.read(65536).splitlines()]
    verify_reboot(seen, events, rc)


def verify_reboot(seen: list[str], events: list[dict[str, object]], rc: int) -> None:
    resets = [e["data"] for e in events if e.get("event") == "SHUTDOWN"]
    reset = (
        rc == 0
        and resets == [{"guest": True, "reason": "guest-reset"}]
        and not any(
            e.get("event") in ("RESET", "STOP", "GUEST_PANICKED") for e in events
        )
    )
    print("RETURN reset", "guest-reset" if reset else "unknown")
    logging = [s for s in seen if s.startswith("RETURN logging ")]
    delivered = [s for s in seen if s not in logging] == [
        "RETURN armed",
        "RETURN inactive",
        "RETURN main-zero",
        "RETURN pair-255",
    ]
    print("RETURN delivery", "matched" if delivered else "unknown")
    assert reset and delivered and logging == ["RETURN logging auto info"]


def command(d: Path) -> list[str]:
    return [
        "timeout",
        "-k",
        "5",
        "240",
        "qemu-system-aarch64",
        "-machine",
        "virt,gic-version=3",
        "-cpu",
        "max,cntfrq=19200000",
        "-accel",
        "tcg,thread=multi",
        "-smp",
        "2",
        "-m",
        "1536",
        "-nodefaults",
        "-no-user-config",
        "-no-reboot",
        "-monitor",
        "none",
        "-display",
        "none",
        "-serial",
        "stdio",
        "-nic",
        "none",
        "-kernel",
        "Image",
        "-initrd",
        str(d / "boot.cpio"),
        "-append",
        "console=ttyAMA0 panic=-1 quiet systemd.unit=check.service systemd.show_status=no",
    ]


def boot(d: Path, late: bool = False, reboot: bool = False) -> None:
    cmd = command(d)
    if reboot:
        cmd[-1] = cmd[-1].replace("panic=-1", "panic=0")
        Path("launch-once").mkdir()
        reboot_once(cmd)
        return
    pattern = re.compile(
        r"ASSOC (?:init|controller|storage empty|done|outcome (?:ordinary|dumped|signal)|"
        r"writer [01] [01] [01] [01]|exits \d{1,3}(?: \d{1,3}){3}|reports \d{1,3}(?: \d{1,3}){2}|"
        r"fields \d{1,3}(?: \d{1,3}){4}|failure-line \d{1,3}|"
        r"query-ms \d{1,4}|association (?:compatible(?:-late)?|unknown)|"
        r"failed (?:setup|dispatch|child|main|properties|post|settle|storage|journal))"
    )
    if late:
        pattern = re.compile(
            r"LATE (?:done|failure-line \d{1,3}|manager-stopped|"
            r"(?:pre|main|stop|post|clean|stale) (?:"
            r"post (?:success|exit-code|unknown) (?:exited|none|killed) (?:0|37|TERM|none)|"
            r"pair (?:pre 23|main 37|stop 255|post 21|unknown)))"
        )
    seen = []
    Path("launch-once").mkdir()
    with sp.Popen(cmd, stdin=sp.DEVNULL, stdout=sp.PIPE, stderr=sp.STDOUT) as vm:
        assert vm.stdout is not None
        for raw in vm.stdout:
            line = raw.decode(errors="replace").strip()
            if pattern.fullmatch(line):
                print(line, flush=True)
                seen.append(line)
    if late:
        assert vm.returncode == 0 and seen[-1:] == ["LATE done"]
        assert "LATE manager-stopped" in seen
        assert "LATE stop post exit-code exited 0" in seen
        assert "LATE post post success exited 0" in seen
        assert "LATE clean post success exited 0" in seen
        return
    assert vm.returncode == 0 and seen[-1:] == ["ASSOC done"]
    assert "ASSOC storage empty" in seen and "ASSOC outcome ordinary" in seen
    assert "ASSOC outcome dumped" in seen and seen.count("ASSOC writer 1 1 1 1") == 2
    assert any(s.startswith("ASSOC association compatible") for s in seen)


if __name__ == "__main__":
    assert sys.argv[1:] in ([], ["--late"], ["--reboot"])
    late = sys.argv[1:] == ["--late"]
    reboot = sys.argv[1:] == ["--reboot"]
    assert __debug__ and os.getuid() != 0 and not Path.cwd().stat().st_mode & 0o077
    os.umask(0o077)
    with tempfile.TemporaryDirectory(dir=Path.cwd()) as tmp:
        pack(Path(tmp), late, reboot)
        if not os.getenv("PACK_ONLY"):
            boot(Path(tmp), late, reboot)
