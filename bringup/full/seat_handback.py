# SPDX-License-Identifier: MIT
"""Two non-graphical ARM64 boots of the disposable seat login gate."""

import argparse
import hashlib
import json
import lzma
from pathlib import Path
import runpy
import socket
import subprocess
import threading
from typing import cast

from acm_guest import VERSION
from frico_vm.initramfs import CpioEntry, encode_cpio_newc
import seat_serial

HERE = Path(__file__).resolve().parent
RESPONDER = "aa3d7e2c814b91ab1864d274c49528dc90114e7e62fec9f0295ecb03d48f9908"
CLIENT = "e7d39152d4830a254b5d72b056a0f712ad2330695605726e3c1720193e75745c"
UNITS = "basic.target sysinit.target local-fs.target sockets.target paths.target timers.target shutdown.target umount.target final.target reboot.target systemd-reboot.service"


def pinned(path: Path, digest: str) -> bytes:
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != digest:
        raise ValueError(f"wrong paired input: {path.name}")
    return data


def archive(work: Path) -> bytes:
    kernel = work / "kernel"
    busybox = (kernel / "usr/bin/busybox").read_bytes()
    entries = [
        CpioEntry("dev/console", 0o20600, b"", 5, 1),
        CpioEntry("busybox", 0o100755, busybox),
        CpioEntry("tree/usr/bin/busybox", 0o100755, busybox),
        CpioEntry(
            "tree/usr/lib/frico/root-status",
            0o100755,
            pinned(work / "root-status", RESPONDER),
        ),
    ]
    init = [
        "#!/busybox sh",
        "set -eu",
        "/busybox mount -t devtmpfs devtmpfs /dev",
        "/busybox mount -t proc proc /proc",
        "/busybox mount -t sysfs sysfs /sys",
    ]
    for mod in ["virtio_blk", "crc32c_generic", "jbd2", "mbcache", "crc16", "ext4"]:
        (source,) = (kernel / "usr/lib/modules" / VERSION).rglob(mod + ".ko.xz")
        entries.append(
            CpioEntry(mod + ".ko", 0o100400, lzma.decompress(source.read_bytes()))
        )
        init.append(f"/busybox insmod /{mod}.ko")
    init.extend(
        [
            "/busybox mount -t tmpfs tmpfs /root",
            "/busybox cp -a /tree/. /root/",
            "/busybox mkdir -p /root/dev /root/proc /root/sys /root/run /root/tmp /root/var/tmp /root/proof",
            "/busybox mount -t ext4 -o ro,noload /dev/vda /root/proof",
            "echo HANDBACK_EXT4_MOUNTED",
            "for m in dev proc sys; do /busybox mount --move /$m /root/$m; done",
            "exec /busybox switch_root /root /usr/lib/systemd/systemd\n",
        ]
    )
    # BusyBox switch_root checks for a regular /init even with rdinit=/guest-start.
    entries.append(CpioEntry("init", 0o100755, "\n".join(init).encode()))
    entries.append(CpioEntry("guest-start", 0o120777, b"init"))
    runtime = work / "runtime"
    for path in sorted(runtime.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(runtime)
        if path.is_symlink() or not (
            str(rel)
            in {
                f"usr/bin/{name}"
                for name in ("bash", "test", "grep", "timeout", "systemctl")
            }
            or str(rel)
            in {
                f"usr/lib/systemd/{name}"
                for name in ("systemd", "systemd-executor", "systemd-shutdown")
            }
            or (
                rel.parent in (Path("usr/lib"), Path("usr/lib/systemd"))
                and ".so" in rel.name
            )
            or (
                rel.parent == Path("usr/lib/systemd/system")
                and rel.name in UNITS.split()
            )
        ):
            raise ValueError(f"unexpected runtime member: {rel}")
        mode = 0o100644 if rel.parent == Path("usr/lib/systemd/system") else 0o100755
        entries.append(CpioEntry(f"tree/{rel}", mode, path.read_bytes()))
    for name, dest in {
        "bin": "usr/bin",
        "sbin": "usr/bin",
        "usr/sbin": "bin",
        "lib": "usr/lib",
        "lib64": "usr/lib",
        "usr/bin/sh": "bash",
        "usr/bin/echo": "busybox",
        "usr/bin/umount": "busybox",
        "etc/systemd/system/default.target": "handback.target",
    }.items():
        entries.append(CpioEntry("tree/" + name, 0o120777, dest.encode()))
    for name, text in {
        "etc/os-release": "ID=frico-test\n",
        "etc/machine-id": "a5fdd6de52494331b3783eedaff2da28\n",
        "etc/passwd": "root:x:0:0:root:/root:/bin/bash\n",
        "etc/group": "root:x:0:\ntty:x:5:\n",
        "usr/libexec/seat-login-gate": (HERE / "seat-login-gate.sh").read_text(),
        "usr/libexec/observe": "source /usr/libexec/seat-login-gate\necho SEAT_FINISH\n",
        "etc/systemd/system/handback.target": """[Unit]
Requires=basic.target
Wants=seat-journal.service
""",
        "etc/systemd/system/frico-root-status.service": """[Service]
ExecStart=/usr/lib/frico/root-status --guest-tty /dev/ttyAMA1
""",
        "etc/systemd/system/seat-journal.service": """[Unit]
Wants=frico-root-status.service
After=frico-root-status.service
OnFailure=seat-login-failed.service
[Service]
StandardOutput=tty
StandardError=tty
TTYPath=/dev/console
ExecStart=/usr/bin/bash /usr/libexec/observe
ExecStopPost=/usr/bin/echo SEAT_EXIT ${EXIT_CODE} ${EXIT_STATUS}
""",
        "etc/systemd/system/seat-login-failed.service": (
            HERE / "seat-login-failed.service"
        ).read_text(),
        "etc/systemd/system/seat-login-failed.service.d/trace.conf": """[Service]
StandardOutput=tty
StandardError=tty
TTYPath=/dev/console
ExecStartPre=/usr/bin/echo SEAT_HANDLER ${MONITOR_UNIT} ${MONITOR_EXIT_CODE} ${MONITOR_EXIT_STATUS}
""",
    }.items():
        entries.append(CpioEntry("tree/" + name, 0o100644, text.encode()))
    dirs = {"root", "proc", "sys"}
    for entry in entries:
        dirs.update(str(p) for p in Path(entry.path).parents if p != Path("."))
    return encode_cpio_newc(
        [CpioEntry(name, 0o40755) for name in sorted(dirs)] + entries
    )


def verify(console: bytes, qmp: bytes, calls: list[str], failure: bool) -> None:
    events = [json.loads(line) for line in qmp.splitlines()]
    shutdowns = [e["data"] for e in events if e.get("event") == "SHUTDOWN"]
    if shutdowns != [{"guest": True, "reason": "guest-reset"}] or any(
        e.get("event") in {"RESET", "STOP", "GUEST_PANICKED"} for e in events
    ):
        raise RuntimeError(f"unexpected QMP lifecycle: {shutdowns}")
    expected = ["status", "login"]
    if not failure:
        expected += ["login", "login", "reboot"]
    if calls != expected:
        raise RuntimeError(f"unexpected serial calls: {calls}")
    markers = [
        b"HANDBACK_EXT4_MOUNTED",
        b"SEAT_OBSERVE",
        b"LOGIN_GATE_FAILED" if failure else b"LOGIN_GATE_PASSED",
        b"SEAT_FINISH",
    ]
    if failure:
        markers += [
            b"SEAT_EXIT exited 78",
            b"SEAT_HANDLER seat-journal.service exited 78",
        ]
    elif b"SEAT_HANDLER" in console or b"LOGIN_GATE_FAILED" in console:
        raise RuntimeError("failure handler on healthy boot")
    markers += [
        b"All filesystems, swaps, loop devices, MD devices and DM devices detached.",
        b"reboot: Restarting system",
    ]
    pos = -1
    for marker in markers:
        if console.count(marker) != 1 or console.index(marker) <= pos:
            raise RuntimeError(f"missing, repeated or out-of-order {marker!r}")
        pos = console.index(marker)
    if b"Restarting system with command" in console or (
        failure and b"LOGIN_GATE_PASSED" in console
    ):
        raise RuntimeError("unexpected reboot or acknowledgment")


def run(work: Path, failure: bool) -> None:
    case = "timeout" if failure else "healthy"
    if "," in str(work) or not (work / "proof.ext4").is_file():
        raise ValueError("expected a local fixture disk")
    pinned(work / "client.py", CLIENT)
    client = cast(seat_serial.Client, runpy.run_path(str(work / "client.py")))
    calls: list[str] = []

    def status(fd: int, *, timeout: float) -> str:
        calls.append("status")
        return client["status"](fd, timeout=timeout)

    def login(fd: int, *, timeout: float) -> dict[str, object]:
        calls.append("login")
        if failure:
            raise TimeoutError("fixture first login")
        return client["login"](fd, timeout=timeout)

    def reboot(fd: int, *, timeout: float) -> str:
        calls.append("reboot")
        if failure:
            raise RuntimeError("unexpected serial reboot")
        return client["reboot"](fd, timeout=timeout)

    log = work / (case + ".console")
    control, peer = socket.socketpair()
    with control, peer, log.open("xb") as output:
        argv = [
            "qemu-system-aarch64",
            "-no-user-config",
            "-nodefaults",
            "-no-reboot",
            "-machine",
            "virt,gic-version=3",
            "-accel",
            "tcg,thread=single",
            "-cpu",
            "max",
            "-smp",
            "2",
            "-m",
            "768",
            "-display",
            "none",
            "-nic",
            "none",
            "-serial",
            "stdio",
            "-serial",
            "pty",
            "-chardev",
            f"socket,id=control,fd={peer.fileno()}",
            "-mon",
            "chardev=control,mode=control",
            "-kernel",
            str(work / "kernel/boot" / ("vmlinuz-" + VERSION)),
            "-initrd",
            str(work / "ram"),
            "-drive",
            f"file={work.absolute() / 'proof.ext4'},format=raw,readonly=on,if=virtio",
            "-append",
            "rdinit=/guest-start console=ttyAMA0 panic=0 loglevel=5 systemd.unit=handback.target systemd.wants=seat-journal.service systemd.log_target=console systemd.show_status=yes systemd.log_color=no",
        ]
        with subprocess.Popen(
            seat_serial.reserve_console(argv),
            pass_fds=(peer.fileno(),),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        ) as vm:
            peer.close()
            timer = threading.Timer(1800, vm.terminate)
            timer.start()
            try:
                control.settimeout(5)
                control.sendall(b'{"execute":"qmp_capabilities"}\n')
                try:
                    seat_serial.observe(
                        vm, output, {"status": status, "login": login, "reboot": reboot}
                    )
                except RuntimeError as exc:
                    if (
                        not failure
                        or str(exc)
                        != "incomplete guest serial sequence: ['TimeoutError', 'login gate failed']"
                    ):
                        raise
                    print("expected", exc)
                else:
                    if failure:
                        raise RuntimeError("false success")
                if vm.wait() != 0 or not timer.is_alive():
                    raise RuntimeError("forced stop or abnormal exit")
                with control.makefile("rb") as stream:
                    qmp = stream.read()
            finally:
                timer.cancel()
                if vm.poll() is None:
                    vm.terminate()
    (work / (case + ".qmp")).write_bytes(qmp)
    verify(log.read_bytes(), qmp, calls, failure)
    print(case, calls, "guest-reset, detached, exit 0", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("work", type=Path)
    parser.add_argument("case", choices=["pack", "healthy", "timeout"])
    args = parser.parse_args()
    if args.case == "pack":
        with (args.work / "ram").open("xb") as out:
            out.write(archive(args.work))
        with (args.work / "proof.ext4").open("xb") as out:
            out.truncate(16 * 1024 * 1024)
        subprocess.run(["mkfs.ext4", "-q", args.work / "proof.ext4"], check=True)
    else:
        run(args.work, args.case == "timeout")
