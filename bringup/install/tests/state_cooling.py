# SPDX-License-Identifier: MIT
"""Run the state_check Rust test executable with a private blower and observer."""

import argparse
import os
from pathlib import Path
import select
import socket
import subprocess
import tempfile
import time


def require(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeError(message)


def frame(master: int, timeout: float = 3) -> tuple[int, int]:
    data = b""
    while len(data) < 6:
        require(bool(select.select([master], [], [], timeout)[0]), "missing fan frame")
        part = os.read(master, 6 - len(data))
        require(bool(part), "closed fan")
        data += part
    cmd, value = data[1], data[3]
    require(data == bytes([0xA0, cmd, 0, value, 0, 0xA0 ^ cmd ^ value]), "bad frame")
    return cmd, value


def expect(peer: socket.socket, data: bytes) -> None:
    # A socket with a Python timeout is nonblocking underneath. The nonce
    # and status are separate writes and can arrive in different reads.
    deadline = time.monotonic() + 5
    while data:
        peer.settimeout(max(0, deadline - time.monotonic()))
        part = peer.recv(len(data))
        require(bool(part) and data.startswith(part), "observer mismatch")
        data = data[len(part) :]


def wake(master: int, zone: Path, case: str) -> None:
    require(frame(master) == (14, 30), "ordinary duty")
    os.write(master, b"\xf1")
    require(frame(master) == (5, 63), "F1 wake")
    if case == "late":
        os.write(master, b"\x79")
        require(frame(master) == (14, 30), "retry duty")
        os.write(master, b"\x79")
        require(frame(master) == (16, 0), "RPM query")
        os.write(master, b"\x79\r\t\x7d")
        (zone / "temp").write_text("96000")
        require(frame(master) == (14, 100), "late boost")
        os.write(master, b"\x79")


def exercise(
    root: Path, master: int, slave: int, command: list[str], case: str
) -> None:
    battery = root / "battery"
    battery.mkdir()
    (battery / "temp").write_text("590")
    zone = root / "sys/class/thermal/thermal_zone0"
    zone.mkdir(parents=True)
    (zone / "type").write_text("cpu1-thermal")
    hot = case in ("stall", "silent")
    (zone / "temp").write_text("96000" if hot else "52000")
    (root / "node").write_text(os.ttyname(slave))
    tty = root / "sys/bus/platform/devices/984000.serial/tty/ttyHS1"
    tty.mkdir(parents=True)
    dev = os.fstat(slave).st_rdev
    (tty / "dev").write_text(f"{os.major(dev)}:{os.minor(dev) + (case == 'wrong')}")
    link = root / "sys/class/tty/ttyHS1"
    link.parent.mkdir()
    if case not in ("late", "absent", "after-ack", "battery"):
        link.symlink_to(tty)

    with socket.socket(socket.AF_UNIX) as listener:
        listener.bind(str(root / "observer"))
        listener.listen()
        listener.settimeout(10)
        start = time.monotonic()
        with subprocess.Popen(command, cwd=root, stdout=subprocess.DEVNULL) as child:
            try:
                peer, _ = listener.accept()
                with peer:
                    peer.settimeout(5)
                    expect(peer, b"scan")
                    if case not in ("battery", "stall"):
                        peer.sendall(b".V")
                        expect(peer, b"FRICO_STATE_V1\n")
                    if hot:
                        zeros = duties = 0
                        while True:
                            remaining = 145 - (time.monotonic() - start)
                            require(remaining > 0, "hot emergency timeout")
                            ready = select.select([master, peer], [], [], remaining)[0]
                            if peer in ready:
                                require(peer.recv(1) == b"", "unexpected observer data")
                                break
                            cmd, value = frame(master)
                            if (cmd, value) == (14, 100):
                                duties += 1
                                if case == "stall":
                                    os.write(master, b"\x79")
                            else:
                                require((cmd, value) == (16, 0), "unexpected command")
                                if case == "stall":
                                    os.write(master, b"\x79\0\0\x79")
                                    zeros += 1
                        require(
                            time.monotonic() - start >= 120 and duties >= 2,
                            "early shutdown",
                        )
                        require(case == "silent" or zeros >= 3, "missing stall")
                        print(case, "full duty requests", duties, "zero replies", zeros)
                    elif case == "battery":
                        (battery / "capacity").write_text("0")
                    else:
                        if case == "late":
                            time.sleep(0.5)
                            link.symlink_to(tty)
                        if case in ("late", "wake", "cancel"):
                            wake(master, zone, case)
                        if case == "wake":
                            (battery / "temp").write_text("591")
                        else:
                            nonce = b"N" * 16
                            peer.sendall(b"\x01" * 16 + nonce)
                            expect(peer, nonce + b"\x01\x01")
                            peer.sendall(b"R" + nonce)
                            expect(peer, b"R" + nonce)
                            if case == "after-ack":
                                (battery / "capacity").write_text("0")
                    emergency = hot or case in ("battery", "wake", "after-ack")
                    status = child.wait(timeout=9 if case in ("battery", "wake") else 3)
                    require(status == (86 if emergency else 0), "wrong exit")
                    if case in ("wrong", "absent", "late"):
                        require(
                            not select.select([master], [], [], 0)[0],
                            "extra fan traffic",
                        )
                    print(
                        case,
                        status,
                        round(time.monotonic() - start, 3),
                        "s",
                        flush=True,
                    )
            finally:
                if child.poll() is None:
                    child.kill()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("test_binary", type=Path)
    parser.add_argument("--arm64", action="store_true")
    args = parser.parse_args()
    command = ["qemu-aarch64"] if args.arm64 else []
    command += [
        str(args.test_binary.resolve()),
        "--ignored",
        "--exact",
        "tests::cooling_peer",
    ]
    for case in (
        "absent",
        "wrong",
        "late",
        "cancel",
        "after-ack",
        "battery",
        "wake",
        "stall",
        "silent",
    ):
        with tempfile.TemporaryDirectory() as tmp:
            master, slave = os.openpty()
            try:
                exercise(Path(tmp), master, slave, command, case)
            finally:
                os.close(master)
                os.close(slave)
