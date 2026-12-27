# SPDX-License-Identifier: MIT
"""Disposable Fastboot TCP peer. Run only inside the installed guest sandbox."""

import ctypes
import hashlib
import os
from pathlib import Path
import socket
import stat
import struct
import subprocess
import time
from typing import BinaryIO

MIB = 1 << 20
LIMIT = 768 * MIB
CLIENT = "97cb8b4cd7808e11fbdb3403e7a3cb9202fff8acdd8f7fab6bca136c43d2fa1e"


def require(ok: bool) -> None:
    if not ok:
        raise ValueError("unexpected loopback transfer")


def sparse(data: memoryview, disk: BinaryIO, length: int, covered: int) -> int:
    """Apply one resparse piece at partition zero. Skips preserve prior bytes."""
    magic, major, minor, header, chunk, block, blocks, count, _ = struct.unpack_from(
        "<I4H4I", data
    )
    require(
        (magic, major, minor, header, chunk, block) == (0xED26FF3A, 1, 0, 28, 12, 4096)
    )
    require(blocks * block == length)
    pos = header
    offset = 0
    for _ in range(count):
        kind, _, n, size = struct.unpack_from("<2H2I", data, pos)
        end = offset + n * block
        require(offset < end <= length and chunk <= size <= len(data) - pos)
        payload = data[pos + chunk : pos + size]
        if kind == 0xCAC3:
            require(not payload)
        else:
            require(offset == covered)
            disk.seek(MIB + offset)
            if kind == 0xCAC1:
                require(len(payload) == end - offset)
                require(disk.write(payload) == len(payload))
            elif payload == bytes(4) and kind == 0xCAC2 and end - offset >= MIB:
                # FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE. This explicit
                # zero fill must clear the previous bytes, unlike DONT_CARE.
                disk.flush()
                require(
                    ctypes.CDLL(None).fallocate(
                        disk.fileno(),
                        3,
                        ctypes.c_int64(MIB + offset),
                        ctypes.c_int64(end - offset),
                    )
                    == 0
                )
            else:
                require(kind == 0xCAC2 and len(payload) == 4)
                fill = bytes(payload) * (MIB // 4)
                for start in range(offset, end, MIB):
                    part = fill[: end - start]
                    require(disk.write(part) == len(part))
            covered = end
        offset = end
        pos += size
    require(pos == len(data) and offset == length)
    return covered


def serve(peer: socket.socket, disk: BinaryIO, role: str, length: int) -> None:
    peer.settimeout(60)
    name = role.encode()
    variables = {
        b"is-userspace": b"no",
        b"max-download-size": hex(LIMIT).encode(),
        b"has-slot:" + name: b"no",
        b"is-logical:" + name: b"no",
        b"partition-size:" + name: hex(
            os.fstat(disk.fileno()).st_size - 2 * MIB
        ).encode(),
        b"partition-type:" + name: b"raw",
    }

    def read(n: int) -> bytearray:
        data = bytearray(n)
        view = memoryview(data)
        while view:
            got = peer.recv_into(view)
            if not got:
                raise EOFError
            view = view[got:]
        return data

    def send(msg: bytes) -> None:
        peer.sendall(struct.pack(">Q", len(msg)) + msg)

    peer.sendall(b"FB01")
    require(read(4) == b"FB01")
    covered = pieces = 0
    started = time.monotonic()
    while covered < length:
        # Fastboot can scan the entire raw file before the first download.
        # Keep the original payload timeout and outer batch deadline.
        if not pieces and length == 106 << 30:
            peer.settimeout(60 * 106 / 16)
        (size,) = struct.unpack(">Q", read(8))
        peer.settimeout(60)
        require(0 < size <= 128)
        cmd = bytes(read(size))
        if cmd.startswith(b"getvar:"):
            send(b"OKAY" + variables[cmd[7:]])
            continue
        require(cmd.startswith(b"download:") and len(cmd) == 17)
        if not pieces:
            print(
                role,
                f"first download after {time.monotonic() - started:.1f}s",
                flush=True,
            )
        total = int(cmd[9:], 16)
        require(0 < total <= LIMIT)
        send(b"DATA" + cmd[9:])
        data = bytearray()
        while len(data) < total:
            (n,) = struct.unpack(">Q", read(8))
            require(0 < n <= total - len(data))
            data.extend(read(n))
        send(b"OKAY")
        (n,) = struct.unpack(">Q", read(8))
        require(n == 6 + len(name) and read(n) == b"flash:" + name)
        if role == "userdata":
            new = sparse(memoryview(data), disk, length, covered)
            require(new > covered)
            covered = new
        else:
            require(total == length and data.startswith(b"ANDROID!"))
            disk.seek(MIB)
            require(disk.write(data) == length)
            covered = length
        del data
        disk.flush()
        os.fsync(disk.fileno())
        pieces += 1
        send(b"OKAY")
    require(not peer.recv(1))
    require(pieces > 1 if role == "userdata" else pieces == 1)
    print(role, pieces, "downloads, complete coverage", flush=True)


def main() -> None:
    require(not Path("/dev/bus").exists() and not list(Path("/sys").iterdir()))
    require([name for _, name in socket.if_nameindex()] == ["lo"])
    with Path("/fastboot").open("rb") as f:
        require(hashlib.file_digest(f, "sha256").hexdigest() == CLIENT)
    for role in ("userdata", "boot"):
        source = Path("/" + role + ".img")
        target = Path("/" + role + ".raw")
        require(
            stat.S_ISREG(source.lstat().st_mode)
            and stat.S_ISREG(target.lstat().st_mode)
        )
        length = source.stat().st_size
        require(0 < length <= target.stat().st_size - 2 * MIB)
        with socket.socket() as server, target.open("r+b") as disk:
            server.bind(("127.0.0.1", 0))
            server.listen(1)
            server.settimeout(60)
            addr = f"tcp:127.0.0.1:{server.getsockname()[1]}"
            with subprocess.Popen(
                ["/fastboot", "-s", addr, "flash", role, source],
                stdin=subprocess.DEVNULL,
            ) as client:
                try:
                    peer, _ = server.accept()
                    with peer:
                        serve(peer, disk, role, length)
                    require(client.wait(timeout=10) == 0)
                finally:
                    if client.poll() is None:
                        client.kill()


if __name__ == "__main__":
    main()
