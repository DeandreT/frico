# SPDX-License-Identifier: MIT
"""Generated pipe traffic and simulated lifecycle events; no emulator."""

import fcntl
import json
import os
import socket
import sys


def generate(channel: socket.socket, case: str) -> None:
    def event(name: str, value: int = 0) -> None:
        channel.sendall(json.dumps({"event": name, "value": value}).encode() + b"\n")
        if channel.recv(1) != b"+":
            raise RuntimeError("missing acknowledgment")

    event("RESUME")
    if case == "split":
        os.write(1, b"part")
        event("PARTIAL")
        event("STOP")
        os.write(1, b"ial\n")
    elif case == "burst":
        os.write(1, b"a\nbb\nccc\n")
        event("SILENT")
    elif case == "capacity":
        # The parent holds its reader until the kernel refuses another write.
        capacity = fcntl.fcntl(1, fcntl.F_GETPIPE_SZ)
        if not 0 < capacity <= 4 * 1024 * 1024:
            raise RuntimeError("unexpected pipe size")
        block = b"x" * 4095 + b"\n"
        os.set_blocking(1, False)
        total = 0
        try:
            while total <= capacity:
                total += os.write(1, block)
        except BlockingIOError:
            event("FULL", total)
        else:
            raise RuntimeError("no backpressure")
        finally:
            os.set_blocking(1, True)
        os.write(1, block)
        event("DRAINED", total + len(block))
    elif case == "wake":
        os.set_blocking(0, False)
        try:
            os.read(0, 1)
        except BlockingIOError:
            pass
        else:
            raise RuntimeError("expected empty open input")
        finally:
            os.set_blocking(0, True)
        event("WAITING")
        if not os.read(0, 1):  # Any byte suffices. No command interpretation.
            raise RuntimeError("EOF")
        event("AWAKE")
        os.write(1, b"restart\n")
    elif case == "early":
        return
    else:
        raise ValueError("unknown case")
    event("SHUTDOWN", 1)  # Synthetic guest reset.


if __name__ == "__main__":
    with socket.socket(fileno=int(sys.argv[1])) as control:
        generate(control, sys.argv[2])
