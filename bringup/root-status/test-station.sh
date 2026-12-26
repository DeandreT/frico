#!/usr/bin/bash
# SPDX-License-Identifier: MIT
# Only the synthetic socket below is visible. No physical radio, home or host /run.
set -euo pipefail
helper=$(realpath "${1:?path to the staged static ARM64 pico-station}")
bwrap --unshare-all --die-with-parent --clearenv --setenv PATH /usr/bin \
    --ro-bind /usr /usr --symlink usr/lib /lib64 --symlink usr/lib /lib \
    --ro-bind "$helper" /client --tmpfs /run --tmpfs /tmp --dev /dev --proc /proc \
    --uid 1000 --gid 1000 /usr/bin/python3 -B - <<'PY'
import os
import socket
import subprocess

os.makedirs("/run/user/1000", mode=0o700)
path = "/run/user/1000/pico4-station"


def check(hand, exchanges, result, success=True):
    with subprocess.Popen(
        ["qemu-aarch64", "/client", hand], stdout=subprocess.PIPE, stderr=subprocess.PIPE
    ) as child:
        try:
            for request, replies in exchanges:
                peer, _ = server.accept()
                with peer:
                    peer.settimeout(3)
                    assert peer.recv(128) == request
                    for reply in replies:
                        peer.sendall(reply)
            assert child.communicate(timeout=5) == (result + b"\n", b"")
            assert (child.returncode == 0) == success
        finally:
            if child.poll() is None:
                child.kill()


with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as server:
    check("left", [], b"unavailable", False)
    server.bind(path)
    os.chmod(path, 0o600)
    server.listen()
    server.settimeout(25)
    fresh = (b"status", [b"left disconnected\nright disconnected"])
    known = (b"status", [b"left connected fixture\nright disconnected paired"])
    check("status", [fresh], b"unknown unknown")
    check("right", [known], b"away")
    check("left", [fresh, known], b"connected")
    listen = (b"pair right 60", [
        b"pairing right", b"connected left fixture", b"paired right fixture"
    ])
    check("right", [fresh, fresh, listen], b"paired")
PY
