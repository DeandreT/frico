# SPDX-License-Identifier: MIT
"""Final boot only, on an already connected session."""

from dataclasses import dataclass
import hmac
import json
import os
from pathlib import Path
import socket
import stat
import struct

from backup_pack import bounded
from installer import BLOCK, read, send, sha
import preserve
from restore import restore_plan
import verify_backup

PURPOSE = b"FRICO_FINAL_BOOT_V1\n"


@dataclass(frozen=True)
class Evidence:
    geometry: str
    installed: str
    manifest: str
    spec: str
    final: str
    links: bytes
    stock_suffix: bool = False


def stamp(path: Path) -> tuple[int, int, int, int]:
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode):
        raise ValueError("expected regular evidence")
    return info.st_dev, info.st_ino, info.st_size, info.st_ctime_ns


@dataclass(frozen=True)
class Prepared:
    operation: bytes
    boot: bytes
    inputs: dict[Path, tuple[int, int, int, int]]

    def unchanged(self) -> None:
        if any(stamp(path) != saved for path, saved in self.inputs.items()):
            raise ValueError("changed final boot evidence")

    def transfer(self, peer: socket.socket, key: bytes) -> bytes:
        """Return the verified operation ID. Failure never implies unchanged boot."""
        if peer.family != socket.AF_UNIX or len(key) != 32:
            raise ValueError("expected a private session")
        self.unchanged()
        peer.setblocking(False)
        return self._transfer(peer.fileno(), key)

    def transfer_fd(self, fd: int, key: bytes) -> bytes:
        """Use a caller-owned nonblocking descriptor and return the verified ID."""
        if len(key) != 32:
            raise ValueError("expected a private session")
        self.unchanged()
        return self._transfer(fd, key)

    def _transfer(self, fd: int, key: bytes) -> bytes:
        host = os.urandom(32)
        identity = sha(self.operation)
        send(fd, b"!" + host)
        hello = b"FRICO_INSTALL_V1\n" + identity
        if read(fd, len(hello)) != hello:
            raise ValueError("wrong final boot purpose or operation")
        nonce = read(fd, 32)

        def tag(label: bytes) -> bytes:
            return hmac.digest(key, label + identity + host + nonce, "sha256")

        if not hmac.compare_digest(read(fd, 32), tag(b"hello")):
            raise ValueError("wrong final boot session")
        send(fd, tag(b"write"))
        # The receiver buffers and checks every byte against the pinned plan.
        for at in range(0, len(self.boot), BLOCK):
            chunk = self.boot[at : at + BLOCK]
            if chunk != bytes(BLOCK):
                send(fd, chunk)
        challenge = read(fd, 32, 7200)

        def contact(label: bytes) -> bytes:
            return hmac.digest(key, label + identity + challenge, "sha256")

        if not hmac.compare_digest(read(fd, 32), contact(b"ready")):
            raise ValueError("invalid final boot challenge")
        self.unchanged()
        send(fd, contact(b"commit"))
        if not hmac.compare_digest(read(fd, 32, 7200), tag(b"verified")):
            raise ValueError("invalid final boot readback")
        send(fd, b".")
        return identity


def prepare(
    images: Path, saved: Path, media: Path, frame: Path, pins: Evidence
) -> Prepared:
    if sorted(pins.links) != list(range(6)):
        raise ValueError("wrong placement")
    inputs = {
        path: stamp(path)
        for path in (
            frame,
            *(
                images / n
                for n in (
                    "geometry.txt",
                    "installed.json",
                    "boot.img",
                    "recovery.img",
                    "dtbo.img",
                    "vbmeta.img",
                )
            ),
            *(saved / n for n in ("geometry.txt", "manifest.json", "userdata.img")),
            *(media / n for n in ("state.spec", "boot.img", "initramfs.gz")),
        )
    }
    selection = media / "measured-root.spec"
    if os.path.lexists(selection):
        inputs[selection] = stamp(selection)
    verify_backup.verify(
        images,
        saved,
        installed_sha256=pins.installed,
        manifest_sha256=pins.manifest,
        geometry_sha256=pins.geometry,
    )
    if not isinstance(pins.stock_suffix, bool):
        raise TypeError("expected boolean stock suffix mode")
    plan = restore_plan(
        images,
        pins.installed,
        media,
        pins.final,
        state_spec_sha256=pins.spec,
        root=frame,
        stock_suffix=pins.stock_suffix,
    )
    if not plan.startswith(b"FRICOR02"):
        raise ValueError("expected guarded installation")
    manifest = bounded(saved / "manifest.json", 4096)
    if sha(manifest).hex() != pins.manifest:
        raise ValueError("changed manifest")
    data = bytes.fromhex(json.loads(manifest)["sha256"])
    boot = bounded(images / "boot.img", 128 << 20)
    binding = b"".join(
        bytes.fromhex(pin)
        for pin in (pins.geometry, pins.installed, pins.manifest, pins.spec, pins.final)
    )
    operation = (
        PURPOSE
        + pins.links
        + struct.pack("<Q", preserve.CAPACITY)
        + data
        + sha(boot)
        + sha(binding)
        + plan
    )
    result = Prepared(operation, boot, inputs)
    result.unchanged()
    return result
