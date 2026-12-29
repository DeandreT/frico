# SPDX-License-Identifier: MIT
"""First-return host library. No CLI, installer packaging or device selection."""

from dataclasses import dataclass
from hashlib import sha256
import json
import os
from pathlib import Path
import socket
import struct

from backup_pack import bounded, references
from backup_receive import validate
from continuity import _regular
import installer
import preserve
from restore import restore_plan
from state_spec import GUARD, parse
import verify_backup


@dataclass(frozen=True)
class Operation:
    # Independent custody: final is from the completed authenticated install.
    geometry: str
    installed: str
    manifest: str
    spec: str
    final: str
    measurement: str
    links: bytes
    cut: int
    stock_suffix: bool = False


@dataclass(frozen=True)
class Prepared:
    wire: bytes
    context: bytes
    measurement: bytes
    original: bytes
    source: Path
    stamp: os.stat_result

    def send(self, peer: socket.socket, key: bytes) -> None:
        """Use only an already connected local fixture socket."""
        if peer.family != socket.AF_UNIX:
            raise ValueError("expected private socket")
        peer.setblocking(False)
        self.transfer_fd(peer.fileno(), key)

    def transfer_fd(self, fd: int, key: bytes) -> None:
        """Use a caller-owned, already configured nonblocking session descriptor."""
        self.unchanged()
        if not self.wire.startswith(b"FRICOU01\x00") or len(key) != 32:
            raise ValueError("expected whole-userdata return")
        total = self.stamp.st_size
        operation = (
            b"FRICOU01"
            + installer.sha(self.wire)
            + installer.sha(self.context)
            + installer.sha(self.measurement)
            + self.original
            + self.measurement[292:298]
            + struct.pack("<Q", total)
        )
        with _regular(self.source, total) as source:

            def check() -> None:
                self.unchanged()
                if not os.path.samestat(os.fstat(source.fileno()), self.stamp):
                    raise ValueError("wrong saved userdata")

            nonce, _ = installer.authenticate(fd, key, operation, check)

            # Each request may sit queued during a scan. Only a response to
            # the fresh target challenge can authorize the named transition.
            def contact(phase: bytes) -> bytes:
                return installer.authenticate(
                    fd, key, operation + nonce + phase, check, 7200
                )[1]

            contact(b"claim")
            contact(b"exclude")
            contact(b"body")
            installer.send_chunks(fd, source, self.wire, total)
            receipt = contact(b"release")
            installer.finish(fd, receipt)

    def unchanged(self) -> None:
        now = self.source.lstat()
        if not os.path.samestat(self.stamp, now) or (now.st_size, now.st_ctime_ns) != (
            self.stamp.st_size,
            self.stamp.st_ctime_ns,
        ):
            raise ValueError("saved userdata changed")


def prepare(
    images: Path,
    preserved: Path,
    media: Path,
    frame: Path,
    measurement: Path,
    op: Operation,
) -> Prepared:
    """Validate the saved files and exact MSR1 baseline, never a verdict string."""
    source = preserved / "userdata.img"
    stamp = source.lstat()
    verify_backup.verify(
        images,
        preserved,
        installed_sha256=op.installed,
        geometry_sha256=op.geometry,
        manifest_sha256=op.manifest,
    )
    geometry, refs = references(images, op.geometry, op.installed)
    spec = bounded(media / "state.spec", 256)
    state = parse(spec)
    prefix = state.prefix
    if (
        prefix is None
        or not 0 < op.cut < prefix < preserve.CAPACITY
        or op.cut % installer.BLOCK
        or prefix % installer.BLOCK
    ):
        raise ValueError("unsupported guarded ranges")
    if not isinstance(op.stock_suffix, bool):
        raise TypeError("expected boolean stock suffix mode")
    context = restore_plan(
        images,
        op.installed,
        media,
        op.final,
        state_spec_sha256=op.spec,
        root=frame,
        stock_suffix=op.stock_suffix,
    )
    if not context.startswith(b"FRICOR02") or not context.endswith(spec):
        raise ValueError("expected guarded return context")
    boot = context[-len(spec) - 128 : -len(spec) - 96]
    binding = installer.sha(
        b"".join(
            bytes.fromhex(pin)
            for pin in (op.geometry, op.installed, op.manifest, op.spec, op.final)
        )
    )
    raw = bounded(measurement, 562)
    if len(raw) != 562 or installer.sha(raw).hex() != op.measurement:
        raise ValueError("wrong retained measurement")
    request, report = raw[:224], raw[224:]
    validate(geometry, request[:176])
    expected = (
        refs[:8] + boot + refs[40:] + struct.pack("<QQ", prefix, op.cut) + binding
    )
    if (
        request[16:] != expected
        or sorted(op.links) != list(range(6))
        or report[:82]
        != struct.pack(
            "<4s32s32s6sQ",
            b"MSR1",
            installer.sha(request),
            installer.sha(geometry),
            op.links,
            preserve.CAPACITY,
        )
    ):
        raise ValueError("measurement context mismatch")
    manifest = bounded(preserved / "manifest.json", 4096)
    if installer.sha(manifest).hex() != op.manifest:
        raise ValueError("manifest changed")
    original = bytes.fromhex(json.loads(manifest)["sha256"])
    with _regular(source, preserve.CAPACITY) as saved:
        saved.seek(1024)
        header = saved.read(1024)
        saved.seek(prefix - len(GUARD))
        page = saved.read(len(GUARD))
        tail = sha256()
        while data := saved.read(installer.BLOCK):
            tail.update(data)
    identity = bytes.fromhex(state.identity)
    layout = b"\x53\xef" + identity + struct.pack("<III", 2, prefix // 4096 - 1, 0)
    if (
        report[82:114] == original
        or report[114:146] != installer.sha(layout)
        or report[146:178] == installer.sha(header)
        or header[56:58] == b"\x53\xef"
        and header[104:120] == identity
        or page == b"X" * 4096
        or report[-64:] != installer.sha(GUARD) + tail.digest()
    ):
        raise ValueError("ambiguous baseline or changed tail")
    # The existing raw table is only a transport. It cannot convey admission.
    wire = b"FRICOU01" + installer.plan(source, False, geometry, identity)[8:]
    result = Prepared(wire, context, raw, original, source, stamp)
    result.unchanged()
    return result
