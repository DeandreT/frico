# SPDX-License-Identifier: MIT
"""Assemble a private file-only receiver. No device or delivery operations.

Use stable private planner inputs and a fresh destination outside them. Retain
the returned Identity separately under the release owner's custody. A failure
after publication can leave a complete but unapproved directory; never reuse
an uncertain package or recover approval from its contents.

Before connecting, verify the approved package with the same reviewed bytes
used for frame_sender.prepare. Pass Verified.key privately to the sender.
Call unchanged() around the separate durable delivery claim in before_write;
keep that claim outside this tree. The records/claimed marker covers packing
only. Hold exclusive custody throughout; stamps detect drift, not a file lock.
"""

from collections.abc import Callable
from dataclasses import dataclass, field
import gzip
import hashlib
import os
from pathlib import Path
import stat
import struct
import tempfile
import zlib

from backup_pack import bounded
from continuity import _layout, _regular
from final_boot import stamp
import frame_package
import frame_plan
import frame_wire
from frico_vm.initramfs import CpioEntry, encode_cpio_newc
from installer import HEADER, sha
import measure
import pack
import preserve
from receive import _private


@dataclass(frozen=True)
class Identity:
    """Retain and approve separately. Never populate these from received files."""

    init_sha256: str
    archive_sha256: str
    boot_sha256: str


@dataclass(frozen=True, repr=False)
class Verified:
    """Private sender inputs. The delivery owner still must claim the attempt."""

    key: bytes = field(repr=False)
    unchanged: Callable[[], None]


def _release(init: Path, pin: str, board: Path) -> tuple[bytes, bytes, bytes]:
    binary = bounded(init, 4 << 20)
    if (
        sha(binary).hex() != pin
        or b"FRICO_FRAME_RECEIVE_V1" not in binary
        or any(
            marker in binary
            for marker in (
                b"FRICO_FRAME_FIXTURE_V1",
                b"FRICO_GUARDED_INSTALL_V2",
                b"fixture input must be read-only",
            )
        )
    ):
        raise ValueError("expected approved Frame receiver release")
    # FRICO_INSTALL_V1 is also the file transport greeting.
    pack.verify_static_aarch64_elf("exec_4m", binary)
    for component in pack.KERNEL_PIN.files:
        size = stamp(board / component.canonical_name)[2]
        if not 0 < size <= component.max_bytes or component.expected_size not in (
            None,
            size,
        ):
            raise ValueError("unexpected board component extent")
    kernel, dtb = pack.kernel_inputs(board, False)
    return binary, kernel, dtb


def _expected(binary: bytes, plan: bytes, trust: bytes, key: bytes) -> bytes:
    # Independent allowlist: never learn membership from the wrapper or archive.
    return encode_cpio_newc(
        [
            *(
                CpioEntry(name, stat.S_IFDIR | 0o755)
                for name in (
                    "dev",
                    "proc",
                    "sys",
                    "run",
                    "ram",
                    "system",
                    "board",
                    "sysroot",
                    "private",
                )
            ),
            CpioEntry("dev/console", stat.S_IFCHR | 0o600, b"", 5, 1),
            CpioEntry("init", stat.S_IFREG | 0o755, binary),
            CpioEntry("frame.plan", stat.S_IFREG | 0o400, plan),
            CpioEntry("frame.trust", stat.S_IFREG | 0o400, trust),
            CpioEntry("frame.key", stat.S_IFREG | 0o400, key),
        ]
    )


def _limit(geometry: Path, reviewed: bytes) -> int:
    raw = bounded(geometry, 65536)
    if type(reviewed) is not bytes or not HEADER.size <= len(reviewed) <= 83_000:
        raise ValueError("invalid reviewed plan length")
    magic, role, _, digest, _ = HEADER.unpack_from(reviewed)
    if (magic, role, digest) != (frame_wire.MAGIC, frame_wire.ROLE, sha(raw)):
        raise ValueError("wrong Frame operation or geometry")
    lengths, _ = _layout(raw)
    return min(lengths["boot"], 64 << 20)


def _boot_digest(kernel: bytes, ramdisk: bytes, dtb: bytes, limit: int) -> str:
    """Compute the expected entire Phoenix v2 image independently of mkbootimg."""
    header = bytearray(4096)
    struct.pack_into(
        "<8s9I",
        header,
        0,
        b"ANDROID!",
        len(kernel),
        0x8000,
        len(ramdisk),
        0x1000000,
        0,
        0,
        0x100,
        4096,
        2,
    )
    struct.pack_into(
        "512s",
        header,
        64,
        b"rdinit=/init rootfstype=tmpfs fstab=no systemd.gpt_auto=no",
    )
    # Android v2's legacy ID field covers even the two absent components.
    legacy = hashlib.sha1(usedforsecurity=False)
    for blob in (kernel, ramdisk, b"", b"", dtb):
        legacy.update(blob)
        legacy.update(struct.pack("<I", len(blob)))
    header[576:596] = legacy.digest()
    struct.pack_into("<IQIIQ", header, 1632, 0, 0, 1660, len(dtb), 0x1F00000)
    digest = hashlib.sha256(header)
    size = len(header)
    for blob in (kernel, ramdisk, dtb):
        padding = bytes(-len(blob) % 4096)
        digest.update(blob)
        digest.update(padding)
        size += len(blob) + len(padding)
    if size > limit:
        raise ValueError("Frame receiver exceeds boot limit")
    return digest.hexdigest()


def _member(path: Path, limit: int) -> bytes:
    size = stamp(path)[2]
    if not 0 <= size <= limit:
        raise ValueError("invalid private member size")
    with _regular(path, size) as source:
        info = os.fstat(source.fileno())
        if (
            info.st_uid != os.getuid()
            or info.st_nlink != 1
            or stat.S_IMODE(info.st_mode) != 0o400
        ):
            raise ValueError("invalid private member attributes")
        data = source.read(size + 1)
        if len(data) != size:
            raise ValueError("changed private member")
        return data


def verify(
    root: Path,
    *,
    approved: Identity,
    reviewed: bytes,
    init: Path,
    board: Path,
    geometry: Path,
) -> Verified:
    """Reopen using an independently retained identity and reviewed operation."""
    records = root / "records"
    _private(root)
    _private(records)
    names = ("frame.plan", "frame.trust", "frame.key")
    inputs = [
        root,
        records,
        root / "boot.img",
        root / "initramfs.gz",
        records / "claimed",
        *(records / name for name in names),
        geometry,
        init,
        *(board / f.canonical_name for f in pack.KERNEL_PIN.files),
    ]

    def snapshot() -> list[tuple[int, int, int, int]]:
        return [
            (s.st_dev, s.st_ino, s.st_size, s.st_ctime_ns)
            for s in map(Path.lstat, inputs)
        ]

    saved = snapshot()

    def unchanged() -> None:
        if snapshot() != saved:
            raise ValueError("changed Frame receiver inputs")

    if set(os.listdir(root)) != {"records", "boot.img", "initramfs.gz"} or set(
        os.listdir(records)
    ) != {*names, "claimed"}:
        raise ValueError("unexpected Frame package membership")
    _member(records / "claimed", 0)
    plan = _member(records / names[0], 83_000)
    trust = _member(records / names[1], 1024)
    key = _member(records / names[2], 32)
    if plan != reviewed or len(key) != 32 or not any(key) or key == frame_wire.TEST_KEY:
        raise ValueError("wrong Frame plan or session key")
    limit = _limit(geometry, reviewed)
    binary, kernel, dtb = _release(init, approved.init_sha256, board)
    expected = _expected(binary, plan, trust, key)
    if sha(expected).hex() != approved.archive_sha256:
        raise ValueError("unapproved Frame receiver records")
    ramdisk = _member(root / "initramfs.gz", 8 << 20)
    decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
    if (
        decoder.decompress(ramdisk, len(expected) + 1) != expected
        or not decoder.eof
        or decoder.unused_data
    ):
        raise ValueError("unexpected Frame receiver archive")
    if (
        _boot_digest(kernel, ramdisk, dtb, limit) != approved.boot_sha256
        or sha(_member(root / "boot.img", limit)).hex() != approved.boot_sha256
    ):
        raise ValueError("wrong Frame receiver image")
    unchanged()
    return Verified(key, unchanged)


def assemble(
    path: Path,
    candidate: frame_plan.Candidate,
    *,
    reviewed: bytes,
    images: Path,
    media: Path,
    frame: Path,
    pins: frame_plan.Predecessor,
    init: Path,
    init_sha256: str,
    board: Path,
    output: Path,
) -> Identity:
    """Claim once in private staging, verify before publication and reopen after."""
    output = output.absolute()
    _private(output.parent)
    if os.path.lexists(output):
        raise FileExistsError("expected fresh Frame receiver destination")
    for directory in (images, media, frame.parent, path.parent, init.parent, board):
        if output.is_relative_to(directory.resolve()):
            raise ValueError("separate receiver output from inputs")
    geometry = images / "geometry.txt"
    inputs = frame_plan._inputs(path, images, media, frame)
    limit = _limit(geometry, reviewed)
    binary, kernel, dtb = _release(init, init_sha256, board)
    with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        stage = Path(tmp)
        records = stage / "records"
        claim = frame_package.prepare(
            path,
            candidate,
            reviewed=reviewed,
            images=images,
            media=media,
            frame=frame,
            pins=pins,
            output=records,
        )
        entries = pack.entries(None, [])
        entries.append(CpioEntry("init", stat.S_IFREG | 0o755, binary))
        claim(entries.extend)
        raw = encode_cpio_newc(entries)
        ramdisk = gzip.compress(raw, compresslevel=6, mtime=0)
        approved = Identity(
            init_sha256, sha(raw).hex(), _boot_digest(kernel, ramdisk, dtb, limit)
        )
        with (stage / "initramfs.gz").open("xb") as out:
            out.write(ramdisk)
        with measure.quiet_tools():
            pack.wrap_boot(stage, kernel, dtb, ramdisk)
        for member in (records / "claimed", stage / "initramfs.gz", stage / "boot.img"):
            with _regular(member, stamp(member)[2]) as source:
                info = os.fstat(source.fileno())
                if info.st_nlink != 1 or info.st_uid != os.getuid():
                    raise ValueError("unsafe Frame package output")
                os.fchmod(source.fileno(), 0o400)
                os.fsync(source.fileno())
        preserve._sync(records)
        verify(
            stage,
            approved=approved,
            reviewed=reviewed,
            init=init,
            board=board,
            geometry=geometry,
        )
        if any(stamp(p) != saved for p, saved in inputs.items()):
            raise ValueError("changed Frame assembly evidence")
        preserve._publish(stage, output)
    verify(
        output,
        approved=approved,
        reviewed=reviewed,
        init=init,
        board=board,
        geometry=geometry,
    )
    return approved
