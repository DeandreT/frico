# SPDX-License-Identifier: MIT
"""Build a private one-use RAM image. Never walk the recipient directory."""

from dataclasses import asdict
import gzip
from hashlib import sha256
import json
import os
from pathlib import Path
import stat
import struct
import tempfile

from backup_receive import REFERENCE, START, validate
from continuity import _exact, _layout, _measure, _regular
from frico_vm.initramfs import CpioEntry, encode_cpio_newc
import pack
import preserve
import receive

MARKER = b"FRICO_PHOENIX_BACKUP_INIT_V1\n"
DER = "usr/lib/frico/ufs-recipient.der"


def bounded(path: Path, limit: int) -> bytes:
    size = path.lstat().st_size
    if not 0 < size <= limit:
        raise ValueError("invalid input size")
    with _regular(path, size) as f:
        data = f.read(size + 1)
    if len(data) != size:
        raise ValueError("changed input")
    return data


def references(
    images: Path, geometry_pin: str, installed_pin: str
) -> tuple[bytes, bytes]:
    receive._private(images)
    geometry = bounded(images / "geometry.txt", 65536)
    if sha256(geometry).hexdigest() != geometry_pin:
        raise ValueError("wrong independent geometry pin")
    lengths, _ = _layout(geometry)
    measured = {
        role: _measure(images / f"{role}.img", lengths[role]) for role in receive.LIMITS
    }
    manifest = json.dumps(
        {k: asdict(v) for k, v in measured.items()}, indent=2
    ).encode()
    _exact(images / "installed.json", manifest, installed_pin)
    pins = b"".join(
        REFERENCE.pack(v.bytes, bytes.fromhex(v.sha256)) for v in measured.values()
    )
    return geometry, pins


def archive(
    root: Path,
    init: Path,
    init_pin: str,
    geometry: bytes,
    plan: bytes,
    *,
    paired: bytes | None = None,
) -> bytes:
    validate(geometry, plan)
    return _ram_archive(
        root,
        init,
        init_pin,
        geometry,
        "backup.plan",
        plan,
        MARKER,
        START,
        paired=paired,
    )


def _ram_archive(
    root: Path,
    init: Path,
    init_pin: str,
    geometry: bytes,
    name: str,
    plan: bytes,
    marker: bytes,
    greeting: bytes,
    *,
    paired: bytes | None = None,
) -> bytes:
    binary = bounded(init, 4 << 20)
    if (
        sha256(binary).hexdigest() != init_pin
        or marker not in binary
        or greeting not in binary
    ):
        raise ValueError("wrong backup init")
    pack.verify_static_aarch64_elf("exec_4m", binary)
    key = receive.load_recipient(root)
    public = key.public_key().public_bytes(
        receive.serialization.Encoding.DER,
        receive.serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    if bounded(root / "overlay" / DER, 1024) != public:
        raise ValueError("wrong staged recipient")
    entries = [
        CpioEntry(path, stat.S_IFDIR | 0o755)
        for path in ("dev", "sys", "proc", "usr", "usr/lib", "usr/lib/frico")
    ]
    entries.extend(
        [
            CpioEntry("dev/console", stat.S_IFCHR | 0o600, b"", 5, 1),
            CpioEntry("init", stat.S_IFREG | 0o755, binary),
            CpioEntry(DER, stat.S_IFREG | 0o400, public),
            CpioEntry("geometry.txt", stat.S_IFREG | 0o400, geometry),
            CpioEntry(name, stat.S_IFREG | 0o400, plan),
        ]
    )
    # Two different acknowledged installations can have identical live bytes.
    # Bind the host's selection to the pinned image, without changing CAP1.
    if paired is not None:
        entries.append(CpioEntry("paired.binding", stat.S_IFREG | 0o400, paired))
    return bytes(encode_cpio_newc(entries))


def prepare(
    root: Path,
    board: Path,
    init: Path,
    init_pin: str,
    geometry: bytes,
    pins: bytes,
    *,
    paired: bytes | None = None,
) -> None:
    if os.path.lexists(root):
        raise FileExistsError("use a new backup directory")
    plan = os.urandom(16) + pins
    validate(geometry, plan)
    kernel, dtb = pack.kernel_inputs(board, False)
    with tempfile.TemporaryDirectory(dir=root.parent) as tmp:
        stage = Path(tmp)
        receive.prepare(stage)
        raw = archive(stage, init, init_pin, geometry, plan, paired=paired)
        ramdisk = gzip.compress(raw, compresslevel=6, mtime=0)
        (stage / "backup.plan").write_bytes(plan)
        (stage / "initramfs.gz").write_bytes(ramdisk)
        pack.wrap_boot(stage, kernel, dtb, ramdisk)
        preserve._publish(stage, root)


def verify(
    root: Path,
    boot_pin: str,
    init: Path,
    init_pin: str,
    geometry: bytes,
    pins: bytes,
    *,
    paired: bytes | None = None,
) -> bytes:
    """Rebind the approved image to this exact recipient, tag and reference set."""
    receive._private(root)
    plan = bounded(root / "backup.plan", 176)
    if plan[16:] != pins:
        raise ValueError("changed backup plan")
    raw = archive(root, init, init_pin, geometry, plan, paired=paired)
    _verify_image(root, boot_pin, raw)
    return plan


def _verify_image(root: Path, boot_pin: str, raw: bytes) -> None:
    image = bounded(root / "boot.img", 64 << 20)
    if sha256(image).hexdigest() != boot_pin or image[:8] != b"ANDROID!":
        raise ValueError("wrong prepared boot image")
    kernel_size, _, size = struct.unpack_from("<III", image, 8)
    offset = 4096 + ((kernel_size + 4095) & ~4095)
    ramdisk = bounded(root / "initramfs.gz", 8 << 20)
    if (
        len(ramdisk) != size
        or image[offset : offset + size] != ramdisk
        or gzip.decompress(ramdisk) != raw
    ):
        raise ValueError("prepared RAM archive mismatch")
