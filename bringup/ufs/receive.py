# SPDX-License-Identifier: MIT
"""Use only the operator's existing, idle Phoenix full-root descriptor."""

from collections.abc import Callable
import hashlib
import json
import os
from pathlib import Path
import re
import select
import tempfile
import termios
import time
import tty

# The standalone capture host supplies cryptography outside the CLI quality lock.
from cryptography.hazmat.primitives import hashes, serialization  # ty: ignore[import-not-found]
from cryptography.hazmat.primitives.asymmetric import padding, rsa  # ty: ignore[import-not-found]
from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # ty: ignore[import-not-found]

LIMITS = {"boot": 128, "recovery": 128, "dtbo": 32, "vbmeta": 8}
CHUNK = 1024 * 1024
MAGIC = b"FRICO_UFS_V1\n"
WINDOW = 64 * 1024


def _private(path: Path) -> None:
    mode = path.stat()
    if (
        path.resolve() != path.absolute()
        or mode.st_uid != os.getuid()
        or mode.st_mode & 0o077
    ):
        raise ValueError("use a private, physical owner directory")


def prepare(directory: Path) -> None:
    """Create a fresh recipient; only overlay/ belongs in the temporary boot."""
    _private(directory)
    key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    with (directory / "owner.pem").open("xb") as out:
        os.fchmod(out.fileno(), 0o600)
        out.write(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
    overlay = directory / "overlay"
    overlay.mkdir()
    lib = overlay / "usr/lib/frico"
    lib.mkdir(parents=True)
    (lib / "ufs-recipient.der").write_bytes(
        key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    )


def _geometry(data: bytes) -> dict[str, list[int]]:
    rows = data.decode("ascii").splitlines()
    if not 1 <= len(rows) <= 512:
        raise ValueError("bad partition count")
    sizes: dict[str, list[int]] = {role: [] for role in LIMITS}
    for line in rows:
        if not re.fullmatch(
            r"sd[a-z]{1,4} [0-9]{1,6} [0-9]{1,20} [0-9]{1,20} "
            r"(boot|recovery|dtbo|vbmeta|super|userdata|cache|vbmeta_system|dtbobak|vbmetabak|other)",
            line,
        ):
            raise ValueError("invalid geometry")
        _, _, _, sectors, role = line.split()
        if role in sizes:
            sizes[role].append(int(sectors) * 512)
    return sizes


def load_recipient(directory: Path) -> rsa.RSAPrivateKey:
    """Validate the private destination and recipient without opening a port."""
    _private(directory)
    keyfile = directory / "owner.pem"
    if not keyfile.is_file():
        raise ValueError("expected a regular owner.pem")
    _private(keyfile)
    key = serialization.load_pem_private_key(keyfile.read_bytes(), password=None)
    if not isinstance(key, rsa.RSAPrivateKey) or key.key_size != 3072:
        raise ValueError("unexpected recipient")
    return key


def _records(
    fd: int,
    key: rsa.RSAPrivateKey,
    deadline: float,
    *,
    paced: bool,
    idle: float | None = None,
) -> Callable[[], bytes]:
    """Read the existing reply format without issuing a request."""
    credit = WINDOW
    progress = time.monotonic() + idle if idle is not None else deadline

    def remaining() -> float:
        return min(deadline, progress) - time.monotonic()

    def take(size: int) -> bytes:
        nonlocal credit, progress
        data = bytearray()
        while len(data) < size:
            left = remaining()
            count = size - len(data)
            if paced:
                # Grant credit only when more bytes are actually required.
                if credit == 0:
                    if left <= 0 or not select.select([], [fd], [], left)[1]:
                        raise TimeoutError("UFS acknowledgment timed out")
                    if idle is not None and remaining() <= 0:
                        raise TimeoutError("UFS acknowledgment timed out")
                    try:
                        written = os.write(fd, b"\x06")
                    except BlockingIOError:
                        if idle is None:
                            raise
                        continue
                    if written != 1:
                        raise OSError("short UFS acknowledgment")
                    credit = WINDOW
                    left = remaining()
                count = min(count, credit)
            if left <= 0 or not select.select([fd], [], [], left)[0]:
                raise TimeoutError("UFS transfer timed out")
            try:
                part = os.read(fd, count)
            except BlockingIOError:
                if idle is None:
                    raise
                continue
            if not part:
                raise EOFError("short UFS transfer")
            if idle is not None:
                now = time.monotonic()
                if now >= min(progress, deadline):
                    raise TimeoutError("UFS transfer timed out")
                progress = now + idle
            data.extend(part)
            if paced:
                credit -= len(part)
        return bytes(data)

    reply = take(len(MAGIC))
    if reply == b"FRICO_UFS_NO\n":
        raise OSError("UFS export unavailable")
    if reply != MAGIC:
        raise ValueError("unexpected UFS reply")
    cipher = AESGCM(
        key.decrypt(
            take(384),
            padding.OAEP(padding.MGF1(hashes.SHA256()), hashes.SHA256(), None),
        )
    )
    seq = 0

    def record() -> bytes:
        nonlocal seq
        size = int.from_bytes(take(4), "big")
        if not 16 <= size <= CHUNK + 16:
            raise ValueError("invalid record size")
        nonce = seq.to_bytes(12, "big")
        seq += 1
        return bytes(cipher.decrypt(nonce, take(size), None))

    return record


def receive(
    fd: int, directory: Path, timeout: float = 300, *, paced: bool = False
) -> str:
    """Run once, after status succeeds. The caller retains descriptor ownership."""
    key = load_recipient(directory)
    deadline = time.monotonic() + timeout
    original = termios.tcgetattr(fd) if os.isatty(fd) else None
    blocking = os.get_blocking(fd)
    with tempfile.TemporaryDirectory(dir=directory) as temp:
        stage = Path(temp)
        try:
            if original is not None:
                tty.setraw(fd, termios.TCSANOW)
            os.set_blocking(fd, False)
            request = b"FRICO_UFS_V2\n" if paced else MAGIC
            if os.write(fd, request) != len(request):
                raise OSError("short UFS request")
            record = _records(fd, key, deadline, paced=paced)
            geometry = record()
            sizes = _geometry(geometry)
            (stage / "geometry.txt").write_bytes(geometry)
            kind = record()
            if kind == b"images":
                results: dict[str, dict[str, int | str]] = {}
                for role, limit in LIMITS.items():
                    (length,) = sizes[role]
                    if not 0 < length <= limit * CHUNK:
                        raise ValueError("unexpected partition size")
                    remaining = length
                    path = stage / f"{role}.img"
                    with path.open("xb") as out:
                        while remaining:
                            data = record()
                            if len(data) != min(CHUNK, remaining):
                                raise ValueError("short image record")
                            out.write(data)
                            remaining -= len(data)
                        out.flush()
                        os.fsync(out.fileno())
                    with path.open("rb") as source:
                        digest = hashlib.file_digest(source, "sha256")
                    if digest.digest() != record():
                        raise ValueError("image readback mismatch")
                    results[role] = {"bytes": length, "sha256": digest.hexdigest()}
                if record() != b"complete":
                    raise ValueError("incomplete backup")
                (stage / "installed.json").write_text(json.dumps(results, indent=2))
            elif kind != b"inventory-only":
                raise ValueError("unexpected transfer mode")
        finally:
            os.set_blocking(fd, blocking)
            if original is not None:
                termios.tcsetattr(fd, termios.TCSANOW, original)
        dest = directory / kind.decode("ascii")
        if dest.exists() or dest.is_symlink():
            raise FileExistsError(dest)
        for path in stage.iterdir():
            path.chmod(0o400)
        stage.rename(dest)
        return dest.name
