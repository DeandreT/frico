# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Offline ARM64 Gamescope software-frame check in a disposable QEMU initramfs."""

from __future__ import annotations

import argparse
import base64
import binascii
from collections.abc import Callable, Iterator, Sequence
from contextlib import AbstractContextManager
import gzip
import hashlib
from importlib import import_module
import io
from itertools import pairwise
import json
import lzma
import os
from pathlib import Path, PurePosixPath
import re
import selectors
import shutil
import signal
import stat
import struct
import subprocess
import tarfile
import tempfile
import time
from types import ModuleType
from typing import BinaryIO, Protocol, TypedDict

from ._guest_gamescope_init import GuestGamescopeInitError, build_guest_gamescope_init
from ._package_snapshot import PackageSnapshotError, verify_held_vm_input
from ._static_elf import (
    StaticElfRefusal,
    StaticElfUnavailable,
    verify_static_aarch64_elf,
)
from .guest_compose import ComposeError, directory, regular_at, stamp
from .manifest import (
    MAX_DECOMPRESSED_KERNEL_BYTES,
    KernelSpec,
    ManifestError,
    load_manifest,
    sha256_file,
    validate_aarch64_elf_bytes,
)
from .runner import RunnerError, _decompress_gzip_kernel, _terminate_process_group

MIB = 1024 * 1024
REPO = Path(__file__).resolve().parents[2]
PINS = REPO / "vm/manifests/gamescope_software_smoke.json"
SHA256 = re.compile(r"[0-9a-f]{64}")
BASENAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9.+_:@-]{0,199}")
MAX_INPUT_BYTES = 2 * 1024 * MIB
MAX_TAR_BYTES = 512 * MIB
MAX_INITRD_BYTES = 800 * MIB
MAX_CAPTURE_BYTES = 512 * 1024
MAX_GUEST_RUN_BYTES = 512 * 1024
MAX_CONSOLE_BYTES = 2 * MIB
MAX_MEMBERS = 16384
FRAME_SIZE = (320, 240)
GUEST_TIMEOUT = 290
VERSIONS = {
    "overpressure-gamescope": "3.16.28-1",
    "vulkan-swrast": "1:26.3.3-1",
    "xorg-xwayland": "24.1.9-1",
    "xorg-xlogo": "1.0.7-1",
}
GUEST_FAILURES = frozenset(
    [
        "devtmpfs",
        "guest_shm_directory",
        "guest_posix_shm",
        "proc",
        "runtime_tmpfs",
        "temp_tmpfs",
        "hostname",
        "unexpected_gpu_or_kvm",
        "guest_swap",
        "inspect_guest_links",
        "active_guest_link",
        "inspect_guest_addresses",
        "configured_guest_ip",
        "missing_guest_udmabuf",
        "stock_udmabuf_permissions",
        "incorrect_guest_node_policy",
        "runtime_dirs",
        "x11_socket_directory",
        "private_runtime_permissions",
        "wrong_identity",
        "udmabuf_open_as_test_user",
        "stock_member_hash",
        "gamescope_required_extension",
        "gamescope_exited",
        "xwayland_or_client_never_ready",
        "wrong_process_identity",
        "wrong_client_command",
        "wrong_gamescope_version",
        "non_lavapipe_device",
        "pinned_icd_not_mapped",
        "gamescopectl_failure",
        "gamescope_exited_during_capture",
        "no_screenshot",
        "capture_size",
        "screenshot_too_large",
        "capture_transfer",
        "compositor_shutdown",
    ]
)


class SmokeError(Exception):
    """A fixed public failure code, without console text or caller paths."""


class _ArchivePin(TypedDict):
    filename: str
    size: int
    sha256: str


class _PackageFiles(_ArchivePin):
    files: list[str]


class _PackageMembers(_PackageFiles, total=False):
    trees: list[str]


class _GamescopePackage(_PackageMembers):
    name: str
    version: str


class _AssemblyPins(TypedDict):
    expected_members: dict[str, str]
    runtime_links: dict[str, str]


class _BootstrapPins(TypedDict):
    kernel_profile: str
    package: str


class _GamescopePins(_AssemblyPins):
    schema_version: int
    bootstrap: _BootstrapPins
    packages: list[_GamescopePackage]


class _Image(Protocol):
    @property
    def size(self) -> tuple[int, int]: ...
    @property
    def mode(self) -> str: ...
    def verify(self) -> None: ...
    def convert(self, mode: str) -> _Image: ...
    def crop(self, box: tuple[int, int, int, int]) -> _Image: ...
    def getchannel(self, channel: str) -> _Image: ...
    def getextrema(self) -> object: ...
    def tobytes(self) -> bytes: ...


class _OpenImage(Protocol):
    def __call__(
        self, stream: io.BytesIO, *, formats: list[str]
    ) -> AbstractContextManager[_Image]: ...


class _ByteWriter(Protocol):
    def write(self, data: bytes, /) -> int: ...


class _ByteReader(Protocol):
    def read(self, size: int, /) -> bytes: ...


def require(condition: object, reason: str) -> None:
    if not condition:
        raise SmokeError(reason)


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def trusted_tool(name: str) -> str:
    path = shutil.which(name, path="/usr/bin:/bin")
    if path is None or not Path(path).resolve().is_relative_to("/usr"):
        raise SmokeError(f"missing_{name}")
    return str(Path(path).resolve())


def run_bounded(
    command: list[str], *, timeout: float, limit: int, label: str
) -> tuple[int, bytes]:
    """Collect a capped private stream and always reap the isolated process group."""
    end = time.monotonic() + timeout
    proc = subprocess.Popen(
        command,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT if label == "guest" else subprocess.DEVNULL,
        start_new_session=True,
        env={"PATH": "/usr/bin:/bin", "LANG": "C"},
    )
    output = bytearray()
    stdout = proc.stdout
    try:
        assert stdout is not None  # Popen was given stdout=PIPE.
        with selectors.DefaultSelector() as selector:
            selector.register(stdout, selectors.EVENT_READ)
            while True:
                remaining = end - time.monotonic()
                require(
                    remaining > 0 and bool(selector.select(remaining)),
                    f"{label}_timeout",
                )
                chunk = os.read(stdout.fileno(), min(32768, limit + 1 - len(output)))
                if not chunk:
                    break
                output.extend(chunk)
                require(len(output) <= limit, f"{label}_output_limit")
        return proc.wait(timeout=max(0, end - time.monotonic())), bytes(output)
    except subprocess.TimeoutExpired as exc:
        raise SmokeError(f"{label}_timeout") from exc
    finally:
        _terminate_process_group(proc)
        if stdout is not None:
            stdout.close()
        require(proc.poll() is not None, f"{label}_cleanup")


def _snapshot_chunks(
    source: BinaryIO,
    before: tuple[int, int, int, int, int],
    target: BinaryIO,
    failure: str,
) -> Iterator[bytes]:
    remaining = before[2]
    while remaining:
        chunk = source.read(min(65536, remaining))
        require(chunk, failure)
        require(target.write(chunk) == len(chunk), failure)
        remaining -= len(chunk)
        yield chunk
    require(not source.read(1) and stamp(source) == before, failure)


def verified_copy(
    parent: int, filename: str, size: int, expected: str, destination: Path
) -> None:
    """Preflight without following symlinks; assemble only from the verified private copy."""
    require(
        BASENAME.fullmatch(filename)
        and type(size) is int
        and 0 < size <= MAX_INPUT_BYTES
        and SHA256.fullmatch(expected),
        "invalid_input_pin",
    )
    try:
        with regular_at(parent, filename, failure="invalid_input") as source:
            before = stamp(source)
            require(before[2] == size, "input_size")
            with tempfile.TemporaryDirectory(
                prefix=".frico-input-", dir=destination.parent
            ) as tmp:
                candidate = Path(tmp) / "input"
                with candidate.open("xb") as target:
                    chunks = _snapshot_chunks(source, before, target, "input_changed")
                    require(
                        verify_held_vm_input("source", size, expected, chunks),
                        "input_digest",
                    )
                os.link(candidate, destination)
    except FileNotFoundError as exc:
        raise SmokeError("missing_input") from exc
    except PackageSnapshotError as exc:
        raise SmokeError("input_or_fixture_error") from exc


def safe_member(name: str) -> bool:
    path = PurePosixPath(name)
    return (
        0 < len(name) <= 4096
        and bool(path.parts)
        and str(path) == name
        and not path.is_absolute()
        and not any(part in (".", "..") for part in path.parts)
        and "\\" not in name
        and "\x00" not in name
    )


def require_static_busybox(data: bytes) -> None:
    offset = struct.unpack_from("<Q", data, 32)[0]
    stride, count = struct.unpack_from("<HH", data, 54)
    require(
        stride >= 56
        and count > 0
        and offset + stride * count <= len(data)
        and all(
            struct.unpack_from("<I", data, offset + i * stride)[0] not in (2, 3)
            for i in range(count)
        ),
        "busybox_not_static",
    )


def read_guest_run(path: Path, pin: str) -> bytes:
    """Freeze a caller-pinned guest executable without executing it on the host."""
    require(SHA256.fullmatch(pin) is not None, "invalid_guest_run_pin")
    with (
        directory(path.parent) as parent,
        regular_at(parent, path.name, failure="invalid_guest_run") as source,
    ):
        before = stamp(source)
        info = os.fstat(source.fileno())
        require(
            info.st_uid in (0, os.geteuid())
            and not info.st_mode & 0o6022
            and 64 <= before[2] <= MAX_GUEST_RUN_BYTES,
            "invalid_guest_run",
        )
        with io.BytesIO() as target:
            chunks = _snapshot_chunks(source, before, target, "invalid_guest_run")
            try:
                require(
                    verify_held_vm_input("guest_run", before[2], pin, chunks),
                    "guest_run_digest",
                )
            except PackageSnapshotError as exc:
                raise SmokeError("input_or_fixture_error") from exc
            data = target.getvalue()
    try:
        verify_static_aarch64_elf("gamescope_guest_run", data)
    except StaticElfRefusal as exc:
        raise SmokeError("guest_run_not_static_aarch64") from exc
    except StaticElfUnavailable as exc:
        raise SmokeError("input_or_fixture_error") from exc
    return data


class Initrd:
    """Stream newc without extracting upstream entries to the host filesystem."""

    def __init__(self, stream: _ByteWriter) -> None:
        self.stream = stream
        self.entries: dict[str, int] = {}
        self.size = 0

    def put(
        self, name: str, mode: int, source: _ByteReader | None = None, size: int = 0
    ) -> None:
        require(safe_member(name) and name not in self.entries, "invalid_initrd_member")
        parent = str(PurePosixPath(name).parent)
        if parent != ".":
            if parent not in self.entries:
                self.put(parent, stat.S_IFDIR | 0o755)
            require(stat.S_ISDIR(self.entries[parent]), "initrd_symlink_ancestor")
        self.entries[name] = mode
        path = name.encode() + b"\0"
        padding = (-110 - len(path)) % 4
        self.size += 110 + len(path) + padding + size + (-size % 4)
        require(
            self.size <= MAX_INITRD_BYTES and len(self.entries) <= MAX_MEMBERS,
            "initrd_limit",
        )
        fields = (
            len(self.entries),
            mode,
            0,
            0,
            2 if stat.S_ISDIR(mode) else 1,
            0,
            size,
            0,
            0,
            0,
            0,
            len(path),
            0,
        )
        self.stream.write(
            b"070701" + "".join(f"{value:08x}" for value in fields).encode() + path
        )
        self.stream.write(b"\0" * padding)
        remaining = size
        while remaining:
            if source is None:
                raise SmokeError("truncated_archive_member")
            data = source.read(min(remaining, MIB))
            require(data, "truncated_archive_member")
            self.stream.write(data)
            remaining -= len(data)
        self.stream.write(b"\0" * (-size % 4))

    def file(self, name: str, data: bytes, mode: int = 0o644) -> None:
        self.put(name, stat.S_IFREG | mode, io.BytesIO(data), len(data))

    def link(self, name: str, target: str) -> None:
        path = PurePosixPath(target)
        require(
            0 < len(target) <= 4096
            and "\\" not in target
            and "\x00" not in target
            and str(path) == target,
            "invalid_initrd_link",
        )
        parts = [] if path.is_absolute() else list(PurePosixPath(name).parent.parts)
        for part in path.parts:
            if part == "/":
                continue
            if part == "..":
                require(parts, "escaping_initrd_link")
                parts.pop()
            else:
                parts.append(part)
        require(parts and parts[0] == "usr", "escaping_initrd_link")
        raw = target.encode()
        self.put(name, stat.S_IFLNK | 0o777, io.BytesIO(raw), len(raw))


class BoundedTar(io.RawIOBase):
    def __init__(self, stream: _ByteReader) -> None:
        self.stream = stream
        self.remaining = MAX_TAR_BYTES

    def read(self, size: int = -1) -> bytes:
        require(0 <= size <= self.remaining, "package_expansion_limit")
        data = self.stream.read(size)
        self.remaining -= len(data)
        return data


def decompress_zstd(path: Path, *, limit: int = MAX_TAR_BYTES) -> bytes:
    """Finish trusted, bounded decompression before passing bytes to tar."""
    rc, data = run_bounded(
        [trusted_tool("zstd"), "-dc", "--", str(path)],
        timeout=15,
        limit=limit,
        label="package",
    )
    require(rc == 0, "package_decompression")
    return data


def extract_package(
    path: Path, pin: _PackageMembers, initrd: Initrd, expected: dict[str, str]
) -> set[str]:
    exact = set(pin["files"])
    trees = tuple(tree + "/" for tree in pin.get("trees", ()))
    found: set[str] = set()
    verified: set[str] = set()
    if not exact and not trees:
        return verified
    zstd = path.name.endswith(".zst")
    if not zstd:
        require(path.name.endswith(".xz"), "unsupported_package_format")
    with (
        io.BytesIO(decompress_zstd(path)) if zstd else lzma.open(path, "rb") as stream,
        tarfile.open(fileobj=BoundedTar(stream), mode="r|") as archive,
    ):
        for index, member in enumerate(archive):
            require(index < MAX_MEMBERS, "package_member_limit")
            name = member.name.removeprefix("./")
            if member.isdir() or (name not in exact and not name.startswith(trees)):
                continue
            require(
                safe_member(name) and name.startswith("usr/") and name not in found,
                "invalid_package_member",
            )
            found.add(name)
            digest = expected.get(name)
            if member.issym():
                require(digest is None, "pinned_member_is_link")
                initrd.link(name, member.linkname)
                continue
            require(
                member.isreg() and 0 <= member.size <= MAX_TAR_BYTES,
                "invalid_package_member",
            )
            body = archive.extractfile(member)
            if body is None:
                raise SmokeError("invalid_package_member")
            with body:
                mode = 0o755 if member.mode & 0o111 else 0o644
                if digest is None:
                    initrd.put(name, stat.S_IFREG | mode, body, member.size)
                else:
                    require(member.size <= 32 * MIB, "pinned_member_limit")
                    raw = body.read(member.size + 1)
                    require(
                        len(raw) == member.size and sha256(raw) == digest,
                        "pinned_member_digest",
                    )
                    validate_aarch64_elf_bytes(raw, name)
                    if name == "usr/bin/busybox":
                        require_static_busybox(raw)
                    initrd.file(name, raw, mode)
                    verified.add(name)
    require(
        exact <= found
        and all(any(p.startswith(tree) for p in found) for tree in trees),
        "missing_package_member",
    )
    return verified


def assemble(
    scratch: Path,
    pins: _AssemblyPins,
    packages: Sequence[_PackageMembers],
    kernel: KernelSpec,
    *,
    guest_run: bytes | None = None,
    guest_scripts: dict[str, bytes] | None = None,
    extend: Callable[[Initrd], None] | None = None,
) -> Path:
    if guest_scripts is None:
        if guest_run is None:
            raise SmokeError("missing_guest_run")
        try:
            init_bytes = build_guest_gamescope_init(scratch)
        except GuestGamescopeInitError as exc:
            raise SmokeError(exc.code) from exc
        guest_scripts = {
            "init": init_bytes,
            "guest-run": guest_run,
        }
    else:
        require(guest_run is None, "invalid_guest_scripts")
    require(guest_scripts.keys() == {"init", "guest-run"}, "invalid_guest_scripts")
    source = scratch / "pinned"
    guest = scratch / "guest"
    guest.mkdir(mode=0o700)
    _decompress_gzip_kernel(source / kernel.filename, guest / "Image")
    require(
        sha256_file(guest / "Image")
        == (kernel.decompressed_size, kernel.decompressed_sha256),
        "decompressed_kernel_pin",
    )
    expected = pins["expected_members"]
    with (
        (guest / "initrd.gz").open("xb") as blob,
        gzip.GzipFile(
            fileobj=blob,
            mode="wb",
            compresslevel=2,
            mtime=0,
        ) as gz,
    ):
        initrd = Initrd(gz)
        for name in ("dev", "proc", "sys", "run", "tmp", "var", "home"):
            initrd.put(name, stat.S_IFDIR | 0o755)
        for name in ("bin", "sbin"):
            initrd.link(name, "usr/bin")
        for name in ("lib", "lib64"):
            initrd.link(name, "usr/lib")
        initrd.link("usr/lib64", "/usr/lib")
        initrd.link("usr/bin/sh", "busybox")
        initrd.file(
            "etc/passwd",
            b"root:x:0:0:root:/run/root:/bin/sh\n"
            b"fricogfx:x:12345:992:Frico Guest:/run/gfx/home:/bin/sh\n",
        )
        initrd.file("etc/group", b"root:x:0:\nkvm:x:992:fricogfx\n")
        initrd.file("etc/nsswitch.conf", b"passwd: files\ngroup: files\nhosts: files\n")
        initrd.file("etc/hosts", b"127.0.0.1 localhost frico-headless\n")
        for dest, content in guest_scripts.items():
            initrd.file(dest, content, 0o755)
        checked = set()
        for pin in packages:
            checked.update(
                extract_package(source / pin["filename"], pin, initrd, expected)
            )
        require(checked == set(expected), "incomplete_member_verification")
        for name, target in pins["runtime_links"].items():
            require(
                name.startswith("usr/lib/")
                and target.startswith("/usr/lib/")
                and stat.S_ISREG(initrd.entries.get(target[1:], 0)),
                "invalid_runtime_link",
            )
            initrd.link(name, target)
        require(
            all(
                name in initrd.entries
                for name in (
                    "usr/share/vulkan/icd.d/lvp_icd.json",
                    "usr/share/X11/xkb",
                    "usr/share/xkeyboard-config-2/rules/evdev",
                    "usr/share/X11/app-defaults/XLogo",
                )
            ),
            "missing_guest_runtime_data",
        )
        initrd.file(
            "check.sha256",
            "".join(
                f"{digest}  /{name}\n" for name, digest in expected.items()
            ).encode(),
        )
        if extend is not None:
            extend(initrd)
        initrd.put("TRAILER!!!", 0)
    return guest


def sandbox_lib64(usr: Path) -> str:
    # Resolve aliases within the existing /usr bind; a split-/usr host cannot
    # supply a loader through an additional host mount.
    lib64 = (usr / "lib64").resolve()
    if lib64.is_relative_to(usr) and lib64.is_dir():
        return (Path("usr") / lib64.relative_to(usr)).as_posix()
    return "usr/lib"


def qemu_command(guest: Path) -> list[str]:
    return [
        trusted_tool("bwrap"),
        "--unshare-all",
        "--die-with-parent",
        "--clearenv",
        "--tmpfs",
        "/",
        "--ro-bind",
        "/usr",
        "/usr",
        "--symlink",
        "usr/lib",
        "/lib",
        "--symlink",
        sandbox_lib64(Path("/usr")),
        "/lib64",
        "--symlink",
        "usr/bin",
        "/bin",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--tmpfs",
        "/tmp",
        "--ro-bind",
        str(guest),
        "/input",
        "--setenv",
        "HOME",
        "/tmp",
        "--setenv",
        "PATH",
        "/usr/bin",
        "--setenv",
        "LANG",
        "C",
        "--chdir",
        "/tmp",
        trusted_tool("qemu-system-aarch64"),
        "-no-user-config",
        "-nodefaults",
        "-accel",
        "tcg,thread=multi",
        "-machine",
        "virt,gic-version=3,virtualization=off",
        "-cpu",
        "cortex-a72",
        "-smp",
        "4",
        "-m",
        "2304",
        "-nographic",
        "-display",
        "none",
        "-monitor",
        "none",
        "-serial",
        "stdio",
        "-nic",
        "none",
        "-no-reboot",
        "-kernel",
        "/input/Image",
        "-initrd",
        "/input/initrd.gz",
        "-append",
        "console=ttyAMA0 rdinit=/init loglevel=4 panic=1",
    ]


def _pillow_image() -> ModuleType:
    # Preserve the normal import's parent check even if PIL.Image is cached.
    import_module("PIL")
    return import_module("PIL.Image")


def decode_png_rgba(png: bytes, expected_size: tuple[int, int]) -> _Image:
    """Validate an exact-size PNG and decode its pixels, including alpha."""
    image_module = _pillow_image()
    open_image: _OpenImage = image_module.open

    require(png.endswith(b"\x00\x00\x00\x00IEND\xaeB`\x82"), "capture_png")
    try:
        stream = io.BytesIO(png)
        with open_image(stream, formats=["PNG"]) as image:
            require(
                image.size == expected_size
                and image.mode in ("RGB", "RGBA")
                and not getattr(image, "is_animated", False),
                "capture_geometry",
            )
            image.verify()
            # Pillow stops at the first IEND header, before its CRC.
            require(stream.tell() == len(png) - 4, "capture_png")
        with open_image(io.BytesIO(png), formats=["PNG"]) as image:
            # Converting RGB too applies any PNG transparency key before
            # deciding which pixels are opaque enough to be evidence.
            return image.convert("RGBA")
    except (
        OSError,
        ValueError,
        SyntaxError,
        image_module.DecompressionBombError,
    ) as exc:
        raise SmokeError("capture_png") from exc


def capture_colors(png: bytes) -> dict[str, str | int]:
    raw = decode_png_rgba(png, FRAME_SIZE).tobytes()
    red = []
    blue = []
    for r, g, b, a in zip(raw[::4], raw[1::4], raw[2::4], raw[3::4]):
        red.append(a == 255 and r >= 210 and g <= 55 and b <= 55)
        blue.append(a == 255 and b >= 210 and r <= 55 and g <= 55)
    red_count, blue_count = sum(red), sum(blue)
    require(
        10000 <= red_count <= 28000 and 40000 <= blue_count <= 65000, "capture_colors"
    )

    def row_count(mask: list[bool], y: int, x: int, radius: int) -> int:
        center = FRAME_SIZE[0] * y + x
        return sum(mask[center - radius : center + radius + 1])

    # Follow each arm nearly to the center without requiring the stock
    # stylized strokes to join there.
    for start in (*range(16, 112, 16), *range(128, 224, 16)):
        rows = range(start, start + 16)
        require(
            sum(row_count(red, y, 40 + y, 20) >= 6 for y in rows) >= 13
            and sum(row_count(red, y, 279 - y, 20) >= 6 for y in rows) >= 13,
            "capture_pattern",
        )
        # Where the arms are separated, check the blue between them and on
        # their outer sides. The middle gap shifts because one stroke is
        # thicker; look for a blue span within the middle of the frame.
        if start < 80 or start >= 160:
            blue_rows = 0
            for y in rows:
                left_gap = min(40 + y, 279 - y) - 46
                if (
                    row_count(blue, y, left_gap, 6) >= 10
                    and row_count(blue, y, 319 - left_gap, 6) >= 10
                    and any(row_count(blue, y, x, 6) >= 11 for x in range(146, 175, 4))
                ):
                    blue_rows += 1
            require(blue_rows >= 13, "capture_pattern")

    def stroke_center(start: int, columns: range) -> float:
        xs = [
            x
            for y in range(start, start + 8)
            for x in columns
            if red[FRAME_SIZE[0] * y + x]
        ]
        require(xs, "capture_pattern")
        return sum(xs) / len(xs)

    # Across successive 24-row steps toward the center, each arm must move
    # inward. Measure the middle of each stroke independently: unequal stroke
    # widths and filtered edges shift its position but not its direction.
    for starts in ((24, 48, 72), (208, 184, 160)):
        for columns, inward in ((range(160), 1), (range(160, 320), -1)):
            centers = [stroke_center(start, columns) for start in starts]
            require(
                all(12 <= inward * (b - a) <= 33 for a, b in pairwise(centers)),
                "capture_pattern",
            )
    require(
        sum(row_count(red, y, 160, 16) >= 10 for y in range(108, 132)) >= 19,
        "capture_pattern",
    )
    return {
        "width": 320,
        "height": 240,
        "bytes": len(png),
        "sha256": sha256(png),
        "red_pixels": red_count,
        "blue_pixels": blue_count,
        "pattern": "xlogo",
    }


def evaluate_guest(code: int, console: bytes) -> dict[str, str | int]:
    lines = console.replace(b"\r\n", b"\n").split(b"\n")
    errors = [
        line.partition(b"=")[2].decode("ascii", "replace")
        for line in lines
        if line.startswith((b"FRICO_INIT_ERROR=", b"FRICO_GUEST_ERROR="))
    ]
    if errors:
        raise SmokeError(
            errors[0]
            if len(errors) == 1 and errors[0] in GUEST_FAILURES
            else "guest_failure"
        )
    require(code == 0, "qemu_exit")
    protocol = [line for line in lines if line.startswith(b"FRICO_")]
    before = [
        b"FRICO_KERNEL=7.2.0-pico4",
        b"FRICO_NO_NETWORK_OR_GPU=yes",
        b"FRICO_UDMABUF_NODE=0:992:660",
        b"FRICO_IDENTITY=12345:992:0000000000000000",
        b"FRICO_UDMABUF_RW=yes",
        b"FRICO_STOCK_MEMBERS=yes",
        b"FRICO_SOFTWARE_BACKEND=llvmpipe",
        b"FRICO_XWAYLAND_AND_XLOGO=ready",
    ]
    after = [
        b"FRICO_PNG_END",
        b"FRICO_GAMESCOPE_REAPED=yes",
        b"FRICO_GUEST_SUCCESS=yes",
        b"FRICO_INIT_RESULT=0",
        b"FRICO_SHUTDOWN=poweroff",
    ]
    require(
        len(protocol) == len(before) + len(after) + 3
        and protocol[: len(before)] == before
        and protocol[-len(after) :] == after
        and protocol[len(before) + 2] == b"FRICO_PNG_BEGIN",
        "guest_protocol",
    )
    begin, end = lines.index(b"FRICO_PNG_BEGIN"), lines.index(b"FRICO_PNG_END")
    shutdown = lines.index(b"FRICO_SHUTDOWN=poweroff")
    tail = [line for line in lines[shutdown + 1 :] if line.strip()]
    require(
        begin < end
        and tail
        and re.fullmatch(rb"\[\s*\d+\.\d+\] reboot: Power down", tail[-1]),
        "guest_shutdown",
    )
    size = re.fullmatch(rb"FRICO_PNG_SIZE=([1-9][0-9]{0,5})", protocol[len(before)])
    digest = re.fullmatch(
        rb"FRICO_PNG_SHA256=([0-9a-f]{64})", protocol[len(before) + 1]
    )
    if size is None or digest is None or int(size[1]) > MAX_CAPTURE_BYTES:
        raise SmokeError("capture_metadata")
    return capture_colors(
        decode_transfer(lines[begin + 1 : end], int(size[1]), digest[1])
    )


def decode_transfer(lines: list[bytes], size: int, digest: bytes) -> bytes:
    """Validate size, canonical encoding, and digest of a serial payload."""
    encoded = b"".join(lines)
    require(
        len(encoded) == 4 * ((size + 2) // 3)
        and all(0 < len(line) <= 76 and len(line) % 4 == 0 for line in lines),
        "capture_transfer",
    )
    try:
        png = base64.b64decode(encoded, validate=True)
    except binascii.Error as exc:
        raise SmokeError("capture_transfer") from exc
    require(
        len(png) == size
        and base64.b64encode(png) == encoded
        and sha256(png).encode() == digest,
        "capture_digest",
    )
    return png


def smoke(
    inputs_dir: Path, work_dir: Path, *, guest_run: bytes
) -> dict[str, str | int]:
    pins: _GamescopePins = json.loads(PINS.read_text())
    vm = load_manifest()
    bootstrap = pins["bootstrap"]
    kernel = vm.select_kernel(bootstrap["kernel_profile"])
    busybox = next(pkg for pkg in vm.packages if pkg.name == bootstrap["package"])
    pins["expected_members"]["usr/bin/busybox"] = vm.expected_member_digests[
        "usr/bin/busybox"
    ].sha256
    packages: list[_PackageMembers] = [
        *pins["packages"],
        {
            "filename": busybox.filename,
            "size": busybox.size,
            "sha256": busybox.sha256,
            "files": ["usr/bin/busybox"],
        },
    ]
    files: list[_ArchivePin] = [
        *packages,
        {"filename": kernel.filename, "size": kernel.size, "sha256": kernel.sha256},
    ]
    require(
        pins["schema_version"] == 1
        and 1 <= len(packages) <= 128
        and len({p["filename"] for p in files}) == len(files)
        and len({p["name"] for p in pins["packages"]}) == len(pins["packages"])
        and sum(p["size"] for p in files) <= MAX_INPUT_BYTES
        and all(
            any(p["name"] == name and p["version"] == version for p in pins["packages"])
            for name, version in VERSIONS.items()
        ),
        "invalid_manifest",
    )
    inputs_dir, work_dir = inputs_dir.absolute(), work_dir.absolute()
    require(
        not (
            work_dir.is_relative_to(REPO)
            or work_dir.is_relative_to(inputs_dir)
            or inputs_dir.is_relative_to(work_dir)
        ),
        "invalid_work_dir",
    )
    with directory(work_dir) as work_fd, directory(inputs_dir) as input_fd:
        st = os.fstat(work_fd)
        require(
            st.st_uid == os.getuid() and stat.S_IMODE(st.st_mode) == 0o700,
            "invalid_work_dir",
        )
        scratch_needed = (
            sum(p["size"] for p in files)
            + MAX_DECOMPRESSED_KERNEL_BYTES
            + MAX_INITRD_BYTES
            + 64 * MIB
        )
        volume = os.fstatvfs(work_fd)
        require(volume.f_bavail * volume.f_frsize >= scratch_needed, "scratch_space")
        for tool in ("bwrap", "qemu-system-aarch64", "zstd"):
            trusted_tool(tool)
        with tempfile.TemporaryDirectory(
            prefix="frico-gamescope-", dir=work_dir
        ) as private:
            scratch = Path(private)
            source = scratch / "pinned"
            source.mkdir(mode=0o700)
            for p in files:
                verified_copy(
                    input_fd,
                    p["filename"],
                    p["size"],
                    p["sha256"],
                    source / p["filename"],
                )
            guest = assemble(scratch, pins, packages, kernel, guest_run=guest_run)
            code, output = run_bounded(
                qemu_command(guest),
                timeout=GUEST_TIMEOUT,
                limit=MAX_CONSOLE_BYTES,
                label="guest",
            )
            return evaluate_guest(code, output)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inputs-dir", required=True, type=Path)
    parser.add_argument("--work-dir", required=True, type=Path)
    parser.add_argument(
        "--guest-run",
        required=True,
        type=Path,
        help="trusted prebuilt static ARM64 supervisor",
    )
    parser.add_argument(
        "--guest-run-sha256",
        required=True,
        help="independently recorded supervisor SHA-256",
    )
    args = parser.parse_args(argv)
    try:
        _pillow_image()  # Preflight the optional reader before assembly.
    except ImportError:
        print(
            json.dumps(
                {"schema_version": 1, "passed": False, "reason": "missing_pillow"}
            )
        )
        return 1
    previous_term = signal.signal(
        signal.SIGTERM, lambda *_: signal.raise_signal(signal.SIGINT)
    )
    report: dict[str, object] = {"schema_version": 1, "passed": False}
    try:
        guest_run = read_guest_run(args.guest_run, args.guest_run_sha256)
        report["capture"] = smoke(args.inputs_dir, args.work_dir, guest_run=guest_run)
        report.update(
            passed=True,
            backend="headless",
            renderer="llvmpipe",
            packages=VERSIONS,
            guest_uid=12345,
            guest_gid=992,
            guest_effective_capabilities=0,
            guest_udmabuf_read_write=True,
            clean_shutdown=True,
            physical_display_tested=False,
            turnip_tested=False,
            tracking_tested=False,
        )
    except SmokeError as exc:
        report["reason"] = str(exc)
    except KeyboardInterrupt:
        report["reason"] = "interrupted"
    except (
        OSError,
        EOFError,
        ComposeError,
        ManifestError,
        RunnerError,
        StopIteration,
        tarfile.TarError,
        lzma.LZMAError,
        ValueError,
        KeyError,
        struct.error,
    ):
        report["reason"] = "input_or_fixture_error"
    finally:
        signal.signal(signal.SIGTERM, previous_term)
    print(json.dumps(report))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
