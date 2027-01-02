# SPDX-License-Identifier: MIT
"""Opt-in measured Frame root selection, host binding and guarded inspection."""

from dataclasses import asdict, dataclass
import gzip
import hashlib
import io
import os
from pathlib import Path
import re
import stat
import struct
import subprocess
from typing import BinaryIO
import uuid

from provision import Layout, file_hash
from state_spec import GUARD, StateSpec
from state_spec import MAX_SPEC as MAX_STATE_SPEC
from state_spec import parse as parse_state
from storage import require_guarded_init

LEGACY_MAX_ROOT_BYTES = 6 << 30
MEASURED_MAX_ROOT_BYTES = 10 << 30
BLOCK = 4096
MIB = 1 << 20
MARKER = b"FRICO_MEASURED_ROOT_V1\n"
CAPABILITY = b"FRICO_MEASURED_ROOT_V1 selected"
MAX_MEASURED_SPEC = 256
EXT4_VERITY_FL = 0x100000
_HEX64 = re.compile(r"[0-9a-f]{64}")
_UINT = re.compile(r"[1-9][0-9]*")
_CPIO_HEX_FIELDS = re.compile(rb"[0-9a-fA-F]{104}")
_DEBUGFS_BANNER = re.compile(r"debugfs [0-9]+\.[0-9]+.*")
_LS_ROW = re.compile(
    r"^/(0|[1-9][0-9]*)/([0-7]{6})/(-?[0-9]+)/(-?[0-9]+)/([^/\r\n]+)/((?:0|[1-9][0-9]*)?)/$"
)
_STAT_HEADER = re.compile(
    r"^Inode:\s+([0-9]+)\s+Type:\s+(\S+)\s+Mode:\s+\S+\s+Flags:\s+0x([0-9a-fA-F]+)\b"
)
_STAT_SIZE = re.compile(
    r"^User:\s+\S+\s+Group:\s+\S+(?:\s+Project:\s+\S+)?\s+Size:\s+([0-9]+)\b"
)
_STAT_LINKS = re.compile(r"^Links:\s+([0-9]+)\b")


def filename_for(measurement: str) -> str:
    if not _HEX64.fullmatch(measurement):
        raise ValueError("invalid measured root digest")
    return f"frame-{measurement}.btrfs"


def state_dir_for(measurement: str) -> str:
    if not _HEX64.fullmatch(measurement):
        raise ValueError("invalid measured root digest")
    return f"state-{measurement}"


def partial_state_dir_for(measurement: str) -> str:
    if not _HEX64.fullmatch(measurement):
        raise ValueError("invalid measured root digest")
    return f".state-{measurement}.partial"


def require_measured_root_init(binary: bytes) -> None:
    require_guarded_init(binary)
    if CAPABILITY not in binary:
        raise ValueError("measured root selection requires a compatible Phoenix init")


@dataclass(frozen=True)
class MeasuredRoot:
    length: int
    sha256: str
    measurement: str

    @property
    def name(self) -> str:
        return filename_for(self.measurement)

    @property
    def state_dir(self) -> str:
        return state_dir_for(self.measurement)

    @property
    def partial_state_dir(self) -> str:
        return partial_state_dir_for(self.measurement)

    @property
    def upper_dir(self) -> str:
        return f"{self.state_dir}/upper"

    @property
    def work_dir(self) -> str:
        return f"{self.state_dir}/work"

    @property
    def home_dir(self) -> str:
        return f"{self.state_dir}/home"

    def encode(self) -> bytes:
        if (
            not isinstance(self.length, int)
            or isinstance(self.length, bool)
            or not BLOCK <= self.length <= MEASURED_MAX_ROOT_BYTES
            or self.length % BLOCK
        ):
            raise ValueError("invalid measured root length")
        if not _HEX64.fullmatch(self.sha256) or not _HEX64.fullmatch(self.measurement):
            raise ValueError("invalid measured root digest")
        if self.sha256 == self.measurement:
            raise ValueError(
                "measured root SHA-256 and fs-verity measurement must differ"
            )
        encoded = (
            MARKER
            + f"{self.name}\n{self.length}\n{self.sha256}\n{self.measurement}\n".encode(
                "ascii"
            )
        )
        if len(encoded) > MAX_MEASURED_SPEC:
            raise ValueError("oversized measured root specification")
        return encoded

    def root_spec(self, subvolid: int = 5) -> bytes:
        self.encode()
        if (
            not isinstance(subvolid, int)
            or isinstance(subvolid, bool)
            or not 0 < subvolid < (1 << 64)
        ):
            raise ValueError("invalid Btrfs subvolid")
        return f"btrfs\n{self.length}\n{self.sha256}\n{subvolid}\n".encode("ascii")


@dataclass(frozen=True)
class BoundSpecs:
    state: StateSpec
    measured: MeasuredRoot
    subvolid: int
    root_spec: bytes
    state_spec: bytes
    measured_spec: bytes


def parse(raw: bytes) -> MeasuredRoot:
    if len(raw) > MAX_MEASURED_SPEC or b"\r" in raw or not raw.startswith(MARKER):
        raise ValueError("invalid measured root specification")
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError as exc:
        raise ValueError("invalid measured root specification") from exc
    if not text.endswith("\n"):
        raise ValueError("invalid measured root specification")
    lines = text[:-1].split("\n")
    if len(lines) != 5:
        raise ValueError("invalid measured root specification")
    _, name, raw_length, sha256, measurement = lines
    if not _UINT.fullmatch(raw_length):
        raise ValueError("invalid measured root length")
    spec = MeasuredRoot(int(raw_length), sha256, measurement)
    if name != spec.name or spec.encode() != raw:
        raise ValueError("noncanonical measured root specification")
    return spec


def from_cli(
    length: int | None, sha256: str | None, measurement: str | None
) -> MeasuredRoot | None:
    values = (length, sha256, measurement)
    if all(v is None for v in values):
        return None
    if length is None or sha256 is None or measurement is None:
        raise ValueError(
            "supply --measured-root-bytes, --measured-root-sha256 and "
            "--measured-root-verity together"
        )
    spec = MeasuredRoot(length, sha256, measurement)
    spec.encode()
    return spec


def validate_binding(
    root_spec: bytes, state_spec: bytes, measured_spec: bytes
) -> BoundSpecs:
    """Validate root.spec, guarded state.spec and measured-root.spec together."""
    measured = parse(measured_spec)
    state = parse_state(state_spec)
    if state.prefix is None:
        raise ValueError("measured root requires guarded state")
    if state.measurement != measured.measurement:
        raise ValueError("measured root state mismatch")
    if b"\r" in root_spec or not root_spec.endswith(b"\n") or len(root_spec) > 256:
        raise ValueError("measured root spec mismatch")
    try:
        text = root_spec.decode("ascii")
    except UnicodeDecodeError as exc:
        raise ValueError("measured root spec mismatch") from exc
    lines = text[:-1].split("\n")
    if len(lines) != 4:
        raise ValueError("measured root spec mismatch")
    kind, raw_length, pin, raw_subvol = lines
    if (
        kind != "btrfs"
        or raw_length != str(measured.length)
        or pin != measured.sha256
        or not _UINT.fullmatch(raw_subvol)
    ):
        raise ValueError("measured root spec mismatch")
    subvolid = int(raw_subvol)
    if subvolid >= (1 << 64) or root_spec != measured.root_spec(subvolid):
        raise ValueError("measured root spec mismatch")
    return BoundSpecs(
        state=state,
        measured=measured,
        subvolid=subvolid,
        root_spec=root_spec,
        state_spec=state.encode(),
        measured_spec=measured.encode(),
    )


def bind(
    original_state_spec: bytes,
    original_state_spec_sha256: str,
    measured: MeasuredRoot,
    *,
    subvolid: int = 5,
) -> BoundSpecs:
    """Bind a verified measured root to an existing guarded state layout."""
    if not _HEX64.fullmatch(original_state_spec_sha256):
        raise ValueError("expected canonical guarded state specification digest")
    original = parse_state(original_state_spec)
    if original.prefix is None:
        raise ValueError("measured root requires guarded state")
    if hashlib.sha256(original_state_spec).hexdigest() != original_state_spec_sha256:
        raise ValueError("guarded state specification digest mismatch")
    measured_bytes = measured.encode()
    root_bytes = measured.root_spec(subvolid)
    bound_state = StateSpec(
        original.identity, measured.measurement, original.prefix
    ).encode()
    return validate_binding(root_bytes, bound_state, measured_bytes)


def _read_exact_block(stream: BinaryIO, count: int) -> bytes:
    buf = bytearray()
    while len(buf) < count:
        chunk = stream.read(count - len(buf))
        if not chunk:
            break
        buf.extend(chunk)
    return bytes(buf)


def measure_stream(
    stream: BinaryIO,
    expected_length: int,
    *,
    max_bytes: int = MEASURED_MAX_ROOT_BYTES,
) -> tuple[str, str]:
    """Compute whole-file SHA-256 and Linux fs-verity v1 measurement in one pass."""
    if (
        not isinstance(max_bytes, int)
        or isinstance(max_bytes, bool)
        or not BLOCK <= max_bytes <= MEASURED_MAX_ROOT_BYTES
        or max_bytes % BLOCK
    ):
        raise ValueError("invalid measured root size limit")
    if (
        not isinstance(expected_length, int)
        or isinstance(expected_length, bool)
        or not BLOCK <= expected_length <= max_bytes
        or expected_length % BLOCK
    ):
        raise ValueError("invalid measured root length")
    whole = hashlib.sha256()
    level = bytearray()
    remaining = expected_length
    while remaining > 0:
        data = _read_exact_block(stream, BLOCK)
        if len(data) != BLOCK:
            raise ValueError("incomplete Frame filesystem")
        whole.update(data)
        level.extend(hashlib.sha256(data).digest())
        remaining -= BLOCK
    if stream.read(1):
        raise ValueError("oversized Frame filesystem")
    while len(level) > 32:
        level.extend(bytes(-len(level) % BLOCK))
        level = bytearray(
            b"".join(
                hashlib.sha256(level[i : i + BLOCK]).digest()
                for i in range(0, len(level), BLOCK)
            )
        )
    descriptor = struct.pack("<BBB5xQ32s208x", 1, 1, 12, expected_length, level)
    sha256 = whole.hexdigest()
    measurement = hashlib.sha256(descriptor).hexdigest()
    if sha256 == measurement:
        raise ValueError("measured root SHA-256 and fs-verity measurement must differ")
    return sha256, measurement


def measure_file(
    root: Path, *, max_bytes: int = MEASURED_MAX_ROOT_BYTES
) -> MeasuredRoot:
    """Measure a local regular Frame image file up to max_bytes."""
    info = root.lstat()
    if not stat.S_ISREG(info.st_mode):
        raise ValueError("expected regular Frame filesystem image")
    size = info.st_size
    with root.open("rb") as stream:
        sha256, measurement = measure_stream(stream, size, max_bytes=max_bytes)
    measured = MeasuredRoot(size, sha256, measurement)
    measured.encode()
    return measured


def _read_bounded_regular(path: Path, limit: int) -> bytes:
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= limit:
        raise ValueError(f"expected bounded regular file: {path.name}")
    with path.open("rb") as source:
        data = source.read(limit + 1)
    if len(data) != info.st_size:
        raise ValueError(f"file changed during read: {path.name}")
    return data


def _normalize_cpio_name(raw_name: str) -> str:
    if not raw_name or "\x00" in raw_name:
        raise ValueError(f"invalid initramfs entry: {raw_name!r}")
    name = raw_name
    while True:
        if name.startswith("/"):
            name = name[1:]
        elif name.startswith("./"):
            name = name[2:]
        else:
            break
    if not name or name == "TRAILER!!!":
        raise ValueError(f"invalid initramfs entry: {raw_name!r}")
    parts = name.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise ValueError(f"invalid initramfs entry: {raw_name!r}")
    return name


def read_cpio_entries(ramdisk_gz: bytes) -> dict[str, tuple[int, bytes]]:
    """Parse a single newc initramfs stream and reject duplicate entries."""
    raw = gzip.decompress(ramdisk_gz)
    pos = 0
    total = len(raw)
    entries: dict[str, tuple[int, bytes]] = {}
    saw_trailer = False
    while pos < total:
        if pos + 110 > total:
            raise ValueError("truncated initramfs cpio header")
        header = raw[pos : pos + 110]
        if header[:6] != b"070701":
            raise ValueError("unexpected initramfs cpio format")
        if _CPIO_HEX_FIELDS.fullmatch(header[6:110]) is None:
            raise ValueError("malformed initramfs cpio header")
        fields = [int(header[6 + i * 8 : 14 + i * 8], 16) for i in range(13)]
        mode = fields[1]
        filesize = fields[6]
        namesize = fields[11]
        if namesize < 1:
            raise ValueError("invalid initramfs entry name length")
        name_start = pos + 110
        name_end = name_start + namesize
        if name_end > total or raw[name_end - 1] != 0:
            raise ValueError("truncated initramfs entry name")
        try:
            raw_name = raw[name_start : name_end - 1].decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError("non-UTF-8 initramfs entry name") from exc
        data_start = (name_end + 3) & ~3
        data_end = data_start + filesize
        if data_end > total:
            raise ValueError("truncated initramfs entry payload")
        payload = raw[data_start:data_end]
        pos = (data_end + 3) & ~3
        if raw_name == "TRAILER!!!":
            if filesize != 0:
                raise ValueError("nonempty initramfs trailer")
            if any(raw[pos:]):
                raise ValueError("trailing data after initramfs trailer")
            saw_trailer = True
            break
        norm = _normalize_cpio_name(raw_name)
        if norm in entries:
            raise ValueError(f"duplicate initramfs entry: {norm}")
        entries[norm] = (mode, payload)
    if not saw_trailer:
        raise ValueError("missing initramfs trailer")
    return entries


def has_cpio_entry(ramdisk_gz: bytes, name: str) -> bool:
    return _normalize_cpio_name(name) in read_cpio_entries(ramdisk_gz)


def _read_boot_ramdisk(media: Path) -> tuple[bytes, int, str]:
    boot_path = media / "boot.img"
    ramdisk_path = media / "initramfs.gz"
    boot_info = boot_path.lstat()
    ram_info = ramdisk_path.lstat()
    if not stat.S_ISREG(boot_info.st_mode) or not stat.S_ISREG(ram_info.st_mode):
        raise ValueError("expected regular boot.img and initramfs.gz")
    ramdisk = ramdisk_path.read_bytes()
    with boot_path.open("rb") as boot:
        header = boot.read(BLOCK)
        if len(header) != BLOCK:
            raise ValueError("unexpected boot image extent")
        magic, kernel, _, length, *_, page, version = struct.unpack_from(
            "<8s9I", header
        )
        dtb = struct.unpack_from("<I", header, 1648)[0]
        offset = BLOCK + ((kernel + 4095) & ~4095)
        end = offset + ((length + 4095) & ~4095) + ((dtb + 4095) & ~4095)
        if not kernel or not dtb or os.fstat(boot.fileno()).st_size != end:
            raise ValueError("unexpected boot image extent")
        boot.seek(offset)
        if (magic, page, version, length) != (
            b"ANDROID!",
            BLOCK,
            2,
            len(ramdisk),
        ) or boot.read(length) != ramdisk:
            raise ValueError("boot image and initramfs differ")
    return ramdisk, boot_info.st_size, file_hash(boot_path)


def inspect_boot(
    media: Path,
    *,
    expected_state_spec_sha256: str | None = None,
    expected_measured: MeasuredRoot | None = None,
    root: Path | None = None,
) -> tuple[BoundSpecs, int, str]:
    """Verify boot.img, initramfs.gz and sidecar specs for measured root selection."""
    ramdisk, boot_size, boot_sha256 = _read_boot_ramdisk(media)
    entries = read_cpio_entries(ramdisk)
    required: dict[str, bytes] = {}
    for name in ("init", "root.spec", "state.spec", "measured-root.spec"):
        if name not in entries:
            raise ValueError(f"missing initramfs entry: {name}")
        mode, payload = entries[name]
        if not stat.S_ISREG(mode):
            raise ValueError(f"non-regular initramfs entry: {name}")
        required[name] = payload
    require_measured_root_init(required["init"])
    sidecar_state = _read_bounded_regular(media / "state.spec", MAX_STATE_SPEC)
    sidecar_measured = _read_bounded_regular(
        media / "measured-root.spec", MAX_MEASURED_SPEC
    )
    if required["state.spec"] != sidecar_state:
        raise ValueError("boot and state specification differ")
    if required["measured-root.spec"] != sidecar_measured:
        raise ValueError("boot and measured root specification differ")
    if expected_state_spec_sha256 is not None and (
        not _HEX64.fullmatch(expected_state_spec_sha256)
        or hashlib.sha256(sidecar_state).hexdigest() != expected_state_spec_sha256
    ):
        raise ValueError("guarded state specification digest mismatch")
    bound = validate_binding(
        required["root.spec"], required["state.spec"], required["measured-root.spec"]
    )
    if expected_measured is not None and bound.measured != expected_measured:
        raise ValueError("measured root selection does not match expected candidate")
    if root is not None:
        actual = measure_file(root)
        if actual != bound.measured:
            raise ValueError("boot does not match supplied measured root")
    return bound, boot_size, boot_sha256


def _debugfs_errors(stderr: str) -> list[str]:
    return [
        line
        for line in stderr.splitlines()
        if line.strip() and not _DEBUGFS_BANNER.fullmatch(line.strip())
    ]


@dataclass(frozen=True)
class _DebugfsStat:
    inode: int
    kind: str
    links: int
    size: int
    flags: int


def _debugfs_stat(disk: Path, target: str) -> _DebugfsStat | None:
    proc = subprocess.run(
        ["debugfs", "-R", f"stat {target}", disk],
        text=True,
        capture_output=True,
        env={**os.environ, "LC_ALL": "C"},
        check=False,
    )
    errors = _debugfs_errors(proc.stderr)
    if proc.returncode != 0:
        raise ValueError(f"debugfs stat failed for {target}")
    if any("File not found by ext2_lookup" in line for line in errors):
        if proc.stdout.strip():
            raise ValueError(f"unexpected debugfs output for missing {target}")
        return None
    if errors:
        raise ValueError(f"debugfs stat error for {target}: {errors[0]}")
    inode: int | None = None
    kind: str | None = None
    links: int | None = None
    size: int | None = None
    flags: int | None = None
    for line in proc.stdout.splitlines():
        if match := _STAT_HEADER.match(line):
            inode = int(match[1])
            kind = match[2]
            flags = int(match[3], 16)
        elif match := _STAT_SIZE.match(line):
            size = int(match[1])
        elif match := _STAT_LINKS.match(line):
            links = int(match[1])
    if inode is None or kind is None or links is None or size is None or flags is None:
        raise ValueError(f"unparseable debugfs stat for {target}")
    return _DebugfsStat(inode=inode, kind=kind, links=links, size=size, flags=flags)


def _debugfs_ls(disk: Path, target: str) -> list[str]:
    proc = subprocess.run(
        ["debugfs", "-R", f"ls -p {target}", disk],
        text=True,
        capture_output=True,
        env={**os.environ, "LC_ALL": "C"},
        check=False,
    )
    errors = _debugfs_errors(proc.stderr)
    if proc.returncode != 0 or errors:
        raise ValueError(f"debugfs ls failed for {target}")
    raw = proc.stdout
    if not raw.endswith("\n"):
        raise ValueError(f"unparseable debugfs ls output for {target}")
    # debugfs ls -p terminates its listing with one trailing blank line (\n\n).
    trimmed = raw[:-1].removesuffix("\n")
    if not trimmed:
        raise ValueError(f"empty debugfs ls output for {target}")
    names: list[str] = []
    saw_dot = False
    saw_dotdot = False
    for line in trimmed.split("\n"):
        match = _LS_ROW.fullmatch(line)
        if match is None:
            raise ValueError(f"unparseable debugfs ls row for {target}")
        ino, mode, _uid, _gid, name, size = match.groups()
        if ino == "0":
            continue
        is_dir = stat.S_ISDIR(int(mode, 8))
        if is_dir and size:
            raise ValueError(f"unparseable debugfs ls row for {target}")
        if not is_dir and not size:
            raise ValueError(f"unparseable debugfs ls row for {target}")
        if name == ".":
            if not is_dir or saw_dot:
                raise ValueError(f"unparseable debugfs ls row for {target}")
            saw_dot = True
            continue
        if name == "..":
            if not is_dir or saw_dotdot:
                raise ValueError(f"unparseable debugfs ls row for {target}")
            saw_dotdot = True
            continue
        names.append(name)
    if not (saw_dot and saw_dotdot):
        raise ValueError(f"incomplete debugfs ls output for {target}")
    names.sort()
    return names


def inspect_volume(
    disk: Path,
    state: StateSpec,
    measured: MeasuredRoot,
    *,
    require_verity_flag: bool = True,
    expected_tail_bytes: int = 0,
) -> dict[str, object]:
    """Read-only inspection of a guarded ext4 volume for a selected measured root."""
    measured.encode()
    if state.prefix is None:
        raise ValueError("measured root requires guarded state")
    if state.measurement != measured.measurement:
        raise ValueError("measured root state mismatch")
    if (
        not isinstance(expected_tail_bytes, int)
        or isinstance(expected_tail_bytes, bool)
        or expected_tail_bytes < 0
    ):
        raise ValueError("invalid expected tail length")
    info = disk.lstat()
    if not stat.S_ISREG(info.st_mode):
        raise ValueError("expected regular state volume image")
    size = info.st_size
    if size != state.prefix + expected_tail_bytes:
        raise ValueError("guarded state prefix length mismatch")
    extent = state.prefix - len(GUARD)
    with disk.open("rb") as source:
        source.seek(1024)
        sb = source.read(1024)
        if (
            len(sb) != 1024
            or sb[56:58] != b"\x53\xef"
            or sb[104:120] != bytes.fromhex(state.identity)
            or sb[24:28] != (2).to_bytes(4, "little")
            or sb[4:8] != (extent // BLOCK).to_bytes(4, "little")
            or sb[336:340] != bytes(4)
        ):
            raise ValueError("guarded state extent or identity")
        source.seek(extent)
        if source.read(len(GUARD)) != GUARD:
            raise ValueError("unexpected state guard")
    subprocess.run(
        ["e2fsck", "-fn", disk],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    fields: dict[str, str] = {}
    for line in subprocess.check_output(
        ["dumpe2fs", "-h", disk], text=True, env={**os.environ, "LC_ALL": "C"}
    ).splitlines():
        key, _, value = line.partition(":")
        fields[key] = value.strip()
    block = int(fields["Block size"])
    if (
        uuid.UUID(fields["Filesystem UUID"]).hex != state.identity
        or block != BLOCK
        or int(fields["Block count"]) * block != extent
        or "verity" not in fields["Filesystem features"].split()
    ):
        raise ValueError("ext4 UUID, extent or verity feature mismatch")

    root_entry = _debugfs_stat(disk, f"/{measured.name}")
    if root_entry is None:
        raise ValueError(f"missing selected measured root: {measured.name}")
    if root_entry.kind != "regular" or root_entry.links != 1:
        raise ValueError("Frame image type")
    if root_entry.size != measured.length:
        raise ValueError("Frame image length")
    verity_enabled = bool(root_entry.flags & EXT4_VERITY_FL)
    if require_verity_flag and not verity_enabled:
        raise ValueError("selected measured root lacks ext4 verity flag")

    with subprocess.Popen(
        ["debugfs", "-R", f"cat /{measured.name}", disk],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env={**os.environ, "LC_ALL": "C"},
    ) as proc:
        assert isinstance(proc.stdout, io.BufferedReader)
        assert proc.stderr is not None
        try:
            stored_sha, stored_verity = measure_stream(proc.stdout, measured.length)
        except BaseException:
            proc.stdout.close()
            proc.kill()
            proc.wait()
            raise
        stderr_text = proc.stderr.read().decode("utf-8", errors="replace")
        rc = proc.wait()
        if rc != 0 or _debugfs_errors(stderr_text):
            raise ValueError("failed reading stored measured Frame image")
        if stored_sha != measured.sha256 or stored_verity != measured.measurement:
            raise ValueError("stored Frame bytes differ")

    if _debugfs_stat(disk, f"/{measured.partial_state_dir}") is not None:
        raise ValueError("ambiguous measured state")
    root_dir = _debugfs_stat(disk, "/")
    if root_dir is None or root_dir.kind != "directory":
        raise ValueError("invalid ext4 root directory")
    reserved_inodes: set[int] = {root_dir.inode}
    for legacy in ("home", "upper", "work"):
        legacy_stat = _debugfs_stat(disk, f"/{legacy}")
        if legacy_stat is not None:
            reserved_inodes.add(legacy_stat.inode)

    state_entry = _debugfs_stat(disk, f"/{measured.state_dir}")
    if state_entry is None:
        raise ValueError(f"missing measured state directory: {measured.state_dir}")
    if state_entry.kind != "directory":
        raise ValueError("invalid measured state directory")
    if state_entry.inode in reserved_inodes:
        raise ValueError("invalid measured state directory")
    reserved_inodes.add(state_entry.inode)

    children = _debugfs_ls(disk, f"/{measured.state_dir}")
    if children != ["home", "upper", "work"]:
        if not {"home", "upper", "work"}.issubset(children):
            raise ValueError("missing measured state directory")
        raise ValueError("ambiguous measured state")
    for child in ("home", "upper", "work"):
        child_entry = _debugfs_stat(disk, f"/{measured.state_dir}/{child}")
        if child_entry is None or child_entry.kind != "directory":
            raise ValueError("invalid measured state directory")
        if child_entry.inode in reserved_inodes:
            raise ValueError("invalid measured state directory")
        reserved_inodes.add(child_entry.inode)

    available = (
        int(fields["Free blocks"]) - int(fields["Reserved block count"])
    ) * block
    return {
        "volume_bytes": state.prefix,
        "filesystem_bytes": extent,
        "guard_bytes": len(GUARD),
        "tail_bytes": expected_tail_bytes,
        "unprivileged_free_bytes": available,
        "root_name": measured.name,
        "root_bytes": measured.length,
        "root_sha256": measured.sha256,
        "root_measurement": measured.measurement,
        "root_verity_flag": verity_enabled,
        "state_dir": measured.state_dir,
        "state_dirs": {
            "home": measured.home_dir,
            "upper": measured.upper_dir,
            "work": measured.work_dir,
        },
    }


def inspect(
    media: Path,
    target: Layout,
    reserve: int,
    *,
    root: Path | None = None,
    expected_state_spec_sha256: str | None = None,
    require_verity_flag: bool = True,
    expected_tail_bytes: int = 0,
) -> dict[str, object]:
    """Consistent host inspection for measured-root boot media and guarded storage."""
    if reserve < 0:
        raise ValueError("negative reserve")
    bound, boot_size, boot_sha256 = inspect_boot(
        media,
        expected_state_spec_sha256=expected_state_spec_sha256,
        root=root,
    )
    disk = media / "state.ext4"
    disk_info = disk.lstat()
    if not stat.S_ISREG(disk_info.st_mode):
        raise ValueError("expected regular state volume image")
    disk_size = disk_info.st_size
    if (
        not 0 < boot_size <= target.boot_bytes
        or not 0 < disk_size <= target.state_bytes
    ):
        raise ValueError("state or boot image exceeds measured partition")
    volume = inspect_volume(
        disk,
        bound.state,
        bound.measured,
        require_verity_flag=require_verity_flag,
        expected_tail_bytes=expected_tail_bytes,
    )
    available = volume["unprivileged_free_bytes"]
    assert isinstance(available, int)
    remaining = available - MIB - reserve
    return {
        **asdict(target),
        "mode": "measured",
        "state_spec_sha256": hashlib.sha256(bound.state_spec).hexdigest(),
        "measured_spec_sha256": hashlib.sha256(bound.measured_spec).hexdigest(),
        "subvolid": bound.subvolid,
        "boot_image_bytes": boot_size,
        "boot_sha256": boot_sha256,
        **volume,
        "unused_partition_bytes": target.state_bytes - disk_size,
        "system_reserve_bytes": reserve,
        "system_shortfall_bytes": max(0, -remaining),
        "estimated_library_bytes": max(0, remaining),
    }
