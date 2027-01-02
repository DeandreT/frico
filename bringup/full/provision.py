# SPDX-License-Identifier: MIT
"""Check a local Phoenix pair against measured capacity and prepare transport."""

import argparse
from dataclasses import asdict, dataclass
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile
import uuid

from state_spec import GUARD, parse
from storage import (
    OPENVR_SHA256,
    OPENVR_SIZE,
    extract_layer,
    require_guarded_init,
    verity_digest,
)

GIB = 1 << 30
MIB = 1 << 20
# Fresh /home grew to 4.16 GiB during one Steam update. Allow additional
# room for writable system growth; this is a planning estimate, not a cap.
DEFAULT_RESERVE_MIB = 6144


@dataclass(frozen=True)
class Layout:
    boot_bytes: int
    state_bytes: int
    effect: str


def layout(geometry: Path, dedicated: int | None) -> Layout:
    """Read #429 rows; Linux sysfs reports sectors of 512 bytes even on 4K UFS."""
    rows = geometry.read_text(encoding="ascii").splitlines()
    if not 1 <= len(rows) <= 512:
        raise ValueError("invalid inventory count")
    roles: dict[str, list[int]] = {}
    disks: dict[str, list[tuple[int, int, int]]] = {}
    for row in rows:
        if not re.fullmatch(
            r"sd[a-z]{1,4} [0-9]{1,6} [0-9]{1,20} [0-9]{1,20} "
            r"(boot|recovery|dtbo|vbmeta|super|userdata|cache|vbmeta_system|dtbobak|vbmetabak|other)",
            row,
        ):
            raise ValueError("invalid inventory row")
        disk, part, start, count, role = row.split()
        n, lo, size = int(part), int(start), int(count)
        if min(n, lo, size) <= 0 or lo + size >= 1 << 55:
            raise ValueError("invalid partition extent")
        ranges = disks.setdefault(disk, [])
        if any(n == p or (lo < b and a < lo + size) for p, a, b in ranges):
            raise ValueError("duplicate or overlapping partitions")
        ranges.append((n, lo, lo + size))
        roles.setdefault(role, []).append(size * 512)

    def unique(role: str) -> int:
        if len(roles.get(role, [])) != 1:
            raise ValueError(f"missing or ambiguous {role}")
        return roles[role][0]

    if dedicated is not None:
        if dedicated <= 0 or dedicated % 512:
            raise ValueError("expected measured dedicated partition bytes")
        return Layout(
            unique("boot"),
            dedicated,
            "Replaces dedicated volume; keeps Android userdata",
        )
    return Layout(
        unique("boot"),
        unique("userdata"),
        "ERASES Android userdata, apps, saves and personal files",
    )


def file_hash(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def embedded(media: Path, name: str) -> bytes:
    ramdisk = (media / "initramfs.gz").read_bytes()
    with (media / "boot.img").open("rb") as boot:
        header = boot.read(4096)
        magic, kernel, _, length, *_, page, version = struct.unpack_from(
            "<8s9I", header
        )
        dtb = struct.unpack_from("<I", header, 1648)[0]
        offset = 4096 + ((kernel + 4095) & ~4095)
        end = offset + ((length + 4095) & ~4095) + ((dtb + 4095) & ~4095)
        if not kernel or not dtb or os.fstat(boot.fileno()).st_size != end:
            raise ValueError("unexpected boot image extent")
        boot.seek(offset)
        if (magic, page, version, length) != (
            b"ANDROID!",
            4096,
            2,
            len(ramdisk),
        ) or boot.read(length) != ramdisk:
            raise ValueError("boot image and initramfs differ")
    return subprocess.run(
        ["cpio", "-i", "--quiet", "--to-stdout", name],
        input=gzip.decompress(ramdisk),
        stdout=subprocess.PIPE,
        check=True,
    ).stdout


def inspect(media: Path, root: Path, target: Layout, reserve: int) -> dict[str, object]:
    disk = media / "state.ext4"
    size = disk.stat().st_size
    boot_size = (media / "boot.img").stat().st_size
    if not 0 < size <= target.state_bytes or not 0 < boot_size <= target.boot_bytes:
        raise ValueError("state or boot image exceeds measured partition")
    if reserve < 0:
        raise ValueError("negative reserve")
    measured_sidecar = media / "measured-root.spec"
    if measured_sidecar.exists() or measured_sidecar.is_symlink():
        raise ValueError("use measured_root.inspect for measured-root media")
    spec = embedded(media, "state.spec")
    ramdisk_path = media / "initramfs.gz"
    if ramdisk_path.is_file():
        from measured_root import has_cpio_entry

        if has_cpio_entry(ramdisk_path.read_bytes(), "measured-root.spec"):
            raise ValueError("use measured_root.inspect for measured-root media")
    if spec != (media / "state.spec").read_bytes():
        raise ValueError("boot and state specification differ")
    state = parse(spec)
    extent = size
    guarded: dict[str, object] = {}
    if state.prefix is not None:
        if state.prefix != size:
            raise ValueError("guarded state prefix length mismatch")
        require_guarded_init(embedded(media, "init"))
        extent -= len(GUARD)
        with disk.open("rb") as source:
            source.seek(extent)
            if source.read(len(GUARD)) != GUARD:
                raise ValueError("unexpected state guard")
        guarded = {
            "state_spec_sha256": hashlib.sha256(spec).hexdigest(),
            "filesystem_bytes": extent,
            "guard_bytes": len(GUARD),
        }
    root_bytes = root.stat().st_size
    pin = file_hash(root)
    if (
        embedded(media, "root.spec") != f"btrfs\n{root_bytes}\n{pin}\n5\n".encode()
        or state.measurement != verity_digest(root)
    ):
        raise ValueError("boot does not match supplied root")
    subprocess.run(["e2fsck", "-fn", disk], check=True, stdout=subprocess.DEVNULL)
    fields = {}
    for line in subprocess.check_output(
        ["dumpe2fs", "-h", disk], text=True, env={**os.environ, "LC_ALL": "C"}
    ).splitlines():
        key, _, value = line.partition(":")
        fields[key] = value.strip()
    block = int(fields["Block size"])
    if (
        uuid.UUID(fields["Filesystem UUID"]).hex != state.identity
        or block != 4096
        or int(fields["Block count"]) * block != extent
        or "verity" not in fields["Filesystem features"].split()
    ):
        raise ValueError("ext4 UUID, extent or verity feature mismatch")
    with subprocess.Popen(
        ["debugfs", "-R", "cat /frame.btrfs", disk], stdout=subprocess.PIPE
    ) as proc:
        assert isinstance(proc.stdout, io.BufferedReader)
        stored = hashlib.file_digest(proc.stdout, "sha256").hexdigest()
        if proc.wait() or stored != pin:
            raise ValueError("stored Frame bytes differ")
    available = (
        int(fields["Free blocks"]) - int(fields["Reserved block count"])
    ) * block
    # SHA-256 packs 128 hashes per 4 KiB page. Include descriptor and slack.
    pages = root_bytes // block
    tree = 0
    while pages > 1:
        pages = (pages + 127) // 128
        tree += pages * block
    remaining = available - tree - MIB - reserve
    return {
        **asdict(target),
        **guarded,
        "boot_image_bytes": boot_size,
        "volume_bytes": size,
        "unused_partition_bytes": target.state_bytes - size,
        "unprivileged_free_bytes": available,
        "verity_tree_bytes": tree,
        "system_reserve_bytes": reserve,
        "system_shortfall_bytes": max(0, -remaining),
        "estimated_library_bytes": max(0, remaining),
        "boot_sha256": file_hash(media / "boot.img"),
        "root_sha256": pin,
    }


def check_openvr(disk: Path, layer: Path) -> None:
    """Compare the pinned supplement with the actual fresh upper, including notices."""
    with tempfile.TemporaryDirectory() as tmp:
        upper = Path(tmp) / "upper"
        extract_layer(upper, layer, OPENVR_SIZE, OPENVR_SHA256, "OpenVR dependencies")
        for src in upper.rglob("*"):
            if not src.is_file():
                continue
            name = (
                src.relative_to(upper)
                .as_posix()
                .replace("usr/share/licenses/", "usr/share/frico-wine-licenses/")
            )
            with subprocess.Popen(
                ["debugfs", "-R", f"cat /upper/{name}", disk],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
            ) as proc:
                assert proc.stdout
                actual = proc.stdout.read(src.stat().st_size + 1)
                if actual != src.read_bytes() or proc.wait():
                    raise ValueError(f"missing or changed OpenVR dependency: {name}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--geometry", type=Path, required=True)
    choice = parser.add_mutually_exclusive_group(required=True)
    choice.add_argument("--fresh-userdata", action="store_true")
    choice.add_argument("--dedicated-bytes", type=int)
    parser.add_argument("--media", type=Path)
    parser.add_argument("--root", type=Path)
    parser.add_argument(
        "--wine-openvr",
        type=Path,
        help="verify the installed OpenVR supplement against its pinned export",
    )
    parser.add_argument(
        "--reserve-mib",
        type=int,
        default=DEFAULT_RESERVE_MIB,
        help="budget for future Steam setup, updates and system growth (default: %(default)s MiB)",
    )
    args = parser.parse_args()
    target = layout(args.geometry, args.dedicated_bytes)
    if (args.media is None) != (args.root is None):
        parser.error("supply --media and --root together")
    if args.media is None:
        if args.wine_openvr is not None:
            parser.error("--wine-openvr requires --media and --root")
        print(
            json.dumps(
                {
                    **asdict(target),
                    "max_state_gib": min(1024, target.state_bytes // GIB),
                }
            )
        )
    else:
        result = inspect(args.media, args.root, target, args.reserve_mib * MIB)
        if args.wine_openvr is not None:
            check_openvr(args.media / "state.ext4", args.wine_openvr)
            result["wine_openvr_verified"] = True
        print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
