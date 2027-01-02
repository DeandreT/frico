# SPDX-License-Identifier: MIT
"""Return only boot to its complete pre-install #429 contents."""

import argparse
import json
import os
from pathlib import Path
import stat
import sys
import uuid

from installer import BLOCK, HEADER, package, sha, transfer
from measured_root import MeasuredRoot, has_cpio_entry, inspect_boot
from provision import Layout, embedded, file_hash, layout
from state_spec import MARKER, parse
from storage import require_guarded_init, reuse

LIMITS = {"boot": 128, "recovery": 128, "dtbo": 32, "vbmeta": 8}


def regular(path: Path, limit: int) -> bytes:
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= limit:
        raise ValueError("expected bounded regular file")
    with path.open("rb") as source:
        data = source.read(limit + 1)
    if len(data) != info.st_size:
        raise ValueError("input changed")
    return data


def chunks(data: bytes) -> bytes:
    zero = bytes(BLOCK)
    return b"".join(
        bytes(32) if part == zero else sha(part)
        for offset in range(0, len(data), BLOCK)
        for part in (data[offset : offset + BLOCK],)
    )


def capture(images: Path, capture_sha256: str) -> tuple[bytes, Layout, bytes, bytes]:
    """Verify the complete original boot and companions against the retained pin."""
    if images.resolve() != images.absolute() or images.name != "images":
        raise ValueError("expected original installed images directory")
    manifest = regular(images / "installed.json", 4096)
    if sha(manifest).hex() != capture_sha256:
        raise ValueError("wrong capture metadata")
    path = images / "geometry.txt"
    geometry = regular(path, 65536)
    target = layout(path, None)
    if not geometry.endswith(b"\n") or target.boot_bytes % 4096:
        raise ValueError("invalid installed extent")
    records = {}
    stock = b""
    context = bytearray()
    for role, limit in LIMITS.items():
        sizes = [
            int(row.split()[3]) * 512
            for row in geometry.decode("ascii").splitlines()
            if row.split()[-1] == role
        ]
        data = regular(images / f"{role}.img", limit << 20)
        if sizes != [len(data)]:
            raise ValueError(f"missing, ambiguous or incomplete {role}")
        digest = sha(data)
        records[role] = {"bytes": len(data), "sha256": digest.hex()}
        if role == "boot":
            stock = data
        else:
            context.extend(digest)
    # Match the exact receive.py serialization, including all roles and types.
    if manifest != json.dumps(records, indent=2).encode() or not stock.startswith(
        b"ANDROID!"
    ):
        raise ValueError("invalid installed capture")
    return geometry, target, stock, bytes(context)


def installation(
    payload: bytes, geometry: bytes, identity: bytes, spec: bytes
) -> bytes:
    return (
        HEADER.pack(
            b"FRICOI02" if spec else b"FRICOI01",
            1,
            len(payload),
            sha(geometry),
            identity,
        )
        + chunks(payload)
        + spec
    )


def measured_media(media: Path) -> bool:
    # A lost sidecar must never turn a measured boot into a legacy pair.
    return os.path.lexists(media / "measured-root.spec") or has_cpio_entry(
        (media / "initramfs.gz").read_bytes(), "measured-root.spec"
    )


def inspect_selected(
    media: Path,
    root: Path,
    paired: bytes,
    raw: bytes,
    pin: str,
    *,
    expected: tuple[int, str, str] | None = None,
) -> None:
    bound, size, digest = inspect_boot(
        media,
        expected_state_spec_sha256=pin,
        expected_measured=MeasuredRoot(*expected) if expected else None,
        root=root,
    )
    if (
        bound.state_spec != raw
        or bound.subvolid != 5
        or size != len(paired)
        or digest != sha(paired).hex()
    ):
        raise ValueError("wrong measured boot binding")


def restore_plan(
    images: Path,
    capture_sha256: str,
    media: Path,
    receipt: str,
    *,
    state_spec_sha256: str | None = None,
    root: Path | None = None,
    stock_suffix: bool = False,
) -> bytes:
    """Use independently retained pins, never a new capture of the installed system."""
    geometry, target, stock, context = capture(images, capture_sha256)
    if stock_suffix and (root is None or state_spec_sha256 is None):
        raise ValueError("stock suffix requires a guarded pair")
    paired = regular(media / "boot.img", len(stock))
    path = media / "state.spec"
    raw = regular(path, 256)
    spec = b""
    if raw.startswith(MARKER) or state_spec_sha256 is not None or root is not None:
        state = parse(raw)
        if (
            root is None
            or state_spec_sha256 is None
            or state.prefix is None
            or state.prefix > target.state_bytes
            or state_spec_sha256 != sha(raw).hex()
        ):
            raise ValueError("guarded return requires the pinned measured pair")
        if measured_media(media):
            if not stock_suffix:
                raise ValueError("measured selection requires full boot delivery")
            inspect_selected(media, root, paired, raw, state_spec_sha256)
        elif (
            reuse(root, path, state_spec_sha256) != raw
            or embedded(media, "state.spec") != raw
            or embedded(media, "root.spec")
            != f"btrfs\n{root.stat().st_size}\n{file_hash(root)}\n5\n".encode()
        ):
            raise ValueError("guarded return requires the pinned measured pair")
        else:
            require_guarded_init(embedded(media, "init"))
        if regular(media / "boot.img", len(stock)) != paired:
            raise ValueError("paired boot changed")
        spec = raw
        identity = bytes.fromhex(state.identity)
    else:
        identity = uuid.UUID(raw.decode("ascii").splitlines()[0]).bytes
    if (
        not paired.startswith(b"ANDROID!")
        or len(paired) % 4096
        or paired == stock[: len(paired)]
    ):
        raise ValueError("invalid paired boot")
    full = paired + stock[len(paired) :]
    original = installation(full if stock_suffix else paired, geometry, identity, spec)
    if sha(original).hex() != receipt:
        raise ValueError("wrong final boot installation receipt")
    current = sha(full)
    return (
        HEADER.pack(
            b"FRICOR02" if spec else b"FRICOR01", 1, len(stock), sha(geometry), identity
        )
        + chunks(stock)
        + current
        + context
        + spec
    )


def main() -> None:
    os.umask(0o077)
    cli = argparse.ArgumentParser(description=__doc__)
    actions = cli.add_subparsers(dest="command", required=True)
    prepare = actions.add_parser("prepare")
    feed = actions.add_parser("feed")
    for cmd in (prepare, feed):
        for name in ("images", "media", "installer"):
            cmd.add_argument("--" + name, type=Path, required=True)
        cmd.add_argument("--capture-sha256", required=True)
        cmd.add_argument("--boot-receipt", required=True)
        cmd.add_argument(
            "--stock-suffix",
            action="store_true",
            help="reconstruct a guarded boot_update.py full-partition installation",
        )
        cmd.add_argument("--state-spec-sha256")
        cmd.add_argument("--root", type=Path)
    prepare.add_argument("--bundle", type=Path, required=True)
    prepare.add_argument("--init", type=Path, required=True)
    feed.add_argument(
        "--acm",
        type=Path,
        required=True,
        help="selected path or - to read it after preflight",
    )
    a = cli.parse_args()
    raw = restore_plan(
        a.images,
        a.capture_sha256,
        a.media,
        a.boot_receipt,
        state_spec_sha256=a.state_spec_sha256,
        root=a.root,
        stock_suffix=a.stock_suffix,
    )
    if a.command == "prepare":
        package(a.bundle, a.init, a.installer, raw)
    else:
        acm = a.acm
        if acm == Path("-"):
            print("Ready for boot return: enter the new ACM path", flush=True)
            line = sys.stdin.readline()
            if not line.endswith("\n"):
                cli.error("expected one ACM path terminated by a newline on stdin")
            line = line.rstrip("\r\n")
            if not line.strip() or line == "-" or "\0" in line:
                cli.error("expected one ACM path on stdin")
            acm = Path(line)
        transfer(
            acm,
            a.installer,
            a.images / "boot.img",
            True,
            restore_plan=raw,
            state_spec_sha256=a.state_spec_sha256,
        )


if __name__ == "__main__":
    main()
