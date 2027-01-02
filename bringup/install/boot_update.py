# SPDX-License-Identifier: MIT
"""Prepare or feed a guarded boot repack with the exact captured stock suffix."""

import argparse
import os
from pathlib import Path
import stat
import sys

import boot_selection
import installer
from installer import sha
from provision import embedded
from restore import LIMITS, capture, installation, regular
from state_spec import parse


def delivery(a: argparse.Namespace) -> tuple[bytes, bytes]:
    boot_selection.validate(a)
    geometry, target, stock, _ = capture(a.images, a.capture_sha256)
    if sha(geometry).hex() != a.geometry_sha256:
        raise ValueError("wrong original geometry")
    # Inspect only the canonical image. Its Android header excludes stock bytes.
    boot = regular(a.media / "boot.img", len(stock))
    spec = regular(a.media / "state.spec", 256)
    identity = bytes.fromhex(parse(spec).identity)
    if getattr(a, "selection", None) is not None:
        boot_selection.inspect_pair(a, boot, spec, target)
        canonical = installer.plan(
            a.media / "boot.img", True, geometry, identity, spec=spec
        )
    else:
        canonical = installer.inspected_plan(
            a.media,
            a.root,
            a.images / "geometry.txt",
            True,
            state_spec_sha256=a.state_spec_sha256,
        )
    if (
        sha(boot).hex() != a.boot_sha256
        or boot == stock[: len(boot)]
        or installation(boot, geometry, identity, spec) != canonical
    ):
        raise ValueError("wrong canonical boot or pairing")
    full = boot + stock[len(boot) :]
    return full, installation(full, geometry, identity, spec)


def run(a: argparse.Namespace) -> None:
    boot_selection.validate(a)
    kit = a.installer
    payload = kit / "boot.payload"
    sources: list[Path] = [
        a.root,
        a.images / "geometry.txt",
        a.images / "installed.json",
        *(a.images / f"{role}.img" for role in LIMITS),
        *(a.media / name for name in ("boot.img", "initramfs.gz", "state.spec")),
    ]
    if getattr(a, "selection", None) is None:
        sources.append(a.media / "state.ext4")
    elif a.selection == "delivered":
        sources.extend(
            [
                a.media / "measured-root.spec",
                a.original_root,
                *(
                    a.original_media / name
                    for name in ("boot.img", "initramfs.gz", "state.spec")
                ),
            ]
        )
    if a.command == "feed":
        sources.extend(
            kit / name
            for name in (
                "boot.img",
                "initramfs.gz",
                "install.plan",
                "install.key",
                "boot.payload",
            )
        )

    def snapshot() -> list[tuple[int, int, int, int]]:
        result: list[tuple[int, int, int, int]] = []
        for path in sources:
            s = path.lstat()
            if not stat.S_ISREG(s.st_mode):
                raise ValueError("expected regular update inputs")
            result.append((s.st_dev, s.st_ino, s.st_size, s.st_ctime_ns))
        return result

    before = snapshot()

    def unchanged() -> None:
        if snapshot() != before:
            raise ValueError("boot update inputs changed")

    full, raw = delivery(a)
    unchanged()
    if a.command == "prepare":
        installer.package(a.bundle, a.init, kit, raw)
        with payload.open("xb") as out:
            out.write(full)
        print("Planned boot update:", len(full), "bytes; plan SHA-256:", sha(raw).hex())
        return

    key = regular(kit / "install.key", 32)
    if (
        len(key) != 32
        or regular(payload, len(full)) != full
        or regular(kit / "install.plan", len(raw)) != raw
        or embedded(kit, "install.plan") != raw
        or embedded(kit, "install.key") != key
    ):
        raise ValueError("wrong boot update payload or installer")
    unchanged()
    endpoint = a.acm
    if endpoint == "-":
        print("Ready for boot update: enter the new ACM path", flush=True)
        line = sys.stdin.readline()
        if not line.endswith("\n"):
            raise ValueError("expected a newline-terminated ACM path")
        endpoint = line.removesuffix("\n").removesuffix("\r")
    if not endpoint.strip() or endpoint == "-" or any(c in endpoint for c in "\r\n\0"):
        raise ValueError("expected one ACM path")
    acm = Path(endpoint)
    unchanged()
    if not stat.S_ISCHR(acm.stat().st_mode):
        raise ValueError("expected an ACM character device")
    installer._deliver(
        acm,
        payload,
        raw,
        key,
        boot=True,
        restore=False,
        state_spec_sha256=a.state_spec_sha256,
        before_write=unchanged,
    )


DELIVERED_ADVICE = (
    "For --selection delivered: Changes to the old generation after publication, "
    "including Wi-Fi settings, won't copy to the new generation automatically. "
    "Migrated profiles cannot guarantee connectivity. Steam may need internet "
    "access before it can show Wi-Fi setup. If an online update fails, restore "
    "connectivity before retrying."
)


def main() -> None:
    os.umask(0o077)
    cli = argparse.ArgumentParser(description=__doc__)
    actions = cli.add_subparsers(dest="command", required=True)
    prepare = actions.add_parser("prepare", allow_abbrev=False, epilog=DELIVERED_ADVICE)
    feed = actions.add_parser("feed", allow_abbrev=False)
    for cmd in (prepare, feed):
        boot_selection.options(cmd)
        for name in ("images", "media", "root", "installer"):
            cmd.add_argument("--" + name, type=Path, required=True)
        for name in ("capture", "geometry", "state-spec", "boot"):
            cmd.add_argument("--" + name + "-sha256", required=True)
    prepare.add_argument("--bundle", type=Path, required=True)
    prepare.add_argument("--init", type=Path, required=True)
    feed.add_argument("--replace-boot", action="store_true", required=True)
    feed.add_argument("--acm", required=True, help="selected path or - after preflight")
    args = cli.parse_args()
    if args.command == "prepare" and args.selection == "delivered":
        print(DELIVERED_ADVICE, file=sys.stderr)
    run(args)


if __name__ == "__main__":
    main()
