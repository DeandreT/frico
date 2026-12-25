#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Build a separate QEMU-only dummy_hcd fixture kernel; never run QEMU."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tarfile
import tempfile
from typing import TypedDict
import zlib

_BOARD_DIR = str(Path(__file__).resolve().parents[2] / "board")
if _BOARD_DIR not in sys.path:
    sys.path.insert(0, _BOARD_DIR)

from frico_board.kbuild import (
    _assert_arm64_le_4k_image,
    _parse_arm64_image_bytes,
    build_sandbox_command,
)
from frico_board.kconfig import parse_kconfig_text
from phoenix_kernel import COMMIT, LLVM, digest, extract_source, read_member, require

PROFILE = "frico-virt-usb-test"
FRAGMENT = Path(__file__).resolve().with_name("virt-usb-fixture.config")
RECORD = "artifacts.json"
LIMITS = {"Image": 64 * 1024 * 1024, "config": 512 * 1024, RECORD: 16 * 1024}


class VirtUsbAuditReport(TypedDict):
    verified: bool
    fixture_only: bool
    profile: str
    source_commit: str
    sha256: dict[str, str]
    sizes: dict[str, int]


def audit_config(data: bytes) -> None:
    cfg = parse_kconfig_text(data.decode("utf-8"))
    require(
        cfg.evidence_kind == "resolved-dotconfig"
        and cfg.arch == "arm64"
        and cfg.kernel_version == "7.2.0"
        and cfg.get("CONFIG_ARM64") == "y"
        and cfg.get("CONFIG_CC_IS_CLANG") == "y"
        and cfg.get_int("CONFIG_CLANG_VERSION") == 210108,
        "expected an LLVM 21.1.8-resolved ARM64 Linux 7.2.0 config",
    )
    wanted = parse_kconfig_text(FRAGMENT.read_text(encoding="utf-8"))
    differences = sorted(
        name for name, entry in wanted.entries.items() if cfg.get(name) != entry.value
    )
    require(
        not differences, f"fixture config policy mismatch: {', '.join(differences)}"
    )
    require(
        cfg.is_explicitly_disabled("CONFIG_BLOCK"),
        "CONFIG_BLOCK must explicitly be off",
    )
    require(
        not any(entry.value == "m" for entry in cfg.entries.values()),
        "fixture must contain no loadable modules",
    )
    controllers = sorted(
        name
        for name, entry in cfg.entries.items()
        if name.startswith("CONFIG_USB_")
        and name.endswith(("_HCD", "_UDC", "_UDC_PLAT"))
        and name not in ("CONFIG_USB_DUMMY_HCD", "CONFIG_USB_ARCH_HAS_HCD")
        and entry.value == "y"
    )
    require(
        not controllers,
        f"fixture must not support real controllers: {', '.join(controllers)}",
    )


def verify_payloads(image: bytes, config: bytes) -> VirtUsbAuditReport:
    audit_config(config)
    info = _parse_arm64_image_bytes(image, "Image")
    _assert_arm64_le_4k_image(info)
    require(
        len(image) <= info["image_size_bytes"] <= LIMITS["Image"]
        and str(info["banner"]).startswith(f"Linux version 7.2.0-{PROFILE} "),
        "unexpected kernel footprint or missing fixture-only kernel version",
    )
    start = image.find(b"IKCFG_ST")
    end = image.find(b"IKCFG_ED", start + 8)
    require(0 <= start < end, "fixture Image does not embed its config")
    config_zip = zlib.decompressobj(wbits=31)
    embedded = config_zip.decompress(image[start + 8 : end], LIMITS["config"] + 1)
    require(
        config_zip.eof and not config_zip.unused_data and embedded == config,
        "fixture Image embedded config does not equal config",
    )
    return {
        "verified": True,
        "fixture_only": True,
        "profile": PROFILE,
        "source_commit": COMMIT,
        "sha256": {"Image": digest(image), "config": digest(config)},
        "sizes": {"Image": len(image), "config": len(config)},
    }


def audit_fixture(bundle: Path) -> VirtUsbAuditReport:
    directory_fd = os.open(bundle, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        require(
            set(os.listdir(directory_fd)) == set(LIMITS),
            "unexpected fixture bundle members",
        )
        files = {
            name: read_member(directory_fd, name, limit)
            for name, limit in LIMITS.items()
        }
    finally:
        os.close(directory_fd)
    report = verify_payloads(files["Image"], files["config"])
    require(json.loads(files[RECORD]) == report, "fixture receipt mismatch")
    return report


def build(archive: Path, workspace: Path, bundle: Path, jobs: int) -> None:
    require(1 <= jobs <= 4, "jobs must be between 1 and 4")
    require(
        not bundle.exists() and not bundle.is_symlink(),
        "fixture bundle path already exists",
    )
    require(
        workspace.is_dir()
        and workspace.stat().st_uid == os.getuid()
        and stat.S_IMODE(workspace.stat().st_mode) == 0o700,
        "fixture workspace must be an owned, private 0700 directory",
    )
    with tempfile.TemporaryDirectory(prefix="usb-fixture-", dir=workspace) as temporary:
        work = Path(temporary)
        extract_source(archive, work)
        tree = work / f"linux-{COMMIT}"
        output = work / "output"
        output.mkdir(mode=0o700)
        make = [
            "/usr/bin/make",
            "-C",
            "/src",
            "O=/build",
            "ARCH=arm64",
            f"LLVM={LLVM}/bin/",
            f"-j{jobs}",
            "KBUILD_BUILD_USER=frico",
            "KBUILD_BUILD_HOST=virt-usb-test",
            f"KBUILD_BUILD_VERSION={COMMIT[:12]}",
            "KBUILD_BUILD_TIMESTAMP=Thu Dec 10 15:23:24 UTC 2026",
            "KCFLAGS=-ffile-prefix-map=/src/= -ffile-prefix-map=/build/=",
            "KAFLAGS=-ffile-prefix-map=/src/= -ffile-prefix-map=/build/=",
        ]
        configure = build_sandbox_command(
            tree,
            output,
            [*make, "KCONFIG_ALLCONFIG=/frico-inputs/virt.config", "allnoconfig"],
            ro_extra_binds={"/frico-inputs/virt.config": FRAGMENT},
        )
        subprocess.run(configure, check=True)
        config = (output / ".config").read_bytes()
        audit_config(config)
        subprocess.run(
            build_sandbox_command(tree, output, [*make, "Image"]), check=True
        )
        require(
            (output / ".config").read_bytes() == config,
            "Kbuild changed the audited fixture config",
        )
        image = (output / "arch/arm64/boot/Image").read_bytes()
        require(len(image) <= LIMITS["Image"], "fixture Image is too large")
        report = verify_payloads(image, config)
        bundle.mkdir(mode=0o700)
        try:
            for name, data in (
                ("Image", image),
                ("config", config),
                (
                    RECORD,
                    (json.dumps(report, indent=2, sort_keys=True) + "\n").encode(
                        "utf-8"
                    ),
                ),
            ):
                with (bundle / name).open("xb") as artifact:
                    artifact.write(data)
                (bundle / name).chmod(0o600)
        except OSError:
            for name in LIMITS:
                (bundle / name).unlink(missing_ok=True)
            bundle.rmdir()
            raise


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Build/audit the separate ARM64 virt dummy USB test kernel."
    )
    sub = parser.add_subparsers(dest="command", required=True)
    audit_parser = sub.add_parser("audit")
    audit_parser.add_argument("--bundle", type=Path, required=True)
    build_parser = sub.add_parser("build")
    build_parser.add_argument("--source-archive", type=Path, required=True)
    build_parser.add_argument("--workspace", type=Path, required=True)
    build_parser.add_argument("--bundle", type=Path, required=True)
    build_parser.add_argument("--jobs", type=int, default=2)
    args = parser.parse_args()
    try:
        if args.command == "build":
            build(args.source_archive, args.workspace, args.bundle, args.jobs)
        print(json.dumps(audit_fixture(args.bundle), sort_keys=True))
    except (
        ValueError,
        OSError,
        RuntimeError,
        EOFError,
        zlib.error,
        tarfile.TarError,
        subprocess.CalledProcessError,
    ) as exc:
        print(f"virt-usb-fixture: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
