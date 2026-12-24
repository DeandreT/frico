# SPDX-License-Identifier: MIT
"""Opt-in end-to-end test of the owner CLI with a fake GPT and real Btrfs."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from frico_vm.ext4_root import _import_frico_target
from frico_vm.guest_compose_btrfs import MIB, BtrfsReport, private_work_dir
from target.tests.fixtures import build_arch_pkg

from tests.guest_compose_btrfs_fixture import FIXTURE_BYTES, make_fixture

OFFSET = MIB
GPT_BYTES = 160 * MIB
PARTITION_NAME = "demo-system"
REPO = Path(__file__).resolve().parents[2]


def file_digest(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as reader:
        for block in iter(lambda: reader.read(MIB), b""):
            digest.update(block)
    return digest.hexdigest()


def make_gpt(output: Path, volume: Path) -> None:
    with output.open("xb") as disk:
        disk.truncate(GPT_BYTES)
    scheme = (
        "label: gpt\nunit: sectors\n"
        f'start={OFFSET // 512}, size={FIXTURE_BYTES // 512}, type=linux, name="{PARTITION_NAME}"\n'
    )
    subprocess.run(
        [
            "/usr/bin/sfdisk",
            "--quiet",
            "--no-reread",
            "--no-tell-kernel",
            "--sector-size",
            "512",
            str(output),
        ],
        input=scheme,
        text=True,
        capture_output=True,
        check=True,
        timeout=15,
    )
    with output.open("r+b") as disk, volume.open("rb") as reader:
        disk.seek(OFFSET)
        for block in iter(lambda: reader.read(MIB), b""):
            if block.count(0) == len(block):
                disk.seek(len(block), os.SEEK_CUR)
            elif disk.write(block) != len(block):
                raise OSError("short synthetic image write")
        if disk.tell() != OFFSET + FIXTURE_BYTES:
            raise ValueError("synthetic fixture length changed")


def check_mixed_fixture(volume: Path) -> dict[str, int | str | bool]:
    """Read back public format information from the synthetic file without mounting it."""
    tool = ["/usr/bin/btrfs", "inspect-internal"]
    superblock = subprocess.run(
        [*tool, "dump-super", str(volume)],
        env={"LC_ALL": "C"},
        capture_output=True,
        text=True,
        check=True,
        timeout=10,
    ).stdout
    keys = (
        "sectorsize",
        "nodesize",
        "num_devices",
        "csum_type",
        "compat_flags",
        "compat_ro_flags",
        "incompat_flags",
    )
    fields: dict[str, int] = {}
    for key in keys:
        match = re.search(rf"(?m)^{key}[ \t]+(\S+)", superblock)
        if match is None:
            raise RuntimeError(f"Synthetic Btrfs fixture is missing {key}")
        fields[key] = int(match[1], 0)
    # BTRFS_FEATURE_INCOMPAT_MIXED_GROUPS is bit 2 in the public Btrfs UAPI.
    if (
        fields["sectorsize"],
        fields["nodesize"],
        fields["num_devices"],
        fields["csum_type"],
    ) != (4096, 4096, 1, 0) or not fields["incompat_flags"] & (1 << 2):
        raise RuntimeError(
            "Synthetic fixture is not 4K/4K single-device mixed Btrfs with CRC32C"
        )
    chunks = subprocess.run(
        [*tool, "dump-tree", "-t", "chunk", str(volume)],
        env={"LC_ALL": "C"},
        capture_output=True,
        text=True,
        check=True,
        timeout=10,
    ).stdout
    flags = re.findall(r"(?m)^[^\n]*\btype[ \t]+([A-Z0-9|_]+)", chunks)
    if not any({"DATA", "METADATA"} <= set(entry.split("|")) for entry in flags):
        raise RuntimeError("Synthetic fixture has no actual mixed data/metadata chunk")
    return {
        "sectorsize": fields["sectorsize"],
        "nodesize": fields["nodesize"],
        "num_devices": fields["num_devices"],
        "checksum": "crc32c",
        "mixed_data_metadata_chunk": True,
        "compat_flags": hex(fields["compat_flags"]),
        "compat_ro_flags": hex(fields["compat_ro_flags"]),
        "incompat_flags": hex(fields["incompat_flags"]),
    }


def make_verified_stage(root: Path, relative: str) -> Path:
    """Create and stage one license-cleared, locally generated fixture package."""
    catalog, stager, _ = _import_frico_target()
    package_name = "frico-compose-fixture"
    packages = root / "packages"
    stage = root / "target"
    path, pin = build_arch_pkg(
        packages / f"{package_name}-1.0-1-any.pkg.tar.gz",
        pkgname=package_name,
        arch="any",
        licenses=["MIT"],
        entries=[
            {"name": relative, "data": b"inert synthetic target bytes", "mode": 0o644},
            {
                "name": str(Path(relative).with_name("inert-link")),
                "kind": "symlink",
                "target": Path(relative).name,
            },
        ],
    )
    work = root / "stage-work"
    work.mkdir(mode=0o700)
    stager.stage_pico4_target(
        packages,
        stage,
        work_dir=work,
        selections_override=[
            catalog.PackageSelection(
                pkgname=package_name,
                filename=path.name,
                sha256=pin,
                repo_layer="synthetic",
                arch="any",
                upstream_license="MIT",
                subsystem="fixture",
                purpose="Inert Btrfs composition test target",
                allow_exact=(relative, str(Path(relative).with_name("inert-link"))),
                required_paths=(relative,),
            )
        ],
    )
    return stage


def invoke(
    options: dict[str, str],
    *,
    expected_rc: int,
    expected_error: str | None = None,
    metadata_fixture: bool = False,
) -> BtrfsReport:
    command = [sys.executable, "-B", "-m", "frico_vm.guest_compose_btrfs_launcher"]
    for key, value in options.items():
        command.extend((f"--{key}", value))
    if metadata_fixture:
        command.append("--metadata-fixture")
    proc = subprocess.run(
        command,
        cwd=REPO,
        env={
            **os.environ,
            "PYTHONPATH": str(REPO / "vm"),
            "PYTHONDONTWRITEBYTECODE": "1",
        },
        capture_output=True,
        text=True,
        check=False,
        timeout=75,
    )
    if proc.returncode != expected_rc or proc.stderr:
        raise RuntimeError(
            f"Unexpected owner CLI exit {proc.returncode}: {proc.stdout}"
        )
    if any(value in proc.stdout for value in options.values() if value.startswith("/")):
        raise RuntimeError("Owner CLI disclosed a private input path")
    report: BtrfsReport = json.loads(proc.stdout)
    if report.get("error") != expected_error:
        raise RuntimeError(f"Unexpected owner CLI result: {report}")
    return report


def qualify(root: Path, options: dict[str, str], *, positive_only: bool) -> None:
    system = root / "system"
    system.mkdir(mode=0o700)
    raw = make_fixture(system, "mixed")
    print(
        "Synthetic Btrfs geometry:",
        json.dumps(check_mixed_fixture(raw), sort_keys=True),
        flush=True,
    )
    disk = root / "fabricated.img"
    make_gpt(disk, raw)
    target = make_verified_stage(root / "positive", "usr/bin/inert")
    image_pin, volume_pin = file_digest(disk), file_digest(raw)
    target_pin = file_digest(target / "manifest.json")
    options.update(
        {
            "image": str(disk),
            "image-sha256": image_pin,
            "partition-name": PARTITION_NAME,
            "partition-offset-bytes": str(OFFSET),
            "volume-bytes": str(FIXTURE_BYTES),
            "volume-sha256": volume_pin,
            "subvolid": "5",
            "target-stage": str(target),
            "target-manifest-sha256": target_pin,
            "selector-timeout": "25",
            "guest-timeout": "35",
        }
    )
    if not positive_only:
        check_pin_refusals(options)

    report = invoke(options, expected_rc=0, metadata_fixture=True)
    if not (
        report["passed"]
        and report["clean_shutdown"]
        and report["system_byte_identical"]
        and report["volume_sha256"] == volume_pin
        and report["subvolid"] == 5
        and report["synthetic_metadata_checked"]
        and report["lower_and_merge_writes_refused"]
        and report["target_leaves_checked"] >= 2
        and report["system_directories_checked"] >= 2
    ):
        raise RuntimeError(f"Incomplete integrated guest proof: {report}")
    print(f"Synthetic GPT source SHA-256 {image_pin}", flush=True)
    print("Owner CLI composition:", json.dumps(report, sort_keys=True), flush=True)
    if not positive_only:
        check_target_refusals(root, target, options)
    if file_digest(disk) != image_pin or file_digest(raw) != volume_pin:
        raise RuntimeError("Synthetic original or raw partition changed")


def check_pin_refusals(options: dict[str, str]) -> None:
    for key, expected in (
        ("selector-sha256", "selector_pin"),
        ("image-sha256", "selector_failed"),
        ("volume-sha256", "handoff_pin"),
        ("target-manifest-sha256", "target_manifest_pin"),
    ):
        refused = invoke(
            {**options, key: "0" * 64}, expected_rc=2, expected_error=expected
        )
        if refused["qemu_started"] or refused["passed"]:
            raise RuntimeError(f"{expected}: QEMU must not start")
        print(f"Refused {expected} before QEMU", flush=True)


def check_target_refusals(root: Path, target: Path, options: dict[str, str]) -> None:
    conflict = make_verified_stage(root / "conflict", "usr/frico-fixture/data")
    refused = invoke(
        {
            **options,
            "target-stage": str(conflict),
            "target-manifest-sha256": file_digest(conflict / "manifest.json"),
        },
        expected_rc=2,
        expected_error="qemu_guest_failed",
    )
    if not (
        refused["guest_result"] == "leaf_overlap"
        and refused["clean_shutdown"]
        and refused["system_byte_identical"]
    ):
        raise RuntimeError(f"Unconfirmed integrated leaf conflict: {refused}")
    print("Refused leaf_overlap with unchanged bytes and clean shutdown", flush=True)

    (target / "overlay/usr/bin/inert").write_bytes(b"mutation")
    refused = invoke(options, expected_rc=2, expected_error="target_verification")
    if refused["qemu_started"] or refused["passed"]:
        raise RuntimeError("A modified target must be refused before QEMU")
    print(
        "Refused modified target with the original manifest pin before QEMU", flush=True
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--selector", required=True, type=Path)
    parser.add_argument("--selector-sha256", required=True)
    parser.add_argument("--kernel", required=True, type=Path)
    parser.add_argument("--init", required=True, type=Path)
    parser.add_argument("--init-sha256", required=True)
    parser.add_argument("--work-dir", required=True, type=Path)
    parser.add_argument(
        "--positive-only",
        action="store_true",
        help="run only the mixed-volume success case",
    )
    args = parser.parse_args()
    work = private_work_dir(args.work_dir)
    options = {
        "selector": str(args.selector.absolute()),
        "selector-sha256": args.selector_sha256,
        "kernel": str(args.kernel.absolute()),
        "init": str(args.init.absolute()),
        "init-sha256": args.init_sha256,
        "work-dir": str(work),
    }
    with tempfile.TemporaryDirectory(prefix="compose-wired-fixture-", dir=work) as temp:
        qualify(Path(temp), options, positive_only=args.positive_only)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
