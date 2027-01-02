#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Build and audit the opt-in full-board Phoenix compat-input candidate kernel.

Applies the segregated GPL-2.0-only patch series in ``compat-input-gpl/`` onto
the pinned ``overpressure/linux`` ``phoenix/7.2-15`` source archive while
keeping ``CONFIG_COMPAT=n`` and leaving released production pins untouched.
"""

from __future__ import annotations

import argparse
import gzip
import io
import itertools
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

HERE = Path(__file__).resolve().parent
_BOARD_DIR = str(HERE.parents[1] / "board")
if _BOARD_DIR not in sys.path:
    sys.path.insert(0, _BOARD_DIR)

from frico_board.audit import audit_board
from frico_board.fdt import parse_dtb_bytes
from frico_board.kbuild import (
    DEFAULT_BASE_DEFCONFIG_REL,
    DEFAULT_COMMUNITY_FRAGMENT_REL,
    DEFAULT_DTB_TARGET,
    KbuildError,
    _assert_arm64_le_4k_image,
    _parse_arm64_image_bytes,
    plan_kernel_build,
    verify_config_fragment_applied,
)
from frico_board.kconfig import KernelConfig, parse_kconfig_text
from phoenix_kernel import (
    COMMIT,
    LLVM,
    TAG,
    AuditError,
    digest,
    extract_source,
    read_member,
    require,
)

PROFILE = "pico4-compat-input"
LOCALVERSION = f"-{PROFILE}"
KERNEL_RELEASE = f"7.2.0-{PROFILE}"
PATCH_DIR = HERE / "compat-input-gpl"
FRAGMENT = HERE / "compat-input-candidate.config"
DT_NAME = "sm8250-pico4-phoenix.dtb"
RELEASE_DTB_SHA256 = "d084fcacf2960c4ba52f7479c530b2f073efa57dadd421e19fea1e0d01466e69"
EXPECTED_BOARD_AUDIT_STATUS = "board-artifacts-aligned-pending-hardware-gates"
RECORD = "artifacts.json"

PATCH_SERIES: tuple[tuple[str, str], ...] = (
    (
        "0001-input-zero-ff-effect-before-compat-copy.patch",
        "5d50aaf61ad766e9fa07d70ae5aac0eca2a41ebee464648e06d68f7d1075e498",
    ),
    (
        "0002-input-evdev-propagate-eviocsff-copy-errors.patch",
        "93cad74b008efb10f1d6fb0799410a2d164691e2169fa9945ce66722bb50d993",
    ),
    (
        "0003-input-enable-compat-input-under-64bit-and-reset-on-exec.patch",
        "40827616200434b49fdb3a0354141b8d9cd39f8743197b8840df92f6486fd710",
    ),
)

ALLOWED_PATCH_TARGETS = frozenset(
    {
        "drivers/input/evdev.c",
        "drivers/input/input-compat.c",
        "drivers/input/input-compat.h",
        "fs/exec.c",
    }
)

REQUIRED_INPUT_SYMBOLS: tuple[str, ...] = (
    "CONFIG_INPUT",
    "CONFIG_INPUT_EVDEV",
    "CONFIG_INPUT_UINPUT",
    "CONFIG_INPUT_FF_MEMLESS",
)

REQUIRED_COMMUNITY_DRIVERS: tuple[str, ...] = (
    "CONFIG_DRM_PANEL_PICO4_LS026B3SA",
    "CONFIG_VIDEO_PICO4_OV7251",
    "CONFIG_VIDEO_PICO4_IMX471",
    "CONFIG_BATTERY_PICO4_PM8150B",
    "CONFIG_SND_SOC_QDSP6_ROUTING",
)

LIMITS: dict[str, int] = {
    "Image": 200 * 1024 * 1024,
    "Image.gz": 64 * 1024 * 1024,
    DT_NAME: 4 * 1024 * 1024,
    "config": 512 * 1024,
    "version": 128,
    RECORD: 16 * 1024,
}
_PATCH_MAX_BYTES = 128 * 1024


class PatchRecord(TypedDict):
    name: str
    sha256: str
    license: str
    targets: list[str]


class CandidateAuditReport(TypedDict):
    verified: bool
    profile: str
    kernel_release: str
    source_commit: str
    source_tag: str
    config_compat: bool
    config_64bit: bool
    board_audit_status: str
    dtb_matches_release_pin: bool
    physical_validation: bool
    patch_series: list[PatchRecord]
    sha256: dict[str, str]
    sizes: dict[str, int]
    kernel_footprint_bytes: int
    kernel_text_offset: int


def _patch_targets(patch_text: str, name: str) -> list[str]:
    targets: set[str] = set()
    for line in patch_text.splitlines():
        if line.startswith("--- a/"):
            rel = line.removeprefix("--- a/").split("\t", 1)[0]
        elif line.startswith("+++ b/"):
            rel = line.removeprefix("+++ b/").split("\t", 1)[0]
        else:
            continue
        require(
            rel in ALLOWED_PATCH_TARGETS,
            f"patch {name} touches unapproved kernel path: {rel}",
        )
        targets.add(rel)
    require(bool(targets), f"patch {name} has no recognized unified diff targets")
    return sorted(targets)


def verify_patch_series(patch_dir: Path = PATCH_DIR) -> list[PatchRecord]:
    """Verify the segregated GPL-2.0-only patch files against pinned SHA-256 digests."""
    dir_fd = os.open(patch_dir, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        present_patches = sorted(
            name for name in os.listdir(dir_fd) if name.endswith(".patch")
        )
        expected_names = [name for name, _ in PATCH_SERIES]
        require(
            present_patches == expected_names,
            f"unexpected patch set in {patch_dir}: {present_patches!r}",
        )
        records: list[PatchRecord] = []
        for name, expected_sha in PATCH_SERIES:
            raw = read_member(dir_fd, name, _PATCH_MAX_BYTES)
            actual_sha = digest(raw)
            require(
                actual_sha == expected_sha,
                f"patch digest mismatch for {name}: got {actual_sha}",
            )
            text = raw.decode("utf-8")
            require(
                "SPDX-License-Identifier: GPL-2.0-only" in text,
                f"patch {name} must declare SPDX-License-Identifier: GPL-2.0-only",
            )
            records.append(
                {
                    "name": name,
                    "sha256": actual_sha,
                    "license": "GPL-2.0-only",
                    "targets": _patch_targets(text, name),
                }
            )
        return records
    finally:
        os.close(dir_fd)


def _verify_patched_tree_invariants(tree: Path) -> None:
    input_compat_h = (tree / "drivers/input/input-compat.h").read_text(encoding="utf-8")
    input_compat_c = (tree / "drivers/input/input-compat.c").read_text(encoding="utf-8")
    evdev_c = (tree / "drivers/input/evdev.c").read_text(encoding="utf-8")
    exec_c = (tree / "fs/exec.c").read_text(encoding="utf-8")

    require(
        "#if defined(CONFIG_COMPAT) || defined(CONFIG_64BIT)" in input_compat_h
        and "#include <linux/sched.h>" in input_compat_h,
        "patched input-compat.h missing CONFIG_64BIT compat guard or sched.h",
    )
    require(
        "#if defined(CONFIG_COMPAT) || defined(CONFIG_64BIT)" in input_compat_c
        and "memset(effect, 0, sizeof(*effect));" in input_compat_c,
        "patched input-compat.c missing CONFIG_64BIT guard or ff_effect zero-init",
    )
    bits_idx = input_compat_c.find("int input_bits_to_string(")
    require(
        bits_idx > 0
        and "compat_input" not in input_compat_c[bits_idx:]
        and "#ifdef CONFIG_COMPAT" in input_compat_c[:bits_idx].splitlines()[-4:],
        "input_bits_to_string must remain gated only on CONFIG_COMPAT",
    )
    require(
        "#if defined(CONFIG_COMPAT) || defined(CONFIG_64BIT)" in evdev_c
        and "error = input_ff_effect_from_user(p, size, &effect);" in evdev_c
        and "return evdev_ioctl_handler(file, cmd, (void __user *)arg,\n\t\t\t\t   current->compat_input);"
        in evdev_c,
        "patched evdev.c missing expected compat_mode, bitmask, or EVIOCSFF fixes",
    )
    pnr_idx = exec_c.find("bprm->point_of_no_return = true;")
    reset_idx = exec_c.find("me->compat_input = false;")
    require(
        0 < pnr_idx < reset_idx,
        "patched fs/exec.c must reset compat_input after point_of_no_return",
    )


def apply_patch_series(tree: Path, patch_dir: Path = PATCH_DIR) -> list[PatchRecord]:
    """Apply the verified GPL-2.0-only patch series with zero fuzz onto an extracted tree."""
    records = verify_patch_series(patch_dir)
    for item in records:
        patch_path = patch_dir / item["name"]
        result = subprocess.run(
            [
                "/usr/bin/patch",
                "--batch",
                "--forward",
                "--fuzz=0",
                "--no-backup-if-mismatch",
                "-p1",
                "-d",
                str(tree),
                "-i",
                str(patch_path),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        require(
            result.returncode == 0,
            f"patch {item['name']} failed: {(result.stderr or result.stdout).strip()}",
        )
        combined = f"{result.stdout}\n{result.stderr}".lower()
        require(
            "fuzz" not in combined and "offset" not in combined,
            f"patch {item['name']} did not apply cleanly at zero fuzz/offset: {combined.strip()}",
        )
    _verify_patched_tree_invariants(tree)
    return records


def audit_config(data: bytes) -> KernelConfig:
    """Strictly verify the resolved full-board candidate .config with CONFIG_COMPAT=n."""
    cfg = parse_kconfig_text(data.decode("utf-8"))
    require(
        cfg.evidence_kind == "resolved-dotconfig"
        and cfg.arch == "arm64"
        and cfg.kernel_version == "7.2.0"
        and cfg.get("CONFIG_ARM64") == "y"
        and cfg.get("CONFIG_64BIT") == "y"
        and cfg.get("CONFIG_CC_IS_CLANG") == "y"
        and cfg.get_int("CONFIG_CLANG_VERSION") == 210108,
        "expected an LLVM 21.1.8-resolved 64-bit ARM64 Linux 7.2.0 config",
    )
    require(
        cfg.is_explicitly_disabled("CONFIG_COMPAT"),
        "candidate must keep CONFIG_COMPAT explicitly disabled",
    )
    require(
        cfg.get("CONFIG_LOCALVERSION") == f'"{LOCALVERSION}"'
        and cfg.is_explicitly_disabled("CONFIG_LOCALVERSION_AUTO"),
        f"candidate must pin CONFIG_LOCALVERSION={LOCALVERSION!r} with LOCALVERSION_AUTO off",
    )
    require(
        cfg.get("CONFIG_IKCONFIG") == "y" and cfg.get("CONFIG_IKCONFIG_PROC") == "y",
        "candidate must embed IKCONFIG",
    )
    for sym in (*REQUIRED_INPUT_SYMBOLS, *REQUIRED_COMMUNITY_DRIVERS):
        require(
            cfg.get(sym) == "y",
            f"candidate missing required built-in symbol: {sym}",
        )
    wanted = parse_kconfig_text(FRAGMENT.read_text(encoding="utf-8"))
    differences = sorted(
        name for name, entry in wanted.entries.items() if cfg.get(name) != entry.value
    )
    require(
        not differences,
        f"candidate fragment policy mismatch: {', '.join(differences)}",
    )
    return cfg


def verify_payloads(
    files: dict[str, bytes],
    *,
    patch_series: list[PatchRecord] | None = None,
) -> CandidateAuditReport:
    """Verify Image, Image.gz, full-board DTB, resolved config, and version bytes."""
    patches = patch_series if patch_series is not None else verify_patch_series()
    config = files["config"]
    cfg = audit_config(config)

    dtb = files[DT_NAME]
    dtb_doc = parse_dtb_bytes(dtb, source_path=DT_NAME)
    board_report = audit_board(dtb_doc, config=cfg)
    board_status = str(board_report["overall_status"])
    require(
        board_status == EXPECTED_BOARD_AUDIT_STATUS,
        f"full-board DTB/Kconfig audit failed: {board_status}",
    )
    dtb_sha = digest(dtb)
    require(
        dtb_sha == RELEASE_DTB_SHA256,
        f"candidate DTB drifted from upstream phoenix/7.2-15 pin: {dtb_sha}",
    )

    image = files["Image"]
    header = _parse_arm64_image_bytes(image, "Image")
    _assert_arm64_le_4k_image(header)
    banner = str(header["banner"])
    require(
        len(image) <= int(header["image_size_bytes"]) <= LIMITS["Image"]
        and banner.startswith(f"Linux version {KERNEL_RELEASE} "),
        "unexpected ARM64 Image footprint or missing isolated candidate kernel version",
    )

    with gzip.GzipFile(fileobj=io.BytesIO(files["Image.gz"])) as wrapped:
        image_view = memoryview(image)
        for offset in range(0, len(image), 1024 * 1024):
            part = image_view[offset : offset + 1024 * 1024]
            require(wrapped.read(len(part)) == part, "Image.gz does not contain Image")
        require(not wrapped.read(1), "Image.gz has extra decompressed bytes")

    start = image.find(b"IKCFG_ST")
    end = image.find(b"IKCFG_ED", start + 8)
    require(0 <= start < end, "candidate Image does not embed its config")
    decompressor = zlib.decompressobj(wbits=31)
    config_in_image = decompressor.decompress(
        image[start + 8 : end], LIMITS["config"] + 1
    )
    require(
        decompressor.eof and not decompressor.unused_data and config_in_image == config,
        "candidate Image embedded config does not equal config",
    )

    require(
        files["version"] == f"{KERNEL_RELEASE}\n".encode("ascii"),
        "candidate version file does not match isolated kernel release",
    )

    return {
        "verified": True,
        "profile": PROFILE,
        "kernel_release": KERNEL_RELEASE,
        "source_commit": COMMIT,
        "source_tag": TAG,
        "config_compat": False,
        "config_64bit": True,
        "board_audit_status": board_status,
        "dtb_matches_release_pin": True,
        "physical_validation": False,
        "patch_series": patches,
        "sha256": {name: digest(data) for name, data in files.items()},
        "sizes": {name: len(data) for name, data in files.items()},
        "kernel_footprint_bytes": int(header["image_size_bytes"]),
        "kernel_text_offset": int(header["text_offset"], 16),
    }


def audit_bundle_fd(directory_fd: int) -> CandidateAuditReport:
    """Verify a caller-held candidate bundle directory without reopening its path."""
    return _audit_snapshot(directory_fd, None)[0]


def _audit_snapshot(
    directory_fd: int, manifest_sha256: str | None
) -> tuple[CandidateAuditReport, dict[str, bytes]]:
    with os.scandir(directory_fd) as entries:
        members = {entry.name for entry in itertools.islice(entries, len(LIMITS) + 1)}
    require(members == set(LIMITS), "unexpected candidate bundle members")
    files = {
        name: read_member(directory_fd, name, limit) for name, limit in LIMITS.items()
    }
    receipt = files.pop(RECORD)
    if manifest_sha256 is not None:
        require(
            digest(receipt) == manifest_sha256, "candidate manifest SHA-256 mismatch"
        )
    record = json.loads(receipt)
    require(isinstance(record, dict), "invalid candidate receipt")
    report = verify_payloads(files)
    require(record == report, "candidate receipt mismatch")
    return report, files


def pinned_payloads(bundle: Path, manifest_sha256: str) -> dict[str, bytes]:
    """Return the exact payloads audited against an independent receipt pin."""
    require(bool(manifest_sha256), "missing candidate manifest SHA-256")
    fd = os.open(bundle, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        return _audit_snapshot(fd, manifest_sha256)[1]
    finally:
        os.close(fd)


def audit_bundle(bundle: Path) -> CandidateAuditReport:
    """Verify exact candidate artifact bytes and receipt; raise on any failure."""
    directory_fd = os.open(bundle, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        return audit_bundle_fd(directory_fd)
    finally:
        os.close(directory_fd)


def build(archive: Path, workspace: Path, bundle: Path, jobs: int) -> None:
    """Build and verify the opt-in full-board compat-input candidate offline."""
    require(1 <= jobs <= 8, "jobs must be between 1 and 8")
    require(
        not bundle.exists() and not bundle.is_symlink(),
        "candidate bundle path already exists",
    )
    require(
        workspace.is_dir()
        and workspace.stat().st_uid == os.getuid()
        and stat.S_IMODE(workspace.stat().st_mode) == 0o700,
        "build workspace must be an owned, private 0700 directory",
    )
    verify_patch_series()
    with tempfile.TemporaryDirectory(
        prefix="compat-input-kbuild-", dir=workspace
    ) as temporary:
        work = Path(temporary)
        extract_source(archive, work)
        tree = work / f"linux-{COMMIT}"
        patches = apply_patch_series(tree)
        output = work / "output"
        output.mkdir(mode=0o700)

        pico_fragment = tree / DEFAULT_COMMUNITY_FRAGMENT_REL
        plan = plan_kernel_build(
            tree,
            output,
            base_defconfig=tree / DEFAULT_BASE_DEFCONFIG_REL,
            fragments=[pico_fragment, FRAGMENT],
            targets=["Image", "Image.gz", DEFAULT_DTB_TARGET],
            jobs=jobs,
            llvm_dir=LLVM,
            build_host="phoenix-compat-input",
        )
        subprocess.run(plan.sandbox_config_cmd, check=True)
        mismatches = verify_config_fragment_applied(
            output / ".config", [pico_fragment, FRAGMENT]
        )
        require(
            not mismatches,
            f"full-board fragment options lost during olddefconfig: {mismatches!r}",
        )
        config = (output / ".config").read_bytes()
        audit_config(config)

        subprocess.run(plan.sandbox_build_cmd, check=True)
        require(
            (output / ".config").read_bytes() == config,
            "Kbuild changed the audited candidate config",
        )
        files = {
            "Image": (output / "arch/arm64/boot/Image").read_bytes(),
            "Image.gz": (output / "arch/arm64/boot/Image.gz").read_bytes(),
            DT_NAME: (output / "arch/arm64/boot/dts" / DEFAULT_DTB_TARGET).read_bytes(),
            "config": config,
            "version": (output / "include/config/kernel.release").read_bytes(),
        }
        require(
            all(0 < len(data) <= LIMITS[name] for name, data in files.items()),
            "candidate artifact empty or exceeds size limit",
        )
        report = verify_payloads(files, patch_series=patches)
        payloads = {
            **files,
            RECORD: (json.dumps(report, indent=2, sort_keys=True) + "\n").encode(
                "utf-8"
            ),
        }
        bundle.mkdir(mode=0o700)
        try:
            for name, data in payloads.items():
                with (bundle / name).open("xb") as handle:
                    handle.write(data)
                (bundle / name).chmod(0o600)
        except OSError:
            for name in LIMITS:
                (bundle / name).unlink(missing_ok=True)
            bundle.rmdir()
            raise


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Build and audit the opt-in full-board Phoenix compat-input candidate.",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    auditor = sub.add_parser("audit", help="verify a built six-file candidate bundle")
    auditor.add_argument("--bundle", type=Path, required=True)
    builder = sub.add_parser(
        "build",
        help="build offline from the pinned overpressure/linux dc26a086 source archive",
    )
    builder.add_argument("--source-archive", type=Path, required=True)
    builder.add_argument("--workspace", type=Path, required=True)
    builder.add_argument("--bundle", type=Path, required=True)
    builder.add_argument("--jobs", type=int, default=2)
    sub.add_parser(
        "verify-patches",
        help="verify segregated GPL-2.0-only patch digests and target bounds",
    )
    args = parser.parse_args()
    try:
        if args.command == "verify-patches":
            print(json.dumps(verify_patch_series(), sort_keys=True))
            return 0
        if args.command == "build":
            build(args.source_archive, args.workspace, args.bundle, args.jobs)
        print(json.dumps(audit_bundle(args.bundle), sort_keys=True))
    except (
        AuditError,
        KbuildError,
        ValueError,
        RuntimeError,
        OSError,
        EOFError,
        zlib.error,
        subprocess.CalledProcessError,
        tarfile.TarError,
    ) as exc:
        print(f"compat-input-candidate: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
