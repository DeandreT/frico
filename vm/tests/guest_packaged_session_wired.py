# SPDX-License-Identifier: MIT
"""Offline ARM64 TCG qualification for steam-frame-packaged-session-v1.

Stages inert copies of the verified MIT deckard-steamvr-session 1.6.1-8 members
onto synthetic Btrfs lowers (no host mounts, no redistribution, no execution)
and pairs them with an independently verified FOSS target stage.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
from pathlib import Path
import subprocess
import tarfile
import tempfile

from frico_vm._system_observation import PACKAGED_POLICY
from frico_vm.guest_compose_btrfs import BtrfsReport, private_work_dir

from tests.guest_compose_btrfs_fixture import FIXTURE_BYTES
from tests.guest_compose_btrfs_wired import (
    OFFSET,
    PARTITION_NAME,
    check_mixed_fixture,
    file_digest,
    invoke,
    make_gpt,
)

PACKAGE_SIZE = 10819
PACKAGE_SHA256 = "c8b1dbb6f8d43fef63160e926b8b1e7aa0cc0c401b4e6eda83f4f0ccba8c4d83"
PINNED_MEMBERS: tuple[tuple[str, int, int, str], ...] = (
    (
        "etc/sddm.conf.d/steamos.conf",
        0o644,
        105,
        "f4b1ad14d3823dc7722c01214fd071064eb5da8527cfb8927ced0044809208d7",
    ),
    (
        "usr/share/wayland-sessions/gamescope-wayland.desktop",
        0o644,
        205,
        "1deb9265517fccbc7d0f2857291ed77bf567bba3fbe9684d4738d3a6de998dc4",
    ),
    (
        "usr/bin/start-gamescope-session",
        0o755,
        1607,
        "f02afdf0bd8f4a5e5d2c86090e60393ed9df87bb4149e3f52063fc47fd6a3609",
    ),
    (
        "usr/lib/systemd/user/gamescope-session.target",
        0o644,
        446,
        "a1ef74b0a9d7268ef3692bfbea251f32f5460938b07bb0105be507a88b9d86b2",
    ),
    (
        "usr/lib/systemd/user/gamescope-session.service",
        0o644,
        1079,
        "41f2c2f77f6908801607ec97db5b4880c5945f6462b1dfc3c399d3b259af8576",
    ),
    (
        "usr/lib/steamos/gamescope-session",
        0o755,
        4074,
        "4ff87b69c6c30becef8b9b0e4ab0d44f126202898c0531ae9e969b46d5507db1",
    ),
    (
        "usr/lib/steamos/gamescope-onready",
        0o755,
        676,
        "dc21cbf655f1abf4a8e6223b6d3c9e544b0a20d5ef4c541c7d8a96f089680570",
    ),
)

SECRET_MARKER = "never-print-packaged-session-secret"

CASES = (
    "clean",
    "vendor_only",
    "overrides_and_conflicts",
    "altered_missing_mode_symlink",
    "target_failure_preserves_conflicts",
)


def extract_verified_members(package_path: Path) -> dict[str, tuple[int, bytes]]:
    raw_pkg = package_path.read_bytes()
    assert len(raw_pkg) == PACKAGE_SIZE, len(raw_pkg)
    assert hashlib.sha256(raw_pkg).hexdigest() == PACKAGE_SHA256
    tar_bytes = subprocess.run(
        ["/usr/bin/zstd", "-dc", "--", str(package_path)],
        check=True,
        timeout=15,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
    ).stdout
    extracted: dict[str, tuple[int, bytes]] = {}
    with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:") as archive:
        for path, mode, size, sha256 in PINNED_MEMBERS:
            info = archive.getmember(path)
            assert info.isfile() and (info.mode & 0o7777) == mode and info.size == size
            stream = archive.extractfile(info)
            assert stream is not None
            data = stream.read()
            assert len(data) == size and hashlib.sha256(data).hexdigest() == sha256
            extracted[path] = (mode, data)
    return extracted


def _write(root: Path, rel: str, data: bytes, mode: int = 0o644) -> None:
    target = root / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(data)
    target.chmod(mode)


def stage_system(
    root: Path, members: dict[str, tuple[int, bytes]], case: str
) -> dict[str, str | bool]:
    for path, (mode, data) in members.items():
        _write(root, path, data, mode)

    # Always include normal vendor units, unrelated .wants siblings, and a private home decoy.
    _write(
        root, "usr/lib/systemd/user/steamvr.service", b"[Unit]\nDescription=vendor\n"
    )
    _write(root, "usr/lib/systemd/user/steam.service", b"[Unit]\nDescription=vendor\n")
    _write(
        root,
        "usr/lib/systemd/user/podman.service.d/timeout.conf",
        b"[Service]\nTimeoutStartSec=5\n",
    )
    for wants_dir in (
        "usr/lib/systemd/user/graphical-session.target.wants",
        "usr/lib/systemd/user/gamescope-session.target.wants",
    ):
        link = root / wants_dir / f"{SECRET_MARKER}.service"
        link.parent.mkdir(parents=True, exist_ok=True)
        link.symlink_to("../steam.service")
    _write(
        root,
        f"home/{SECRET_MARKER}/.config/systemd/user/gamescope-session.service",
        b"[Service]\nExecStart=/bin/false\n",
    )

    expected: dict[str, str | bool] = {
        "policy": PACKAGED_POLICY,
        "packaged_files": "matched",
        "sddm_dropin": "matched",
        "wayland_desktop": "matched",
        "session_launcher": "matched",
        "session_target": "matched",
        "session_service": "matched",
        "gamescope_session": "matched",
        "gamescope_onready": "matched",
        "sddm_vendor_configs": "none",
        "sddm_etc_configs": "none",
        "desktop_duplicates": "none",
        "systemd_unit_overrides": "none",
        "systemd_broad_dropins": "none",
        "inputs_executed": False,
        "installed_system_verified": False,
        "runtime_verified": False,
        "config_resolution_inferred": False,
        "installed_client_verified": False,
    }

    if case == "clean":
        return expected

    if case == "vendor_only":
        _write(root, "usr/lib/sddm/sddm.conf.d/default.conf", b"[General]\n")
        _write(root, "usr/lib/sddm/sddm.conf.d/steamos.conf", b"[General]\n")
        expected["sddm_vendor_configs"] = "present"
        return expected

    if case == "overrides_and_conflicts":
        _write(root, "usr/lib/sddm/sddm.conf.d/default.conf", b"[General]\n")
        _write(root, f"etc/sddm.conf.d/99-{SECRET_MARKER}.conf", b"[Autologin]\n")
        _write(
            root,
            "usr/share/xsessions/gamescope-wayland.desktop",
            b"[Desktop Entry]\nName=Duplicate\n",
        )
        mask = root / "etc/systemd/user/gamescope-session.service"
        mask.parent.mkdir(parents=True, exist_ok=True)
        mask.symlink_to("/dev/null")
        _write(
            root, "etc/systemd/user/gamescope-.service.d/10-prefix.conf", b"[Service]\n"
        )
        _write(root, "etc/systemd/user/service.d/20-type.conf", b"[Service]\n")
        expected.update(
            sddm_vendor_configs="present",
            sddm_etc_configs="present",
            desktop_duplicates="present",
            systemd_unit_overrides="masked",
            systemd_broad_dropins="both",
        )
        return expected

    if case == "altered_missing_mode_symlink":
        sddm_mode, sddm_data = members["etc/sddm.conf.d/steamos.conf"]
        altered = bytearray(sddm_data)
        altered[0] ^= 0x20
        _write(root, "etc/sddm.conf.d/steamos.conf", bytes(altered), sddm_mode)
        (root / "usr/share/wayland-sessions/gamescope-wayland.desktop").unlink()
        (root / "usr/bin/start-gamescope-session").chmod(0o644)
        onready = root / "usr/lib/steamos/gamescope-onready"
        onready.unlink()
        onready.symlink_to("gamescope-session")
        expected.update(
            packaged_files="partial",
            sddm_dropin="pin_mismatch",
            wayland_desktop="missing",
            session_launcher="mode_mismatch",
            gamescope_onready="unsafe_path",
        )
        return expected

    if case == "target_failure_preserves_conflicts":
        # Collides with default frico_target overlay AND acts as a systemd unit drop-in.
        _write(
            root,
            "usr/lib/systemd/user/gamescope-session.service.d/50-pico4.conf",
            b"[Service]\nEnvironment=FRICO_COLLISION=1\n",
        )
        _write(root, "etc/sddm.conf", b"[General]\n")
        expected.update(
            sddm_etc_configs="present",
            systemd_unit_overrides="override",
        )
        return expected

    raise AssertionError(f"unknown case: {case}")


def qualify(
    work: Path,
    inputs: dict[str, str],
    members: dict[str, tuple[int, bytes]],
    case: str,
) -> BtrfsReport:
    system = work / "system"
    system.mkdir()
    expected = stage_system(system, members, case)

    profile = work / "packaged-session.profile"
    profile.write_bytes(f"{PACKAGED_POLICY}\n".encode("ascii"))
    profile_pin = file_digest(profile)

    raw, disk = work / "volume.raw", work / "synthetic.img"
    with raw.open("xb") as stream:
        stream.truncate(FIXTURE_BYTES)
    subprocess.run(
        [
            "/usr/bin/mkfs.btrfs",
            "-q",
            "-K",
            "-s",
            "4096",
            "-n",
            "4096",
            "-d",
            "single",
            "-m",
            "single",
            "--mixed",
            "--csum",
            "crc32c",
            "--rootdir",
            str(system),
            str(raw),
        ],
        check=True,
        timeout=25,
        stdin=subprocess.DEVNULL,
    )
    check_mixed_fixture(raw)
    make_gpt(disk, raw)
    image_pin, volume_pin = file_digest(disk), file_digest(raw)
    collision = case == "target_failure_preserves_conflicts"
    report = invoke(
        {
            **inputs,
            "image": str(disk),
            "image-sha256": image_pin,
            "partition-name": PARTITION_NAME,
            "partition-offset-bytes": str(OFFSET),
            "volume-bytes": str(FIXTURE_BYTES),
            "volume-sha256": volume_pin,
            "subvolid": "5",
            "system-observation-profile": str(profile),
            "system-observation-sha256": profile_pin,
            "selector-timeout": "25",
            "guest-timeout": "55",
        },
        expected_rc=2 if collision else 0,
        expected_error="qemu_guest_failed" if collision else None,
    )

    assert report["system_observation"] == expected, (
        case,
        report["system_observation"],
    )
    assert report["passed"] is (not collision)
    assert report["guest_result"] == ("leaf_overlap" if collision else "pass")
    assert (
        report["clean_shutdown"]
        and report["system_byte_identical"]
        and report["qemu_exit_code"] == 0
    )
    assert report.get("lower_and_merge_writes_refused", False) is (not collision)
    assert report["subvolid"] == 5 and report["volume_sha256"] == volume_pin
    assert not any(
        report[field]
        for field in (
            "system_layer_executed",
            "target_layer_executed",
            "session_activated",
            "physical_boot_observed",
            "drm_observed",
            "steam_observed",
        )
    )
    assert file_digest(disk) == image_pin and file_digest(raw) == volume_pin
    text = json.dumps(report, sort_keys=True)
    assert not any(
        secret in text
        for secret in (
            SECRET_MARKER,
            str(work),
            profile_pin,
            inputs["target-manifest-sha256"],
        )
    )
    print(json.dumps({"case": case, "report": report}, sort_keys=True), flush=True)
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for key in ("selector", "kernel", "init", "package", "target-stage", "work-dir"):
        parser.add_argument(f"--{key}", type=Path, required=True)
    for key in ("selector-sha256", "init-sha256", "target-manifest-sha256"):
        parser.add_argument(f"--{key}", required=True)
    args = parser.parse_args()
    work = private_work_dir(args.work_dir)
    members = extract_verified_members(args.package.absolute())
    inputs = {
        "selector": str(args.selector.absolute()),
        "selector-sha256": args.selector_sha256,
        "kernel": str(args.kernel.absolute()),
        "init": str(args.init.absolute()),
        "init-sha256": args.init_sha256,
        "target-stage": str(args.target_stage.absolute()),
        "target-manifest-sha256": args.target_manifest_sha256,
        "work-dir": str(work),
    }
    for case in CASES:
        with tempfile.TemporaryDirectory(
            prefix=f"packaged-session-{case}-", dir=work
        ) as path:
            qualify(Path(path), inputs, members, case)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
