# SPDX-License-Identifier: MIT
"""Run a bounded system observation against inert, fabricated Btrfs inputs."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import struct
import subprocess
import tempfile

from frico_vm._system_observation import POLICY
from frico_vm.guest_compose_btrfs import private_work_dir

from tests.guest_compose_btrfs_fixture import FIXTURE_BYTES
from tests.guest_compose_btrfs_wired import (
    OFFSET,
    PARTITION_NAME,
    check_mixed_fixture,
    file_digest,
    invoke,
    make_gpt,
    make_verified_stage,
)
from tests.guest_loader_preflight_wired import build_system

CLIENT = "/usr/lib/steam/steamrtarm64/steam"
CONFIG = "/etc/sddm.conf"
DESKTOP = "/usr/share/wayland-sessions/never-print-observation.desktop"
WRAPPER = "/usr/bin/never-print-wrapper"
CASES = {
    "direct": ("native_aarch64", "direct_aarch64", "missing", "native_aarch64"),
    "bootstrap-only": ("missing", "bootstrap_only", "header_present", "native_aarch64"),
    "wrapper": ("wrapper", "native_unselected", "missing", "native_aarch64"),
    "wrong-isa": (
        "translation_required",
        "translation_required",
        "missing",
        "wrong_abi",
    ),
    "escaping-link": ("unsafe_path", "unsafe_path", "missing", "native_aarch64"),
    "collision": ("native_aarch64", "direct_aarch64", "missing", "native_aarch64"),
}


def create_profile(root: Path, path: Path, case: str) -> None:
    build_system(root, missing_second_hop=False)
    selected = CLIENT
    client = root / CLIENT[1:]
    if case == "bootstrap-only":
        client.unlink()
        (root / "usr/lib/steam/steam.tar.zst").write_bytes(b"\x28\xb5\x2f\xfd\0")
    elif case == "wrapper":
        selected = WRAPPER
        wrapper = root / WRAPPER[1:]
        wrapper.write_text(
            "#!/bin/sh\nexec /home/never-print-owner-target\n", encoding="ascii"
        )
        wrapper.chmod(0o755)
    elif case == "wrong-isa":
        for file, machine in (
            (client, 62),
            (root / "opt/steamvr/bin/linuxarm64/vrserver", 243),
        ):
            data = bytearray(file.read_bytes())
            struct.pack_into("<H", data, 18, machine)
            file.write_bytes(data)
    elif case == "escaping-link":
        client.unlink()
        client.symlink_to("/home/never-print-owner-target")
    elif case == "collision":
        (root / "usr/bin/inert").write_text("unchanged system side\n", encoding="ascii")

    config, desktop = (root / name[1:] for name in (CONFIG, DESKTOP))
    config.parent.mkdir(parents=True)
    config.write_text(f"[Autologin]\nSession={desktop.name}\n", encoding="ascii")
    desktop.parent.mkdir(parents=True)
    desktop.write_text(
        f"[Desktop Entry]\nType=Application\nName=Never print fixture label\nExec={selected}\n",
        encoding="ascii",
    )
    path.write_text(
        f"{POLICY}\nconfig {file_digest(config)} {CONFIG}\ndesktop {file_digest(desktop)} {DESKTOP}\n"
        f"launcher {selected}\nclient {CLIENT if case != 'bootstrap-only' else '-'}\n",
        encoding="ascii",
    )


def qualify(work: Path, inputs: dict[str, str], case: str) -> None:
    system, profile = work / "system", work / "profile"
    create_profile(system, profile, case)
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
    stage = make_verified_stage(work / "stage", "usr/bin/inert")
    image_pin, volume_pin, profile_pin = map(file_digest, (disk, raw, profile))
    target_pin = file_digest(stage / "manifest.json")
    collision = case == "collision"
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
            "target-stage": str(stage),
            "target-manifest-sha256": target_pin,
            "system-observation-profile": str(profile),
            "system-observation-sha256": profile_pin,
            "selector-timeout": "25",
            "guest-timeout": "55",
        },
        expected_rc=2 if collision else 0,
        expected_error="qemu_guest_failed" if collision else None,
    )
    observed = report["system_observation"]
    launcher, client, bootstrap, vrserver = CASES[case]
    assert observed == {
        "policy": POLICY,
        "config": "selected",
        "desktop": "matches_launcher",
        "launcher": launcher,
        "client": client,
        "bootstrap": bootstrap,
        "vrserver": vrserver,
        "vrstartup": "native_aarch64",
        "vrcompositor": "native_aarch64",
        "inputs_executed": False,
        "installed_system_verified": False,
        "runtime_verified": False,
    }, (case, observed)
    assert report["passed"] is not collision
    assert report["guest_result"] == ("leaf_overlap" if collision else "pass")
    assert (
        report["clean_shutdown"]
        and report["system_byte_identical"]
        and report["qemu_exit_code"] == 0
    )
    assert report.get("lower_and_merge_writes_refused", False) is not collision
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
    text = json.dumps(report)
    assert not any(
        value in text
        for value in ("never-print", "Never print", profile_pin, target_pin)
    )
    print(
        f"{case}: launcher={launcher}, client={client}, bootstrap={bootstrap}, composition={report['guest_result']}",
        flush=True,
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for key in ("selector", "kernel", "init", "work-dir"):
        parser.add_argument(f"--{key}", type=Path, required=True)
    for key in ("selector-sha256", "init-sha256"):
        parser.add_argument(f"--{key}", required=True)
    args = parser.parse_args()
    work = private_work_dir(args.work_dir)
    inputs = {key.replace("_", "-"): str(value) for key, value in vars(args).items()}
    inputs["work-dir"] = str(work)
    for case in CASES:
        with tempfile.TemporaryDirectory(
            prefix="system-observation-", dir=work
        ) as path:
            qualify(Path(path), inputs, case)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
