# SPDX-License-Identifier: MIT
"""Synthetic-only positive and redirected-service tests; no host mounts."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import subprocess
import tempfile

from frico_vm._session_binding import PATHS
from frico_vm.guest_compose_btrfs import private_work_dir
from frico_xr_session.launch_graph import (
    GAMESCOPE_OPENVR_MARKERS,
    inspect_static_launch_graph,
)

from frico._engine import run_engine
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
from tests.guest_loader_preflight_wired import build_system, elf

SECRET = "never-print-decoy-fixture"
GAMESCOPE = "gamescope-session.service"
UNIT_DIR = Path("usr/lib/systemd/user")


def write(root: Path, relative: Path, content: str) -> None:
    leaf = root / relative
    leaf.parent.mkdir(parents=True, exist_ok=True)
    leaf.write_text(content, encoding="ascii")


def fixture(tree: Path, *, redirected: bool) -> None:
    build_system(tree, missing_second_hop=False)
    game = tree / PATHS[0]
    data = bytearray(game.read_bytes())
    markers = b"\0".join(GAMESCOPE_OPENVR_MARKERS)
    data[0x380 : 0x380 + len(markers)] = markers
    game.write_bytes(data)
    write(
        tree,
        UNIT_DIR / "gamescope-session.target",
        "[Unit]\nWants=gamescope-session.service\n",
    )
    for role, command in (
        (GAMESCOPE, "/usr/bin/gamescope --backend openvr --xwayland-count 2"),
        ("steamvr.service", "/opt/steamvr/bin/linuxarm64/vrstartup"),
        (
            "steam.service",
            "/usr/lib/steam/steamrtarm64/steam -deckard -steamos3 -vrgamepadui",
        ),
    ):
        write(tree, UNIT_DIR / role, f"[Service]\nExecStart={command}\n")
    for kind, service in (("requires", "steamvr.service"), ("wants", "steam.service")):
        link = tree / UNIT_DIR / f"gamescope-session.target.{kind}/{service}"
        link.parent.mkdir()
        link.symlink_to(f"../{service}")
    if redirected:
        elf(
            tree / "usr/bin" / SECRET,
            interpreter=True,
            dependency="libfixture_first.so",
        )
        write(
            tree,
            Path(f"etc/systemd/user/{GAMESCOPE}.d/80-selected.conf"),
            f"[Service]\nExecStart=\nExecStart=/usr/bin/{SECRET} --backend openvr\n",
        )


def verify_loader_only(tree: Path) -> None:
    completed = run_engine(
        (
            "steam-loader-preflight",
            "--policy",
            "synthetic-arm64-v1",
            "--root",
            str(tree),
            "--format",
            "json",
        ),
        timeout=10,
        output_limit=4096,
    )
    result = json.loads(completed.stdout)
    assert (
        completed.returncode == 0
        and result["passed"] is True
        and len(result["programs"]) == 5
    )
    assert all(item["closure"] == "satisfied" for item in result["programs"])


def qualify(work: Path, options: dict[str, str], *, redirected: bool) -> None:
    tree = work / "system-tree"
    fixture(tree, redirected=redirected)
    verify_loader_only(tree)
    target = make_verified_stage(work / "stage", "usr/bin/inert")
    comparison = inspect_static_launch_graph(tree, target / "overlay")
    expected = "wrong_main" if redirected else "pass"
    assert comparison["passed"] is (not redirected), comparison
    if redirected:
        services = comparison["services"]
        assert isinstance(services, dict)
        assert services[GAMESCOPE] == "unsupported_launcher"

    volume = work / "system.raw"
    with volume.open("xb") as file:
        file.truncate(FIXTURE_BYTES)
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
            str(tree),
            str(volume),
        ],
        check=True,
        timeout=25,
        stdin=subprocess.DEVNULL,
    )
    check_mixed_fixture(volume)
    disk = work / "synthetic.img"
    make_gpt(disk, volume)
    image_sha, volume_sha = file_digest(disk), file_digest(volume)
    target_sha = file_digest(target / "manifest.json")
    pins = work / "session.pins"
    pins.write_text(
        "".join(f"{file_digest(tree / name)} {name}\n" for name in PATHS),
        encoding="ascii",
    )
    pin_sha = file_digest(pins)
    result = invoke(
        {
            **options,
            "image": str(disk),
            "image-sha256": image_sha,
            "partition-name": PARTITION_NAME,
            "partition-offset-bytes": str(OFFSET),
            "volume-bytes": str(FIXTURE_BYTES),
            "volume-sha256": volume_sha,
            "subvolid": "5",
            "target-stage": str(target),
            "target-manifest-sha256": target_sha,
            "session-binding-pins": str(pins),
            "session-binding-sha256": pin_sha,
            "selector-timeout": "25",
            "guest-timeout": "55",
        },
        expected_rc=2 if redirected else 0,
        expected_error="session_binding_refused" if redirected else None,
    )
    assert result["passed"] is (not redirected)
    assert (
        result["guest_result"] == "pass"
        and result["clean_shutdown"]
        and result["system_byte_identical"]
    )
    assert result["qemu_exit_code"] == 0 and result["lower_and_merge_writes_refused"]
    assert result["volume_sha256"] == volume_sha and result["subvolid"] == 5
    assert result["session_binding_result"] == expected
    assert (
        result["session_target_manifest_sha256"] == target_sha
        and result["session_pins_sha256"] == pin_sha
    )
    assert not result["installed_system_verified"] and not result["runtime_verified"]
    assert (
        not result["system_layer_executed"]
        and not result["target_layer_executed"]
        and not result["session_activated"]
    )
    text = json.dumps(result, sort_keys=True)
    assert SECRET not in text and str(work) not in text and "ExecStart" not in text
    assert file_digest(disk) == image_sha and file_digest(volume) == volume_sha
    print(text, flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for field in ("selector", "kernel", "init", "work-dir"):
        parser.add_argument(f"--{field}", type=Path, required=True)
    parser.add_argument("--selector-sha256", required=True)
    parser.add_argument("--init-sha256", required=True)
    args = parser.parse_args()
    scratch = private_work_dir(args.work_dir)
    args_for_guest = {
        "selector": str(args.selector.absolute()),
        "selector-sha256": args.selector_sha256,
        "kernel": str(args.kernel.absolute()),
        "init": str(args.init.absolute()),
        "init-sha256": args.init_sha256,
        "work-dir": str(scratch),
    }
    for redirected in (False, True):
        with tempfile.TemporaryDirectory(
            prefix="session-binding-", dir=scratch
        ) as path:
            qualify(Path(path), args_for_guest, redirected=redirected)
