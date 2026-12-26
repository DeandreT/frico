# SPDX-License-Identifier: MIT
"""Opt-in disposable ARM64 readiness proof. No modifications to the verified stage."""

from __future__ import annotations

from dataclasses import dataclass, replace
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

from frico_target import standalone_session as assets
from frico_target._staged_overlay import read_confined_regular
from frico_target.catalog import CURATED_BY_NAME, UPSTREAM_PIN
from frico_target.verifier import verify_staged_target

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "vm"))
try:
    from frico_vm.initramfs import CpioEntry, collect_verified_holo_entries
    from frico_vm.manifest import load_manifest, validate_aarch64_elf_bytes
finally:
    sys.path.pop(0)

WRAPPER = "usr/libexec/pico4/monado-service"
CASES = (
    ("ready-hot", "pico4_monado_identity", "11"),
    ("orientation", "pico4_orientation_only", "10"),
    ("position", "pico4_position_only", "01"),
    ("neither", "pico4_neither", "00"),
    ("simulated", "monado_simulated_hmd", "11"),
    ("missing", "monado_sys_props_error", "error"),
    ("wrong-peer", "pico4_monado_identity", "11"),
    ("pending-hot", "pico4_monado_identity", "11"),
    ("timeout", "pico4_monado_identity", "11"),
)


@dataclass(frozen=True)
class Readiness:
    supervisor: bytes
    client: bytes
    wrapper: bytes
    holo: Path


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def read_stage(
    stage: Path, manifest: str, tree: str, wrapper: str, holo: Path
) -> Readiness:
    if not all(
        re.fullmatch("[0-9a-f]{64}", value) for value in (manifest, tree, wrapper)
    ):
        raise ValueError("Expected independent lowercase SHA-256 pins")
    checked = verify_staged_target(
        stage, expected_manifest_sha256=manifest, expected_tree_sha256=tree
    )
    if not (
        checked["verified"]
        and checked["include_standalone_session"]
        and checked["manifest_sha256"] == manifest
        and checked["overlay_tree_sha256"] == tree
        and checked["xr_contract_validation"]["passed"]
    ):
        raise ValueError(f"Unverified opt-in stage: {checked['errors']}")
    fd = os.open(stage, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
    try:
        raw = read_confined_regular(fd, "manifest.json", 16 << 20)
        if digest(raw) != manifest:
            raise ValueError("Manifest changed")
        doc = json.loads(raw)
        packages = {p["pkgname"]: p["sha256"] for p in doc["packages"]}
        if doc["upstream_pin"] != UPSTREAM_PIN or any(
            packages.get(name) != CURATED_BY_NAME[name].sha256
            for name in assets.STANDALONE_REQUIRED_PACKAGES
        ):
            raise ValueError("Expected current curated standalone packages")
        files = {r["relative_path"]: r for r in doc["staged_files"]}
        result = []
        for path, pin, size in (
            (
                assets.STANDALONE_HELPER_REL,
                assets.STANDALONE_RUST.sha256,
                assets.STANDALONE_RUST.size,
            ),
            (
                assets.IDENTITY_REL,
                assets.IDENTITY_CLIENT.sha256,
                assets.IDENTITY_CLIENT.size,
            ),
            (WRAPPER, wrapper, files[WRAPPER]["size_bytes"]),
        ):
            row = files[path]
            data = read_confined_regular(fd, "overlay/" + path, 2 << 20)
            if (
                row["source_package"]
                != ("pico4-session" if path == WRAPPER else "frico_target")
                or row["kind"] != "file"
                or row["mode"] != "0755"
                or row["sha256"] != pin
                or digest(data) != pin
                or len(data) != size
            ):
                raise ValueError(f"Wrong staged executable: {path}")
            result.append(data)
            print(f"Verified /{path} {size} {pin}", flush=True)
        if files[assets.STANDALONE_UNIT_REL]["sha256"] != assets.STANDALONE_UNIT.sha256:
            raise ValueError("Expected current notify unit")
        if result[2].split(b"\n", 1)[0] not in (
            b"#!/bin/bash",
            b"#!/usr/bin/bash",
            b"#!/bin/sh",
            b"#!/usr/bin/sh",
        ):
            raise ValueError(
                "Wrapper needs an interpreter outside the approved guest closure"
            )
        return Readiness(result[0], result[1], result[2], holo)
    finally:
        os.close(fd)


def loader_entries(holo: Path) -> list[CpioEntry]:
    manifest = load_manifest(REPO / "vm/manifests/holo_core_aarch64_preview.json")
    # Use the installed base's Deckard hotfix shell, including its own
    # package and member digests. Keep all GNU and XR libraries from Holo.
    frame = json.loads(
        (REPO / "steamframe/manifests/steamframe_systemd_257_foss.json").read_bytes()
    )
    shell = next(p for p in frame["packages"] if p["name"] == "bash")
    bash = replace(
        next(p for p in manifest.packages if p.name == "bash"),
        **{
            k: shell[k]
            for k in (
                "repo",
                "version",
                "filename",
                "url",
                "size",
                "sha256",
                "packager",
            )
        },
    )
    members_base = dict(manifest.expected_member_digests)
    del members_base["usr/bin/busybox"]
    members_base["usr/bin/bash"] = replace(
        members_base["usr/bin/bash"],
        sha256=frame["expected_member_digests"]["usr/bin/bash"]["sha256"],
    )
    # The #339 init replaces the stock boot environment. Keep the shell,
    # its dependencies and the complete XR profile, without BusyBox or os-release.
    subset = replace(
        manifest,
        packages=tuple(
            bash if p.name == "bash" else p
            for p in manifest.packages
            if p.name in {"glibc", "bash", "readline", "ncurses"}
        ),
        expected_member_digests=members_base,
    )
    entries, members = collect_verified_holo_entries(subset, holo, enable_xr=True)
    print("Verified Holo members:", json.dumps(members, sort_keys=True), flush=True)
    return [
        CpioEntry("lib", stat.S_IFLNK | 0o777, b"usr/lib"),
        CpioEntry("bin", stat.S_IFLNK | 0o777, b"usr/bin"),
        *entries,
    ]


def build_mock(directory: Path) -> bytes:
    include = directory / "include"
    include.mkdir()
    (include / "openxr").symlink_to("/usr/include/openxr")
    output = directory / "guest.so"
    subprocess.run(
        [
            "zig",
            "cc",
            "-target",
            "aarch64-linux-gnu.2.31",
            "-std=c11",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-Wpedantic",
            "-O2",
            "-shared",
            "-fPIC",
            "-fvisibility=hidden",
            "-DFRICO_TEST_IPC",
            "-DFRICO_GUEST_IPC",
            "-Wl,-z,defs",
            "-I" + str(include),
            str(REPO / "xr/tests/mock_openxr_runtime.c"),
            "-o",
            str(output),
        ],
        check=True,
        timeout=90,
        env={
            **os.environ,
            "ZIG_LOCAL_CACHE_DIR": str(directory / "zig-local"),
            "ZIG_GLOBAL_CACHE_DIR": str(directory / "zig-global"),
            "TMPDIR": str(directory),
        },
    )
    data = output.read_bytes()
    validate_aarch64_elf_bytes(data, "guest mock")
    if data[16:18] != b"\x03\x00":
        raise ValueError("Expected ET_DYN mock")
    return data


def install_readiness(
    directory: Path, root: Path, init: bytes, proof: Readiness
) -> list[CpioEntry]:
    # Only replace synthetic placeholders in the private CPIO source tree.
    if root != directory / "root" or root.is_symlink():
        raise ValueError("Expected disposable guest root")
    entries = loader_entries(proof.holo)
    mock = build_mock(directory)
    for path, data in (
        (WRAPPER, proof.wrapper),
        (assets.IDENTITY_REL, proof.client),
        ("usr/bin/monado-service", init),
        ("usr/lib/libopenxr_monado.so", mock),
    ):
        dst = root / path
        if dst.resolve() != dst.absolute():
            raise ValueError("Unexpected fixture link")
        dst.unlink(missing_ok=True)
        with dst.open("xb") as out:
            out.write(data)
        dst.chmod(0o755)
    print(f"Guest-only service={digest(init)} runtime={digest(mock)}", flush=True)
    return [CpioEntry("readiness-proof", stat.S_IFREG | 0o400), *entries]


def check_receipts(output: str) -> None:
    lines = [
        line
        for line in output.splitlines()
        if line.startswith(("FRICO_ARM64_", "FRICO_STANDALONE_"))
    ]
    if len(lines) != 3 * len(CASES) + 1 or lines[-1] != "FRICO_STANDALONE_GUEST_PASS":
        raise ValueError("Incomplete guest receipts")
    for index, (case, profile, flags) in enumerate(CASES):
        begin, evidence, end = lines[3 * index : 3 * index + 3]
        match = re.fullmatch(
            r"FRICO_ARM64_EVIDENCE supervisor=(\d+) service=(\d+) listener=(\d+) client=(\d+) "
            rf"uid=1000 loader=1\.1\.53 profile={profile} flags={flags} ready={int(case == 'ready-hot')} "
            rf"cause={'battery' if case.endswith('-hot') else 'timeout' if case == 'timeout' else 'identity'} term=1 empty=1",
            evidence,
        )
        if (
            not match
            or begin != f"FRICO_ARM64_BEGIN {case}"
            or end != f"FRICO_ARM64_CASE {case}"
        ):
            raise ValueError(f"Invalid guest evidence for {case}")
        supervisor, service, listener, client = map(int, match.groups())
        if (
            min(supervisor, service, listener, client) <= 1
            or len({supervisor, service, client}) != 3
            or listener in (supervisor, client)
            or (listener != service) != (case == "wrong-peer")
        ):
            raise ValueError(f"Invalid guest process attribution for {case}")
