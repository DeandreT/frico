# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Synthetic default-profile catalog and debugfs helpers for board-layer tests."""

from __future__ import annotations

from collections.abc import Generator
from contextlib import ExitStack, contextmanager
from dataclasses import replace as dc_replace
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import unittest
from unittest import mock

from fixtures import (
    build_synthetic_arch_pkg,
    load_xr_contract_blobs,
    make_minimal_elf64,
)
from frico_native._imports import import_frico_system, import_frico_target
from frico_native.board_layer import BOARD_LAYER_IMAGE, BOARD_LAYER_MANIFEST


def require_dtc() -> None:
    if shutil.which("dtc") is None:
        raise unittest.SkipTest("dtc not available in PATH")


def require_e2fsprogs() -> None:
    for tool in ("mke2fs", "e2fsck", "debugfs"):
        if not (Path("/usr/bin") / tool).is_file() and shutil.which(tool) is None:
            raise unittest.SkipTest(f"Required e2fsprogs tool {tool!r} unavailable")


def make_static_aarch64_exec(tag: bytes) -> bytes:
    """Create a minimal static ELF64 LE AArch64 EXEC passing helper binary checks."""
    payload = b"\x00" * 16 + tag + b"\x00" * 32
    total_size = 64 + 56 + len(payload)
    e_ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + (b"\x00" * 8)
    vaddr = 0x400000
    ehdr = e_ident + struct.pack(
        "<HHIQQQIHHHHHH",
        2,  # ET_EXEC
        183,  # EM_AARCH64
        1,  # EV_CURRENT
        vaddr + 64 + 56,
        64,
        0,
        0,
        64,
        56,
        1,
        64,
        0,
        0,
    )
    phdr = struct.pack(
        "<IIQQQQQQ",
        1,  # PT_LOAD
        5,  # PF_R | PF_X
        0,
        vaddr,
        vaddr,
        total_size,
        total_size,
        4096,
    )
    return ehdr + phdr + payload


@contextmanager
def helper_pin_env(tmp_dir: Path) -> Generator[None, None, None]:
    """Use real pinned ARM64 helpers when provided, or synthetic static AArch64 ELFs offline."""
    _, target_stager, target_verifier = import_frico_target()
    from frico_target import dsp_helper_asset, standalone_session

    if (
        os.environ.get(dsp_helper_asset.DSP_RUNTIME_INPUT_ENV)
        and os.environ.get(standalone_session.STANDALONE_INPUT_ENV)
        and os.environ.get(standalone_session.IDENTITY_ENV)
    ):
        yield
        return

    dsp_bytes = make_static_aarch64_exec(b"FRICO-TEST-CURRENT-DSP-ELF")
    ss_bytes = make_static_aarch64_exec(b"FRICO-TEST-CURRENT-STANDALONE-ELF")
    dsp_path = tmp_dir / "synthetic-dsp-runtime"
    ss_path = tmp_dir / "synthetic-standalone-session"
    dsp_path.write_bytes(dsp_bytes)
    ss_path.write_bytes(ss_bytes)
    client_path = tmp_dir / "synthetic-identity"
    client_bytes = b"fixture identity client"
    client_path.write_bytes(client_bytes)
    os.chmod(dsp_path, 0o755)
    os.chmod(ss_path, 0o755)

    dsp_id = dsp_helper_asset.DspHelperIdentity(
        hashlib.sha256(dsp_bytes).hexdigest(), len(dsp_bytes), "aarch64"
    )
    ss_id = standalone_session.AssetIdentity(
        hashlib.sha256(ss_bytes).hexdigest(), len(ss_bytes), "aarch64"
    )

    with ExitStack() as stack:
        stack.enter_context(
            mock.patch.object(dsp_helper_asset, "DSP_RUNTIME_ELF", dsp_id)
        )
        stack.enter_context(mock.patch.object(target_stager, "DSP_RUNTIME_ELF", dsp_id))
        stack.enter_context(
            mock.patch.object(standalone_session, "STANDALONE_RUST", ss_id)
        )
        stack.enter_context(mock.patch.object(target_stager, "STANDALONE_RUST", ss_id))
        stack.enter_context(
            mock.patch.object(target_verifier, "STANDALONE_RUST", ss_id)
        )
        stack.enter_context(
            mock.patch.object(
                standalone_session,
                "IDENTITY_CLIENT",
                standalone_session.AssetIdentity(
                    hashlib.sha256(client_bytes).hexdigest(),
                    len(client_bytes),
                    "aarch64",
                ),
            )
        )
        stack.enter_context(
            mock.patch.dict(
                os.environ,
                {
                    dsp_helper_asset.DSP_RUNTIME_INPUT_ENV: str(dsp_path),
                    standalone_session.STANDALONE_INPUT_ENV: str(ss_path),
                    standalone_session.IDENTITY_ENV: str(client_path),
                },
            )
        )
        yield


@contextmanager
def synthetic_default_catalog(
    pkg_dir: Path,
) -> Generator[tuple[Path, str], None, None]:
    """Populate all 12 curated default-profile packages offline and patch catalog hashes."""
    catalog_mod, _, verifier_mod = import_frico_target()
    blobs = load_xr_contract_blobs()

    special_files: dict[str, bytes] = {
        "usr/share/openxr/1/openxr_monado.json": blobs["openxr_manifest"],
        "usr/share/steamvr-monado/driver.vrdrivermanifest": blobs["driver_manifest"],
        "usr/share/steamvr-monado/resources/input/pico4_controller_profile.json": blobs[
            "profile"
        ],
        "usr/share/steamvr-monado/resources/input/pico4_vrcompositor_bindings.json": blobs[
            "bindings"
        ],
        "usr/share/steamvr-monado/resources/input/pico4_vrlink_bindings.json": blobs[
            "bindings"
        ],
        "usr/share/steamvr-monado/resources/input/pico4_hmd_profile.json": blobs[
            "hmd_profile"
        ],
        "usr/share/steamvr-monado/resources/input/pico4_hmd_vrcompositor_bindings.json": blobs[
            "hmd_bindings"
        ],
        "usr/share/pico4/openvrpaths.vrpath": blobs["openvrpaths"],
        "usr/share/pico4/steamvr.vrsettings": blobs["vrsettings"],
        "usr/share/pico4/frame-controller-remapping.json": blobs["remapping"],
        "etc/udev/rules.d/60-persistent-v4l.rules": b"# mask v4l_id\n",
        "usr/lib/systemd/user/gamescope-session.service.d/50-pico4.conf": (
            b"[Service]\nEnvironment=PICO4=1\n"
        ),
        "etc/iwd/main.conf": b"[DriverQuirks]\nDefaultInterface=ath11k_pci\n",
        "etc/NetworkManager/conf.d/50-pico4-wifi-address.conf": (
            b"[connection]\nwifi.cloned-mac-address=preserve\n"
        ),
        "etc/NetworkManager/conf.d/50-pico4-wifi-autoconnect.conf": (
            b"[device]\nwifi.iwd.autoconnect=false\n"
        ),
        "usr/lib/systemd/network/10-pico4-wlan.link": (
            b"[Match]\nOriginalName=wlan0\n\n[Link]\nNamePolicy=\nMACAddressPolicy=none\n"
        ),
        "usr/lib/systemd/zram-generator.conf.d/50-pico4.conf": (
            b"[zram0]\ncompression-algorithm = zstd\n"
        ),
        "etc/pipewire/pipewire.conf.d/51-pico4-quantum.conf": (
            b"context.properties = { default.clock.min-quantum = 1024 }\n"
        ),
        "etc/wireplumber/wireplumber.conf.d/51-pico4-sound-card.conf": (
            b"monitor.alsa.rules = [ ]\n"
        ),
        "etc/wireplumber/wireplumber.conf.d/50-pico4-no-cameras.conf": (
            b"wireplumber.profiles = { main = { monitor.v4l2 = disabled } }\n"
        ),
        "usr/share/alsa/ucm2/conf.d/sm8250/PICO4.conf": b"Syntax 4\n",
        "usr/share/alsa/ucm2/conf.d/sm8250/PICO4-HiFi.conf": b"SectionVerb { }\n",
    }
    extra_paths_by_pkg: dict[str, tuple[str, ...]] = {
        "pico4-monado": (
            "usr/share/steamvr-monado/resources/input/pico4_vrlink_bindings.json",
            "usr/share/steamvr-monado/resources/input/pico4_hmd_vrcompositor_bindings.json",
        ),
        "pico4-base": (
            "etc/iwd/main.conf",
            "etc/NetworkManager/conf.d/50-pico4-wifi-address.conf",
            "etc/NetworkManager/conf.d/50-pico4-wifi-autoconnect.conf",
            "usr/lib/systemd/network/10-pico4-wlan.link",
            "usr/lib/systemd/zram-generator.conf.d/50-pico4.conf",
        ),
        "pico4-audio": (
            "etc/pipewire/pipewire.conf.d/51-pico4-quantum.conf",
            "etc/wireplumber/wireplumber.conf.d/51-pico4-sound-card.conf",
            "usr/share/alsa/ucm2/conf.d/sm8250/PICO4.conf",
            "usr/share/alsa/ucm2/conf.d/sm8250/PICO4-HiFi.conf",
        ),
        "pico4-xr": ("etc/wireplumber/wireplumber.conf.d/50-pico4-no-cameras.conf",),
    }

    pkg_dir.mkdir(parents=True, exist_ok=True)
    patched_by_name: dict[str, object] = {}
    sums_lines: list[str] = []

    for pkg in catalog_mod.CURATED_PACKAGES:
        paths = list(pkg.required_paths)
        for extra in extra_paths_by_pkg.get(pkg.pkgname, ()):
            if extra not in paths:
                paths.append(extra)
        entries: list[dict[str, object]] = []
        if pkg.pkgname == "pico4-monado":
            entries.append(
                {
                    "name": "usr/share/steamvr-monado/resources/input/default_pico_controller_remapping.json",
                    "kind": "symlink",
                    "target": "/opt/steamvr/resources/input/default_pico_controller_remapping.json",
                }
            )
        for rel in paths:
            if rel == "etc/openxr/1/active_runtime.json":
                entries.append(
                    {
                        "name": rel,
                        "kind": "symlink",
                        "target": "/usr/share/openxr/1/openxr_monado.json",
                    }
                )
            elif rel == "usr/lib/libbasalt.so":
                entries.append(
                    {"name": rel, "kind": "symlink", "target": "libbasalt.so.2.0.1"}
                )
            elif rel in special_files:
                entries.append(
                    {
                        "name": rel,
                        "kind": "file",
                        "data": special_files[rel],
                        "mode": 0o644,
                    }
                )
            elif ".so" in Path(rel).name or (
                pkg.arch == "aarch64" and rel.startswith(("usr/bin/", "usr/libexec/"))
            ):
                entries.append(
                    {
                        "name": rel,
                        "kind": "file",
                        "data": make_minimal_elf64(extra=rel.encode()),
                        "mode": 0o755,
                    }
                )
            elif rel.startswith(("usr/bin/", "usr/libexec/", "usr/local/bin/")):
                entries.append(
                    {
                        "name": rel,
                        "kind": "file",
                        "data": b"#!/usr/bin/env python3\n# synth helper\n",
                        "mode": 0o755,
                    }
                )
            elif rel.endswith(".json"):
                entries.append(
                    {"name": rel, "kind": "file", "data": b"{}\n", "mode": 0o644}
                )
            else:
                entries.append(
                    {"name": rel, "kind": "file", "data": b"synthetic\n", "mode": 0o644}
                )
        if pkg.pkgname in ("pico4-audio", "pico4-power"):
            entries.append(
                {
                    "name": f"usr/lib/systemd/system/{pkg.pkgname}.service",
                    "kind": "file",
                    "data": b"[Unit]\nDescription=Omit\n",
                }
            )
        p_out, sha = build_synthetic_arch_pkg(
            pkg_dir / pkg.filename,
            pkgname=pkg.pkgname,
            pkgver="1.0-1",
            arch=pkg.arch,
            licenses=[pkg.upstream_license],
            entries=entries,
        )
        patched_by_name[pkg.pkgname] = dc_replace(pkg, sha256=sha)
        sums_lines.append(f"{sha}  {p_out.name}")

    sums_path = pkg_dir / "SHA256SUMS"
    sums_bytes = ("\n".join(sums_lines) + "\n").encode()
    sums_path.write_bytes(sums_bytes)
    sums_sha = hashlib.sha256(sums_bytes).hexdigest()

    with (
        mock.patch.dict(catalog_mod.CURATED_BY_NAME, patched_by_name, clear=True),
        mock.patch.dict(verifier_mod.CURATED_BY_NAME, patched_by_name, clear=True),
        mock.patch.dict(catalog_mod.UPSTREAM_PIN, {"sha256sums_sha256": sums_sha}),
    ):
        yield sums_path, sums_sha


def rewrite_manifest_image_pin(export_dir: Path) -> None:
    """Update image_sha256/image_size_bytes in manifest.json to simulate a forged manifest."""
    img_raw = (export_dir / BOARD_LAYER_IMAGE).read_bytes()
    man_path = export_dir / BOARD_LAYER_MANIFEST
    doc = json.loads(man_path.read_text(encoding="utf-8"))
    doc["image_sha256"] = hashlib.sha256(img_raw).hexdigest()
    doc["image_size_bytes"] = len(img_raw)
    man_path.write_text(
        json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )


def debugfs_mutate(image_path: Path, commands: list[str]) -> None:
    _, sys_ext4, _, _ = import_frico_system()
    debugfs_bin = Path(sys_ext4.discover_e2fs_tools().debugfs)
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", delete=False) as tf:
        tf.write("\n".join(commands) + "\n")
        cmd_file = Path(tf.name)
    try:
        proc = subprocess.run(
            [str(debugfs_bin), "-w", "-f", str(cmd_file), str(image_path)],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        err_lines = [
            line.strip()
            for line in (proc.stderr or "").splitlines()
            if line.strip() and not line.startswith("debugfs ")
        ]
        if proc.returncode != 0 or err_lines:
            raise AssertionError(
                f"debugfs mutation failed (rc={proc.returncode}): {err_lines or proc.stderr}"
            )
    finally:
        cmd_file.unlink(missing_ok=True)
