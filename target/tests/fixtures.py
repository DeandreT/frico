# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Synthetic Arch ``.pkg.tar.zst`` and minimal ELF64 fixture builders for ``target/tests``."""

from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tarfile
from typing import Any


def make_minimal_elf64(
    *, e_type: int = 3, e_machine: int = 183, extra: bytes = b"FRICO-TEST"
) -> bytes:
    """Return a minimal valid 64-bit little-endian ELF header (default ET_DYN=3, EM_AARCH64=183)."""
    ident = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    header = ident + struct.pack(
        "<HHIQQQIHHHHHH", e_type, e_machine, 1, 0, 0, 0, 0, 64, 0, 0, 0, 0, 0
    )
    return header + extra


def build_arch_pkg(
    dest: Path,
    *,
    pkgname: str,
    pkgver: str = "1.0-1",
    arch: str = "aarch64",
    licenses: list[str] | None = None,
    entries: list[dict[str, Any]] | None = None,
    install_script: str | None = None,
) -> tuple[Path, str]:
    """Create a synthetic Arch ``.pkg.tar.zst`` (or ``.pkg.tar.gz``) and return (path, sha256)."""
    lics = ["Unlicense"] if licenses is None else licenses
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        pkginfo_lines = [
            f"pkgname = {pkgname}",
            f"pkgver = {pkgver}",
            f"pkgdesc = Synthetic test fixture for {pkgname}",
            f"arch = {arch}",
        ]
        for lic in lics:
            pkginfo_lines.append(f"license = {lic}")
        pkginfo_bytes = ("\n".join(pkginfo_lines) + "\n").encode("utf-8")
        ti = tarfile.TarInfo(name=".PKGINFO")
        ti.size = len(pkginfo_bytes)
        ti.mode = 0o644
        tf.addfile(ti, io.BytesIO(pkginfo_bytes))

        if install_script is not None:
            ib = install_script.encode("utf-8")
            iti = tarfile.TarInfo(name=".INSTALL")
            iti.size = len(ib)
            iti.mode = 0o644
            tf.addfile(iti, io.BytesIO(ib))

        for item in entries or []:
            name = item["name"]
            kind = item.get("kind", "file")
            mode = int(item.get("mode", 0o755 if kind == "dir" else 0o644))
            mti = tarfile.TarInfo(name=name)
            mti.mode = mode
            mti.uid = int(item.get("uid", 0))
            mti.gid = int(item.get("gid", 0))
            mti.mtime = int(item.get("mtime", 1796973319))
            if kind == "dir":
                mti.type = tarfile.DIRTYPE
                tf.addfile(mti)
            elif kind == "file":
                data = item.get("data", b"")
                if isinstance(data, str):
                    data = data.encode("utf-8")
                mti.type = tarfile.REGTYPE
                mti.size = len(data)
                tf.addfile(mti, io.BytesIO(data))
            elif kind == "symlink":
                mti.type = tarfile.SYMTYPE
                mti.linkname = item["target"]
                tf.addfile(mti)
            elif kind == "hardlink":
                mti.type = tarfile.LNKTYPE
                mti.linkname = item["target"]
                tf.addfile(mti)
            elif kind == "chr":
                mti.type = tarfile.CHRTYPE
                mti.devmajor = 1
                mti.devminor = 3
                tf.addfile(mti)
            elif kind == "fifo":
                mti.type = tarfile.FIFOTYPE
                tf.addfile(mti)
            else:
                raise ValueError(f"Unsupported fixture kind: {kind!r}")

    raw_tar = buf.getvalue()
    if dest.name.endswith(".zst"):
        if sys.version_info >= (3, 14):
            from compression import zstd

            compressed = zstd.compress(raw_tar)
        else:
            proc = subprocess.run(
                ["zstd", "-q", "-c"], input=raw_tar, check=True, capture_output=True
            )
            compressed = proc.stdout
    elif dest.name.endswith(".gz"):
        import gzip

        compressed = gzip.compress(raw_tar)
    else:
        compressed = raw_tar

    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(compressed)
    return dest, hashlib.sha256(compressed).hexdigest()


def valid_steamvr_contract_blobs() -> dict[str, bytes]:
    """Return minimal valid OpenVR/SteamVR JSON payloads matching xr/bridge/validate_steamvr_contract.py."""
    driver_manifest = {
        "alwaysActivate": True,
        "name": "monado",
        "directory": "",
        "resourceOnly": False,
    }
    openxr_manifest = {
        "file_format_version": "1.0.0",
        "runtime": {"library_path": "/usr/lib/libopenxr_monado.so"},
    }
    openvrpaths = {
        "jsonid": "vrpathreg",
        "config": ["/home/steamos/.local/share/Steam/config"],
        "external_drivers": ["/usr/share/steamvr-monado"],
        "log": ["/home/steamos/.local/share/Steam/logs"],
        "runtime": ["/opt/steamvr"],
        "version": 1,
    }
    vrsettings = {
        "jsonid": "vrsettings",
        "steamvr": {
            "forcedDriver": "monado",
            "enableLinuxVulkanAsync": True,
            "activateMultipleDrivers": False,
        },
        "driver_monado": {"enable": True},
        "driver_cv": {"enable": False},
        "driver_frame_hmd": {"enable": False},
        "driver_frame_controller": {"enable": False},
    }
    profile = {
        "jsonid": "input_profile",
        "controller_type": "pico_controller",
        "device_class": "TrackedDeviceClass_Controller",
        "input_source": {
            "/input/trigger": {
                "type": "trigger",
                "value": True,
                "click": True,
                "touch": True,
            },
            "/input/grip": {"type": "trigger", "value": True, "click": True},
            "/input/joystick": {"type": "joystick", "click": True, "touch": True},
            "/input/a": {
                "type": "button",
                "side": "right",
                "click": True,
                "touch": True,
            },
            "/input/b": {
                "type": "button",
                "side": "right",
                "click": True,
                "touch": True,
            },
            "/input/x": {
                "type": "button",
                "side": "left",
                "click": True,
                "touch": True,
            },
            "/input/y": {
                "type": "button",
                "side": "left",
                "click": True,
                "touch": True,
            },
            "/input/menu": {"type": "button", "click": True},
            "/input/pico": {"type": "button", "click": True},
            "/input/system": {"type": "button", "click": True},
            "/output/haptic": {"type": "vibration"},
            "/pose/raw": {"type": "pose"},
            "/pose/aim": {"type": "pose"},
            "/pose/grip": {"type": "pose"},
        },
    }
    hmd_profile = {
        "jsonid": "input_profile",
        "controller_type": "pico4_hmd",
        "device_class": "TrackedDeviceClass_HMD",
        "input_source": {
            "/input/volume_up": {"type": "button", "click": True},
            "/input/volume_down": {"type": "button", "click": True},
            "/input/head_control": {"type": "button", "click": True},
            "/pose/raw": {"type": "pose"},
        },
    }
    hmd_bindings = {
        "controller_type": "pico4_hmd",
        "bindings": {
            "/actions/main": {
                "sources": [
                    {"path": "/user/head/input/volume_up"},
                    {"path": "/user/head/input/head_control"},
                ]
            }
        },
    }
    bindings = {
        "controller_type": "pico_controller",
        "bindings": {
            "/actions/main": {
                "sources": [
                    {"path": "/user/hand/left/input/trigger"},
                    {"path": "/user/hand/left/input/x"},
                    {"path": "/user/hand/right/input/a"},
                ]
            }
        },
    }
    remapping = {
        "from_controller_type": "frame_controller",
        "autoremappings": [
            {
                "from": "/user/hand/right/input/grip",
                "to": "/user/hand/right/input/grip",
            },
            {
                "from": "/user/hand/right/input/trigger",
                "to": "/user/hand/right/input/trigger",
            },
            {
                "from": "/user/hand/right/input/thumbstick",
                "to": "/user/hand/right/input/joystick",
            },
            {
                "from": "/user/hand/left/input/dpad_down",
                "to": "/user/hand/left/input/x",
            },
            {"from": "/user/hand/right/input/a", "to": "/user/hand/right/input/a"},
        ],
    }
    return {
        "driver_manifest": (json.dumps(driver_manifest, indent=2) + "\n").encode(
            "utf-8"
        ),
        "openxr_manifest": (json.dumps(openxr_manifest, indent=2) + "\n").encode(
            "utf-8"
        ),
        "openvrpaths": (json.dumps(openvrpaths, indent=2) + "\n").encode("utf-8"),
        "vrsettings": (json.dumps(vrsettings, indent=2) + "\n").encode("utf-8"),
        "profile": (json.dumps(profile, indent=2) + "\n").encode("utf-8"),
        "hmd_profile": (json.dumps(hmd_profile, indent=2) + "\n").encode("utf-8"),
        "hmd_bindings": (json.dumps(hmd_bindings, indent=2) + "\n").encode("utf-8"),
        "bindings": (json.dumps(bindings, indent=2) + "\n").encode("utf-8"),
        "remapping": (json.dumps(remapping, indent=2) + "\n").encode("utf-8"),
    }
