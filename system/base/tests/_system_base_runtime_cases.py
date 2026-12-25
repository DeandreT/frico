# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""PICO 4 runtime fixture and split-input composition cases."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
from typing import Any

from _system_base_fixture import (
    SYSTEMD_DBUS_POLICIES,
    SystemBaseFixture,
    _make_minimal_aarch64_elf,
    _write_pkg_tar_zst,
)
from frico_system_base import (
    PROFILE_MINIMAL,
    PROFILE_PICO4_RUNTIME,
    PROFILE_XR_EXTENDED,
    BaseBuildError,
    BaseSafetyError,
    build_clean_base,
    check_merged_viability,
    describe_profile_inputs,
    plan_clean_base,
    verify_clean_base,
)
from frico_system_base.profiles import PICO4_RUNTIME_EXACT_EXTRACT
from frico_system_base.safety import check_clean_entry_policy


class SystemBaseRuntimeCases(SystemBaseFixture):
    def _make_pico4_runtime_addon(self) -> dict[str, Any]:
        """Build synthetic Turnip/audio/network/delta archives split into a second inputs dir."""
        shared_dir = self.fx["inputs"]
        delta_dir = self.root / "inputs-delta"
        delta_dir.mkdir(mode=0o700)
        manifests = self.root / "manifests"

        elf_turnip = _make_minimal_aarch64_elf(needed=("libc.so.6", "libdbus-1.so.3"))
        elf_dbus_lib = _make_minimal_aarch64_elf(needed=("libc.so.6",))
        elf_dbus_broker = _make_minimal_aarch64_elf(
            interp="/lib/ld-linux-aarch64.so.1", needed=("libc.so.6",)
        )
        elf_libpw = _make_minimal_aarch64_elf(needed=("libc.so.6",))
        elf_pipewire = _make_minimal_aarch64_elf(
            interp="/lib/ld-linux-aarch64.so.1",
            needed=("libc.so.6", "libpipewire-0.3.so.0"),
        )
        elf_spa_alsa = _make_minimal_aarch64_elf(needed=("libc.so.6", "libasound.so.2"))
        elf_libasound = _make_minimal_aarch64_elf(needed=("libc.so.6",))
        elf_wireplumber = _make_minimal_aarch64_elf(
            interp="/lib/ld-linux-aarch64.so.1",
            needed=("libc.so.6", "libpipewire-0.3.so.0"),
        )
        elf_nm = _make_minimal_aarch64_elf(
            interp="/lib/ld-linux-aarch64.so.1", needed=("libc.so.6", "libdbus-1.so.3")
        )
        elf_iwd = _make_minimal_aarch64_elf(
            interp="/lib/ld-linux-aarch64.so.1", needed=("libc.so.6",)
        )
        elf_bt = _make_minimal_aarch64_elf(
            interp="/lib/ld-linux-aarch64.so.1", needed=("libc.so.6",)
        )
        elf_calib3d = _make_minimal_aarch64_elf(needed=("libc.so.6",))
        elf_python = _make_minimal_aarch64_elf(
            interp="/lib/ld-linux-aarch64.so.1", needed=("libc.so.6",)
        )
        elf_tkinter_bad = _make_minimal_aarch64_elf(
            needed=("libc.so.6", "libtcl8.6.so")
        )
        elf_suid_helper = _make_minimal_aarch64_elf(
            interp="/lib/ld-linux-aarch64.so.1", needed=("libc.so.6",)
        )

        icd_json = json.dumps(
            {
                "file_format_version": "1.0.0",
                "ICD": {
                    "library_path": "/usr/lib/libvulkan_freedreno.so",
                    "api_version": "1.4.359",
                },
            }
        ).encode("utf-8")

        def _add(
            dest_dir: Path, fn: str, members: dict[str, tuple[str, bytes | str, int]]
        ) -> tuple[int, str]:
            return _write_pkg_tar_zst(dest_dir / fn, members)

        # Put Turnip + audio in primary shared_dir, and network + delta in separate delta_dir.
        mesa_fn = "deckard-mesa-linux-aarch64-26.3.0-1-aarch64.pkg.tar.zst"
        mesa_sz, mesa_sha = _add(
            shared_dir,
            mesa_fn,
            {
                "usr/share/vulkan/icd.d/freedreno_icd.aarch64.json": (
                    "file",
                    icd_json,
                    0o644,
                ),
                "usr/lib/libvulkan_freedreno.so": ("file", elf_turnip, 0o755),
                "usr/share/licenses/deckard-mesa-linux-aarch64/LICENSE": (
                    "file",
                    b"MIT\n",
                    0o644,
                ),
            },
        )
        dbus_fn = "dbus-1.16.2-1-aarch64.pkg.tar.zst"
        dbus_sz, dbus_sha = _add(
            shared_dir,
            dbus_fn,
            {
                "usr/lib/libdbus-1.so.3.38.3": ("file", elf_dbus_lib, 0o755),
                "usr/lib/libdbus-1.so.3": ("symlink", "libdbus-1.so.3.38.3", 0o777),
                "usr/lib/dbus-daemon-launch-helper": ("file", elf_suid_helper, 0o4110),
            },
        )
        pw_fn = "pipewire-1:1.6.8-1.2-aarch64.pkg.tar.zst"
        pw_sz, pw_sha = _add(
            shared_dir,
            pw_fn,
            {
                "usr/bin/pipewire": ("file", elf_pipewire, 0o755),
                "usr/lib/libpipewire-0.3.so.0.1608.0": ("file", elf_libpw, 0o755),
                "usr/lib/libpipewire-0.3.so.0": (
                    "symlink",
                    "libpipewire-0.3.so.0.1608.0",
                    0o777,
                ),
                "usr/lib/spa-0.2/alsa/libspa-alsa.so": ("file", elf_spa_alsa, 0o755),
                "usr/lib/libasound.so.2.0.0": ("file", elf_libasound, 0o755),
                "usr/lib/libasound.so.2": ("symlink", "libasound.so.2.0.0", 0o777),
                "usr/bin/wireplumber": ("file", elf_wireplumber, 0o755),
                "usr/share/alsa/alsa.conf.d/50-pipewire.conf": (
                    "file",
                    b"# pw\n",
                    0o644,
                ),
                "etc/alsa/conf.d/50-pipewire.conf": (
                    "symlink",
                    "/usr/share/alsa/alsa.conf.d/50-pipewire.conf",
                    0o777,
                ),
            },
        )
        nm_fn = "networkmanager-1.52.1-1.1-aarch64.pkg.tar.zst"
        nm_sz, nm_sha = _add(
            delta_dir,
            nm_fn,
            {
                "usr/bin/NetworkManager": ("file", elf_nm, 0o755),
                "usr/lib/iwd/iwd": ("file", elf_iwd, 0o755),
                "usr/lib/bluetooth/bluetoothd": ("file", elf_bt, 0o755),
                "usr/lib/NetworkManager/conf.d/10-steamos-defaults.conf": (
                    "file",
                    b"[main]\n",
                    0o644,
                ),
            },
        )
        py_fn = "python-3.13.7-1-aarch64.pkg.tar.zst"
        py_sz, py_sha = _add(
            delta_dir,
            py_fn,
            {
                ".PKGINFO": (
                    "file",
                    b"pkgname = python\npkgver = 3.13.7-1\narch = aarch64\n",
                    0o644,
                ),
                "usr/bin/python3.13": ("file", elf_python, 0o755),
                "usr/bin/python3": ("symlink", "python3.13", 0o777),
                "usr/bin/dbus-broker": ("file", elf_dbus_broker, 0o755),
                "usr/lib/libopencv_calib3d.so.4.12.0": ("file", elf_calib3d, 0o755),
                "usr/lib/libopencv_calib3d.so.412": (
                    "symlink",
                    "libopencv_calib3d.so.4.12.0",
                    0o777,
                ),
                "usr/lib/python3.13/os.py": ("file", b"# stdlib\n", 0o644),
                "usr/lib/python3.13/__pycache__/os.cpython-313.pyc": (
                    "file",
                    b"pyc",
                    0o644,
                ),
                "usr/lib/python3.13/test/test_skip.py": ("file", b"# test\n", 0o644),
                "usr/lib/python3.13/lib-dynload/_tkinter.cpython-313-aarch64-linux-gnu.so": (
                    "file",
                    elf_tkinter_bad,
                    0o755,
                ),
            },
        )
        tz_fn = "tzdata-2025b-1-aarch64.pkg.tar.zst"
        tz_sz, tz_sha = _add(
            delta_dir,
            tz_fn,
            {
                "usr/share/zoneinfo/Etc/UCT": ("file", b"TZif2-utc-bytes", 0o644),
                "usr/share/zoneinfo/UTC": (
                    "hardlink",
                    "usr/share/zoneinfo/Etc/UCT",
                    0o644,
                ),
            },
        )
        elf_mount = _make_minimal_aarch64_elf(
            interp="/lib/ld-linux-aarch64.so.1", needed=("libc.so.6",)
        )
        elf_umount = _make_minimal_aarch64_elf(
            interp="/lib/ld-linux-aarch64.so.1", needed=("libc.so.6",)
        )
        ul_fn = "util-linux-2.41.2-1-aarch64.pkg.tar.zst"
        ul_sz, ul_sha = _add(
            delta_dir,
            ul_fn,
            {
                "usr/bin/mount": ("file", elf_mount, 0o4755),
                "usr/bin/umount": ("file", elf_umount, 0o4755),
                "usr/bin/mountpoint": ("file", elf_mount, 0o755),
            },
        )

        turnip_path = manifests / "turnip.json"
        turnip_path.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "packages": [
                        {
                            "name": "deckard-mesa-linux-aarch64",
                            "repo": "archlinux-deckard-hotfixes-0.3.x",
                            "version": "26.3.0-1",
                            "arch": "aarch64",
                            "filename": mesa_fn,
                            "url": f"https://example.invalid/{mesa_fn}",
                            "size": mesa_sz,
                            "sha256": mesa_sha,
                            "license": ["MIT"],
                        },
                        {
                            "name": "dbus",
                            "repo": "core",
                            "version": "1.16.2-1",
                            "arch": "aarch64",
                            "filename": dbus_fn,
                            "url": f"https://example.invalid/{dbus_fn}",
                            "size": dbus_sz,
                            "sha256": dbus_sha,
                            "license": ["AFL-2.1 OR GPL-2.0-or-later"],
                        },
                    ],
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        audio_path = manifests / "audio.json"
        audio_path.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "audio_packages": [
                        {
                            "pkgname": "pipewire",
                            "repo": "archlinux-deckard-hotfixes-release-0.3",
                            "version": "1:1.6.8-1.2",
                            "arch": "aarch64",
                            "filename": pw_fn,
                            "url": f"https://example.invalid/{pw_fn}",
                            "size_bytes": pw_sz,
                            "sha256": pw_sha,
                            "licenses": ["MIT"],
                        }
                    ],
                    "expected_member_digests": {
                        "usr/lib/spa-0.2/alsa/libspa-alsa.so": {
                            "sha256": hashlib.sha256(elf_spa_alsa).hexdigest(),
                            "require_aarch64_elf": True,
                        },
                        "usr/lib/libpipewire-0.3.so.0.1608.0": {
                            "sha256": hashlib.sha256(elf_libpw).hexdigest(),
                            "require_aarch64_elf": True,
                        },
                        "usr/lib/libasound.so.2.0.0": {
                            "sha256": hashlib.sha256(elf_libasound).hexdigest(),
                            "require_aarch64_elf": True,
                        },
                    },
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        network_path = manifests / "network.json"
        network_path.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "network_packages": [
                        {
                            "pkgname": "networkmanager",
                            "repo": "archlinux-deckard-hotfixes-release-0.3",
                            "version": "1.52.1-1.1",
                            "arch": "aarch64",
                            "filename": nm_fn,
                            "url": f"https://example.invalid/{nm_fn}",
                            "size_bytes": nm_sz,
                            "sha256": nm_sha,
                            "licenses": ["LGPL-2.1-or-later"],
                        }
                    ],
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        p4_delta_path = manifests / "p4_delta.json"
        p4_delta_path.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "packages": [
                        {
                            "name": "python",
                            "repo": "core",
                            "version": "3.13.7-1",
                            "arch": "aarch64",
                            "filename": py_fn,
                            "url": f"https://example.invalid/{py_fn}",
                            "size_bytes": py_sz,
                            "sha256": py_sha,
                            "licenses": ["PSF-2.0"],
                        },
                        {
                            "name": "tzdata",
                            "repo": "core",
                            "version": "2025b-1",
                            "arch": "aarch64",
                            "filename": tz_fn,
                            "url": f"https://example.invalid/{tz_fn}",
                            "size_bytes": tz_sz,
                            "sha256": tz_sha,
                            "licenses": ["LicenseRef-Public-Domain", "BSD-3-Clause"],
                        },
                        {
                            "name": "util-linux",
                            "repo": "core",
                            "version": "2.41.2-1",
                            "arch": "aarch64",
                            "filename": ul_fn,
                            "url": f"https://example.invalid/{ul_fn}",
                            "size_bytes": ul_sz,
                            "sha256": ul_sha,
                            "licenses": ["GPL-2.0-or-later"],
                        },
                    ],
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        exact_override = {
            "deckard-mesa-linux-aarch64": (
                "usr/share/vulkan/icd.d/freedreno_icd.aarch64.json",
                "usr/lib/libvulkan_freedreno.so",
                "usr/share/licenses/deckard-mesa-linux-aarch64/LICENSE",
            ),
            "dbus": ("usr/lib/libdbus-1.so.3", "usr/lib/libdbus-1.so.3.38.3"),
            "pipewire": (
                "usr/bin/pipewire",
                "usr/lib/libpipewire-0.3.so.0",
                "usr/lib/libpipewire-0.3.so.0.1608.0",
                "usr/lib/spa-0.2/alsa/libspa-alsa.so",
                "usr/lib/libasound.so.2",
                "usr/lib/libasound.so.2.0.0",
                "usr/bin/wireplumber",
                "usr/share/alsa/alsa.conf.d/50-pipewire.conf",
            ),
            "networkmanager": (
                "usr/bin/NetworkManager",
                "usr/lib/iwd/iwd",
                "usr/lib/bluetooth/bluetoothd",
                "usr/lib/NetworkManager/conf.d/10-steamos-defaults.conf",
            ),
            "python": (
                "usr/bin/python3",
                "usr/bin/python3.13",
                "usr/bin/dbus-broker",
                "usr/lib/libopencv_calib3d.so.412",
                "usr/lib/libopencv_calib3d.so.4.12.0",
            ),
            "util-linux": ("usr/bin/mountpoint",),
            "systemd": PICO4_RUNTIME_EXACT_EXTRACT["systemd"],
        }
        prefix_override = {
            "pipewire": {
                "allow_prefixes": (),
                "allow_exact": ("etc/alsa/conf.d/50-pipewire.conf",),
                "exclude_prefixes": (),
                "exclude_substrings": (),
                "exclude_suffixes": (),
            },
            "python": {
                "allow_prefixes": ("usr/lib/python3.13/",),
                "allow_exact": (),
                "exclude_prefixes": ("usr/lib/python3.13/test/",),
                "exclude_substrings": ("__pycache__/", "/_tkinter.cpython-"),
                "exclude_suffixes": (".pyc",),
            },
            "tzdata": {
                "allow_prefixes": (),
                "allow_exact": ("usr/share/zoneinfo/Etc/UCT", "usr/share/zoneinfo/UTC"),
                "exclude_prefixes": (),
                "exclude_substrings": (),
                "exclude_suffixes": (),
            },
            "util-linux": {
                "allow_prefixes": (),
                "allow_exact": ("usr/bin/mount", "usr/bin/umount"),
                "strip_suid_exact": ("usr/bin/mount", "usr/bin/umount"),
                "exclude_prefixes": (),
                "exclude_substrings": (),
                "exclude_suffixes": (),
            },
        }
        return {
            "delta_dir": delta_dir,
            "turnip_path": turnip_path,
            "audio_path": audio_path,
            "network_path": network_path,
            "p4_delta_path": p4_delta_path,
            "exact_override": exact_override,
            "prefix_override": prefix_override,
        }

    def test_describe_profile_inputs_shipped_manifests_and_cli_json(self) -> None:
        m_min = describe_profile_inputs(PROFILE_MINIMAL)
        m_xr = describe_profile_inputs(PROFILE_XR_EXTENDED)
        m_p4 = describe_profile_inputs(PROFILE_PICO4_RUNTIME)

        self.assertEqual(m_min["package_count"], 21)
        self.assertEqual(m_min["delta_package_count"], 0)
        self.assertIsNone(m_min["delta_manifest_relpath"])

        self.assertEqual(m_xr["package_count"], 54)
        self.assertEqual(m_xr["delta_package_count"], 0)
        self.assertIsNone(m_xr["delta_manifest_relpath"])

        self.assertEqual(m_p4["package_count"], 110)
        self.assertEqual(m_p4["delta_package_count"], 25)
        self.assertEqual(
            m_p4["delta_manifest_relpath"],
            "system/base/manifests/pico4_runtime_delta.json",
        )
        self.assertTrue(m_p4["lavapipe_excluded"])
        self.assertTrue(m_p4["target_overlay_excluded"])
        self.assertFalse(m_p4["boot_ready"])
        self.assertFalse(m_p4["flashable_image"])

        all_names = {p["name"] for p in m_p4["all_packages"]}
        for forbidden in (
            "vulkan-swrast",
            "llvm-libs",
            "pico4-monado",
            "pico4-basalt",
            "pico4-base",
        ):
            self.assertNotIn(forbidden, all_names)
        for required in (
            "deckard-mesa-linux-aarch64",
            "pipewire-audio",
            "networkmanager",
            "iwd",
            "bluez",
            "python",
            "dbus-broker",
            "util-linux",
            "e2fsprogs",
            "alsa-utils",
            "grep",
            "iproute2",
            "libbpf",
            "libelf",
            "libmnl",
            "sed",
            "v4l-utils",
        ):
            self.assertIn(required, all_names)

        # CLI profile-inputs --format json returns identical counts cleanly
        env = dict(os.environ)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src")
        proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "frico_system_base",
                "profile-inputs",
                "--profile",
                PROFILE_PICO4_RUNTIME,
                "--format",
                "json",
            ],
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        parsed = json.loads(proc.stdout)
        self.assertEqual(parsed["package_count"], 110)
        self.assertEqual(parsed["delta_package_count"], 25)

    def test_pico4_runtime_split_inputs_build_verify_viability_and_hardlinks(
        self,
    ) -> None:
        addon = self._make_pico4_runtime_addon()
        inputs_pair = [self.fx["inputs"], addon["delta_dir"]]

        plan = plan_clean_base(
            inputs_pair,
            profile=PROFILE_PICO4_RUNTIME,
            systemd_manifest_path=self.fx["sf_path"],
            vm_manifest_path=self.fx["vm_path"],
            xr_driver_manifest_path=self.fx["drv_path"],
            xr_delta_manifest_path=self.fx["delta_path"],
            turnip_manifest_path=addon["turnip_path"],
            audio_pins_path=addon["audio_path"],
            network_pins_path=addon["network_path"],
            pico4_delta_manifest_path=addon["p4_delta_path"],
        )
        self.assertTrue(plan["ready"], plan["errors"])
        self.assertEqual(len(plan["inputs_dirs"]), 2)
        self.assertTrue(plan["includes_pico4_runtime_stack"])
        self.assertFalse(plan["boot_ready"])

        out = self.root / "out-pico4-runtime"
        man = build_clean_base(
            inputs_pair,
            out,
            profile=PROFILE_PICO4_RUNTIME,
            systemd_manifest_path=self.fx["sf_path"],
            vm_manifest_path=self.fx["vm_path"],
            xr_driver_manifest_path=self.fx["drv_path"],
            xr_delta_manifest_path=self.fx["delta_path"],
            turnip_manifest_path=addon["turnip_path"],
            audio_pins_path=addon["audio_path"],
            network_pins_path=addon["network_path"],
            pico4_delta_manifest_path=addon["p4_delta_path"],
            extra_extract_override=self.fx["extra_extract"],
            pico4_exact_extract_override=addon["exact_override"],
            pico4_prefix_extract_override=addon["prefix_override"],
        )
        self.assertEqual(man["profile"], PROFILE_PICO4_RUNTIME)
        self.assertTrue(man["includes_pico4_runtime_stack"])
        self.assertFalse(man["boot_ready"])
        self.assertFalse(man["flashable_image"])
        self.assertIn(
            "usr/lib/libvulkan_freedreno.so", man["verified_pico4_runtime_members"]
        )
        self.assertIn(
            "usr/lib/spa-0.2/alsa/libspa-alsa.so", man["verified_pico4_runtime_members"]
        )

        base = out / "base"
        # Clean runtime files, mount/umount with SUID stripped to 0755, empty 0-byte /etc/machine-id,
        # absolute symlink & hardlink resolution present
        self.assertTrue(
            (base / "usr/share/vulkan/icd.d/freedreno_icd.aarch64.json").is_file()
        )
        self.assertTrue((base / "usr/lib/python3.13/os.py").is_file())
        self.assertTrue((base / "etc/alsa/conf.d/50-pipewire.conf").is_symlink())
        self.assertEqual(
            (base / "usr/share/zoneinfo/UTC").read_bytes(), b"TZif2-utc-bytes"
        )
        # util-linux mount/umount + key #5 executables are 0755 (executable, zero SUID)
        for exe_rel in (
            "usr/bin/env",
            "usr/bin/mount",
            "usr/bin/umount",
            "usr/bin/python3.13",
            "usr/lib/systemd/systemd",
            "usr/lib/iwd/iwd",
            "usr/bin/NetworkManager",
        ):
            st = os.lstat(base / exe_rel)
            self.assertEqual(
                stat.S_IMODE(st.st_mode), 0o755, f"Expected 0755 on /{exe_rel}"
            )
        # Empty zero-byte /etc/machine-id mountpoint (mode 0444, no populated ID)
        mid_path = base / "etc/machine-id"
        self.assertTrue(mid_path.is_file() and not mid_path.is_symlink())
        self.assertEqual(mid_path.read_bytes(), b"")
        self.assertEqual(stat.S_IMODE(os.lstat(mid_path).st_mode), 0o444)
        self.assertIn("etc/machine-id", man["verified_pico4_runtime_members"])
        self.assertIn("usr/bin/mount", man["verified_pico4_runtime_members"])
        self.assertIn("usr/bin/umount", man["verified_pico4_runtime_members"])
        for rel, data in SYSTEMD_DBUS_POLICIES.items():
            path = base / rel
            self.assertEqual(path.lstat().st_mode, stat.S_IFREG | 0o644)
            self.assertEqual(path.read_bytes(), data)
            self.assertEqual(
                man["verified_pico4_runtime_members"][rel],
                {
                    "sha256": hashlib.sha256(data).hexdigest(),
                    "size_bytes": len(data),
                    "source": "steamframe:systemd_257_foss",
                },
            )
        # SUID helper, pycache, test stdlib, and _tkinter strictly excluded
        self.assertFalse((base / "usr/lib/dbus-daemon-launch-helper").exists())
        self.assertFalse((base / "usr/lib/python3.13/__pycache__").exists())
        self.assertFalse((base / "usr/lib/python3.13/test").exists())
        self.assertFalse((base / "usr/lib/python3.13/lib-dynload").exists())
        # Upstream systemd udev device/seat rules and zram-generator stay omitted and are explicitly disclosed
        for omitted_rel in (
            "usr/lib/udev/rules.d/50-udev-default.rules",
            "usr/lib/udev/rules.d/70-uaccess.rules",
            "usr/lib/udev/rules.d/71-seat.rules",
            "usr/lib/udev/rules.d/73-seat-late.rules",
            "usr/lib/udev/rules.d/99-systemd.rules",
            "usr/lib/systemd/system-generators/zram-generator",
        ):
            self.assertFalse(
                (base / omitted_rel).exists(), f"Unexpectedly staged /{omitted_rel}"
            )
        absent_by_comp = {
            item["component"]: item["detail"] for item in man["known_absent"]
        }
        self.assertIn("systemd_udev_device_and_seat_rules", absent_by_comp)
        self.assertIn(
            "70-uaccess.rules", absent_by_comp["systemd_udev_device_and_seat_rules"]
        )
        self.assertIn(
            "71-seat.rules", absent_by_comp["systemd_udev_device_and_seat_rules"]
        )
        self.assertIn(
            "never grants hardware device access",
            absent_by_comp["systemd_udev_device_and_seat_rules"],
        )
        self.assertIn("zram_generator_binary", absent_by_comp)
        self.assertIn("50-pico4.conf", absent_by_comp["zram_generator_binary"])
        self.assertIn(
            "static configuration only", absent_by_comp["zram_generator_binary"]
        )

        ver = verify_clean_base(out)
        self.assertTrue(ver["verified"], ver["errors"])

        # Populating /etc/machine-id in pico4-runtime MUST fail verification
        os.chmod(mid_path, 0o644)
        mid_path.write_bytes(b"0123456789abcdef0123456789abcdef\n")
        os.chmod(mid_path, 0o444)
        try:
            ver_pop = verify_clean_base(out)
            self.assertFalse(ver_pop["verified"])
            self.assertTrue(any("machine-id" in e for e in ver_pop["errors"]))
        finally:
            os.chmod(mid_path, 0o644)
            mid_path.write_bytes(b"")
            os.chmod(mid_path, 0o444)

        # Even empty /etc/machine-id remains forbidden on minimal/xr-extended policy
        sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "system" / "src"))
        from frico_system import vfs as sys_vfs

        with self.assertRaises(BaseSafetyError):
            check_clean_entry_policy(
                "etc/machine-id",
                "file",
                0o444,
                None,
                sys_vfs=sys_vfs,
                allow_empty_machine_id=False,
                size_bytes=0,
                sha256="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            )

        # Synthetic target overlay needing libdbus-1, libopencv_calib3d, libasound, and python3 -> 100% viable
        ov = self.root / "synth-p4-overlay"
        (ov / "usr/bin").mkdir(parents=True)
        (ov / "usr/bin/monado-cli").write_bytes(
            _make_minimal_aarch64_elf(
                interp="/lib/ld-linux-aarch64.so.1",
                needed=("libc.so.6", "libdbus-1.so.3", "libopencv_calib3d.so.412"),
            )
        )
        (ov / "usr/bin/spa-alsa-check").write_bytes(
            _make_minimal_aarch64_elf(
                interp="/lib/ld-linux-aarch64.so.1",
                needed=("libc.so.6", "libasound.so.2"),
            )
        )
        (ov / "usr/bin/pico4-helper").write_text(
            "#!/usr/bin/env python3\nprint('ok')\n", encoding="utf-8"
        )

        rep = check_merged_viability(base, ov)
        self.assertEqual(
            rep["base_summary"]["elf_viable"], rep["base_summary"]["elf_total"]
        )
        self.assertEqual(rep["target_summary"]["elf_viable"], 2)
        self.assertEqual(rep["target_summary"]["script_interpreter_present"], 1)
        self.assertEqual(rep["missing_sonames"], {})
        self.assertEqual(rep["missing_interpreters"], {})

        # Verify pico4-runtime single-field manifest mutations are rejected cleanly
        man_path = out / "manifest.json"
        orig_txt = man_path.read_text(encoding="utf-8")
        orig = json.loads(orig_txt)
        for label, patch in (
            ("p4_flag_false", {"includes_pico4_runtime_stack": False}),
            ("p4_verified_members_not_dict", {"verified_pico4_runtime_members": []}),
            ("p4_profile_downgraded_to_minimal", {"profile": PROFILE_MINIMAL}),
        ):
            mut = dict(orig)
            mut.update(patch)
            man_path.write_text(json.dumps(mut, indent=2) + "\n", encoding="utf-8")
            try:
                v_bad = verify_clean_base(out)
                self.assertFalse(
                    v_bad["verified"], f"Mutation {label!r} unexpectedly verified True"
                )
            finally:
                man_path.write_text(orig_txt, encoding="utf-8")

    def test_pico4_runtime_refuses_lavapipe_package_and_bad_icd(self) -> None:
        addon = self._make_pico4_runtime_addon()

        # 1. Manifest attempting to pull in vulkan-swrast (Lavapipe) is refused before extraction
        bad_delta = self.root / "manifests/bad_lavapipe_delta.json"
        doc = json.loads(addon["p4_delta_path"].read_text(encoding="utf-8"))
        doc["packages"].append(
            {
                "name": "vulkan-swrast",
                "repo": "extra",
                "version": "1:25.2.7-1",
                "arch": "aarch64",
                "filename": "vulkan-swrast-1:25.2.7-1-aarch64.pkg.tar.zst",
                "url": "https://example.invalid/vulkan-swrast.pkg.tar.zst",
                "size_bytes": 1234,
                "sha256": "a" * 64,
                "licenses": ["MIT"],
            }
        )
        bad_delta.write_text(json.dumps(doc, indent=2), encoding="utf-8")
        with self.assertRaises(BaseBuildError):
            plan_clean_base(
                [self.fx["inputs"], addon["delta_dir"]],
                profile=PROFILE_PICO4_RUNTIME,
                systemd_manifest_path=self.fx["sf_path"],
                vm_manifest_path=self.fx["vm_path"],
                xr_driver_manifest_path=self.fx["drv_path"],
                xr_delta_manifest_path=self.fx["delta_path"],
                turnip_manifest_path=addon["turnip_path"],
                audio_pins_path=addon["audio_path"],
                network_pins_path=addon["network_path"],
                pico4_delta_manifest_path=bad_delta,
            )

        # 2. Vulkan ICD pointing at libvulkan_lvp.so is refused
        bad_mesa_fn = "deckard-mesa-linux-aarch64-26.3.0-1-aarch64.pkg.tar.zst"
        bad_shared = self.root / "bad-turnip-shared"
        shutil.copytree(self.fx["inputs"], bad_shared)
        bad_icd = json.dumps(
            {
                "file_format_version": "1.0.0",
                "ICD": {"library_path": "/usr/lib/libvulkan_lvp.so"},
            }
        ).encode("utf-8")
        sz, sha = _write_pkg_tar_zst(
            bad_shared / bad_mesa_fn,
            {
                "usr/share/vulkan/icd.d/freedreno_icd.aarch64.json": (
                    "file",
                    bad_icd,
                    0o644,
                ),
                "usr/lib/libvulkan_freedreno.so": (
                    "file",
                    _make_minimal_aarch64_elf(needed=("libc.so.6",)),
                    0o755,
                ),
                "usr/share/licenses/deckard-mesa-linux-aarch64/LICENSE": (
                    "file",
                    b"MIT\n",
                    0o644,
                ),
            },
        )
        bad_turnip = self.root / "manifests/bad_turnip.json"
        t_doc = json.loads(addon["turnip_path"].read_text(encoding="utf-8"))
        t_doc["packages"][0]["size"] = sz
        t_doc["packages"][0]["sha256"] = sha
        bad_turnip.write_text(json.dumps(t_doc, indent=2), encoding="utf-8")
        with self.assertRaises(BaseBuildError):
            build_clean_base(
                [bad_shared, addon["delta_dir"]],
                self.root / "out-bad-icd",
                profile=PROFILE_PICO4_RUNTIME,
                systemd_manifest_path=self.fx["sf_path"],
                vm_manifest_path=self.fx["vm_path"],
                xr_driver_manifest_path=self.fx["drv_path"],
                xr_delta_manifest_path=self.fx["delta_path"],
                turnip_manifest_path=bad_turnip,
                audio_pins_path=addon["audio_path"],
                network_pins_path=addon["network_path"],
                pico4_delta_manifest_path=addon["p4_delta_path"],
                extra_extract_override=self.fx["extra_extract"],
                pico4_exact_extract_override=addon["exact_override"],
                pico4_prefix_extract_override=addon["prefix_override"],
            )
        self.assertFalse((self.root / "out-bad-icd").exists())

    def test_issue40_helper_commands_licenses_udev_allowlist_and_omissions(
        self,
    ) -> None:
        from frico_system_base.profiles import (
            CORE_CLEAN_EXTRA_EXTRACT,
            PICO4_RUNTIME_DELTA_RELPATH,
            PICO4_RUNTIME_EXACT_EXTRACT,
            PICO4_RUNTIME_PREFIX_EXTRACT,
            known_absent_for_profile,
        )

        repo_root = Path(__file__).resolve().parents[3]
        delta_doc = json.loads(
            (repo_root / PICO4_RUNTIME_DELTA_RELPATH).read_text(encoding="utf-8")
        )
        pkgs_by_name = {p["name"]: p for p in delta_doc["packages"]}
        self.assertEqual(len(pkgs_by_name), 25)

        # 1. Accurate licenses for all 8 added packages (including GPL-2.0-or-later for v4l2-ctl)
        expected_licenses = {
            "alsa-utils": ["GPL-2.0-or-later"],
            "grep": ["GPL-3.0-or-later"],
            "iproute2": ["GPL-2.0-or-later"],
            "libbpf": ["LGPL-2.1-only OR BSD-2-Clause"],
            "libelf": ["GPL-2.0-or-later OR LGPL-3.0-or-later"],
            "libmnl": ["LGPL-2.1-or-later"],
            "sed": ["GPL-3.0-or-later"],
            "v4l-utils": ["GPL-2.0-or-later", "LGPL-2.1-or-later"],
        }
        for name, exp_lic in expected_licenses.items():
            self.assertIn(name, pkgs_by_name)
            rec = pkgs_by_name[name]
            self.assertEqual(rec["licenses"], exp_lic)
            self.assertTrue(rec["overpressure_lock_match"])
            self.assertEqual(len(rec["sha256"]), 64)
            self.assertGreater(rec["size_bytes"], 0)
        self.assertEqual(
            pkgs_by_name["v4l-utils"]["verified_spdx_license"],
            "GPL-2.0-or-later AND LGPL-2.1-or-later",
        )

        # 2. All curated script commands, transitive libs, notices, and minimal intact udev rules selected
        all_p4_exact: set[str] = set()
        for paths in PICO4_RUNTIME_EXACT_EXTRACT.values():
            all_p4_exact.update(paths)
        for rule in PICO4_RUNTIME_PREFIX_EXTRACT.values():
            all_p4_exact.update(rule.get("allow_exact", ()))

        for req_path in (
            "usr/bin/blockdev",
            "usr/bin/e2fsck",
            "usr/bin/fsck.ext4",
            "usr/bin/grep",
            "usr/bin/sed",
            "usr/bin/ip",
            "usr/bin/amixer",
            "usr/bin/v4l2-ctl",
            "usr/lib/libv4l2.so.0",
            "usr/lib/libv4lconvert.so.0",
            "usr/lib/libbpf.so.1",
            "usr/lib/libelf.so.1",
            "usr/lib/libmnl.so.0",
            "usr/share/licenses/bzip2/LICENSE",
            "usr/share/licenses/e2fsprogs/MIT-LICENSE",
            "usr/share/licenses/libbpf/LICENSE.BSD-2-Clause",
            "usr/share/licenses/libwireplumber/LICENSE",
            "usr/share/licenses/lua/LICENSE",
            "usr/share/licenses/mpdecimal/COPYRIGHT.txt",
            "usr/share/licenses/sqlite/license.txt",
            "usr/share/licenses/tzdata/LICENSE",
            "usr/share/licenses/util-linux/COPYING.BSD-2-Clause",
            "usr/lib/udev/rules.d/60-drm.rules",
            "usr/lib/udev/rules.d/60-input-id.rules",
            "usr/lib/udev/rules.d/60-persistent-alsa.rules",
            "usr/lib/udev/rules.d/60-persistent-input.rules",
            "usr/lib/udev/rules.d/60-persistent-storage.rules",
            "usr/lib/udev/rules.d/75-net-description.rules",
            "usr/lib/udev/rules.d/80-net-setup-link.rules",
            "usr/lib/udev/ata_id",
            "usr/lib/udev/scsi_id",
        ):
            self.assertIn(
                req_path,
                all_p4_exact,
                f"Missing required pico4-runtime extract /{req_path}",
            )

        # 3. Strict negative omissions: no fsck services, no 99-default.link, no perm/seat/camera/RUN udev rules, no minimal leakage
        all_core_exact: set[str] = set()
        for paths in CORE_CLEAN_EXTRA_EXTRACT.values():
            all_core_exact.update(paths)
        all_selected = all_p4_exact | all_core_exact
        for forbidden_path in (
            "usr/lib/systemd/network/99-default.link",
            "usr/lib/systemd/systemd-fsck",
            "usr/lib/systemd/system/systemd-fsck-root.service",
            "usr/lib/systemd/system/systemd-fsck@.service",
            "usr/lib/udev/rules.d/50-udev-default.rules",
            "usr/lib/udev/rules.d/60-block.rules",
            "usr/lib/udev/rules.d/60-evdev.rules",
            "usr/lib/udev/rules.d/60-persistent-v4l.rules",
            "usr/lib/udev/rules.d/70-power-switch.rules",
            "usr/lib/udev/rules.d/70-uaccess.rules",
            "usr/lib/udev/rules.d/71-seat.rules",
            "usr/lib/udev/rules.d/73-seat-late.rules",
            "usr/lib/udev/rules.d/78-sound-card.rules",
            "usr/lib/udev/rules.d/80-drivers.rules",
            "usr/lib/udev/rules.d/99-systemd.rules",
            "usr/lib/udev/v4l_id",
            "usr/bin/alsamixer",
            "usr/bin/alsactl",
            "usr/bin/tc",
            "usr/bin/ss",
            "usr/bin/v4l2-compliance",
            "usr/bin/mke2fs",
        ):
            self.assertNotIn(
                forbidden_path,
                all_selected,
                f"Forbidden path selected: /{forbidden_path}",
            )

        # Minimal/xr-extended extraction must not pull in the new pico4-runtime systemd udev rules
        self.assertFalse(
            any(p.startswith("usr/lib/udev/rules.d/") for p in all_core_exact)
        )

        # 4. Honest disclosure in known_absent (udev boundaries, persist by-name prerequisite, omitted fsck services)
        absent_map = {
            item["component"]: item["detail"]
            for item in known_absent_for_profile(PROFILE_PICO4_RUNTIME)
        }
        self.assertIn("systemd_udev_device_and_seat_rules", absent_map)
        self.assertIn(
            "80-net-setup-link", absent_map["systemd_udev_device_and_seat_rules"]
        )
        self.assertIn(
            "99-default.link", absent_map["systemd_udev_device_and_seat_rules"]
        )
        self.assertIn("persist_by_name_udev_alias", absent_map)
        self.assertIn(
            "/dev/block/by-name/persist", absent_map["persist_by_name_udev_alias"]
        )
        self.assertIn(
            "/dev/disk/by-partlabel/persist", absent_map["persist_by_name_udev_alias"]
        )
        self.assertIn("systemd_fsck_services_omitted", absent_map)

        # 5. Synthetic build exercising e2fsprogs hardlink (fsck.ext4 -> e2fsck), executable modes, and safe udev rule contents
        addon = self._make_pico4_runtime_addon()
        elf_exec = _make_minimal_aarch64_elf(
            interp="/lib/ld-linux-aarch64.so.1",
            needed=("libc.so.6", "ld-linux-aarch64.so.1"),
        )
        safe_rule = (
            b'SUBSYSTEM!="net", GOTO="net_setup_link_end"\n'
            b'IMPORT{builtin}="path_id"\n'
            b'IMPORT{builtin}="net_setup_link"\n'
            b'NAME=="", ENV{ID_NET_NAME}!="", NAME="$env{ID_NET_NAME}"\n'
            b'LABEL="net_setup_link_end"\n'
        )
        e2fs_pkg = addon["delta_dir"] / "e2fsprogs-synth.pkg.tar.zst"
        e2fs_sz, e2fs_sha = _write_pkg_tar_zst(
            e2fs_pkg,
            {
                "usr/bin/e2fsck": ("file", elf_exec, 0o755),
                "usr/bin/fsck.ext4": ("hardlink", "usr/bin/e2fsck", 0o755),
                "usr/share/licenses/e2fsprogs/MIT-LICENSE": ("file", b"MIT\n", 0o644),
                "usr/lib/udev/rules.d/80-net-setup-link.rules": (
                    "file",
                    safe_rule,
                    0o644,
                ),
                "usr/lib/udev/rules.d/70-uaccess.rules": (
                    "file",
                    b'TAG+="uaccess"\n',
                    0o644,
                ),
            },
        )
        from frico_system_base.builder import _extract_prefix_filtered_entries

        from frico_system.package_projection import PackagePin

        entries = _extract_prefix_filtered_entries(
            PackagePin(e2fs_pkg, e2fs_pkg.name, e2fs_sz, e2fs_sha),
            allow_exact=(
                "usr/bin/e2fsck",
                "usr/bin/fsck.ext4",
                "usr/share/licenses/e2fsprogs/MIT-LICENSE",
                "usr/lib/udev/rules.d/80-net-setup-link.rules",
            ),
        )
        by_path = {e.path: e for e in entries}
        self.assertEqual(
            set(by_path),
            {
                "usr/bin/e2fsck",
                "usr/bin/fsck.ext4",
                "usr/share/licenses/e2fsprogs/MIT-LICENSE",
                "usr/lib/udev/rules.d/80-net-setup-link.rules",
            },
        )
        self.assertEqual(by_path["usr/bin/fsck.ext4"].data, elf_exec)
        self.assertEqual(stat.S_IMODE(by_path["usr/bin/fsck.ext4"].mode), 0o755)
        self.assertNotIn("usr/lib/udev/rules.d/70-uaccess.rules", by_path)
        rule_txt = by_path["usr/lib/udev/rules.d/80-net-setup-link.rules"].data.decode(
            "utf-8"
        )
        for forbidden_tok in (
            "MODE=",
            "GROUP=",
            "OWNER=",
            "TAG+=",
            "SYSTEMD_WANTS",
            "RUN+",
        ):
            self.assertNotIn(forbidden_tok, rule_txt)
