# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Generated system trees only. No Steam installation or user profile."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from frico_xr_session import steamxr as xr


def library(
    *,
    name: str = xr.NEGOTIATE,
    info: int = 18,
    visibility: int = 0,
    section: int = 1,
    address: int = 480,
    machine: int = 183,
    kind: int = 3,
    flags: int = 5,
) -> bytes:
    """Sectionless ELF with PT_DYNAMIC, a SysV hash and one exported function."""
    image = bytearray(512)
    struct.pack_into(
        "<16sHHIQQQIHHHHHH",
        image,
        0,
        b"\x7fELF\x02\x01\x01",
        kind,
        machine,
        1,
        0,
        64,
        0,
        0,
        64,
        56,
        2,
        64,
        0,
        0,
    )
    struct.pack_into("<IIQQQQQQ", image, 64, 1, flags, 0, 0, 0, 512, 512, 4096)
    struct.pack_into("<IIQQQQQQ", image, 120, 2, 4, 176, 176, 176, 96, 96, 8)
    for i, pair in enumerate(((4, 272), (5, 352), (6, 304), (10, 128), (11, 24))):
        struct.pack_into("<QQ", image, 176 + i * 16, *pair)
    struct.pack_into("<5I", image, 272, 1, 2, 1, 0, 0)
    struct.pack_into("<IBBHQQ", image, 328, 1, info, visibility, section, address, 4)
    image[353 : 353 + len(name)] = name.encode()
    return bytes(image)


class SteamXR(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name) / "base"
        self.upper = Path(tmp.name) / "upper"
        self.upper.mkdir()
        self.manifest = self.base / xr.MANIFEST
        self.lib = self.base / xr.LIBRARY
        self.lib.parent.mkdir(parents=True)
        self.lib.write_bytes(library())
        self.write_manifest("bin/linuxarm64/vrclient.so")
        self.link = self.upper / "etc/openxr/1/active_runtime.json"
        self.link.parent.mkdir(parents=True)
        self.link.symlink_to("/" + xr.MANIFEST)

    def write_manifest(self, path: str, **other: object) -> None:
        self.manifest.write_text(
            json.dumps(
                {
                    "file_format_version": "1.0.0",
                    "runtime": {"library_path": path, **other},
                }
            )
        )

    def check(
        self, issue: str, *, runtime_json: str = "", config_dirs: str = ""
    ) -> None:
        report = xr.inspect(
            self.base,
            [self.upper],
            config_home="/empty",
            runtime_json=runtime_json,
            config_dirs=config_dirs,
        )
        self.assertEqual(report["issue"], issue, report)
        self.assertEqual(report["passed"], issue == "none")
        self.assertEqual(report["runtime_initialized"], "not_checked")
        self.assertNotIn(str(self.base.parent), json.dumps(report))

    def test_paths(self) -> None:
        self.check("none")
        self.write_manifest("/" + xr.LIBRARY, functions={xr.NEGOTIATE: xr.NEGOTIATE})
        self.check("none")
        self.write_manifest("./bin/linuxarm64/vrclient.so")
        self.check("none")
        self.lib.unlink()
        self.check("library_unresolved")
        self.lib.symlink_to("/home/steamos/private")
        self.check("library_unresolved")
        self.lib.unlink()
        self.lib.symlink_to("../../../../../../outside")
        self.check("library_unresolved")

    def test_priority_and_masking(self) -> None:
        other = self.base / "etc/xdg/openxr/1/active_runtime.json"
        other.parent.mkdir(parents=True)
        other.write_text("{}")
        self.check("alternate_runtime_selected")
        self.check("none", runtime_json="/" + xr.MANIFEST)
        self.check("selection_unresolved", runtime_json="/missing")
        self.check("none", config_dirs="/custom")
        self.check("alternate_runtime_selected", config_dirs="/etc/xdg:/etc")
        abi = other.with_name("active_runtime.aarch64.json")
        abi.symlink_to("/" + xr.MANIFEST)
        self.check("none")
        home = self.upper / "empty/openxr/1/active_runtime.json"
        home.parent.mkdir(parents=True)
        home.symlink_to("/etc/xdg/openxr/1/active_runtime.json")
        self.check("alternate_runtime_selected")
        decorated = home.with_name(abi.name)
        decorated.symlink_to("/dev/null")
        self.check("selection_unresolved")
        decorated.unlink()
        decorated.symlink_to(decorated.name)
        self.check("selection_unresolved")
        self.check("selection_unresolved", runtime_json="/root/secret")
        self.check("unsupported_override", runtime_json="../unconfined")

    def test_first_match_ends_search(self) -> None:
        override = xr.inspect(
            self.base,
            [self.upper],
            runtime_json="/" + xr.MANIFEST,
            config_home="relative",
            config_dirs="invalid",
        )
        self.assertTrue(override["passed"], override)
        self.assertEqual(override["selection"], "runtime_json")
        self.check("none", config_dirs="/etc:relative")
        home = self.upper / "empty/openxr/1/active_runtime.json"
        home.parent.mkdir(parents=True)
        home.symlink_to("/" + xr.MANIFEST)
        self.check("none", config_dirs="relative")
        home.unlink()
        home.write_text("{}")
        self.check("alternate_runtime_selected", config_dirs="relative")

    def test_xdg_directory_suffixes_preserve_priority(self) -> None:
        home = self.upper / "empty/openxr/1/active_runtime.json"
        home.parent.mkdir(parents=True)
        home.symlink_to("/" + xr.MANIFEST)
        for suffix in ("/", "/."):
            for config, dirs, tier in (
                ("/empty" + suffix, "relative", "xdg_home"),
                ("/absent/.", f"/empty{suffix}:relative", "xdg_dirs"),
            ):
                report = xr.inspect(
                    self.base, [self.upper], config_home=config, config_dirs=dirs
                )
                self.assertTrue(report["passed"], report)
                self.assertEqual(report["selection"], tier)

    def test_missing_leaf_under_directory_alias(self) -> None:
        alias = self.upper / "empty/openxr/1"
        alias.parent.mkdir(parents=True)
        alias.symlink_to("/etc/openxr/1/")
        report = xr.inspect(self.base, [self.upper], config_home="/empty")
        self.assertTrue(report["passed"], report)
        self.assertEqual(report["selection"], "xdg_home")
        decorated = self.link.with_name("active_runtime.aarch64.json")
        decorated.symlink_to("/missing")
        self.check("selection_unresolved")
        decorated.unlink()
        self.link.unlink()
        self.link.symlink_to("/missing")
        self.check("selection_unresolved")

    def test_directory_only_file_paths(self) -> None:
        for suffix in ("/", "/.", "/./."):
            self.write_manifest("/" + xr.LIBRARY + suffix)
            self.check("invalid_or_unsupported_manifest")
            self.write_manifest("/" + xr.LIBRARY)
            self.check("unsupported_override", runtime_json="/" + xr.MANIFEST + suffix)
            self.link.unlink()
            self.link.symlink_to("/" + xr.MANIFEST + suffix)
            self.check("selection_unresolved")
            self.link.unlink()
            self.link.symlink_to("/" + xr.MANIFEST)
            alias = self.lib.with_name("alias.so")
            alias.symlink_to("vrclient.so" + suffix)
            self.write_manifest("bin/linuxarm64/alias.so")
            self.check("library_unresolved")
            alias.unlink()

    def test_fresh_user_is_conditional(self) -> None:
        self.link.unlink()
        monado = self.upper / "usr/share/openxr/1/openxr_monado.json"
        monado.parent.mkdir(parents=True)
        monado.write_text("{}")
        self.link.symlink_to("/usr/share/openxr/1/openxr_monado.json")
        self.check("alternate_runtime_selected")
        self.assertFalse(xr.inspect(self.base, [self.upper])["passed"])

        def projected() -> dict[str, object]:
            return xr.inspect(self.base, [self.upper], fresh=True)

        self.assertFalse(projected()["passed"])
        unit = self.base / "usr/lib/systemd/user/steamvr.service"
        unit.parent.mkdir(parents=True)
        unit.write_text(
            "[Service]\nExecStartPre=/usr/share/deckard/steamvr_first_init.sh\n"
        )
        hook = self.base / xr.HOOK
        hook.parent.mkdir(parents=True)
        hook.write_bytes(b"generated first init")
        hook.chmod(0o755)
        alias = self.base / "etc/xdg/systemd/user"
        alias.parent.mkdir(parents=True)
        (self.base / "etc/systemd/user").mkdir(parents=True)
        alias.symlink_to("../../systemd/user")
        self.assertFalse(projected()["passed"])
        with (
            patch.object(
                xr, "HOOK_PINS", {hashlib.sha256(hook.read_bytes()).hexdigest()}
            ),
            patch.object(xr, "UNIT_PIN", hashlib.sha256(unit.read_bytes()).hexdigest()),
        ):
            result = projected()
            self.assertTrue(result["passed"], result)
            self.assertEqual(result["user_selection"], "projected_after_first_init")
            self.assertEqual(result["selection"], "fresh_user_link")
            fallback = xr.inspect(self.base, [self.upper], config_home="/empty")
            self.assertEqual(fallback["target"], "monado")
            self.assertEqual(fallback["selection"], "system")
            drop = unit.parent / "steamvr.service.d/override.conf"
            drop.parent.mkdir()
            drop.write_text("[Service]\nExecStartPre=\n")
            self.assertFalse(projected()["passed"])
            drop.unlink()
            mask = self.upper / "etc/systemd/user/steamvr.service"
            mask.parent.mkdir(parents=True)
            mask.symlink_to("/dev/null")
            self.assertFalse(projected()["passed"])

    def test_manifest_rejections(self) -> None:
        for path in (
            "vrclient.so",
            "../outside",
            "",
            "/opt/steamvr/../x",
            "bad\0/path",
        ):
            self.write_manifest(path)
            self.check("invalid_or_unsupported_manifest")
        self.write_manifest("/" + xr.LIBRARY, functions={xr.NEGOTIATE: "other"})
        self.check("invalid_or_unsupported_manifest")
        for raw in (b"{", b"[]", b'{"runtime":{},"runtime":{}}', b"\xff"):
            self.manifest.write_bytes(raw)
            self.check("invalid_or_unsupported_manifest")
        self.manifest.unlink()
        self.check("selection_unresolved")

    def test_dynamic_function(self) -> None:
        for data in (library(info=34), library(visibility=3)):
            self.lib.write_bytes(data)
            self.check("none")
        for data in (
            library(section=0),
            library(info=17),
            library(info=2),
            library(visibility=2),
            library(address=600),
            library(address=481),
            library(name=xr.NEGOTIATE + "Extra"),
            library(name="VRClientCoreFactory"),
        ):
            self.lib.write_bytes(data)
            self.check("missing_negotiation_export")
        for data in (library(machine=62), library(kind=2), b"not elf"):
            self.lib.write_bytes(data)
            self.check("incompatible_elf")
        self.lib.write_bytes(library(flags=4))
        self.check("invalid_elf")
        with patch.object(xr.subprocess, "Popen", side_effect=FileNotFoundError):
            self.check("inspection_unavailable")

    def test_readelf_output_budget(self) -> None:
        with patch.object(xr, "MAX_READELF_BYTES", 64):
            self.check("inspection_unavailable")
            for fd in (1, 2):
                child = subprocess.Popen(
                    [
                        sys.executable,
                        "-IBS",
                        "-c",
                        f"import os; os.write({fd}, b'x'*1000000)",
                    ],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                )
                with patch.object(xr.subprocess, "Popen", return_value=child):
                    self.check("inspection_unavailable")
                self.assertIsNotNone(child.returncode)

    def test_overlay_and_missing(self) -> None:
        self.link.unlink()
        self.check("no_selection")
        self.link.symlink_to("/" + xr.MANIFEST)
        high = self.upper.parent / "last"
        shadow = high / xr.LIBRARY
        shadow.parent.mkdir(parents=True)
        shadow.write_bytes(b"wrong")
        report = xr.inspect(self.base, [self.upper, high], config_home="/empty")
        self.assertEqual(report["issue"], "incompatible_elf")
