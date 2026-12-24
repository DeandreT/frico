# SPDX-License-Identifier: MIT
"""Exercise verify-staged package intake with fabricated archives and a fake NM adapter."""

from __future__ import annotations

from contextlib import redirect_stdout
from dataclasses import replace
import hashlib
import io
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory
from typing import BinaryIO, cast
import unittest
from unittest.mock import patch

import _frico_network_archives as archives
import check_network as network
from test_network_compat import (
    SAMPLE_AS_IS_NM_OUTPUT,
    SAMPLE_BLUEZ_INPUT,
    SAMPLE_BLUEZ_MAIN,
    SAMPLE_DEFAULT_LINK,
    SAMPLE_FIXED_NM_OUTPUT,
    SAMPLE_IWD_LINK,
    SAMPLE_PICO4_IWD_CONF,
    SAMPLE_PICO4_LINK,
)

from frico_system import vfs
from frico_system.integrity import IntegrityError

_KRB5 = "krb5-1.21.3-2-aarch64.pkg.tar.zst"
_LIBRARY = "usr/lib/libfixture.so"
_ORIGINAL = b"fabricated verified library"


def _tar(
    pkgname: str,
    license_name: str,
    files: dict[str, bytes],
    *,
    link: tuple[str, str] | None = None,
) -> bytes:
    buffer = io.BytesIO()
    meta = (
        f"pkgname = {pkgname}\npkgver = 1-1\narch = aarch64\nlicense = {license_name}\n"
    )
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        for name, data in {".PKGINFO": meta.encode(), **files}.items():
            entry = tarfile.TarInfo(name)
            entry.size = len(data)
            archive.addfile(entry, io.BytesIO(data))
        if link is not None:
            name, target = link
            member = tarfile.TarInfo(name)
            member.type = tarfile.SYMTYPE
            member.linkname = target
            archive.addfile(member)
    return buffer.getvalue()


def _zstd(data: bytes) -> bytes:
    if sys.version_info >= (3, 14):
        from compression import zstd as stdlib_zstd

        return stdlib_zstd.compress(data)
    zstd = shutil.which("zstd")
    if zstd is None:
        raise unittest.SkipTest("requires the production stdlib or host zstd codec")
    return subprocess.run(
        [zstd, "-c"], input=data, capture_output=True, check=True, timeout=5
    ).stdout


def _fixtures(directory: Path) -> tuple[dict[str, str], str]:
    files = {
        "pico4-base": {
            "etc/NetworkManager/conf.d/50-pico4-wifi-address.conf": b"[device]\n",
            "etc/NetworkManager/conf.d/50-pico4-wifi-autoconnect.conf": b"[device]\n",
            "etc/iwd/main.conf": SAMPLE_PICO4_IWD_CONF.encode(),
            "usr/lib/systemd/network/10-pico4-wlan.link": SAMPLE_PICO4_LINK.encode(),
        },
        "networkmanager": {
            "usr/bin/NetworkManager": b"fabricated inert executable bytes",
            "etc/NetworkManager/NetworkManager.conf": b"[main]\n",
        },
        "steamos-customizations-deckard": {
            "usr/lib/NetworkManager/conf.d/10-fixture.conf": b"[main]\n",
        },
        "iwd": {"usr/lib/systemd/network/80-iwd.link": SAMPLE_IWD_LINK.encode()},
        "systemd": {
            "usr/lib/systemd/network/99-default.link": SAMPLE_DEFAULT_LINK.encode()
        },
        "bluez": {
            "etc/bluetooth/main.conf": SAMPLE_BLUEZ_MAIN.encode(),
            "etc/bluetooth/input.conf": SAMPLE_BLUEZ_INPUT.encode(),
        },
    }
    pins = {}
    for filename in network.PINNED_CONFIG_PACKAGES:
        name = next(name for name in files if filename.startswith(name + "-"))
        data = _zstd(_tar(name, "MIT", files[name]))
        (directory / filename).write_bytes(data)
        pins[filename] = hashlib.sha256(data).hexdigest()
    krb5 = _zstd(_tar("krb5", "custom", {_LIBRARY: _ORIGINAL}))
    (directory / _KRB5).write_bytes(krb5)
    return pins, hashlib.sha256(krb5).hexdigest()


class NetworkArchiveIntakeTests(unittest.TestCase):
    def test_verify_staged_uses_snapshot_for_members_and_license(self) -> None:
        with TemporaryDirectory() as directory:
            root = Path(directory)
            packages, scratch = root / "pkgs", root / "work"
            packages.mkdir()
            scratch.mkdir()
            pins, krb5_pin = _fixtures(packages)
            source = packages / _KRB5
            replacement = _zstd(
                _tar("krb5", "fictional-unvetted", {_LIBRARY: b"replacement"})
            )
            opener = vfs._open_archive_stream
            swapped = False

            def replace_before_decode(
                path: Path, *, snapshot: BinaryIO
            ) -> vfs.ArchiveStream:
                nonlocal swapped
                if path == source:
                    # Replace the directory entry after Rust has admitted the bytes.
                    substitute = packages / "replacement"
                    substitute.write_bytes(replacement)
                    substitute.replace(source)
                    swapped = True
                return opener(path, snapshot=snapshot)

            def fake_nm(
                usr_dir: Path, etc_dir: Path, *, nm_args: tuple[str, ...] = ()
            ) -> network.NmSandboxResult:
                self.assertEqual((usr_dir.parent / _LIBRARY).read_bytes(), _ORIGINAL)
                self.assertEqual(
                    (usr_dir / "bin/NetworkManager").read_bytes(),
                    b"fabricated inert executable bytes",
                )
                if nm_args == ("--version",):
                    output = str(network.UPSTREAM_PINS["expected_nm_version"])
                elif etc_dir.name == "etc":
                    output = SAMPLE_AS_IS_NM_OUTPUT
                elif etc_dir.name == "etc_ov99":
                    output = SAMPLE_FIXED_NM_OUTPUT.replace(
                        "wifi.backend=iwd", "wifi.backend=wpa_supplicant"
                    )
                elif etc_dir.name == "etc_bad_ini":
                    return network.NmSandboxResult(
                        1, "", "Failed to read configuration (fixture)", ()
                    )
                elif etc_dir.name == "etc_bad_val":
                    output = SAMPLE_FIXED_NM_OUTPUT.replace(
                        "wifi.backend=iwd", "wifi.backend=nonexistent"
                    )
                elif etc_dir.name == "etc_priv_reg":
                    output = (
                        SAMPLE_FIXED_NM_OUTPUT.replace(
                            "# auth-polkit=true", "auth-polkit=false"
                        )
                        .replace(
                            "wifi.cloned-mac-address=preserve",
                            "wifi.cloned-mac-address=random",
                        )
                        .replace("ipv6.ip6-privacy=2", "ipv6.ip6-privacy=0")
                    )
                else:
                    self.assertEqual(etc_dir.name, "etc_fixed")
                    output = SAMPLE_FIXED_NM_OUTPUT
                return network.NmSandboxResult(0, output, "", ())

            def verify() -> dict[str, object]:
                output = io.StringIO()
                with redirect_stdout(output):
                    code = network.main(
                        [
                            "verify-staged",
                            "--pkg-dir",
                            str(packages),
                            "--work-dir",
                            str(scratch),
                            "--format",
                            "json",
                        ]
                    )
                self.assertEqual(code, 0, output.getvalue())
                self.assertEqual(list(scratch.iterdir()), [])
                report: object = json.loads(output.getvalue())
                assert isinstance(report, dict)
                return cast("dict[str, object]", report)

            pico4 = network._import_sibling_apis()[3].CURATED_BY_NAME["pico4-base"]
            with (
                patch.object(network, "PINNED_CONFIG_PACKAGES", pins),
                patch.object(network, "PINNED_NM_RUNTIME_PACKAGES", {_KRB5: krb5_pin}),
                patch.object(archives, "_MIT_KRB5_PINNED_SHA256", krb5_pin),
                patch.object(
                    network, "run_isolated_nm_print_config", side_effect=fake_nm
                ) as adapter,
                patch.dict(
                    network._import_sibling_apis()[3].CURATED_BY_NAME,
                    {"pico4-base": replace(pico4, sha256=pins[pico4.filename])},
                ),
            ):
                unchanged = verify()
                with patch.object(
                    vfs, "_open_archive_stream", side_effect=replace_before_decode
                ):
                    self.assertEqual(verify(), unchanged)
                self.assertTrue(swapped)
                self.assertEqual(adapter.call_count, 14)
                adapter.reset_mock()
                with self.assertRaisesRegex(IntegrityError, "SHA-256 mismatch"):
                    verify()
                adapter.assert_not_called()
            self.assertEqual(list(scratch.iterdir()), [])

    def test_missing_oversize_and_leaf_link_do_not_reach_decoder(self) -> None:
        with TemporaryDirectory() as directory:
            root = Path(directory)
            dest = root / "dest"
            dest.mkdir()
            package = root / "bounded.tar"
            data = _tar("fixture", "MIT", {_LIBRARY: _ORIGINAL})
            pin = hashlib.sha256(data).hexdigest()
            with patch.object(vfs, "_open_archive_stream") as opener:
                with self.assertRaisesRegex(IntegrityError, "Cannot safely open"):
                    network._extract_verified_members(
                        package, pin, lambda _: True, dest
                    )
                package.write_bytes(data)
                with (
                    patch.object(archives, "_MAX_PKG_BYTES", len(data) - 1),
                    self.assertRaisesRegex(IntegrityError, "exceeds size limit"),
                ):
                    network._extract_verified_members(
                        package, pin, lambda _: True, dest
                    )
                alias = root / "alias.tar"
                alias.symlink_to(package)
                with self.assertRaisesRegex(IntegrityError, "Cannot safely open"):
                    network._extract_verified_members(alias, pin, lambda _: True, dest)
                opener.assert_not_called()

    def test_custom_license_and_destination_links_keep_separate_checks(self) -> None:
        with TemporaryDirectory() as directory:
            root = Path(directory)
            dest, outside = root / "dest", root / "outside"
            dest.mkdir()
            outside.mkdir()
            package = root / "fixture.tar"
            data = _tar("krb5", "custom", {_LIBRARY: _ORIGINAL})
            package.write_bytes(data)
            with self.assertRaisesRegex(
                network.NetworkCompatError, "unvetted license 'custom'"
            ):
                network._extract_verified_members(
                    package, hashlib.sha256(data).hexdigest(), lambda _: True, dest
                )
            data = _tar("fixture", "MIT", {}, link=("usr/lib/link.so", "target.so"))
            package.write_bytes(data)
            pin = hashlib.sha256(data).hexdigest()
            (dest / "usr").symlink_to(outside, target_is_directory=True)
            with self.assertRaisesRegex(
                network.NetworkCompatError, "escapes destination root"
            ):
                network._extract_verified_members(package, pin, lambda _: True, dest)
            self.assertEqual(list(outside.iterdir()), [])
            (dest / "usr").unlink()
            record = network._extract_verified_members(
                package, pin, lambda _: True, dest
            )
            self.assertEqual(record["extracted_count"], 1)
            self.assertEqual((dest / "usr/lib/link.so").readlink(), Path("target.so"))
