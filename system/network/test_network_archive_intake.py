# SPDX-License-Identifier: MIT
"""Exercise verify-staged package intake with fabricated archives and a fake NM adapter."""

from __future__ import annotations

from collections.abc import Callable, Generator
from contextlib import AbstractContextManager, contextmanager, redirect_stdout
from dataclasses import replace
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import stat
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

from frico_system import _arch_index, _archive_codec, package_archive
from frico_system.integrity import IntegrityError

_KRB5 = "krb5-1.21.3-2-aarch64.pkg.tar.zst"
_LIBRARY = "usr/lib/libfixture.so"
_ORIGINAL = b"fabricated verified library"


def _entry(
    name: str,
    kind: bytes = tarfile.REGTYPE,
    *,
    mode: int = 0o644,
    target: str = "",
) -> tarfile.TarInfo:
    member = tarfile.TarInfo(name)
    member.type = kind
    member.mode = mode
    member.linkname = target
    return member


def _raw_tar(*records: tuple[tarfile.TarInfo, bytes]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        for member, data in records:
            member.size = len(data)
            archive.addfile(member, io.BytesIO(data) if data else None)
    return buffer.getvalue()


def _pkginfo(
    pkgname: str = "fixture",
    *,
    pkgver: str = "1-1",
    arch: str = "aarch64",
    licenses: tuple[str, ...] = ("MIT",),
) -> bytes:
    lines = [
        f"pkgname = {pkgname}",
        f"pkgver = {pkgver}",
        f"arch = {arch}",
        *(f"license = {lic}" for lic in licenses),
    ]
    return ("\n".join(lines) + "\n").encode("utf-8")


def _tar(
    pkgname: str,
    license_name: str,
    files: dict[str, bytes],
    *,
    link: tuple[str, str] | None = None,
) -> bytes:
    records: list[tuple[tarfile.TarInfo, bytes]] = [
        (_entry(".PKGINFO"), _pkginfo(pkgname, licenses=(license_name,))),
        *((_entry(name), data) for name, data in files.items()),
    ]
    if link is not None:
        name, target = link
        records.append((_entry(name, tarfile.SYMTYPE, target=target), b""))
    return _raw_tar(*records)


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
            opener = package_archive.open_selective_archive
            swapped = False

            def replace_before_decode(
                snapshot: BinaryIO,
                *,
                archive_name: str,
                directory: Path,
                limits: package_archive.ArchiveLimits,
                expected_size: int | None = None,
            ) -> AbstractContextManager[package_archive.SelectiveArchive]:
                nonlocal swapped
                if archive_name == _KRB5:
                    # Replace the directory entry after Rust has admitted the bytes.
                    substitute = packages / "replacement"
                    substitute.write_bytes(replacement)
                    substitute.replace(source)
                    swapped = True
                return opener(
                    snapshot,
                    archive_name=archive_name,
                    directory=directory,
                    limits=limits,
                    expected_size=expected_size,
                )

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
                    package_archive,
                    "open_selective_archive",
                    side_effect=replace_before_decode,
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
            with patch.object(package_archive, "open_selective_archive") as opener:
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

    def test_preserves_order_modes_hardlink_policy_additional_foss_and_receipt(
        self,
    ) -> None:
        with TemporaryDirectory() as directory:
            root = Path(directory)
            dest = root / "dest"
            dest.mkdir()
            raw = _raw_tar(
                (
                    _entry(".PKGINFO"),
                    _pkginfo(
                        "extra-foss",
                        pkgver="2.3-1",
                        arch="any",
                        licenses=("GPL-2.0-or-later WITH Linux-syscall-note",),
                    ),
                ),
                (_entry(".INSTALL"), b"post_install() { :; }\n"),
                (_entry(".MTREE"), b"#mtree\n"),
                (_entry("./", tarfile.DIRTYPE, mode=0o755), b""),
                (_entry("./usr/lib/ordered.so", mode=0o750), b"first"),
                (_entry("usr/lib/exec.so", mode=0o700), b"exec-bytes"),
                (_entry("usr/lib/plain.so", mode=0o600), b"plain-bytes"),
                (_entry("usr/lib/ordered.so", mode=0o640), b"second"),
                (_entry("usr/lib/dir.so", tarfile.DIRTYPE, mode=0o755), b""),
                (
                    _entry(
                        "usr/lib/hardlink.so",
                        tarfile.LNKTYPE,
                        target="usr/lib/plain.so",
                    ),
                    b"",
                ),
                (_entry("usr/share/doc/skip.txt", mode=0o644), b"ignored"),
                (_entry("./usr/lib/link.so", tarfile.SYMTYPE, target="plain.so"), b""),
            )
            packed = _zstd(raw)
            package = root / "extra-foss-2.3-1-any.pkg.tar.zst"
            package.write_bytes(packed)
            pin = hashlib.sha256(packed).hexdigest()

            record = network._extract_verified_members(
                package,
                pin,
                lambda name: name.startswith("usr/lib/") and ".so" in Path(name).name,
                dest,
            )

            self.assertEqual(
                record,
                {
                    "filename": package.name,
                    "pkgname": "extra-foss",
                    "pkgver": "2.3-1",
                    "arch": "any",
                    "sha256": pin,
                    "compressed_bytes": len(packed),
                    "extracted_count": 5,
                },
            )
            self.assertEqual((dest / "usr/lib/ordered.so").read_bytes(), b"second")
            self.assertEqual(
                stat.S_IMODE((dest / "usr/lib/ordered.so").lstat().st_mode), 0o644
            )
            self.assertEqual((dest / "usr/lib/exec.so").read_bytes(), b"exec-bytes")
            self.assertEqual(
                stat.S_IMODE((dest / "usr/lib/exec.so").lstat().st_mode), 0o755
            )
            self.assertEqual((dest / "usr/lib/plain.so").read_bytes(), b"plain-bytes")
            self.assertEqual(
                stat.S_IMODE((dest / "usr/lib/plain.so").lstat().st_mode), 0o644
            )
            self.assertEqual((dest / "usr/lib/link.so").readlink(), Path("plain.so"))
            for omitted in (
                "usr/lib/hardlink.so",
                "usr/lib/dir.so",
                "usr/share/doc/skip.txt",
                ".PKGINFO",
                ".INSTALL",
                ".MTREE",
            ):
                self.assertFalse(os.path.lexists(dest / omitted), omitted)

    def test_refuses_missing_malformed_metadata_arch_and_prohibited_before_output(
        self,
    ) -> None:
        good = (_entry(_LIBRARY), _ORIGINAL)
        cases = (
            ("missing_pkginfo", _raw_tar(good), "missing .PKGINFO"),
            (
                "malformed_pkginfo",
                _raw_tar(good, (_entry(".PKGINFO"), b"not metadata\n")),
                "invalid_pkginfo",
            ),
            (
                "invalid_utf8_pkginfo",
                _raw_tar(good, (_entry(".PKGINFO"), _pkginfo() + b"\xff")),
                "invalid_pkginfo_utf8",
            ),
            (
                "nonregular_mtree",
                _raw_tar(
                    (_entry(".PKGINFO"), _pkginfo()),
                    good,
                    (_entry(".MTREE", tarfile.SYMTYPE, target="elsewhere"), b""),
                ),
                "invalid_package_metadata_type",
            ),
            (
                "bad_arch",
                _raw_tar((_entry(".PKGINFO"), _pkginfo(arch="x86_64")), good),
                "Unexpected arch 'x86_64'",
            ),
            (
                "missing_license",
                _raw_tar((_entry(".PKGINFO"), _pkginfo(licenses=())), good),
                "has no declared license",
            ),
            (
                "prohibited_package",
                _raw_tar((_entry(".PKGINFO"), _pkginfo("steam")), good),
                "prohibited package 'steam'",
            ),
        )
        for label, data, pattern in cases:
            with self.subTest(case=label), TemporaryDirectory() as directory:
                root = Path(directory)
                dest = root / "dest"
                dest.mkdir()
                package = root / f"{label}.tar"
                package.write_bytes(data)
                pin = hashlib.sha256(data).hexdigest()
                with self.assertRaisesRegex(network.NetworkCompatError, pattern):
                    network._extract_verified_members(
                        package, pin, lambda _: True, dest
                    )
                self.assertEqual(list(dest.iterdir()), [])

    def test_refuses_special_setid_links_and_size_caps_before_output(self) -> None:
        good = (_entry(_LIBRARY), _ORIGINAL)
        info = (_entry(".PKGINFO"), _pkginfo())
        cases = (
            (
                "fifo",
                _raw_tar(
                    info, good, (_entry("usr/lib/pipe.so", tarfile.FIFOTYPE), b"")
                ),
                "Refusing special member",
            ),
            (
                "char_device",
                _raw_tar(info, good, (_entry("usr/lib/chr.so", tarfile.CHRTYPE), b"")),
                "Refusing special member",
            ),
            (
                "block_device",
                _raw_tar(info, good, (_entry("usr/lib/blk.so", tarfile.BLKTYPE), b"")),
                "Refusing special member",
            ),
            (
                "setuid",
                _raw_tar(info, good, (_entry("usr/lib/suid.so", mode=0o4755), b"x")),
                "Refusing setuid/setgid member",
            ),
            (
                "setgid",
                _raw_tar(info, good, (_entry("usr/lib/sgid.so", mode=0o2755), b"x")),
                "Refusing setuid/setgid member",
            ),
            (
                "traversing_hardlink",
                _raw_tar(
                    info,
                    good,
                    (_entry("usr/share/hl", tarfile.LNKTYPE, target="../outside"), b""),
                ),
                "path_traversal",
            ),
            (
                "escaping_symlink",
                _raw_tar(
                    info,
                    good,
                    (
                        _entry(
                            "usr/lib/escape.so",
                            tarfile.SYMTYPE,
                            target="../../../etc/passwd",
                        ),
                        b"",
                    ),
                ),
                "link_escape",
            ),
            (
                "intra_archive_abs_symlink_parent",
                _raw_tar(
                    info,
                    good,
                    (_entry("usr/lib/sub", tarfile.SYMTYPE, target="/outside"), b""),
                    (_entry("usr/lib/sub/escaped.so"), b"payload"),
                ),
                "escapes destination root",
            ),
        )
        for label, data, pattern in cases:
            with self.subTest(case=label), TemporaryDirectory() as directory:
                root = Path(directory)
                dest = root / "dest"
                dest.mkdir()
                package = root / f"{label}.tar"
                package.write_bytes(data)
                pin = hashlib.sha256(data).hexdigest()
                with self.assertRaisesRegex(network.NetworkCompatError, pattern):
                    network._extract_verified_members(
                        package,
                        pin,
                        lambda name: name.startswith("usr/lib/"),
                        dest,
                    )
                self.assertEqual(list(dest.iterdir()), [])

        with TemporaryDirectory() as directory:
            root = Path(directory)
            dest = root / "dest"
            dest.mkdir()
            raw = _raw_tar(info, good, (_entry("usr/lib/big.so"), b"\0" * 4096))
            packed = _zstd(raw)
            package = root / "capped.pkg.tar.zst"
            package.write_bytes(packed)
            pin = hashlib.sha256(packed).hexdigest()

            with (
                patch.object(archives, "_MAX_UNCOMPRESSED_STREAM_BYTES", len(raw) - 1),
                self.assertRaisesRegex(network.NetworkCompatError, "decoded limit"),
            ):
                network._extract_verified_members(package, pin, lambda _: True, dest)
            self.assertEqual(list(dest.iterdir()), [])

            self.assertLess(len(packed), 1024)
            with (
                patch.object(archives, "_MAX_PKG_BYTES", 1024),
                self.assertRaisesRegex(
                    network.NetworkCompatError, "exceeds size limit"
                ),
            ):
                network._extract_verified_members(package, pin, lambda _: True, dest)
            self.assertEqual(list(dest.iterdir()), [])

    def test_refuses_late_decoder_failures_and_missing_or_old_pair_before_output(
        self,
    ) -> None:
        raw = _tar("fixture", "MIT", {_LIBRARY: _ORIGINAL})
        packed = _zstd(raw)

        with TemporaryDirectory() as directory:
            root = Path(directory)
            dest = root / "dest"
            dest.mkdir()

            bad_zst = packed[:-1]
            zst_pkg = root / "truncated.pkg.tar.zst"
            zst_pkg.write_bytes(bad_zst)
            zst_pin = hashlib.sha256(bad_zst).hexdigest()
            with self.assertRaisesRegex(
                network.NetworkCompatError,
                "Truncated compressed frame|Invalid compressed frame",
            ):
                network._extract_verified_members(
                    zst_pkg, zst_pin, lambda _: True, dest
                )
            self.assertEqual(list(dest.iterdir()), [])

            if _archive_codec.find_system_binary("zstd") is not None:
                with (
                    patch.object(_archive_codec, "load_stdlib_zstd", return_value=None),
                    self.assertRaisesRegex(
                        network.NetworkCompatError, "zstd decompression failed"
                    ),
                ):
                    network._extract_verified_members(
                        zst_pkg, zst_pin, lambda _: True, dest
                    )
                self.assertEqual(list(dest.iterdir()), [])

            for label, bad_tar, pattern in (
                ("truncated_tar", raw[:512], "truncated_tar"),
                ("bad_trailer", raw[:-1] + b"x", "invalid_trailer"),
            ):
                tar_pkg = root / f"{label}.tar"
                tar_pkg.write_bytes(bad_tar)
                tar_pin = hashlib.sha256(bad_tar).hexdigest()
                with self.assertRaisesRegex(network.NetworkCompatError, pattern):
                    network._extract_verified_members(
                        tar_pkg, tar_pin, lambda _: True, dest
                    )
                self.assertEqual(list(dest.iterdir()), [])

            good_pkg = root / "valid.pkg.tar.zst"
            good_pkg.write_bytes(packed)
            good_pin = hashlib.sha256(packed).hexdigest()

            with (
                patch.dict(
                    os.environ, {"FRICO_RS_BIN": str(root / "missing/frico-rs")}
                ),
                patch.object(package_archive, "open_selective_archive") as opener,
                self.assertRaises(IntegrityError),
            ):
                network._extract_verified_members(
                    good_pkg, good_pin, lambda _: True, dest
                )
            opener.assert_not_called()
            self.assertEqual(list(dest.iterdir()), [])

            real_open = package_archive.open_selective_archive

            @contextmanager
            def open_with_missing_pair(
                snapshot: BinaryIO,
                *,
                archive_name: str,
                directory: Path,
                limits: package_archive.ArchiveLimits,
                expected_size: int | None = None,
            ) -> Generator[package_archive.SelectiveArchive, None, None]:
                with (
                    patch.dict(
                        os.environ, {"FRICO_RS_BIN": str(root / "missing/frico-rs")}
                    ),
                    real_open(
                        snapshot,
                        archive_name=archive_name,
                        directory=directory,
                        limits=limits,
                        expected_size=expected_size,
                    ) as archive,
                ):
                    yield archive

            with (
                patch.object(
                    package_archive,
                    "open_selective_archive",
                    side_effect=open_with_missing_pair,
                ),
                self.assertRaisesRegex(
                    network.NetworkCompatError, "Cannot read the paired Rust Arch index"
                ),
            ):
                network._extract_verified_members(
                    good_pkg, good_pin, lambda _: True, dest
                )
            self.assertEqual(list(dest.iterdir()), [])

            real_popen = cast(
                "Callable[..., subprocess.Popen[bytes]]", _arch_index.subprocess.Popen
            )
            for subcommand in ("arch-tar-index-v1", "nonexistent-subcommand"):

                def popen_old_pair(
                    args: object,
                    *pos: object,
                    _sub: str = subcommand,
                    **kwargs: object,
                ) -> subprocess.Popen[bytes]:
                    if args == ("frico-rs", "arch-tar-select-v1"):
                        args = ("frico-rs", _sub)
                    return real_popen(args, *pos, **kwargs)

                with (
                    self.subTest(old_pair=subcommand),
                    patch.object(
                        _arch_index.subprocess, "Popen", side_effect=popen_old_pair
                    ),
                    self.assertRaisesRegex(
                        network.NetworkCompatError,
                        "Missing or incompatible Rust Arch index header",
                    ),
                ):
                    network._extract_verified_members(
                        good_pkg, good_pin, lambda _: True, dest
                    )
                self.assertEqual(list(dest.iterdir()), [])
