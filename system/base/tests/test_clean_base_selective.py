# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Offline paired selective-archive tests for clean-base exact, prefix, and CLI paths."""

from __future__ import annotations

from collections.abc import Generator
from contextlib import contextmanager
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
from typing import TYPE_CHECKING, Any, BinaryIO
from unittest.mock import patch

from _system_base_fixture import SystemBaseFixture, compress_zstd, open_zstd_writer
from frico_system_base import (
    PROFILE_MINIMAL,
    PROFILE_PICO4_RUNTIME,
    BaseBuildError,
    build_clean_base,
    verify_clean_base,
)
from frico_system_base import builder as base_builder
from frico_system_base import cli as base_cli
from frico_system_base._base_contract import VmManifestAPI, _PackagePinRecord
from frico_system_base.builder import _extract_prefix_filtered_entries

from frico_system import package_projection
from frico_system._file_integrity import FileDigest

if TYPE_CHECKING:
    from frico_vm.manifest import RuntimeManifest


def _member(
    name: str,
    kind: bytes = tarfile.REGTYPE,
    *,
    mode: int = 0o644,
    target: str = "",
) -> tarfile.TarInfo:
    info = tarfile.TarInfo(name)
    info.type = kind
    info.mode = mode
    info.linkname = target
    return info


def _tar(
    *records: tuple[tarfile.TarInfo, bytes],
    dialect: int = tarfile.PAX_FORMAT,
) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=dialect) as writer:
        for info, data in records:
            info.size = len(data)
            writer.addfile(info, io.BytesIO(data) if data else None)
    return buf.getvalue()


def _write_zst_pin(
    root: Path, filename: str, raw: bytes
) -> package_projection.PackagePin:
    packed = compress_zstd(raw)
    path = root / filename
    path.write_bytes(packed)
    return package_projection.PackagePin(
        path, filename, len(packed), hashlib.sha256(packed).hexdigest()
    )


class _ZeroStream(io.RawIOBase):
    def __init__(self, remaining: int, chunk: bytes) -> None:
        self._remaining = remaining
        self._chunk = chunk

    def readable(self) -> bool:
        return True

    def read(self, size: int = -1) -> bytes:
        if self._remaining <= 0:
            return b""
        want = (
            len(self._chunk)
            if size is None or size < 0
            else min(size, len(self._chunk))
        )
        take = min(want, self._remaining)
        self._remaining -= take
        return self._chunk[:take]


class TestCleanBaseSelective(SystemBaseFixture):
    def test_prefix_preserves_order_modes_suid_exclusions_licenses_and_hardlinks(
        self,
    ) -> None:
        raw = _tar(
            (_member("./", tarfile.DIRTYPE, mode=0o755), b""),
            (
                _member(".PKGINFO"),
                b"pkgname = prefix-demo\npkgver = 1.0-1\narch = aarch64\nlicense = MIT\n",
            ),
            (_member(".INSTALL"), b"post_install() { :; }\n"),
            (_member("usr/share/demo/sub/", tarfile.DIRTYPE, mode=0o750), b""),
            # Forward hardlink pointing to an out-of-selection regular target later in the TAR.
            (
                _member(
                    "usr/share/zoneinfo/UTC",
                    tarfile.LNKTYPE,
                    target="usr/share/zoneinfo/Universal",
                ),
                b"",
            ),
            (_member("usr/share/demo/keep.conf", mode=0o600), b"keep=1\n"),
            (_member("usr/share/demo/skip.pyc", mode=0o644), b"pyc"),
            (_member("usr/share/demo/__pycache__/a.py", mode=0o644), b"cache"),
            (_member("usr/share/demo/test/unit.py", mode=0o644), b"test"),
            (_member("usr/share/licenses/demo/LICENSE", mode=0o644), b"MIT\n"),
            (_member("usr/bin/mount", mode=0o4755), b"mount-bin"),
            # Unselected SUID binary and unselected FIFO must not fail when unselected.
            (_member("usr/lib/unused-suid", mode=0o4755), b"suid-unused"),
            (_member("usr/lib/unused-fifo", tarfile.FIFOTYPE, mode=0o644), b""),
            (
                _member(
                    "etc/alsa/conf.d/50-pipewire.conf",
                    tarfile.SYMTYPE,
                    mode=0o777,
                    target="/usr/share/alsa/alsa.conf.d/50-pipewire.conf",
                ),
                b"",
            ),
            (_member("usr/share/zoneinfo/Universal", mode=0o644), b"TZif2-out-of-sel"),
        )
        pin = _write_zst_pin(self.root, "prefix-demo-1.0-1-aarch64.pkg.tar.zst", raw)
        entries = _extract_prefix_filtered_entries(
            pin,
            allow_prefixes=("usr/share/demo/", "usr/share/licenses/demo/"),
            allow_exact=(
                "usr/share/zoneinfo/UTC",
                "usr/bin/mount",
                "etc/alsa/conf.d/50-pipewire.conf",
            ),
            strip_suid_exact=("usr/bin/mount",),
            exclude_prefixes=("usr/share/demo/test/",),
            exclude_substrings=("__pycache__/",),
            exclude_suffixes=(".pyc",),
        )
        # Non-hardlinks stay in TAR order; deferred hardlinks follow in archive order.
        self.assertEqual(
            [e.path for e in entries],
            [
                "usr/share/demo/sub",
                "usr/share/demo/keep.conf",
                "usr/share/licenses/demo/LICENSE",
                "usr/bin/mount",
                "etc/alsa/conf.d/50-pipewire.conf",
                "usr/share/zoneinfo/UTC",
            ],
        )
        by_path = {e.path: e for e in entries}
        self.assertEqual(by_path["usr/share/demo/sub"].mode, stat.S_IFDIR | 0o750)
        self.assertEqual(by_path["usr/share/demo/keep.conf"].mode, stat.S_IFREG | 0o600)
        self.assertEqual(by_path["usr/share/licenses/demo/LICENSE"].data, b"MIT\n")
        self.assertEqual(by_path["usr/bin/mount"].mode, stat.S_IFREG | 0o755)
        self.assertEqual(
            by_path["etc/alsa/conf.d/50-pipewire.conf"].mode, stat.S_IFLNK | 0o777
        )
        self.assertEqual(
            by_path["etc/alsa/conf.d/50-pipewire.conf"].data,
            b"/usr/share/alsa/alsa.conf.d/50-pipewire.conf",
        )
        self.assertEqual(by_path["usr/share/zoneinfo/UTC"].data, b"TZif2-out-of-sel")
        self.assertEqual(by_path["usr/share/zoneinfo/UTC"].mode, stat.S_IFREG | 0o644)

    def test_prefix_refuses_suid_aliases_specials_late_records_and_200_mib_cap(
        self,
    ) -> None:
        sparse = _member("usr/share/ignored")
        sparse.pax_headers = {"GNU.sparse.size": "4"}
        cases: list[tuple[str, bytes, dict[str, tuple[str, ...]], str]] = [
            (
                "unexpected_suid_file",
                _tar((_member("usr/bin/suid", mode=0o4755), b"x")),
                {"allow_exact": ("usr/bin/suid",)},
                "Refusing SUID/SGID file mode",
            ),
            (
                "unexpected_sgid_dir",
                _tar((_member("usr/share/demo/", tarfile.DIRTYPE, mode=0o2755), b"")),
                {"allow_prefixes": ("usr/share/demo",)},
                "Refusing SUID/SGID directory mode",
            ),
            (
                "hardlink_to_unselected_suid",
                _tar(
                    (_member("usr/lib/suid-tgt", mode=0o4755), b"secret"),
                    (
                        _member(
                            "usr/bin/alias",
                            tarfile.LNKTYPE,
                            target="usr/lib/suid-tgt",
                        ),
                        b"",
                    ),
                ),
                {"allow_exact": ("usr/bin/alias",)},
                "Unresolved in-archive hardlink",
            ),
            (
                "selected_fifo",
                _tar((_member("usr/share/demo/p", tarfile.FIFOTYPE), b"")),
                {"allow_prefixes": ("usr/share/demo/",)},
                "Refusing special file type",
            ),
            (
                "leading_slash_alias",
                _tar((_member("/usr/share/demo/a"), b"x")),
                {"allow_prefixes": ("usr/share/demo/",)},
                "must not start with '/'",
            ),
            (
                "dot_slash_slash_alias",
                _tar((_member(".//usr/share/demo/a"), b"x")),
                {"allow_prefixes": ("usr/share/demo/",)},
                "unsafe characters",
            ),
            (
                "double_slash_alias",
                _tar((_member("usr//share/demo/a"), b"x")),
                {"allow_prefixes": ("usr/share/demo/",)},
                "unsafe path segment",
            ),
            (
                "dot_segment_alias",
                _tar((_member("usr/./share/demo/a"), b"x")),
                {"allow_prefixes": ("usr/share/demo/",)},
                "unsafe path segment",
            ),
            (
                "repeated_dot_slash_alias",
                _tar((_member("././usr/share/demo/a"), b"x")),
                {"allow_prefixes": ("usr/share/demo/",)},
                "unsafe path segment",
            ),
            (
                "late_sparse_record",
                _tar((_member("usr/share/demo/a"), b"ok"), (sparse, b"")),
                {"allow_prefixes": ("usr/share/demo/",)},
                "unsupported_pax_key",
            ),
            (
                "nonzero_trailer",
                _tar((_member("usr/share/demo/a"), b"ok"))[:-1] + b"\x01",
                {"allow_prefixes": ("usr/share/demo/",)},
                "invalid_trailer",
            ),
            (
                "malformed_pkginfo",
                _tar(
                    (_member(".PKGINFO"), b"pkgname = python\n"),
                    (_member("usr/share/demo/a"), b"ok"),
                ),
                {"allow_prefixes": ("usr/share/demo/",)},
                "invalid_pkginfo",
            ),
        ]
        for label, raw, kwargs, pattern in cases:
            with self.subTest(case=label):
                pin = _write_zst_pin(self.root, f"{label}.pkg.tar.zst", raw)
                with self.assertRaisesRegex(BaseBuildError, pattern):
                    _extract_prefix_filtered_entries(
                        pin,
                        allow_exact=kwargs.get("allow_exact", ()),
                        allow_prefixes=kwargs.get("allow_prefixes", ()),
                    )

        # Decoded TAR >200 MiB fails closed in prefix mode.
        buf = io.BytesIO()
        chunk = bytes(1024 * 1024)
        total = package_projection.MAX_DECODED_PACKAGE_BYTES + 1024 * 1024
        with (
            open_zstd_writer(buf) as zf,
            tarfile.open(fileobj=zf, mode="w|") as tf,
        ):
            info = tarfile.TarInfo("usr/share/demo/huge.bin")
            info.size = total
            tf.addfile(info, _ZeroStream(total, chunk))
        packed = buf.getvalue()
        huge_path = self.root / "prefix-cap200.pkg.tar.zst"
        huge_path.write_bytes(packed)
        huge_pin = package_projection.PackagePin(
            huge_path,
            huge_path.name,
            len(packed),
            hashlib.sha256(packed).hexdigest(),
        )
        with self.assertRaisesRegex(BaseBuildError, "decoded limit"):
            _extract_prefix_filtered_entries(
                huge_pin, allow_prefixes=("usr/share/demo/",)
            )

    def test_clean_base_replacement_and_paired_cli_verify_and_engine_refusals(
        self,
    ) -> None:
        inputs = self.fx["inputs"]
        openxr = inputs / "openxr-1.1.53-1-aarch64.pkg.tar.zst"
        original_bytes = openxr.read_bytes()
        tampered_bytes = compress_zstd(
            _tar((_member("usr/lib/libopenxr_loader.so.1.1.53"), b"tampered"))
        )

        # 1. Replacement after verified_package_snapshot opens its anonymous fd cannot poison build.
        real_snapshot = package_projection.verified_package_snapshot
        swapped = False

        @contextmanager
        def swap_after_open(
            path: Path,
            expected_sha256: str,
            *,
            max_bytes: int,
            directory: Path,
            label: str | None = None,
            reject_symlink_ancestry: bool = False,
        ) -> Generator[tuple[BinaryIO, FileDigest], None, None]:
            nonlocal swapped
            with real_snapshot(
                path,
                expected_sha256,
                max_bytes=max_bytes,
                directory=directory,
                label=label,
                reject_symlink_ancestry=reject_symlink_ancestry,
            ) as opened:
                if path == openxr and not swapped:
                    swapped = True
                    openxr.write_bytes(tampered_bytes)
                yield opened

        out_ok = self.root / "out-snapshot-isolated"
        with patch.object(
            package_projection, "verified_package_snapshot", swap_after_open
        ):
            manifest = build_clean_base(
                inputs,
                out_ok,
                profile=PROFILE_MINIMAL,
                systemd_manifest_path=self.fx["sf_path"],
                vm_manifest_path=self.fx["vm_path"],
                extra_extract_override=self.fx["extra_extract"],
            )
        self.assertTrue(swapped)
        ver = verify_clean_base(out_ok)
        self.assertTrue(ver["verified"], ver["errors"])
        self.assertEqual(ver["base_tree_sha256"], manifest["base_tree_sha256"])

        # Real CLI `verify --format json` agrees on the built tree.
        env = dict(os.environ)
        env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src")
        cli_ver = subprocess.run(
            [
                sys.executable,
                "-m",
                "frico_system_base",
                "verify",
                str(out_ok),
                "--format",
                "json",
            ],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(cli_ver.returncode, 0, cli_ver.stderr)
        cli_payload = json.loads(cli_ver.stdout)
        self.assertTrue(cli_payload["verified"])
        self.assertEqual(cli_payload["base_tree_sha256"], manifest["base_tree_sha256"])

        # Restore original archive, then simulate TOCTOU replacement after initial plan pass.
        openxr.write_bytes(original_bytes)
        real_extract = base_builder._extract_vm_openxr_loader_entries
        toctou_swapped = False

        def replace_before_extract(
            vm_manifest: RuntimeManifest,
            vm_manifest_mod: VmManifestAPI,
            records_by_name: dict[str, _PackagePinRecord],
        ) -> tuple[
            list[tuple[str, package_projection.PackageEntry]], dict[str, dict[str, Any]]
        ]:
            nonlocal toctou_swapped
            toctou_swapped = True
            openxr.write_bytes(tampered_bytes)
            return real_extract(vm_manifest, vm_manifest_mod, records_by_name)

        out_toctou = self.root / "out-toctou"
        with (
            patch.object(
                base_builder,
                "_extract_vm_openxr_loader_entries",
                replace_before_extract,
            ),
            self.assertRaises(BaseBuildError),
        ):
            build_clean_base(
                inputs,
                out_toctou,
                profile=PROFILE_MINIMAL,
                systemd_manifest_path=self.fx["sf_path"],
                vm_manifest_path=self.fx["vm_path"],
                extra_extract_override=self.fx["extra_extract"],
            )
        self.assertTrue(toctou_swapped)
        self.assertFalse(out_toctou.exists())
        openxr.write_bytes(original_bytes)

        # Real CLI `build --format json` -> `verify --format json` over synthetic fixture.
        out_cli = self.root / "out-cli-build"

        def _synth_build(
            in_dirs: Path | list[Path], output: Path, *, profile: str = PROFILE_MINIMAL
        ) -> dict[str, Any]:
            return build_clean_base(
                in_dirs,
                output,
                profile=profile,
                systemd_manifest_path=self.fx["sf_path"],
                vm_manifest_path=self.fx["vm_path"],
                extra_extract_override=self.fx["extra_extract"],
            )

        stdout_buf = io.StringIO()
        with (
            patch.object(base_cli, "build_clean_base", _synth_build),
            patch.object(sys, "stdout", stdout_buf),
        ):
            rc = base_cli.main(
                [
                    "build",
                    "--inputs-dir",
                    str(inputs),
                    "--output",
                    str(out_cli),
                    "--profile",
                    PROFILE_MINIMAL,
                    "--format",
                    "json",
                ]
            )
        self.assertEqual(rc, 0)
        cli_built = json.loads(stdout_buf.getvalue())
        self.assertEqual(cli_built["base_tree_sha256"], manifest["base_tree_sha256"])
        cli_ver2 = subprocess.run(
            [
                sys.executable,
                "-m",
                "frico_system_base",
                "verify",
                str(out_cli),
                "--format",
                "json",
            ],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(cli_ver2.returncode, 0, cli_ver2.stderr)
        self.assertEqual(
            json.loads(cli_ver2.stdout)["base_tree_sha256"],
            manifest["base_tree_sha256"],
        )

        # Direct paired frico-rs CLI rejects nonzero trailer and path arguments.
        engine_bin = os.environ.get("FRICO_RS_BIN")
        if engine_bin:
            bad_tar = _tar((_member("usr/bin/a"), b"ok"))[:-1] + b"!"
            bad_cli = subprocess.run(
                [engine_bin, "arch-tar-select-v1"],
                input=bad_tar,
                capture_output=True,
                check=False,
            )
            self.assertNotEqual(bad_cli.returncode, 0)
            self.assertIn(b"invalid_trailer", bad_cli.stdout)
            arg_cli = subprocess.run(
                [engine_bin, "arch-tar-select-v1", "/etc/hosts"],
                input=b"",
                capture_output=True,
                check=False,
            )
            self.assertNotEqual(arg_cli.returncode, 0)

        # 2. Absent and obsolete paired engine fail closed in both Python and CLI.
        obsolete = self.root / "obsolete-frico-rs"
        shutil.copyfile("/usr/bin/true", obsolete)
        obsolete.chmod(0o700)
        for label, engine_path in (
            ("absent", str(self.root / "missing-frico-rs")),
            ("obsolete", str(obsolete)),
        ):
            with self.subTest(engine=label):
                out_fail = self.root / f"out-{label}"
                with (
                    patch.dict(os.environ, {"FRICO_RS_BIN": engine_path}),
                    self.assertRaises(BaseBuildError),
                ):
                    build_clean_base(
                        inputs,
                        out_fail,
                        profile=PROFILE_MINIMAL,
                        systemd_manifest_path=self.fx["sf_path"],
                        vm_manifest_path=self.fx["vm_path"],
                        extra_extract_override=self.fx["extra_extract"],
                    )
                self.assertFalse(out_fail.exists())

                bad_env = dict(env, FRICO_RS_BIN=engine_path)
                cli_fail = subprocess.run(
                    [
                        sys.executable,
                        "-m",
                        "frico_system_base",
                        "build",
                        "--inputs-dir",
                        str(inputs),
                        "--output",
                        str(self.root / f"cli-{label}"),
                        "--profile",
                        PROFILE_PICO4_RUNTIME,
                    ],
                    env=bad_env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(cli_fail.returncode, 1)
                self.assertFalse((self.root / f"cli-{label}").exists())
