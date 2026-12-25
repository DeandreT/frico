# SPDX-License-Identifier: MIT
"""Offline tests for Gamescope selective Arch archive extraction."""

from __future__ import annotations

import bz2
from collections.abc import Generator
from contextlib import (
    contextmanager,
    redirect_stderr,
    redirect_stdout,
)
import gzip
import hashlib
from importlib import import_module
import io
import json
import lzma
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tarfile
import tempfile
import tracemalloc
from typing import TYPE_CHECKING, Any, BinaryIO
import unittest
from unittest import mock

from frico_system_gamescope import (
    GamescopeSafetyError,
    _archives,
    builder,
    verify_gamescope_layer,
)
from frico_system_gamescope._contracts import (
    MAX_ARCHIVE_FILE_BYTES,
    MAX_PKG_UNCOMPRESSED_BYTES,
)
from frico_system_gamescope._imports import import_frico_system
from frico_system_gamescope.cli import main

if TYPE_CHECKING or __package__:
    from ._gamescope_fixtures import (
        _create_synthetic_manifest_and_pkgs,
        _make_loadable_elf64_aarch64,
    )
else:
    from _gamescope_fixtures import (
        _create_synthetic_manifest_and_pkgs,
        _make_loadable_elf64_aarch64,
    )


def _tar_member(
    name: str,
    kind: bytes = tarfile.REGTYPE,
    *,
    mode: int = 0o644,
    target: str = "",
    pax: dict[str, str] | None = None,
) -> tarfile.TarInfo:
    info = tarfile.TarInfo(name)
    info.type = kind
    info.mode = mode
    info.linkname = target
    if pax is not None:
        info.pax_headers = pax
    return info


def _build_tar(
    *records: tuple[tarfile.TarInfo, bytes], dialect: int = tarfile.PAX_FORMAT
) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=dialect) as writer:
        for member, data in records:
            member.size = len(data)
            writer.addfile(member, io.BytesIO(data) if data else None)
    return buf.getvalue()


class TestGamescopeSelectiveArchive(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="frico-gs-selective-")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.inputs = self.root / "inputs"
        self.manifest = self.root / "delta.json"
        self.packages = _create_synthetic_manifest_and_pkgs(self.inputs, self.manifest)
        self.elf = _make_loadable_elf64_aarch64(e_machine=183, e_type=3)
        import_frico_system()

    def _cli(
        self, command: str, *extra: str, manifest: Path | None = None
    ) -> tuple[int, dict[str, Any], str]:
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            status = main(
                [
                    command,
                    "--inputs-dir",
                    str(self.inputs),
                    "--manifest",
                    str(manifest or self.manifest),
                    "--format",
                    "json",
                    *extra,
                ]
            )
        return status, json.loads(out.getvalue() or "{}"), err.getvalue()

    def _rewrite_pkg(
        self,
        pkg_name: str,
        raw: bytes,
        *,
        filename: str | None = None,
    ) -> Path:
        current = self.packages[pkg_name]
        dest = current.with_name(filename) if filename is not None else current
        dest.write_bytes(raw)
        if dest != current and current.exists():
            current.unlink()
        self.packages[pkg_name] = dest
        sha = hashlib.sha256(raw).hexdigest()
        doc = json.loads(self.manifest.read_bytes())
        for section in ("packages", "reused_archive_extracts"):
            for record in doc[section]:
                if record["name"] == pkg_name:
                    record["filename"] = dest.name
                    record["size_bytes"] = len(raw)
                    record["sha256"] = sha
        self.manifest.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
        return dest

    def _base_sdl3_records(self) -> list[tuple[tarfile.TarInfo, bytes]]:
        return [
            (
                _tar_member(
                    "usr/lib/libSDL3.so.0.2.26",
                    mode=0o711,
                ),
                self.elf,
            ),
            (
                _tar_member(
                    "usr/lib/libSDL3.so.0",
                    tarfile.SYMTYPE,
                    mode=0o777,
                    target="libSDL3.so.0.2.26",
                ),
                b"",
            ),
            (
                _tar_member("usr/share/licenses/sdl3/LICENSE", mode=0o600),
                b"Zlib\n",
            ),
        ]

    def _copy_elf_as_engine(self, source_bin: str, label: str) -> Path:
        found = shutil.which(source_bin)
        if found is None:
            self.skipTest(f"{source_bin} binary unavailable")
        engine_dir = self.root / label
        engine_dir.mkdir(mode=0o700)
        fake = engine_dir / "frico-rs"
        shutil.copyfile(found, fake)
        fake.chmod(0o700)
        return fake

    def test_build_uses_selective_archive_without_python_tarfile(self) -> None:
        from frico_system import package_archive

        self.assertFalse(hasattr(_archives, "tarfile"))
        output = self.root / "selective-out"
        with (
            mock.patch.object(
                tarfile,
                "open",
                side_effect=AssertionError("Python tarfile must not decode packages"),
            ),
            mock.patch.object(
                package_archive,
                "open_selective_archive",
                wraps=package_archive.open_selective_archive,
            ) as selective,
        ):
            status, report, err = self._cli("build", "--output", str(output))
        self.assertEqual((status, err), (0, ""))
        self.assertTrue(report["built"])
        self.assertEqual(selective.call_count, len(self.packages))
        for call in selective.call_args_list:
            limits = call.kwargs["limits"]
            self.assertEqual(limits.compressed_bytes, MAX_ARCHIVE_FILE_BYTES)
            self.assertEqual(limits.decoded_bytes, MAX_PKG_UNCOMPRESSED_BYTES)
            self.assertEqual(limits.member_bytes, MAX_PKG_UNCOMPRESSED_BYTES)
            self.assertNotIn("/", call.kwargs["archive_name"])
            self.assertIsInstance(call.kwargs["expected_size"], int)
        ver = verify_gamescope_layer(output, delta_manifest_path=self.manifest)
        self.assertTrue(ver["verified"], ver["errors"])

    def test_no_lstrip_aliasing_of_absolute_or_dot_prefixed_names(self) -> None:
        valid_pkginfo = (
            b"pkgname = sdl3\npkgver = 3.2.26-1\narch = aarch64\nlicense = Zlib\n"
        )
        records: list[tuple[tarfile.TarInfo, bytes]] = [
            (_tar_member(".PKGINFO"), valid_pkginfo),
            (_tar_member("./", tarfile.DIRTYPE, mode=0o755), b""),
            (_tar_member(".", tarfile.DIRTYPE, mode=0o755), b""),
            (_tar_member("/", tarfile.DIRTYPE, mode=0o755), b""),
            (_tar_member("./usr/lib/", tarfile.DIRTYPE, mode=0o755), b""),
            (_tar_member("./.hidden"), b"ignored-hidden"),
            (_tar_member("/usr/lib/libaliased-abs.so", mode=0o755), self.elf),
            (_tar_member("///usr/lib/libaliased-slashes.so", mode=0o755), self.elf),
            (_tar_member("/./usr/lib/libaliased-absdot.so", mode=0o755), self.elf),
            (_tar_member(".//usr/lib/libaliased-dotabs.so", mode=0o755), self.elf),
            (_tar_member(".usr/lib/libaliased-dot.so", mode=0o755), self.elf),
            (_tar_member("..usr/lib/libaliased-dotdot.so", mode=0o755), self.elf),
            (_tar_member("./.usr/lib/libaliased-reldot.so", mode=0o755), self.elf),
            (_tar_member("./..usr/lib/libaliased-reldotdot.so", mode=0o755), self.elf),
            (_tar_member("./usr/lib/libSDL3.so.0.2.26", mode=0o711), self.elf),
            (
                _tar_member(
                    "./usr/lib/libSDL3.so.0",
                    tarfile.SYMTYPE,
                    mode=0o777,
                    target="libSDL3.so.0.2.26",
                ),
                b"",
            ),
            (_tar_member("./usr/share/licenses/sdl3/LICENSE", mode=0o600), b"Zlib\n"),
        ]
        self._rewrite_pkg("sdl3", _build_tar(*records))
        output = self.root / "no-alias-out"
        status, report, err = self._cli("build", "--output", str(output))
        self.assertEqual((status, err), (0, ""))
        self.assertTrue(report["built"])
        ov = output / "overlay"
        self.assertEqual(
            stat.S_IMODE((ov / "usr/lib/libSDL3.so.0.2.26").lstat().st_mode), 0o755
        )
        self.assertEqual(
            stat.S_IMODE((ov / "usr/share/licenses/sdl3/LICENSE").lstat().st_mode),
            0o644,
        )
        self.assertEqual(
            (ov / "usr/share/licenses/sdl3/LICENSE").read_bytes(), b"Zlib\n"
        )
        for aliased in (
            "usr/lib/libaliased-abs.so",
            "usr/lib/libaliased-slashes.so",
            "usr/lib/libaliased-absdot.so",
            "usr/lib/libaliased-dotabs.so",
            "usr/lib/libaliased-dot.so",
            "usr/lib/libaliased-dotdot.so",
            "usr/lib/libaliased-reldot.so",
            "usr/lib/libaliased-reldotdot.so",
            ".hidden",
        ):
            self.assertFalse((ov / aliased).exists(), aliased)
            self.assertFalse(os.path.lexists(ov / aliased), aliased)

        # Reused exact-allowlist archives must also refuse absolute, dot-prefixed,
        # and directory-only substitutes for an expected member.
        reused_original = self.packages["synthetic-mesa-reused"].read_bytes()
        target_rel = "usr/share/licenses/wayland/COPYING"
        for label, replacement_name, replacement_kind in (
            ("absolute", "/" + target_rel, tarfile.REGTYPE),
            ("dot-prefixed", "." + target_rel, tarfile.REGTYPE),
            ("dot-slash-dot", "./." + target_rel, tarfile.REGTYPE),
            ("directory", target_rel + "/", tarfile.DIRTYPE),
        ):
            with self.subTest(reused_alias=label):
                rebuilt: list[tuple[tarfile.TarInfo, bytes]] = []
                with tarfile.open(fileobj=io.BytesIO(reused_original), mode="r:") as tf:
                    for member in tf.getmembers():
                        data = b""
                        if member.isreg():
                            fh = tf.extractfile(member)
                            assert fh is not None
                            data = fh.read()
                        if member.name == target_rel:
                            info = _tar_member(
                                replacement_name,
                                replacement_kind,
                                mode=0o755
                                if replacement_kind == tarfile.DIRTYPE
                                else 0o644,
                            )
                            rebuilt.append(
                                (
                                    info,
                                    b""
                                    if replacement_kind == tarfile.DIRTYPE
                                    else data,
                                )
                            )
                        else:
                            rebuilt.append((member, data))
                self._rewrite_pkg("synthetic-mesa-reused", _build_tar(*rebuilt))
                out_dir = self.root / f"reused-{label}"
                status, _, err = self._cli("build", "--output", str(out_dir))
                self.assertEqual(status, 2, err)
                self.assertIn(f"missing expected members: {target_rel}", err)
                self.assertFalse(out_dir.exists())

    def test_hardlinks_specials_coalescing_collisions_and_entry_cap(self) -> None:
        # Unselected hardlinks and FIFOs are skipped; identical selected duplicates coalesce.
        base = self._base_sdl3_records()
        coalesced = [
            *base,
            (
                _tar_member(
                    "usr/share/unselected-hardlink",
                    tarfile.LNKTYPE,
                    target="usr/lib/libSDL3.so.0.2.26",
                ),
                b"",
            ),
            (_tar_member("usr/share/unselected-fifo", tarfile.FIFOTYPE), b""),
            (_tar_member("usr/share/licenses/sdl3/LICENSE", mode=0o644), b"Zlib\n"),
        ]
        self._rewrite_pkg("sdl3", _build_tar(*coalesced))
        out_ok = self.root / "coalesced-out"
        status, report, err = self._cli("build", "--output", str(out_ok))
        self.assertEqual((status, err), (0, ""))
        leaf_count = report["counts"]["regular_files"] + report["counts"]["symlinks"]
        self.assertFalse((out_ok / "overlay/usr/share/unselected-hardlink").exists())
        self.assertFalse((out_ok / "overlay/usr/share/unselected-fifo").exists())

        # Entry cap accepts exact unique count (with duplicate coalescing) and refuses count - 1.
        with mock.patch.object(builder, "MAX_LAYER_ENTRIES", leaf_count):
            exact_out = self.root / "exact-cap-out"
            status, _, err = self._cli("build", "--output", str(exact_out))
            self.assertEqual((status, err), (0, ""))
        with mock.patch.object(builder, "MAX_LAYER_ENTRIES", leaf_count - 1):
            over_out = self.root / "over-cap-out"
            status, _, err = self._cli("build", "--output", str(over_out))
            self.assertEqual(status, 2, err)
            self.assertIn("Layer entry count exceeded cap", err)
            self.assertFalse(over_out.exists())

        # Conflicting duplicate at same path is refused.
        collision = [
            *base,
            (
                _tar_member("usr/share/licenses/sdl3/LICENSE", mode=0o644),
                b"Different\n",
            ),
        ]
        self._rewrite_pkg("sdl3", _build_tar(*collision))
        col_out = self.root / "collision-out"
        status, _, err = self._cli("build", "--output", str(col_out))
        self.assertEqual(status, 2, err)
        self.assertIn("Intra-layer path collision", err)
        self.assertFalse(col_out.exists())

        # Selected hardlink, selected FIFO, and backslash symlink target are all refused.
        for label, extra, expected in (
            (
                "selected-hardlink",
                (
                    _tar_member(
                        "usr/lib/libSDL3-hardlink.so",
                        tarfile.LNKTYPE,
                        target="usr/lib/libSDL3.so.0.2.26",
                    ),
                    b"",
                ),
                "Refusing non-regular/non-symlink member",
            ),
            (
                "selected-fifo",
                (_tar_member("usr/lib/libSDL3-fifo.so", tarfile.FIFOTYPE), b""),
                "Refusing non-regular/non-symlink member",
            ),
            (
                "backslash-symlink",
                (
                    _tar_member(
                        "usr/lib/libSDL3-bs.so",
                        tarfile.SYMTYPE,
                        mode=0o777,
                        target="libSDL3\\bad",
                    ),
                    b"",
                ),
                "Unsafe symlink target",
            ),
        ):
            with self.subTest(case=label):
                self._rewrite_pkg("sdl3", _build_tar(*base, extra))
                refused = self.root / f"refuse-{label}"
                status, _, err = self._cli("build", "--output", str(refused))
                self.assertEqual(status, 2, err)
                self.assertIn(expected, err)
                self.assertFalse(refused.exists())

    def test_malformed_tar_and_late_decoder_failures_refuse_without_output(
        self,
    ) -> None:
        from frico_system import _archive_codec

        valid_tar = _build_tar(*self._base_sdl3_records())
        # Strip tarfile's 10 KiB zero-padding down to the exact two 512-byte EOF blocks,
        # then drop the second EOF block so the archive ends after valid members.
        last_nonzero_block = max(
            offset
            for offset in range(0, len(valid_tar), 512)
            if any(valid_tar[offset : offset + 512])
        )
        one_eof_block = valid_tar[: last_nonzero_block + 1024]
        bad_checksum = bytearray(valid_tar)
        bad_checksum[0] ^= 0xFF
        sparse = _tar_member("usr/share/unused", pax={"GNU.sparse.size": "5"})
        for label, payload, expected in (
            ("truncated-tar", valid_tar[:512], "truncated_tar"),
            ("missing-second-eof-block", one_eof_block, "truncated_tar"),
            ("nonzero-trailer", valid_tar[:-1] + b"x", "invalid_trailer"),
            ("bad-checksum", bytes(bad_checksum), "invalid TAR checksum"),
            (
                "metadata-alias",
                _build_tar(
                    *self._base_sdl3_records(), (_tar_member("/.PKGINFO"), b"x")
                ),
                "metadata_alias",
            ),
            (
                "invalid-pkginfo",
                _build_tar(
                    *self._base_sdl3_records(),
                    (_tar_member(".PKGINFO"), b"not metadata"),
                ),
                "invalid_pkginfo",
            ),
            (
                "unsupported-pax",
                _build_tar(*self._base_sdl3_records(), (sparse, b"")),
                "unsupported_pax_key",
            ),
        ):
            with self.subTest(malformed=label):
                self._rewrite_pkg(
                    "sdl3", payload, filename="sdl3-3.2.26-1-aarch64.pkg.tar"
                )
                out_dir = self.root / f"bad-{label}"
                status, _, err = self._cli("build", "--output", str(out_dir))
                self.assertEqual(status, 2, err)
                self.assertIn(expected, err)
                self.assertFalse(out_dir.exists())

        # Path traversal anywhere in the archive raises GamescopeSafetyError.
        self._rewrite_pkg(
            "sdl3",
            _build_tar(*self._base_sdl3_records(), (_tar_member("a/../unused"), b"")),
            filename="sdl3-3.2.26-1-aarch64.pkg.tar",
        )
        with self.assertRaises(GamescopeSafetyError):
            builder.build_gamescope_layer(
                self.inputs,
                self.root / "traversal-out",
                delta_manifest_path=self.manifest,
            )
        self.assertFalse((self.root / "traversal-out").exists())

        # Multi-frame compression + late decoder failures across codecs and zstd backends.
        split = len(valid_tar) // 2 + 3
        for suffix, good_bytes, bad_bytes in (
            (
                ".tar.gz",
                gzip.compress(valid_tar[:split]) + gzip.compress(valid_tar[split:]),
                gzip.compress(valid_tar)[:-1],
            ),
            (
                ".tar.xz",
                lzma.compress(valid_tar[:split])
                + b"\0" * 4
                + lzma.compress(valid_tar[split:]),
                lzma.compress(valid_tar) + b"corrupt",
            ),
            (
                ".tar.bz2",
                bz2.compress(valid_tar[:split]) + bz2.compress(valid_tar[split:]),
                bz2.compress(valid_tar) + b"corrupt",
            ),
        ):
            with self.subTest(codec=suffix):
                fn = f"sdl3-3.2.26-1-aarch64.pkg{suffix}"
                self._rewrite_pkg("sdl3", good_bytes, filename=fn)
                ok_out = self.root / f"ok-{suffix.lstrip('.')}"
                status, _, err = self._cli("build", "--output", str(ok_out))
                self.assertEqual((status, err), (0, ""))

                self._rewrite_pkg("sdl3", bad_bytes, filename=fn)
                bad_out = self.root / f"late-bad-{suffix.lstrip('.')}"
                status, _, err = self._cli("build", "--output", str(bad_out))
                self.assertEqual(status, 2, err)
                self.assertFalse(bad_out.exists())

        zstd = _archive_codec.find_system_binary("zstd")
        if zstd is not None:

            def _zstd_pack(chunk: bytes) -> bytes:
                return subprocess.run(
                    [str(zstd), "-q", "-c"],
                    input=chunk,
                    capture_output=True,
                    check=True,
                ).stdout

            multi_zst = _zstd_pack(valid_tar[:split]) + _zstd_pack(valid_tar[split:])
            fn = "sdl3-3.2.26-1-aarch64.pkg.tar.zst"
            self._rewrite_pkg("sdl3", multi_zst, filename=fn)
            ok_zst = self.root / "ok-multi-zst"
            status, _, err = self._cli("build", "--output", str(ok_zst))
            self.assertEqual((status, err), (0, ""))

            # Late truncation in second zstd frame fails on both stdlib and system zstd.
            self._rewrite_pkg("sdl3", multi_zst[:-1], filename=fn)
            for label, stdlib in (
                ("stdlib", _archive_codec.load_stdlib_zstd()),
                ("stdio", None),
            ):
                if label == "stdlib" and stdlib is None:
                    continue
                with (
                    self.subTest(zstd_late_fail=label),
                    mock.patch.object(
                        _archive_codec, "load_stdlib_zstd", return_value=stdlib
                    ),
                ):
                    bad_zst = self.root / f"late-zst-{label}"
                    status, _, err = self._cli("build", "--output", str(bad_zst))
                    self.assertEqual(status, 2, err)
                    self.assertFalse(bad_zst.exists())

            # Optional thirdparty zstandard fallback refuses truncated frames, bad
            # trailers, and incompatible backend versions without dropping options.
            stdlib_mod = _archive_codec.load_stdlib_zstd()
            thirdparty: Any = builder._thirdparty_zstd
            if thirdparty is None and stdlib_mod is not None:
                stdlib_zstd = stdlib_mod

                class _CompatFrame:
                    def __init__(self) -> None:
                        self._inner = stdlib_zstd.ZstdDecompressor(
                            options={
                                stdlib_zstd.DecompressionParameter.window_log_max: 28
                            }
                        )

                    @property
                    def eof(self) -> bool:
                        return self._inner.eof

                    @property
                    def unused_data(self) -> bytes:
                        return self._inner.unused_data

                    @property
                    def unconsumed_tail(self) -> bytes:
                        return b""

                    def decompress(self, data: bytes, /) -> bytes:
                        return self._inner.decompress(data, -1)

                    def flush(self, length: int = 0, /) -> bytes:
                        _ = length
                        return b""

                class _CompatDecoder:
                    def decompressobj(
                        self, write_size: int = 65_536, read_across_frames: bool = False
                    ) -> _CompatFrame:
                        if read_across_frames or write_size <= 0:
                            raise AssertionError("unexpected decompressobj options")
                        return _CompatFrame()

                class _CompatThirdParty:
                    ZstdError = stdlib_zstd.ZstdError

                    def ZstdDecompressor(
                        self, *, max_window_size: int = 0
                    ) -> _CompatDecoder:
                        if max_window_size != _archives._ZSTD_WINDOW_BYTES:
                            raise AssertionError("missing window cap")
                        return _CompatDecoder()

                thirdparty = _CompatThirdParty()
            if thirdparty is not None:
                for label, bad_payload in (
                    ("truncated-checksum", multi_zst[:-1]),
                    ("trailing-garbage", multi_zst + b"trailing-garbage"),
                ):
                    with (
                        self.subTest(thirdparty_late_fail=label),
                        mock.patch.object(
                            _archive_codec, "load_stdlib_zstd", return_value=None
                        ),
                        mock.patch.object(
                            _archive_codec, "find_system_binary", return_value=None
                        ),
                        mock.patch.object(builder, "_thirdparty_zstd", thirdparty),
                    ):
                        self._rewrite_pkg("sdl3", bad_payload, filename=fn)
                        bad_tp = self.root / f"late-zst-thirdparty-{label}"
                        status, _, err = self._cli("build", "--output", str(bad_tp))
                        self.assertEqual(status, 2, err)
                        self.assertFalse(bad_tp.exists())

            # Incompatible thirdparty zstandard backends must be refused cleanly
            # rather than retrying without max_window_size or read_across_frames.
            self._rewrite_pkg("sdl3", multi_zst, filename=fn)

            class _NoWindowOption:
                ZstdError = ValueError

                def ZstdDecompressor(self) -> object:
                    raise AssertionError("must not retry without max_window_size")

            class _NoReadAcrossFrames:
                ZstdError = ValueError

                class _Dec:
                    def decompressobj(self) -> object:
                        raise AssertionError("must not retry without options")

                def ZstdDecompressor(self, *, max_window_size: int) -> _Dec:
                    _ = max_window_size
                    return self._Dec()

            class _NoZstdError:
                def ZstdDecompressor(self, *, max_window_size: int) -> object:
                    _ = max_window_size
                    raise AssertionError("must fail before constructing decompressor")

            for label, unsupported in (
                ("no-window-option", _NoWindowOption()),
                ("no-read-across-frames", _NoReadAcrossFrames()),
                ("no-zstd-error", _NoZstdError()),
            ):
                with (
                    self.subTest(unsupported_zstandard=label),
                    mock.patch.object(
                        _archive_codec, "load_stdlib_zstd", return_value=None
                    ),
                    mock.patch.object(
                        _archive_codec, "find_system_binary", return_value=None
                    ),
                    mock.patch.object(builder, "_thirdparty_zstd", unsupported),
                ):
                    out_dir = self.root / f"unsupported-zstd-{label}"
                    status, _, err = self._cli("build", "--output", str(out_dir))
                    self.assertEqual(status, 2, err)
                    self.assertIn("lacks bounded frame-verified decompression", err)
                    self.assertFalse(out_dir.exists())

    def test_real_python_zstandard_backend_enforces_complete_frames_and_bounds(
        self,
    ) -> None:
        from frico_system import _archive_codec

        try:
            zstandard: Any = import_module("zstandard")
        except ImportError:
            self.skipTest("third-party python-zstandard not installed in this Python")

        valid_tar = _build_tar(*self._base_sdl3_records())
        split = len(valid_tar) // 2 + 5
        compressor = zstandard.ZstdCompressor(write_checksum=True)
        single_ck = compressor.compress(valid_tar)
        multi_ck = compressor.compress(valid_tar[:split]) + compressor.compress(
            valid_tar[split:]
        )
        fn = "sdl3-3.2.26-1-aarch64.pkg.tar.zst"

        with (
            mock.patch.object(_archive_codec, "load_stdlib_zstd", return_value=None),
            mock.patch.object(_archive_codec, "find_system_binary", return_value=None),
            mock.patch.object(builder, "_thirdparty_zstd", zstandard),
        ):
            # 1. Complete single-frame and multi-frame checksum-bearing TARs succeed
            # and produce identical verified overlays.
            tree_shas: dict[str, str] = {}
            for label, payload in (("single", single_ck), ("multi", multi_ck)):
                with self.subTest(valid_frame=label):
                    self._rewrite_pkg("sdl3", payload, filename=fn)
                    out_dir = self.root / f"real-zstd-{label}"
                    status, report, err = self._cli("build", "--output", str(out_dir))
                    self.assertEqual((status, err), (0, ""))
                    self.assertTrue(report["built"])
                    ver = verify_gamescope_layer(
                        out_dir, delta_manifest_path=self.manifest
                    )
                    self.assertTrue(ver["verified"], ver["errors"])
                    tree_shas[label] = report["overlay_tree_sha256"]
            self.assertEqual(tree_shas["single"], tree_shas["multi"])

            # 2. Missing only the final checksum byte (single & multi-frame) and bad
            # trailers MUST refuse with status 2 and no output directory.
            for label, payload, expected in (
                (
                    "single-missing-last-checksum-byte",
                    single_ck[:-1],
                    "Truncated compressed frame",
                ),
                (
                    "multi-missing-last-checksum-byte",
                    multi_ck[:-1],
                    "Truncated compressed frame",
                ),
                ("bad-trailer", multi_ck + b"bad-trailer", "zstandard failed"),
            ):
                with self.subTest(invalid_frame=label):
                    self._rewrite_pkg("sdl3", payload, filename=fn)
                    out_dir = self.root / f"real-zstd-refuse-{label}"
                    status, _, err = self._cli("build", "--output", str(out_dir))
                    self.assertEqual(status, 2, err)
                    self.assertIn(expected, err)
                    self.assertFalse(out_dir.exists())

            # 3. Window cap is enforced (never silently dropped).
            big_win_params = zstandard.ZstdCompressionParameters(
                window_log=20, write_checksum=True
            )
            big_win_payload = zstandard.ZstdCompressor(
                compression_params=big_win_params
            ).compress(valid_tar + b"\0" * (2 * 1024 * 1024))
            self._rewrite_pkg("sdl3", big_win_payload, filename=fn)
            with mock.patch.object(_archives, "_ZSTD_WINDOW_BYTES", 1 << 18):
                win_out = self.root / "real-zstd-window-refuse"
                status, _, err = self._cli("build", "--output", str(win_out))
            self.assertEqual(status, 2, err)
            self.assertIn("zstandard failed", err)
            self.assertFalse(win_out.exists())

            # 4. A 260 MiB highly-compressible zstd bomb cannot bypass the 256 MiB
            # decoded limit or trigger an unbounded allocation.
            bomb_buf = io.BytesIO()
            zero_block = b"\0" * (10 * 1024 * 1024)
            with compressor.stream_writer(bomb_buf, closefd=False) as writer:
                for _ in range(26):
                    writer.write(zero_block)
            bomb_payload = bomb_buf.getvalue()
            self.assertLess(len(bomb_payload), 64 * 1024)
            self._rewrite_pkg("sdl3", bomb_payload, filename=fn)

            decode_spool = _archives._decode_thirdparty_zstd_spool
            spool_peaks: list[int] = []

            @contextmanager
            def measured_spool(
                snapshot: BinaryIO,
                name: str,
                *,
                directory: Path,
                max_uncompressed_bytes: int,
                thirdparty_zstd: _archives._ThirdPartyZstd,
            ) -> Generator[tuple[BinaryIO, int], None, None]:
                tracemalloc.start()
                try:
                    with decode_spool(
                        snapshot,
                        name,
                        directory=directory,
                        max_uncompressed_bytes=max_uncompressed_bytes,
                        thirdparty_zstd=thirdparty_zstd,
                    ) as res:
                        yield res
                finally:
                    _, peak = tracemalloc.get_traced_memory()
                    tracemalloc.stop()
                    spool_peaks.append(peak)

            with (
                mock.patch.object(
                    builder, "MAX_PKG_UNCOMPRESSED_BYTES", 1 * 1024 * 1024
                ),
                mock.patch.object(
                    _archives,
                    "_decode_thirdparty_zstd_spool",
                    side_effect=measured_spool,
                ),
            ):
                small_cap_out = self.root / "real-zstd-bomb-1mib"
                status, _, err = self._cli("build", "--output", str(small_cap_out))
            self.assertEqual(status, 2, err)
            self.assertIn("Archive exceeds decoded limit", err)
            self.assertFalse(small_cap_out.exists())
            self.assertEqual(len(spool_peaks), 1)
            self.assertLess(spool_peaks[-1], 8 * 1024 * 1024)

            if shutil.disk_usage(tempfile.gettempdir()).free >= 1024**3:
                with mock.patch.object(
                    _archives,
                    "_decode_thirdparty_zstd_spool",
                    side_effect=measured_spool,
                ):
                    full_cap_out = self.root / "real-zstd-bomb-256mib"
                    status, _, err = self._cli("build", "--output", str(full_cap_out))
                self.assertEqual(status, 2, err)
                self.assertIn(
                    f"Archive exceeds decoded limit ({MAX_PKG_UNCOMPRESSED_BYTES} bytes)",
                    err,
                )
                self.assertFalse(full_cap_out.exists())
                self.assertEqual(len(spool_peaks), 2)
                self.assertLess(spool_peaks[-1], 8 * 1024 * 1024)

    def test_old_or_absent_engine_at_selective_index_fails_closed(self) -> None:
        # Simulate intake succeeding against the real engine, then selective indexing
        # hitting an older (pre-#197) or absent frico-rs binary.
        old_false = self._copy_elf_as_engine("false", "old-engine-false")
        old_true = self._copy_elf_as_engine("true", "old-engine-true")
        absent = self.root / "absent-engine-dir" / "frico-rs"
        open_archive = _archives._open_verified_archive

        for label, engine_path, expected in (
            ("old-false", old_false, "Missing or incompatible Rust Arch index header"),
            ("old-true", old_true, "Missing or incompatible Rust Arch index header"),
            ("absent-at-decode", absent, "Cannot read the paired Rust Arch index"),
        ):
            with self.subTest(engine=label):

                @contextmanager
                def open_with_engine(
                    source: BinaryIO,
                    pin: builder._ResolvedPin,
                    *,
                    max_archive_bytes: int,
                    max_uncompressed_bytes: int,
                    thirdparty_zstd: _archives._ThirdPartyZstd | None,
                    chosen: Path = engine_path,
                ) -> Generator[Any, None, None]:
                    with (
                        mock.patch.dict(os.environ, {"FRICO_RS_BIN": str(chosen)}),
                        open_archive(
                            source,
                            pin,
                            max_archive_bytes=max_archive_bytes,
                            max_uncompressed_bytes=max_uncompressed_bytes,
                            thirdparty_zstd=thirdparty_zstd,
                        ) as archive,
                    ):
                        yield archive

                out_dir = self.root / f"engine-{label}"
                with mock.patch.object(
                    _archives, "_open_verified_archive", side_effect=open_with_engine
                ):
                    status, _, err = self._cli("build", "--output", str(out_dir))
                self.assertEqual(status, 2, err)
                self.assertIn(expected, err)
                self.assertFalse(out_dir.exists())
