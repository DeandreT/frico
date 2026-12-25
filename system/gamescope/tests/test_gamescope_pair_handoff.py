# SPDX-License-Identifier: MIT
"""Offline paired-Rust coverage for Gamescope pair-mode verify-sandbox and _handoff."""

from __future__ import annotations

from collections.abc import Generator, Iterator, Sequence
from contextlib import contextmanager, redirect_stderr, redirect_stdout
import hashlib
import io
import json
import os
from pathlib import Path
import tempfile
from typing import TYPE_CHECKING, Any, BinaryIO
import unittest
from unittest import mock

from frico_system_gamescope import _handoff, _verification, builder
from frico_system_gamescope._contracts import (
    MAX_ARCHIVE_FILE_BYTES,
    GamescopeBuildError,
    GamescopeVerifyError,
)
from frico_system_gamescope._imports import import_frico_system
from frico_system_gamescope.cli import main as cli_main
from frico_system_gamescope.safety import MAX_JSON_READ_BYTES, GamescopeSafetyError

if not TYPE_CHECKING and __package__:
    from ._gamescope_composed_cases import _base_verdict
    from ._gamescope_fixtures import (
        _create_synthetic_manifest_and_pkgs,
        _make_loadable_elf64_aarch64,
    )
else:
    from _gamescope_composed_cases import _base_verdict
    from _gamescope_fixtures import (
        _create_synthetic_manifest_and_pkgs,
        _make_loadable_elf64_aarch64,
    )


def _legacy_composed_tree_sha256(root: Path) -> str:
    """Reference legacy frico-composed-base-v1 digest for parity verification."""
    hasher = hashlib.sha256()
    hasher.update(b"frico-composed-base-v1\npico4-runtime+gamescope-xwayland\n")
    rows: list[tuple[str, str]] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        cur = Path(dirpath)
        for name in [*dirnames, *filenames]:
            item = cur / name
            rel = item.relative_to(root).as_posix()
            st = os.lstat(item)
            if os.path.islink(item):
                rows.append((rel, f"L 0777 {rel} -> {os.readlink(item)}\n"))
            elif os.path.isdir(item):
                rows.append((rel, f"D {st.st_mode & 0o7777:04o} {rel}\n"))
            else:
                raw = item.read_bytes()
                rows.append(
                    (
                        rel,
                        f"F {st.st_mode & 0o7777:04o} {len(raw)} {hashlib.sha256(raw).hexdigest()} {rel}\n",
                    )
                )
    for _, line in sorted(rows, key=lambda pair: pair[0]):
        hasher.update(line.encode("utf-8"))
    return hasher.hexdigest()


class TestGamescopePairHandoff(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="frico-gs-pair-")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        os.chmod(self.root, 0o700)
        import_frico_system()

    def _incompatible_engine(self, name: str = "bad-frico-rs") -> Path:
        stub = self.root / name
        stub.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        os.chmod(stub, 0o700)
        return stub

    @contextmanager
    def _engine_env(self, binary: Path) -> Generator[None, None, None]:
        with mock.patch.dict(os.environ, {"FRICO_RS_BIN": str(binary)}):
            yield

    def _make_pair_fixture(
        self, prefix: str = "pair"
    ) -> tuple[Path, Path, dict[str, Any], dict[str, Any], Path]:
        work = self.root / prefix
        work.mkdir(mode=0o700)
        inputs = work / "inputs"
        delta = work / "delta.json"
        _create_synthetic_manifest_and_pkgs(inputs, delta)

        gs_out = work / "gamescope"
        builder.build_gamescope_layer(inputs, gs_out, delta_manifest_path=delta)

        base_out = work / "base-out"
        base_out.mkdir(mode=0o700)
        os.chmod(base_out, 0o700)
        b_root = base_out / "base"
        for sub in ("usr/lib", "usr/bin", "etc"):
            p = b_root / sub
            p.mkdir(parents=True, exist_ok=True)
            for anc in (p, *p.parents):
                if anc == base_out:
                    break
                os.chmod(anc, 0o755)
        elf_so = _make_loadable_elf64_aarch64()
        for so_name in (
            "libc.so.6",
            "libGL.so.1",
            "libGLX.so.0",
            "libGLdispatch.so.0",
        ):
            so_path = b_root / "usr/lib" / so_name
            so_path.write_bytes(elf_so)
            os.chmod(so_path, 0o644)
        os.symlink("usr/lib", b_root / "lib")

        base_ver = _base_verdict(base_out)
        os.chmod(base_out / "manifest.json", 0o600)
        gs_ver = {
            **builder.verify_gamescope_layer(
                gs_out, base_dir=b_root, delta_manifest_path=delta
            ),
            "shipped_provenance_checked": True,
            "trusted_shipped_digest_matched": True,
        }
        return base_out, gs_out, base_ver, gs_ver, delta

    def test_merged_tree_hash_matches_legacy_digest_and_batches_rust_calls(
        self,
    ) -> None:
        from frico_system import native_boundary  # type: ignore[import-not-found]

        native_boundary._select_checkout_engine()
        from frico import _engine  # type: ignore[import-not-found]

        tree = self.root / "merged-many"
        (tree / "usr/bin").mkdir(parents=True)
        (tree / "usr/lib").mkdir(parents=True)
        (tree / "usr/share/data").mkdir(parents=True)
        for d in (
            tree,
            tree / "usr",
            tree / "usr/bin",
            tree / "usr/lib",
            tree / "usr/share",
            tree / "usr/share/data",
        ):
            os.chmod(d, 0o755)

        exe = tree / "usr/bin/helper"
        exe.write_bytes(b"#!/bin/sh\necho ok\n")
        os.chmod(exe, 0o750)
        for idx in range(140):
            f = tree / "usr/share/data" / f"item-{idx:03d}.bin"
            f.write_bytes(f"payload-{idx:03d}".encode())
            os.chmod(f, 0o644)
        os.symlink("usr/lib", tree / "lib")
        os.symlink("/usr/bin/helper", tree / "usr/bin/helper-abs")

        expected = _legacy_composed_tree_sha256(tree)
        real_run = _engine.run_engine
        calls: list[tuple[str, ...]] = []

        def spy_run(
            argv: Sequence[str],
            *,
            payload: bytes | None = None,
            timeout: float,
            output_limit: int,
            spec: _engine.EngineSpec = _engine.EngineSpec.FRICO_RS,
            directory_verification: _engine.VerifyArchiveAt
            | _engine.VerifyExportReadbackAt
            | None = None,
            stdout_sink: BinaryIO | None = None,
        ) -> _engine.EngineResult:
            calls.append(tuple(argv))
            return real_run(
                argv,
                payload=payload,
                timeout=timeout,
                output_limit=output_limit,
                spec=spec,
                directory_verification=directory_verification,
                stdout_sink=stdout_sink,
            )

        with mock.patch.object(_engine, "run_engine", side_effect=spy_run):
            actual = builder._hash_tree_as_composed_base(tree)

        self.assertEqual(actual, expected)
        python_calls = [c for c in calls if c == ("artifact", "python-v1")]
        digest_calls = [c for c in calls if c == ("artifact", "tree-digest-python-v1")]
        # 141 regular files / FILE_BATCH_SIZE(128) => exactly 2 batched hash_files calls.
        self.assertEqual(len(python_calls), 2)
        self.assertEqual(len(digest_calls), 1)

        # Single-byte tamper, mode change, and symlink target change all change digest.
        target_file = tree / "usr/share/data/item-010.bin"
        original_bytes = target_file.read_bytes()
        target_file.write_bytes(b"X" * len(original_bytes))
        self.assertNotEqual(builder._hash_tree_as_composed_base(tree), expected)
        target_file.write_bytes(original_bytes)

        os.chmod(exe, 0o755)
        self.assertNotEqual(builder._hash_tree_as_composed_base(tree), expected)
        os.chmod(exe, 0o750)

        (tree / "lib").unlink()
        os.symlink("usr/bin", tree / "lib")
        self.assertNotEqual(builder._hash_tree_as_composed_base(tree), expected)

        # Zero-regular-file tree still uses paired Rust tree-digest-python-v1 and fails closed.
        links_only = self.root / "links-only"
        (links_only / "usr").mkdir(parents=True)
        os.chmod(links_only, 0o755)
        os.chmod(links_only / "usr", 0o755)
        os.symlink("usr", links_only / "u")
        self.assertEqual(
            builder._hash_tree_as_composed_base(links_only),
            _legacy_composed_tree_sha256(links_only),
        )
        with (
            self._engine_env(self.root / "missing-frico-rs"),
            self.assertRaisesRegex(GamescopeBuildError, "unavailable or incompatible"),
        ):
            builder._hash_tree_as_composed_base(links_only)
        with (
            self._engine_env(self._incompatible_engine("bad-empty-rs")),
            self.assertRaisesRegex(GamescopeBuildError, "unavailable or incompatible"),
        ):
            builder._hash_tree_as_composed_base(links_only)

    def test_merged_tree_hash_enforces_paths_types_symlinks_limits_and_late_substitution(
        self,
    ) -> None:
        _, _, integrity, _ = import_frico_system()

        # Unsafe root paths
        with self.assertRaises(GamescopeSafetyError):
            builder._hash_tree_as_composed_base(self.root / ".." / "escape")
        with self.assertRaises(GamescopeSafetyError):
            builder._hash_tree_as_composed_base(Path(str(self.root) + "\x00bad"))
        real_dir = self.root / "real-tree"
        real_dir.mkdir(mode=0o755)
        link_dir = self.root / "link-tree"
        os.symlink(real_dir, link_dir)
        with self.assertRaises(OSError):
            builder._hash_tree_as_composed_base(link_dir)

        # Special file (FIFO) and escaping symlink
        fifo_tree = self.root / "fifo-tree"
        fifo_tree.mkdir(mode=0o755)
        os.mkfifo(fifo_tree / "pipe")
        with self.assertRaisesRegex(GamescopeSafetyError, "special"):
            builder._hash_tree_as_composed_base(fifo_tree)

        esc_tree = self.root / "esc-tree"
        esc_tree.mkdir(mode=0o755)
        os.symlink("../outside", esc_tree / "escape")
        with self.assertRaisesRegex(GamescopeSafetyError, "escapes virtual root"):
            builder._hash_tree_as_composed_base(esc_tree)

        # Exact size limit vs +1 byte (custom small bound and real 64 MiB sparse bound)
        lim_tree = self.root / "lim-tree"
        lim_tree.mkdir(mode=0o755)
        f = lim_tree / "blob.bin"
        f.write_bytes(b"abcd")
        os.chmod(f, 0o644)
        self.assertEqual(
            _verification._hash_tree_as_composed_base(lim_tree, max_file_bytes=4),
            _legacy_composed_tree_sha256(lim_tree),
        )
        with self.assertRaisesRegex(GamescopeBuildError, "exceeds size limit"):
            _verification._hash_tree_as_composed_base(lim_tree, max_file_bytes=3)

        sparse_tree = self.root / "sparse-64m"
        sparse_tree.mkdir(mode=0o755)
        sparse = sparse_tree / "oversized.bin"
        with sparse.open("wb") as fh:
            fh.truncate(MAX_ARCHIVE_FILE_BYTES + 1)
        os.chmod(sparse, 0o644)
        with self.assertRaisesRegex(GamescopeBuildError, "exceeds size limit"):
            builder._hash_tree_as_composed_base(sparse_tree)

        # Compatibility single-file Rust helper: clean, oversized, leaf symlink, missing engine
        digest, size = builder._hash_regular_file_bounded(f, max_bytes=4)
        self.assertEqual((digest, size), (hashlib.sha256(b"abcd").hexdigest(), 4))
        with self.assertRaisesRegex(GamescopeBuildError, "exceeds size limit"):
            builder._hash_regular_file_bounded(f, max_bytes=3)
        leaf_link = self.root / "leaf-link"
        os.symlink(f, leaf_link)
        with self.assertRaises(GamescopeBuildError):
            builder._hash_regular_file_bounded(leaf_link, max_bytes=64)
        with (
            self._engine_env(self.root / "missing-frico-rs"),
            self.assertRaisesRegex(GamescopeBuildError, "unavailable or incompatible"),
        ):
            builder._hash_regular_file_bounded(f, max_bytes=64)

        # Mid-hash late substitutions while delegating to real Rust check_files
        from frico_system import _file_integrity  # type: ignore[import-not-found]

        real_check_files = _file_integrity.check_files

        def make_sub_tree(name: str) -> Path:
            t = self.root / name
            (t / "sub").mkdir(parents=True)
            os.chmod(t, 0o755)
            os.chmod(t / "sub", 0o755)
            p = t / "sub/data.bin"
            p.write_bytes(b"hello-world")
            os.chmod(p, 0o644)
            os.symlink("data.bin", t / "sub/link")
            return t

        # 1. File swapped to symlink before Rust opens it
        t_sym = make_sub_tree("sub-symlink")
        outside = self.root / "outside.bin"
        outside.write_bytes(b"hello-world")

        def swap_to_symlink(
            checks: Sequence[_file_integrity.FileCheck],
        ) -> Iterator[_file_integrity.FileDigest | _file_integrity.IntegrityError]:
            (t_sym / "sub/data.bin").unlink()
            os.symlink(outside, t_sym / "sub/data.bin")
            return real_check_files(checks)

        with (
            mock.patch.object(integrity, "check_files", side_effect=swap_to_symlink),
            self.assertRaises(GamescopeBuildError),
        ):
            builder._hash_tree_as_composed_base(t_sym)

        # 2. Ancestor directory swapped to symlink before Rust opens file (openat2 NO_SYMLINKS)
        t_anc = make_sub_tree("sub-ancestor")
        ext_dir = self.root / "ext-dir"
        ext_dir.mkdir(mode=0o755)
        (ext_dir / "data.bin").write_bytes(b"hello-world")

        def swap_ancestor(
            checks: Sequence[_file_integrity.FileCheck],
        ) -> Iterator[_file_integrity.FileDigest | _file_integrity.IntegrityError]:
            (t_anc / "sub").rename(self.root / "sub-moved")
            os.symlink(ext_dir, t_anc / "sub")
            return real_check_files(checks)

        with (
            mock.patch.object(integrity, "check_files", side_effect=swap_ancestor),
            self.assertRaises(GamescopeBuildError),
        ):
            builder._hash_tree_as_composed_base(t_anc)

        # 3. File replaced with FIFO before Rust opens it
        t_fifo = make_sub_tree("sub-fifo")

        def swap_fifo(
            checks: Sequence[_file_integrity.FileCheck],
        ) -> Iterator[_file_integrity.FileDigest | _file_integrity.IntegrityError]:
            (t_fifo / "sub/data.bin").unlink()
            os.mkfifo(t_fifo / "sub/data.bin")
            return real_check_files(checks)

        with (
            mock.patch.object(integrity, "check_files", side_effect=swap_fifo),
            self.assertRaisesRegex(GamescopeBuildError, "non-regular"),
        ):
            builder._hash_tree_as_composed_base(t_fifo)

        # 4. File resized before Rust opens it
        t_resize = make_sub_tree("sub-resize")

        def resize_file(
            checks: Sequence[_file_integrity.FileCheck],
        ) -> Iterator[_file_integrity.FileDigest | _file_integrity.IntegrityError]:
            (t_resize / "sub/data.bin").write_bytes(b"longer-payload-bytes")
            return real_check_files(checks)

        with (
            mock.patch.object(integrity, "check_files", side_effect=resize_file),
            self.assertRaisesRegex(GamescopeBuildError, "changed during hashing"),
        ):
            builder._hash_tree_as_composed_base(t_resize)

        # 5. Extra file added / mode changed / symlink retargeted during hashing
        t_extra = make_sub_tree("sub-extra")

        def add_extra(
            checks: Sequence[_file_integrity.FileCheck],
        ) -> Iterator[_file_integrity.FileDigest | _file_integrity.IntegrityError]:
            res = list(real_check_files(checks))
            (t_extra / "sub/injected.bin").write_bytes(b"evil")
            return iter(res)

        with (
            mock.patch.object(integrity, "check_files", side_effect=add_extra),
            self.assertRaisesRegex(GamescopeBuildError, "changed during verification"),
        ):
            builder._hash_tree_as_composed_base(t_extra)

        t_mode = make_sub_tree("sub-mode")

        def flip_mode(
            checks: Sequence[_file_integrity.FileCheck],
        ) -> Iterator[_file_integrity.FileDigest | _file_integrity.IntegrityError]:
            res = list(real_check_files(checks))
            os.chmod(t_mode / "sub/data.bin", 0o755)
            return iter(res)

        with (
            mock.patch.object(integrity, "check_files", side_effect=flip_mode),
            self.assertRaisesRegex(GamescopeBuildError, "changed during verification"),
        ):
            builder._hash_tree_as_composed_base(t_mode)

        t_link = make_sub_tree("sub-link")

        def retarget_link(
            checks: Sequence[_file_integrity.FileCheck],
        ) -> Iterator[_file_integrity.FileDigest | _file_integrity.IntegrityError]:
            res = list(real_check_files(checks))
            (t_link / "sub/link").unlink()
            os.symlink("other", t_link / "sub/link")
            return iter(res)

        with (
            mock.patch.object(integrity, "check_files", side_effect=retarget_link),
            self.assertRaisesRegex(GamescopeBuildError, "changed during verification"),
        ):
            builder._hash_tree_as_composed_base(t_link)

        # 6. Root directory itself swapped for a clone during hashing
        t_root = make_sub_tree("sub-root")
        t_clone = make_sub_tree("sub-root-clone")

        def swap_root(
            checks: Sequence[_file_integrity.FileCheck],
        ) -> Iterator[_file_integrity.FileDigest | _file_integrity.IntegrityError]:
            res = list(real_check_files(checks))
            t_root.rename(self.root / "sub-root-old")
            t_clone.rename(t_root)
            return iter(res)

        with (
            mock.patch.object(integrity, "check_files", side_effect=swap_root),
            self.assertRaisesRegex(GamescopeBuildError, "changed during verification"),
        ):
            builder._hash_tree_as_composed_base(t_root)

    def test_pair_mode_verify_sandbox_clean_tamper_late_substitution_and_missing_engine(
        self,
    ) -> None:
        base_out, gs_out, base_ver, gs_ver, _ = self._make_pair_fixture("sbx-pair")

        # Compute exact composed digest using real paired Rust on the clean merge.
        td_ref, merged_ref = builder._create_temp_merged_dir(
            base_out / "base", gs_out / "overlay", "frico-gs-ref-"
        )
        with td_ref:
            expected_composed_sha = builder._hash_tree_as_composed_base(merged_ref)
            self.assertEqual(
                expected_composed_sha, _legacy_composed_tree_sha256(merged_ref)
            )

        fake_base_mod = mock.MagicMock()
        fake_base_mod.verify_clean_base.return_value = base_ver

        # 1. Clean pair passes real paired Rust merged-tree check and reaches sandbox runner.
        captured_merged: list[Path] = []

        def fake_sandbox(
            merged: Path, *_args: object, **_kwargs: object
        ) -> dict[str, Any]:
            captured_merged.append(merged)
            return {"verified": True, "inputs_verified_before_exec": True}

        with mock.patch.multiple(
            builder,
            import_frico_system_base=mock.Mock(return_value=fake_base_mod),
            verify_gamescope_layer=mock.Mock(return_value=gs_ver),
            TRUSTED_SHIPPED_CLEAN_BASE_TREE_SHA256=base_ver["base_tree_sha256"],
            TRUSTED_SHIPPED_GAMESCOPE_OVERLAY_TREE_SHA256=gs_ver["overlay_tree_sha256"],
            TRUSTED_SHIPPED_COMPOSED_BASE_TREE_SHA256=expected_composed_sha,
            _run_verified_sandbox=mock.Mock(side_effect=fake_sandbox),
        ):
            res = builder.verify_sandbox_execution(
                base_out_dir=base_out, gamescope_out_dir=gs_out
            )
            self.assertTrue(res["verified"])
            self.assertEqual(len(captured_merged), 1)
            self.assertNotEqual(captured_merged[0], base_out / "base")

            # 2. Late source substitution AFTER verify_clean_base/verify_gamescope_layer and BEFORE merge copy
            real_merge = builder._create_temp_merged_dir
            gs_target = gs_out / "overlay/usr/share/licenses/wayland/COPYING"
            original_gs = gs_target.read_bytes()

            def mutate_before_merge(
                bdir: Path, odir: Path, prefix: str
            ) -> tuple[tempfile.TemporaryDirectory[str], Path]:
                gs_target.write_bytes(b"T" * len(original_gs))
                return real_merge(bdir, odir, prefix)

            try:
                with (
                    mock.patch.object(
                        builder,
                        "_create_temp_merged_dir",
                        side_effect=mutate_before_merge,
                    ),
                    mock.patch("subprocess.run") as m_sub,
                    mock.patch.object(builder, "import_frico_xr_driver") as m_xrd,
                ):
                    with self.assertRaisesRegex(
                        GamescopeVerifyError, "merged pair tree digest"
                    ):
                        builder.verify_sandbox_execution(
                            base_out_dir=base_out, gamescope_out_dir=gs_out
                        )
                    m_sub.assert_not_called()
                    m_xrd.assert_not_called()
            finally:
                gs_target.write_bytes(original_gs)

            # 3. Missing or incompatible Rust engine ONLY at merged-tree stage: never passes readiness!
            for bad_bin in (
                self.root / "missing-frico-rs",
                self._incompatible_engine("bad-sbx-rs"),
            ):
                with (
                    self._engine_env(bad_bin),
                    mock.patch("subprocess.run") as m_sub,
                    mock.patch.object(builder, "import_frico_xr_driver") as m_xrd,
                    mock.patch.object(builder, "_run_verified_sandbox") as m_run,
                ):
                    with self.assertRaisesRegex(
                        GamescopeVerifyError,
                        r"merged tree check failed.*unavailable or incompatible",
                    ):
                        builder.verify_sandbox_execution(
                            base_out_dir=base_out, gamescope_out_dir=gs_out
                        )
                    m_sub.assert_not_called()
                    m_xrd.assert_not_called()
                    m_run.assert_not_called()

        # 4. Actual CLI pair-mode verify-sandbox with missing/incompatible Rust engine never returns 0.
        for bad_bin in (
            self.root / "missing-cli-frico-rs",
            self._incompatible_engine("bad-cli-rs"),
        ):
            out, err = io.StringIO(), io.StringIO()
            with (
                mock.patch.multiple(
                    builder,
                    import_frico_system_base=mock.Mock(return_value=fake_base_mod),
                    verify_gamescope_layer=mock.Mock(return_value=gs_ver),
                    TRUSTED_SHIPPED_CLEAN_BASE_TREE_SHA256=base_ver["base_tree_sha256"],
                    TRUSTED_SHIPPED_GAMESCOPE_OVERLAY_TREE_SHA256=gs_ver[
                        "overlay_tree_sha256"
                    ],
                    TRUSTED_SHIPPED_COMPOSED_BASE_TREE_SHA256=expected_composed_sha,
                ),
                self._engine_env(bad_bin),
                mock.patch("subprocess.run") as m_sub,
                mock.patch.object(builder, "_run_verified_sandbox") as m_run,
                redirect_stdout(out),
                redirect_stderr(err),
            ):
                rc = cli_main(
                    [
                        "verify-sandbox",
                        "--base-out-dir",
                        str(base_out),
                        "--gamescope-out-dir",
                        str(gs_out),
                        "--format",
                        "json",
                    ]
                )
            self.assertEqual(rc, 2)
            self.assertIn("merged tree check failed", err.getvalue())
            self.assertIn("unavailable or incompatible", err.getvalue())
            m_sub.assert_not_called()
            m_run.assert_not_called()

    def test_handoff_source_entries_manifest_pin_limits_and_engine_refusal(
        self,
    ) -> None:
        from frico_system import native_boundary  # type: ignore[import-not-found]

        native_boundary._select_checkout_engine()
        from frico import _engine  # type: ignore[import-not-found]

        stage = self.root / "handoff-stage"
        stage.mkdir(mode=0o700)
        doc = {
            "entries": [
                {
                    "path": "usr/bin/app",
                    "kind": "file",
                    "mode": "0755",
                    "size_bytes": 4,
                    "sha256": hashlib.sha256(b"data").hexdigest(),
                }
            ]
        }
        raw = json.dumps(doc).encode("utf-8")
        manifest_path = stage / "manifest.json"
        manifest_path.write_bytes(raw)
        os.chmod(manifest_path, 0o600)
        good_sha = hashlib.sha256(raw).hexdigest()

        # 1. Clean source_entries invokes real paired Rust manifest-pin bridge.
        real_run = _engine.run_engine
        pin_calls = 0

        def spy_run(
            argv: Sequence[str],
            *,
            payload: bytes | None = None,
            timeout: float,
            output_limit: int,
            spec: _engine.EngineSpec = _engine.EngineSpec.FRICO_RS,
            directory_verification: _engine.VerifyArchiveAt
            | _engine.VerifyExportReadbackAt
            | None = None,
            stdout_sink: BinaryIO | None = None,
        ) -> _engine.EngineResult:
            nonlocal pin_calls
            if (
                tuple(argv) == ("artifact", "python-v1")
                and payload is not None
                and payload.startswith(b"frico.manifest-pin.v1\0")
            ):
                pin_calls += 1
            return real_run(
                argv,
                payload=payload,
                timeout=timeout,
                output_limit=output_limit,
                spec=spec,
                directory_verification=directory_verification,
                stdout_sink=stdout_sink,
            )

        with mock.patch.object(_engine, "run_engine", side_effect=spy_run):
            entries = _handoff.source_entries(stage, {"manifest_sha256": good_sha})
        self.assertEqual(pin_calls, 1)
        self.assertEqual(list(entries), ["usr/bin/app"])

        # 2. Malformed / missing / uppercase verdict digests refuse cleanly.
        for bad_verdict in (
            {},
            {"manifest_sha256": None},
            {"manifest_sha256": "not-a-digest"},
            {"manifest_sha256": good_sha.upper()},
        ):
            with self.assertRaisesRegex(
                GamescopeBuildError, "Verified source manifest changed"
            ):
                _handoff.source_entries(stage, bad_verdict)

        # 3. Same-size and resized manifest tampering refuse via Rust check_manifest_pin.
        tampered = raw.replace(b"usr/bin/app", b"usr/bin/apX")
        self.assertEqual(len(tampered), len(raw))
        manifest_path.write_bytes(tampered)
        with self.assertRaisesRegex(
            GamescopeBuildError, "Verified source manifest changed"
        ):
            _handoff.source_entries(stage, {"manifest_sha256": good_sha})
        manifest_path.write_bytes(raw)

        # 4. Missing or incompatible paired Rust engine fails closed (no Python fallback).
        for bad_bin in (
            self.root / "missing-handoff-rs",
            self._incompatible_engine("bad-handoff-rs"),
        ):
            with (
                self._engine_env(bad_bin),
                self.assertRaisesRegex(
                    GamescopeBuildError, "unavailable or incompatible"
                ),
            ):
                _handoff.source_entries(stage, {"manifest_sha256": good_sha})

        # 5. Exact 16 MiB manifest accepted via allow_large=True; 16 MiB + 1 refused.
        pad_len = MAX_JSON_READ_BYTES - len(raw)
        exact_16m = raw + (b" " * pad_len)
        self.assertEqual(len(exact_16m), MAX_JSON_READ_BYTES)
        exact_sha = hashlib.sha256(exact_16m).hexdigest()
        manifest_path.write_bytes(exact_16m)
        big_entries = _handoff.source_entries(stage, {"manifest_sha256": exact_sha})
        self.assertEqual(list(big_entries), ["usr/bin/app"])

        # Default 8 MiB manifest pin policy remains unbroadened.
        with self.assertRaises(native_boundary.ArtifactEngineUnavailable):
            native_boundary.check_manifest_pin(exact_16m, exact_sha)

        manifest_path.write_bytes(exact_16m + b" ")
        with self.assertRaisesRegex(GamescopeSafetyError, "size limit"):
            _handoff.source_entries(
                stage,
                {"manifest_sha256": hashlib.sha256(exact_16m + b" ").hexdigest()},
            )

    def test_handoff_compose_base_post_copy_readback_and_late_substitution(
        self,
    ) -> None:
        _, _, integrity, _ = import_frico_system()
        base_out, gs_out, base_ver, gs_ver, _ = self._make_pair_fixture("compose-pair")
        fake_base_mod = mock.MagicMock()
        fake_base_mod.verify_clean_base.return_value = base_ver

        # 1. Clean compose_base_with_gamescope uses real paired Rust throughout and matches merged hash.
        composed_out = self.root / "composed-clean"
        with mock.patch.multiple(
            builder,
            import_frico_system_base=mock.Mock(return_value=fake_base_mod),
            verify_gamescope_layer=mock.Mock(return_value=gs_ver),
        ):
            res = builder.compose_base_with_gamescope(base_out, gs_out, composed_out)
        self.assertTrue(res["composed"])
        self.assertEqual(
            res["composed_base_tree_sha256"],
            builder._hash_tree_as_composed_base(composed_out / "base"),
        )

        # 2. Late manifest substitution between verify_gamescope_layer and source_entries refuses cleanly.
        gs_manifest = gs_out / "manifest.json"
        original_manifest = gs_manifest.read_bytes()

        def verify_then_swap(*_args: object, **_kwargs: object) -> dict[str, Any]:
            gs_manifest.write_bytes(original_manifest + b" ")
            return gs_ver

        refused_out = self.root / "composed-refused"
        try:
            with (
                mock.patch.multiple(
                    builder,
                    import_frico_system_base=mock.Mock(return_value=fake_base_mod),
                    verify_gamescope_layer=mock.Mock(side_effect=verify_then_swap),
                ),
                self.assertRaisesRegex(
                    GamescopeBuildError, "Verified source manifest changed"
                ),
            ):
                builder.compose_base_with_gamescope(base_out, gs_out, refused_out)
            self.assertFalse(refused_out.exists())
        finally:
            gs_manifest.write_bytes(original_manifest)

        # 3. Independent post-copy readback (verify_composed_copy) catches byte tamper, late mutation,
        #    and unavailable/incompatible Rust engine.
        base_entries = _handoff.source_entries(base_out, base_ver)
        layer_entries = _handoff.source_entries(gs_out, gs_ver)
        copied_base = builder.scan_tree_structure(base_out / "base")
        copied_layer = builder.scan_tree_structure(gs_out / "overlay")

        merged_copy = composed_out / "base"
        probe_file = merged_copy / "usr/share/licenses/wayland/COPYING"
        saved = probe_file.read_bytes()
        probe_file.write_bytes(b"Z" * len(saved))
        try:
            with self.assertRaisesRegex(
                GamescopeBuildError, "Composed copy differs from verified source digest"
            ):
                _handoff.verify_composed_copy(
                    merged_copy, base_entries, layer_entries, copied_base, copied_layer
                )
        finally:
            probe_file.write_bytes(saved)

        from frico_system import _file_integrity  # type: ignore[import-not-found]

        real_check_files = _file_integrity.check_files

        def mutate_copy_during_readback(
            checks: Sequence[_file_integrity.FileCheck],
        ) -> Iterator[_file_integrity.FileDigest | _file_integrity.IntegrityError]:
            res_list = list(real_check_files(checks))
            (merged_copy / "usr/bin/injected-after-hash").write_bytes(b"evil")
            return iter(res_list)

        try:
            with (
                mock.patch.object(
                    integrity, "check_files", side_effect=mutate_copy_during_readback
                ),
                self.assertRaisesRegex(
                    GamescopeBuildError, "Composed copy changed during verification"
                ),
            ):
                _handoff.verify_composed_copy(
                    merged_copy,
                    base_entries,
                    layer_entries,
                    copied_base,
                    copied_layer,
                )
        finally:
            injected = merged_copy / "usr/bin/injected-after-hash"
            if injected.exists():
                injected.unlink()

        for bad_bin in (
            self.root / "missing-copy-rs",
            self._incompatible_engine("bad-copy-rs"),
        ):
            with (
                self._engine_env(bad_bin),
                self.assertRaisesRegex(
                    GamescopeBuildError, "unavailable or incompatible"
                ),
            ):
                _handoff.verify_composed_copy(
                    merged_copy,
                    base_entries,
                    layer_entries,
                    copied_base,
                    copied_layer,
                )


if __name__ == "__main__":
    unittest.main()
