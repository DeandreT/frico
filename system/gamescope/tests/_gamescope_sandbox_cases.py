# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Offline sandbox refusal and fail-closed verification regression cases."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shutil
import tempfile
from typing import TYPE_CHECKING, Any, TypedDict, cast
import unittest
from unittest import mock

from frico_system_gamescope import (
    COMPOSED_MANIFEST_NAME,
    TRUSTED_SHIPPED_CLEAN_BASE_TREE_SHA256,
    TRUSTED_SHIPPED_COMPOSED_BASE_TREE_SHA256,
    TRUSTED_SHIPPED_GAMESCOPE_OVERLAY_TREE_SHA256,
    GamescopeVerifyError,
    build_gamescope_layer,
    builder,
    compose_base_with_gamescope,
    verify_composed_base,
    verify_gamescope_layer,
    verify_sandbox_execution,
)
from frico_system_gamescope._imports import import_frico_target
from frico_system_gamescope.builder import _compute_composed_base_tree_sha256

if TYPE_CHECKING or __package__:
    from ._gamescope_composed_cases import (
        _TARGET_PAYLOAD,
        _base_verdict,
        _target_stage,
    )
    from ._gamescope_fixtures import (
        _create_synthetic_manifest_and_pkgs,
        _make_loadable_elf64_aarch64,
    )
else:
    from _gamescope_composed_cases import (
        _TARGET_PAYLOAD,
        _base_verdict,
        _target_stage,
    )
    from _gamescope_fixtures import (
        _create_synthetic_manifest_and_pkgs,
        _make_loadable_elf64_aarch64,
    )


class _SourceFixture(TypedDict):
    checked_entries: int


class _ComposedFixture(TypedDict):
    entries: list[dict[str, Any]]
    counts: dict[str, int]
    source_base: _SourceFixture
    source_gamescope: _SourceFixture
    composed_base_tree_sha256: str


class SandboxRefusalCases(unittest.TestCase):
    def test_sandbox_early_refusal_and_fail_closed_verify_regressions(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-gs-sec-") as tmp_str:
            tmp = Path(tmp_str)
            inputs = tmp / "inputs"
            manifest = tmp / "delta.json"
            _create_synthetic_manifest_and_pkgs(inputs, manifest)

            gs_out = tmp / "gs-custom"
            build_gamescope_layer(inputs, gs_out, delta_manifest_path=manifest)

            base_out = tmp / "base-out"
            base_out.mkdir(mode=0o700)
            os.chmod(base_out, 0o700)
            b_root = base_out / "base"
            for d in ("usr/lib", "usr/bin", "etc"):
                (b_root / d).mkdir(parents=True, exist_ok=True)
            elf_so = _make_loadable_elf64_aarch64()
            for so_name in (
                "libc.so.6",
                "libGL.so.1",
                "libGLX.so.0",
                "libGLdispatch.so.0",
            ):
                (b_root / "usr/lib" / so_name).write_bytes(elf_so)
            os.symlink("usr/lib", b_root / "lib")

            fake_base_ver = _base_verdict(base_out)
            fake_base_mod = mock.MagicMock()
            fake_base_mod.verify_clean_base.return_value = fake_base_ver
            fake_gs_ver = {
                **verify_gamescope_layer(
                    gs_out, base_dir=b_root, delta_manifest_path=manifest
                ),
                "shipped_provenance_checked": True,
            }
            composed_out = tmp / "composed-good"
            with (
                mock.patch(
                    "frico_system_gamescope.builder.import_frico_system_base",
                    return_value=fake_base_mod,
                ),
                mock.patch(
                    "frico_system_gamescope.builder.verify_gamescope_layer",
                    return_value=fake_gs_ver,
                ),
            ):
                res_good = compose_base_with_gamescope(base_out, gs_out, composed_out)

            # Synthetic positive fixture verifies only when module digest pins are substituted in the test
            with mock.patch.multiple(
                "frico_system_gamescope.builder",
                TRUSTED_SHIPPED_CLEAN_BASE_TREE_SHA256=res_good[
                    "source_base_tree_sha256"
                ],
                TRUSTED_SHIPPED_GAMESCOPE_OVERLAY_TREE_SHA256=res_good[
                    "source_gamescope_tree_sha256"
                ],
                TRUSTED_SHIPPED_COMPOSED_BASE_TREE_SHA256=res_good[
                    "composed_base_tree_sha256"
                ],
            ):
                self.assertTrue(verify_composed_base(composed_out)["verified"])
                target = tmp / "sandbox-target"
                _target_stage(target, b"accepted")
                target_file = target / "overlay" / _TARGET_PAYLOAD
                composed_file = composed_out / "base/usr/lib/libc.so.6"
                _, tverifier = import_frico_target()
                verify_target = tverifier.verify_staged_target

                def replace_after_verdict(stage: Path) -> object:
                    verdict = verify_target(stage)
                    self.assertTrue(verdict["verified"], verdict["errors"])
                    self.assertNotEqual(stage, target)
                    target_file.write_bytes(b"replaced")
                    composed_file.write_bytes(b"z" * len(elf_so))
                    return verdict

                def check_launch(
                    merged: Path, stage: Path, **options: object
                ) -> dict[str, bool]:
                    self.assertNotEqual(merged, composed_out / "base")
                    self.assertEqual(
                        (merged / "usr/lib/libc.so.6").read_bytes(), elf_so
                    )
                    self.assertEqual(
                        (stage / "overlay" / _TARGET_PAYLOAD).read_bytes(), b"accepted"
                    )
                    self.assertEqual(
                        options["trusted_composed_sha"],
                        res_good["composed_base_tree_sha256"],
                    )
                    return {"verified": True}

                with (
                    mock.patch.object(
                        tverifier,
                        "verify_staged_target",
                        side_effect=replace_after_verdict,
                    ),
                    mock.patch.object(
                        builder, "_run_verified_sandbox", side_effect=check_launch
                    ) as launch,
                ):
                    self.assertTrue(
                        verify_sandbox_execution(
                            composed_base_dir=composed_out, target_stage_dir=target
                        )["verified"]
                    )
                    launch.assert_called_once()
                    self.assertFalse(launch.call_args.args[0].exists())
                    self.assertFalse(launch.call_args.args[1].exists())
                composed_file.write_bytes(elf_so)
                target_file.write_bytes(b"accepted")
                (target / "manifest.json").unlink()
                with (
                    mock.patch.object(builder, "_run_verified_sandbox") as launch,
                    self.assertRaisesRegex(
                        GamescopeVerifyError, "target_stage_dir.*manifest.json"
                    ),
                ):
                    verify_sandbox_execution(
                        composed_base_dir=composed_out, target_stage_dir=target
                    )
                    launch.assert_not_called()

            def _clone_composed(name: str) -> tuple[Path, Path, _ComposedFixture]:
                dst = tmp / name
                shutil.copytree(composed_out, dst, symlinks=True)
                os.chmod(dst, 0o700)
                mp = dst / COMPOSED_MANIFEST_NAME
                os.chmod(mp, 0o600)
                return (
                    dst,
                    mp,
                    cast(
                        "_ComposedFixture", json.loads(mp.read_text(encoding="utf-8"))
                    ),
                )

            def _resign_composed(dst: Path, mp: Path, doc: _ComposedFixture) -> None:
                entries = doc["entries"]
                rebuilt: list[dict[str, Any]] = []
                dirs = files = syms = fbytes = base_n = gs_n = 0
                base_dirs: set[str] = set()
                gs_paths: set[str] = set()
                for rec in entries:
                    rel = rec["path"]
                    kind = rec["kind"]
                    if rec.get("layer") == "base":
                        base_n += 1
                        if kind == "dir":
                            base_dirs.add(rel)
                    elif rec.get("layer") == "gamescope":
                        gs_n += 1
                        gs_paths.add(rel)
                    r = {"path": rel, "kind": kind, "mode": rec["mode"]}
                    if kind == "dir":
                        dirs += 1
                    elif kind == "symlink":
                        syms += 1
                        r["linkname"] = rec["linkname"]
                    elif kind == "file":
                        data = (dst / "base" / rel).read_bytes()
                        rec["size_bytes"] = len(data)
                        rec["sha256"] = hashlib.sha256(data).hexdigest()
                        r["size_bytes"] = rec["size_bytes"]
                        r["sha256"] = rec["sha256"]
                        files += 1
                        fbytes += len(data)
                    rebuilt.append(r)
                gs_ancs = set()
                for rel in gs_paths:
                    parts = rel.split("/")
                    for idx in range(1, len(parts)):
                        gs_ancs.add("/".join(parts[:idx]))
                doc["composed_base_tree_sha256"] = _compute_composed_base_tree_sha256(
                    rebuilt
                )
                doc["counts"] = {
                    "total_entries": dirs + files + syms,
                    "directories": dirs,
                    "regular_files": files,
                    "symlinks": syms,
                    "regular_file_bytes": fbytes,
                    "base_entries": base_n,
                    "gamescope_entries": gs_n + len(gs_ancs & base_dirs),
                    "overridden_paths": 0,
                }
                doc["source_base"]["checked_entries"] = base_n
                doc["source_gamescope"]["checked_entries"] = gs_n + len(
                    gs_ancs & base_dirs
                )
                mp.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
                os.chmod(mp, 0o600)

            # 1. Sandbox Mode A: modified file + FULLY RECOMPUTED self-consistent manifest must refuse BEFORE host loader discovery or subprocess
            c_resigned, mp_resigned, doc_resigned = _clone_composed("c-resigned")
            (c_resigned / "base/usr/share/licenses/wayland/COPYING").write_bytes(
                b"TAMPERED LICENSE\n"
            )
            _resign_composed(c_resigned, mp_resigned, doc_resigned)
            # Differing bytes fail both against the original synthetic pin AND unmocked production pins!
            with mock.patch.multiple(
                "frico_system_gamescope.builder",
                TRUSTED_SHIPPED_CLEAN_BASE_TREE_SHA256=res_good[
                    "source_base_tree_sha256"
                ],
                TRUSTED_SHIPPED_GAMESCOPE_OVERLAY_TREE_SHA256=res_good[
                    "source_gamescope_tree_sha256"
                ],
                TRUSTED_SHIPPED_COMPOSED_BASE_TREE_SHA256=res_good[
                    "composed_base_tree_sha256"
                ],
            ):
                v_diff = verify_composed_base(c_resigned)
                self.assertFalse(v_diff["verified"])
                self.assertFalse(v_diff["trusted_shipped_digest_matched"])
            v_prod_resigned = verify_composed_base(c_resigned)
            self.assertFalse(v_prod_resigned["verified"])
            self.assertFalse(v_prod_resigned["trusted_shipped_digest_matched"])
            with (
                mock.patch("subprocess.run") as m_sub,
                mock.patch(
                    "frico_system_gamescope.builder.import_frico_xr_driver"
                ) as m_xrd,
            ):
                with self.assertRaisesRegex(
                    GamescopeVerifyError, "trusted shipped|unverified"
                ):
                    verify_sandbox_execution(composed_base_dir=c_resigned)
                m_sub.assert_not_called()
                m_xrd.assert_not_called()

            # 2. Sandbox Mode A: broken/dangling symlink /usr/lib/dri refuses via os.path.lexists BEFORE host loader discovery or subprocess
            c_dri, _, _ = _clone_composed("c-dri-broken-symlink")
            os.symlink("does-not-exist-dri", c_dri / "base/usr/lib/dri")
            v_dri = verify_composed_base(c_dri)
            self.assertFalse(v_dri["verified"])
            self.assertTrue(any("/usr/lib/dri" in e for e in v_dri["errors"]))
            # Even if verify_composed_base were mocked as trusted, early os.path.lexists gate refuses before any subprocess!
            fake_trusted_comp = {
                "verified": True,
                "trusted_shipped_digest_matched": True,
                "composed_base_tree_sha256": TRUSTED_SHIPPED_COMPOSED_BASE_TREE_SHA256,
                "errors": [],
            }
            with (
                mock.patch(
                    "frico_system_gamescope.builder.verify_composed_base",
                    return_value=fake_trusted_comp,
                ),
                mock.patch("subprocess.run") as m_sub,
                mock.patch(
                    "frico_system_gamescope.builder.import_frico_xr_driver"
                ) as m_xrd,
            ):
                with self.assertRaisesRegex(GamescopeVerifyError, "/usr/lib/dri"):
                    verify_sandbox_execution(composed_base_dir=c_dri)
                m_sub.assert_not_called()
                m_xrd.assert_not_called()

            # 3. Sandbox Mode B (pair mode): rejects unpinned base/layer, broken /usr/lib/dri symlink, AND merged-tree mismatch BEFORE any subprocess
            with (
                mock.patch(
                    "frico_system_gamescope.builder.import_frico_system_base",
                    return_value=fake_base_mod,
                ),
                mock.patch("subprocess.run") as m_sub,
                mock.patch(
                    "frico_system_gamescope.builder.import_frico_xr_driver"
                ) as m_xrd,
            ):
                with self.assertRaisesRegex(
                    GamescopeVerifyError, "unverified/unpinned base_out_dir"
                ):
                    verify_sandbox_execution(
                        base_out_dir=base_out, gamescope_out_dir=gs_out
                    )
                m_sub.assert_not_called()
                m_xrd.assert_not_called()

            # Pair mode with spoofed trusted base/layer digests but actual synthetic tree -> merged-tree digest check refuses BEFORE any subprocess!
            fake_base_pinned = {
                **fake_base_ver,
                "base_tree_sha256": TRUSTED_SHIPPED_CLEAN_BASE_TREE_SHA256,
            }
            fake_base_mod_pinned = mock.MagicMock()
            fake_base_mod_pinned.verify_clean_base.return_value = fake_base_pinned
            fake_gs_pinned = {
                **fake_gs_ver,
                "trusted_shipped_digest_matched": True,
                "overlay_tree_sha256": TRUSTED_SHIPPED_GAMESCOPE_OVERLAY_TREE_SHA256,
            }
            with (
                mock.patch(
                    "frico_system_gamescope.builder.import_frico_system_base",
                    return_value=fake_base_mod_pinned,
                ),
                mock.patch(
                    "frico_system_gamescope.builder.verify_gamescope_layer",
                    return_value=fake_gs_pinned,
                ),
                mock.patch("subprocess.run") as m_sub,
                mock.patch(
                    "frico_system_gamescope.builder.import_frico_xr_driver"
                ) as m_xrd,
            ):
                with self.assertRaisesRegex(
                    GamescopeVerifyError, "merged pair tree digest"
                ):
                    verify_sandbox_execution(
                        base_out_dir=base_out, gamescope_out_dir=gs_out
                    )
                m_sub.assert_not_called()
                m_xrd.assert_not_called()

            # Pair mode with broken /usr/lib/dri symlink in base_out_dir refuses via os.path.lexists BEFORE merge or subprocess
            base_dri = tmp / "base-dri"
            shutil.copytree(base_out, base_dri, symlinks=True)
            os.chmod(base_dri, 0o700)
            os.symlink("broken-dri-target", base_dri / "base/usr/lib/dri")
            with (
                mock.patch(
                    "frico_system_gamescope.builder.import_frico_system_base",
                    return_value=fake_base_mod_pinned,
                ),
                mock.patch(
                    "frico_system_gamescope.builder.verify_gamescope_layer",
                    return_value=fake_gs_pinned,
                ),
                mock.patch("subprocess.run") as m_sub,
                mock.patch(
                    "frico_system_gamescope.builder.import_frico_xr_driver"
                ) as m_xrd,
            ):
                with self.assertRaisesRegex(GamescopeVerifyError, "/usr/lib/dri"):
                    verify_sandbox_execution(
                        base_out_dir=base_dri, gamescope_out_dir=gs_out
                    )
                m_sub.assert_not_called()
                m_xrd.assert_not_called()

            # 4. Unmocked production verify_composed_base fail-closed checks: empty entries, malformed path, bad layer counts, missing required path, tampered 50_mesa.json, wrong-arch ELF
            c_empty, mp_empty, doc_empty = _clone_composed("c-empty")
            doc_empty["entries"] = []
            mp_empty.write_text(
                json.dumps(doc_empty, indent=2) + "\n", encoding="utf-8"
            )
            os.chmod(mp_empty, 0o600)
            v_empty = verify_composed_base(c_empty)
            self.assertFalse(v_empty["verified"])
            self.assertTrue(any("non-empty" in e for e in v_empty["errors"]))

            c_badpath, mp_badpath, doc_badpath = _clone_composed("c-badpath")
            doc_badpath["entries"].append(
                {
                    "path": "../escape",
                    "kind": "file",
                    "mode": "0644",
                    "layer": "gamescope",
                }
            )
            doc_badpath["entries"].append(
                {"path": 123, "kind": "file", "mode": "0644", "layer": "gamescope"}
            )
            mp_badpath.write_text(
                json.dumps(doc_badpath, indent=2) + "\n", encoding="utf-8"
            )
            os.chmod(mp_badpath, 0o600)
            v_badpath = verify_composed_base(c_badpath)
            self.assertFalse(v_badpath["verified"])
            self.assertTrue(any("Unsafe entry path" in e for e in v_badpath["errors"]))

            c_badcnt, mp_badcnt, doc_badcnt = _clone_composed("c-badcnt")
            doc_badcnt["counts"]["gamescope_entries"] += 1
            doc_badcnt["source_gamescope"]["checked_entries"] += 1
            mp_badcnt.write_text(
                json.dumps(doc_badcnt, indent=2) + "\n", encoding="utf-8"
            )
            os.chmod(mp_badcnt, 0o600)
            v_badcnt = verify_composed_base(c_badcnt)
            self.assertFalse(v_badcnt["verified"])
            self.assertTrue(
                any("counts['gamescope_entries']" in e for e in v_badcnt["errors"])
            )

            c_badtag, mp_badtag, doc_badtag = _clone_composed("c-badtag")
            for rec in doc_badtag["entries"]:
                if rec["path"] == "usr/bin/gamescope":
                    rec["layer"] = "base"
            _resign_composed(c_badtag, mp_badtag, doc_badtag)
            v_badtag = verify_composed_base(c_badtag)
            self.assertFalse(v_badtag["verified"])
            self.assertTrue(
                any("must have layer='gamescope'" in e for e in v_badtag["errors"])
            )

            c_forbid, mp_forbid, doc_forbid = _clone_composed("c-forbid-gs")
            (c_forbid / "base/usr/bin/sensors").write_bytes(b"forbidden")
            doc_forbid["entries"].append(
                {
                    "path": "usr/bin/sensors",
                    "kind": "file",
                    "mode": "0644",
                    "layer": "gamescope",
                }
            )
            _resign_composed(c_forbid, mp_forbid, doc_forbid)
            v_forbid = verify_composed_base(c_forbid)
            self.assertFalse(v_forbid["verified"])
            self.assertTrue(
                any("Forbidden gamescope-layer path" in e for e in v_forbid["errors"])
            )

            c_badgl, mp_badgl, doc_badgl = _clone_composed("c-bad-50mesa-elf")
            (c_badgl / "base/usr/share/glvnd/egl_vendor.d/50_mesa.json").write_bytes(
                b'{"file_format_version":"1.0.0","ICD":{"library_path":"libEGL_evil.so.0"}}\n'
            )
            (c_badgl / "base/usr/lib/libEGL_mesa.so.0.0.0").write_bytes(
                _make_loadable_elf64_aarch64(e_machine=62)
            )
            _resign_composed(c_badgl, mp_badgl, doc_badgl)
            v_badgl = verify_composed_base(c_badgl)
            self.assertFalse(v_badgl["verified"])
            self.assertTrue(any("50_mesa.json" in e for e in v_badgl["errors"]))
            self.assertTrue(any("libEGL_mesa.so.0" in e for e in v_badgl["errors"]))

            # 5. Typed failure (never uncaught GamescopeBuildError/OSError) on overlarge & unreadable files in BOTH verify paths
            with mock.patch("frico_system_gamescope.builder.MAX_ARCHIVE_FILE_BYTES", 8):
                v_big_gs = verify_gamescope_layer(gs_out, delta_manifest_path=manifest)
                self.assertFalse(v_big_gs["verified"])
                self.assertTrue(
                    any("exceeds bounded size limit" in e for e in v_big_gs["errors"])
                )
                v_big_comp = verify_composed_base(composed_out)
                self.assertFalse(v_big_comp["verified"])
                self.assertTrue(
                    any("exceeds bounded size limit" in e for e in v_big_comp["errors"])
                )

            if os.geteuid() != 0:
                c_unrd, _, _ = _clone_composed("c-unreadable")
                unrd_target = c_unrd / "base/usr/share/licenses/wayland/COPYING"
                gs_unrd = tmp / "gs-unreadable"
                shutil.copytree(gs_out, gs_unrd, symlinks=True)
                os.chmod(gs_unrd, 0o700)
                os.chmod(gs_unrd / "manifest.json", 0o600)
                gs_unrd_target = gs_unrd / "overlay/usr/share/licenses/wayland/COPYING"
                try:
                    os.chmod(unrd_target, 0o000)
                    os.chmod(gs_unrd_target, 0o000)
                    v_u1 = verify_composed_base(c_unrd)
                    self.assertFalse(v_u1["verified"])
                    self.assertTrue(
                        any("cannot hash/read file" in e for e in v_u1["errors"])
                    )
                    v_u2 = verify_gamescope_layer(gs_unrd, delta_manifest_path=manifest)
                    self.assertFalse(v_u2["verified"])
                    self.assertTrue(
                        any("cannot hash/read file" in e for e in v_u2["errors"])
                    )
                finally:
                    os.chmod(unrd_target, 0o644)
                    os.chmod(gs_unrd_target, 0o644)

            # 6. verify_gamescope_layer enforces REQUIRED_OVERLAY_PATHS when shipped provenance is requested
            gs_miss = tmp / "gs-miss-req"
            shutil.copytree(gs_out, gs_miss, symlinks=True)
            os.chmod(gs_miss, 0o700)
            os.chmod(gs_miss / "manifest.json", 0o600)
            (gs_miss / "overlay/usr/lib/xorg/protocol.txt").unlink()
            v_miss = verify_gamescope_layer(gs_miss, delta_manifest_path=None)
            self.assertFalse(v_miss["verified"])
            self.assertTrue(
                any(
                    "Missing required shipped path" in e and "protocol.txt" in e
                    for e in v_miss["errors"]
                )
            )
