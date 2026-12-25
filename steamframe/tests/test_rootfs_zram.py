# SPDX-License-Identifier: MIT
"""Offline regression tests for rootfs zram configuration and generator auditing."""

from __future__ import annotations

import contextlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from frico_steamframe.cli import main as cli_main
from frico_steamframe.elf_audit import (
    DF_1_PIE,
    EM_AARCH64,
    EM_X86_64,
    ET_DYN,
    ET_EXEC,
    ET_REL,
)
import frico_steamframe.rootfs_audit as rootfs_audit_mod
from frico_steamframe.rootfs_audit import audit_rootfs
from tests.fixtures import build_elf64_bytes
from tests.test_rootfs_and_overlay import (
    _populate_valid_base_rootfs,
    _write,
    _write_elf,
)


class TestRootfsZram(unittest.TestCase):
    def test_zram_vendor_dropin_distinguishes_static_config_from_missing_and_available_generator(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "pico4-zram"
            _populate_valid_base_rootfs(
                root,
                os_release='ID=steamos\nVERSION_ID="0.5.12"\nVARIANT_ID=steamframe\nPRETTY_NAME="SteamOS 0.5.12"\n',
            )
            _write(
                root,
                "usr/lib/systemd/zram-generator.conf.d/50-pico4.conf",
                "[zram0]\nzram-size = min(ram / 2, 4096)\ncompression-algorithm = zstd\n",
            )

            # 1. Staged vendor drop-in alone: static config present, generator absent, runtime swap unverified.
            rep_no_gen = audit_rootfs(root)
            za = rep_no_gen.zram_audit
            self.assertTrue(rep_no_gen.has_zram_config)
            self.assertTrue(za["config_present"])
            self.assertEqual(za["config_status"], "present")
            self.assertEqual(
                za["vendor_config_paths"],
                ["/usr/lib/systemd/zram-generator.conf.d/50-pico4.conf"],
            )
            self.assertEqual(
                za["effective_config_paths"],
                ["/usr/lib/systemd/zram-generator.conf.d/50-pico4.conf"],
            )
            self.assertEqual(za["admin_config_paths"], [])
            self.assertFalse(za["generator_present"])
            self.assertFalse(za["generator_masked"])
            self.assertFalse(za["generator_available"])
            self.assertEqual(za["generator_status"], "missing")
            self.assertFalse(za["runtime_swap_activation_verified"])
            self.assertTrue(
                any(
                    "zram-generator is absent" in w
                    and "does not activate zram swap" in w
                    for w in rep_no_gen.warnings
                )
            )

            # 2. Dynamic AArch64 PIE generator WITHOUT in-root PT_INTERP is flagged missing_interpreter.
            gen_path = root / "usr/lib/systemd/system-generators/zram-generator"
            _write_elf(
                root,
                "usr/lib/systemd/system-generators/zram-generator",
                machine=EM_AARCH64,
                interp="/lib/ld-linux-aarch64.so.1",
            )
            os.chmod(gen_path, 0o755)

            rep_no_interp = audit_rootfs(root)
            self.assertTrue(rep_no_interp.zram_audit["generator_present"])
            self.assertFalse(rep_no_interp.zram_audit["generator_available"])
            self.assertEqual(
                rep_no_interp.zram_audit["generator_status"], "missing_interpreter"
            )
            self.assertEqual(
                rep_no_interp.zram_audit["generator_interpreter"],
                "/lib/ld-linux-aarch64.so.1",
            )
            self.assertTrue(
                any(
                    "PT_INTERP /lib/ld-linux-aarch64.so.1" in w
                    for w in rep_no_interp.warnings
                )
            )

            # 3. Adding in-root usr-merged /lib -> usr/lib + AArch64 interpreter makes candidate available;
            #    DT_NEEDED libraries and runtime swap activation remain explicitly unverified.
            (root / "lib").symlink_to("usr/lib")
            _write_elf(
                root, "usr/lib/ld-linux-aarch64.so.1", machine=EM_AARCH64, interp=None
            )

            rep_with_gen = audit_rootfs(root)
            za2 = rep_with_gen.zram_audit
            self.assertTrue(rep_with_gen.has_zram_config)
            self.assertTrue(za2["config_present"])
            self.assertTrue(za2["generator_present"])
            self.assertFalse(za2["generator_masked"])
            self.assertTrue(za2["generator_available"])
            self.assertEqual(za2["generator_status"], "available_aarch64_elf")
            self.assertEqual(
                za2["generator_path"],
                "/usr/lib/systemd/system-generators/zram-generator",
            )
            self.assertEqual(za2["generator_interpreter"], "/lib/ld-linux-aarch64.so.1")
            self.assertEqual(za2["generator_interpreter_status"], "verified_in_root")
            self.assertFalse(za2["generator_dt_needed_verified"])
            self.assertFalse(za2["runtime_swap_activation_verified"])
            self.assertFalse(any("zram" in w.lower() for w in rep_with_gen.warnings))

            # 4. CLI text & JSON output preserve backward compatibility without claiming active zram swap.
            text_buf = io.StringIO()
            with contextlib.redirect_stdout(text_buf):
                rc_text = cli_main(["audit-rootfs", str(root)])
            self.assertEqual(rc_text, 0)
            text_out = text_buf.getvalue()
            self.assertNotIn("Active zram configured", text_out)
            self.assertIn("config_present=True", text_out)
            self.assertIn("status=present", text_out)
            self.assertIn("generator=available_aarch64_elf", text_out)
            self.assertIn("runtime_swap_verified=False", text_out)

            json_buf = io.StringIO()
            with contextlib.redirect_stdout(json_buf):
                rc_json = cli_main(["audit-rootfs", str(root), "--format", "json"])
            self.assertEqual(rc_json, 0)
            payload = json.loads(json_buf.getvalue())
            self.assertTrue(payload["has_zram_config"])
            self.assertEqual(
                payload["zram_audit"]["generator_status"], "available_aarch64_elf"
            )
            self.assertFalse(payload["zram_audit"]["runtime_swap_activation_verified"])

    def test_zram_admin_overrides_masks_malformed_shadowing_and_parent_paths(
        self,
    ) -> None:
        os_rel = 'ID=steamos\nVERSION_ID="0.5.12"\nVARIANT_ID=steamframe\nPRETTY_NAME="SteamOS 0.5.12"\n'
        vendor_cfg = (
            "[zram0]\nzram-size = min(ram / 2, 4096)\ncompression-algorithm = zstd\n"
        )
        real_lstat = os.lstat

        def _guarded_lstat(
            path: str | bytes | os.PathLike[str] | os.PathLike[bytes],
            *,
            dir_fd: int | None = None,
        ) -> os.stat_result:
            if str(path) == "/dev/null":
                raise AssertionError("audit_rootfs must never stat host /dev/null")
            return real_lstat(path, dir_fd=dir_fd)

        def _make_base(td: str, name: str, *, with_exec_gen: bool = True) -> Path:
            root = Path(td) / name
            _populate_valid_base_rootfs(root, os_release=os_rel)
            _write(
                root, "usr/lib/systemd/zram-generator.conf.d/50-pico4.conf", vendor_cfg
            )
            if with_exec_gen:
                _write_elf(
                    root,
                    "usr/lib/ld-linux-aarch64.so.1",
                    machine=EM_AARCH64,
                    interp=None,
                )
                _write_elf(
                    root,
                    "usr/lib/systemd/system-generators/zram-generator",
                    machine=EM_AARCH64,
                    interp="/usr/lib/ld-linux-aarch64.so.1",
                )
                os.chmod(
                    root / "usr/lib/systemd/system-generators/zram-generator", 0o755
                )
            return root

        with tempfile.TemporaryDirectory() as td:
            # A. Admin override shadows vendor drop-in; valid in-root symlinked /etc/systemd does not misclassify absent files.
            root_override = _make_base(td, "override")
            _write(
                root_override,
                "etc/systemd/zram-generator.conf.d/50-pico4.conf",
                "[zram0]\nzram-size = 2048\n",
            )
            rep_ov = audit_rootfs(root_override)
            self.assertTrue(rep_ov.has_zram_config)
            self.assertEqual(rep_ov.zram_audit["config_status"], "present")
            self.assertEqual(
                rep_ov.zram_audit["admin_config_paths"],
                ["/etc/systemd/zram-generator.conf.d/50-pico4.conf"],
            )
            self.assertEqual(rep_ov.zram_audit["vendor_config_paths"], [])
            self.assertEqual(
                rep_ov.zram_audit["shadowed_vendor_paths"],
                ["/usr/lib/systemd/zram-generator.conf.d/50-pico4.conf"],
            )

            root_sym_etc = _make_base(td, "valid-symlink-etc-systemd")
            (root_sym_etc / "usr/etc/systemd").mkdir(parents=True)
            (root_sym_etc / "etc/systemd").symlink_to("/usr/etc/systemd")
            rep_sym = audit_rootfs(root_sym_etc)
            self.assertTrue(rep_sym.has_zram_config)
            self.assertEqual(rep_sym.zram_audit["config_status"], "present")
            self.assertTrue(rep_sym.zram_audit["generator_available"])

            # B. Canonical /dev/null symlink mask, 0-byte mask, and comment-only override suppress vendor without host probe.
            root_devnull = _make_base(td, "mask-devnull")
            (root_devnull / "etc/systemd/zram-generator.conf.d").mkdir(
                parents=True, exist_ok=True
            )
            (
                root_devnull / "etc/systemd/zram-generator.conf.d/50-pico4.conf"
            ).symlink_to("/dev/null")
            with mock.patch.object(
                rootfs_audit_mod.os, "lstat", side_effect=_guarded_lstat
            ):
                rep_dn = audit_rootfs(root_devnull)
            self.assertFalse(rep_dn.has_zram_config)
            self.assertEqual(rep_dn.zram_audit["config_status"], "masked_or_empty")
            self.assertEqual(
                rep_dn.zram_audit["masked_paths"],
                ["/etc/systemd/zram-generator.conf.d/50-pico4.conf"],
            )
            self.assertEqual(
                rep_dn.zram_audit["shadowed_vendor_paths"],
                ["/usr/lib/systemd/zram-generator.conf.d/50-pico4.conf"],
            )

            root_empty = _make_base(td, "mask-empty")
            _write(root_empty, "etc/systemd/zram-generator.conf.d/50-pico4.conf", "")
            rep_em = audit_rootfs(root_empty)
            self.assertFalse(rep_em.has_zram_config)
            self.assertEqual(rep_em.zram_audit["config_status"], "masked_or_empty")
            self.assertEqual(
                rep_em.zram_audit["masked_paths"],
                ["/etc/systemd/zram-generator.conf.d/50-pico4.conf"],
            )

            root_comments = _make_base(td, "mask-comments")
            _write(
                root_comments,
                "etc/systemd/zram-generator.conf.d/50-pico4.conf",
                "# disabled\n; comment\n",
            )
            rep_cm = audit_rootfs(root_comments)
            self.assertFalse(rep_cm.has_zram_config)
            self.assertEqual(rep_cm.zram_audit["config_status"], "masked_or_empty")
            self.assertEqual(
                rep_cm.zram_audit["empty_config_paths"],
                ["/etc/systemd/zram-generator.conf.d/50-pico4.conf"],
            )

            # C. Admin /etc/systemd/system-generators/zram-generator -> /dev/null masks vendor generator.
            root_gen_mask = _make_base(td, "mask-generator")
            (root_gen_mask / "etc/systemd/system-generators").mkdir(
                parents=True, exist_ok=True
            )
            (root_gen_mask / "etc/systemd/system-generators/zram-generator").symlink_to(
                "/dev/null"
            )
            with mock.patch.object(
                rootfs_audit_mod.os, "lstat", side_effect=_guarded_lstat
            ):
                rep_gm = audit_rootfs(root_gen_mask)
            self.assertTrue(rep_gm.has_zram_config)
            self.assertTrue(rep_gm.zram_audit["generator_present"])
            self.assertTrue(rep_gm.zram_audit["generator_masked"])
            self.assertFalse(rep_gm.zram_audit["generator_available"])
            self.assertEqual(rep_gm.zram_audit["generator_status"], "masked")

            # D. Malformed /etc config overrides (dangling symlink, dir, FIFO, unreadable, escaping symlink)
            #    must shadow vendor and resolve conservatively to invalid_or_inconclusive (never silent vendor fallback).
            outside = Path(td) / "outside_host"
            outside.mkdir()
            (outside / "evil.conf").write_text(
                "[zram0]\nzram-size = 4096\n", encoding="utf-8"
            )
            (outside / "evil_gen").write_bytes(
                build_elf64_bytes(machine=EM_AARCH64, interp=None, elf_type=ET_EXEC)
            )
            os.chmod(outside / "evil_gen", 0o755)

            for case_name, expected_status in (
                ("dangling", "dangling_symlink"),
                ("dir", "wrong_kind"),
                ("fifo", "wrong_kind"),
                ("unreadable", "unreadable"),
                ("escape", "blocked"),
            ):
                root_bad = _make_base(td, f"bad-cfg-{case_name}")
                cfg_target = (
                    root_bad / "etc/systemd/zram-generator.conf.d/50-pico4.conf"
                )
                cfg_target.parent.mkdir(parents=True, exist_ok=True)
                if case_name == "dangling":
                    cfg_target.symlink_to("/does/not/exist.conf")
                elif case_name == "dir":
                    cfg_target.mkdir()
                elif case_name == "fifo":
                    os.mkfifo(cfg_target)
                elif case_name == "unreadable":
                    cfg_target.write_text("[zram0]\n", encoding="utf-8")
                    os.chmod(cfg_target, 0o000)
                elif case_name == "escape":
                    cfg_target.symlink_to("../../../../outside_host/evil.conf")

                try:
                    rep_bad = audit_rootfs(root_bad)
                finally:
                    if case_name == "unreadable":
                        os.chmod(cfg_target, 0o600)

                self.assertFalse(rep_bad.has_zram_config, case_name)
                self.assertEqual(
                    rep_bad.zram_audit["config_status"],
                    "invalid_or_inconclusive",
                    case_name,
                )
                self.assertEqual(
                    rep_bad.zram_audit["effective_config_paths"], [], case_name
                )
                self.assertEqual(
                    rep_bad.zram_audit["shadowed_vendor_paths"],
                    ["/usr/lib/systemd/zram-generator.conf.d/50-pico4.conf"],
                    case_name,
                )
                self.assertTrue(
                    any(
                        e["path"] == "/etc/systemd/zram-generator.conf.d/50-pico4.conf"
                        and e["status"] == expected_status
                        for e in rep_bad.zram_audit["invalid_paths"]
                    ),
                    (case_name, rep_bad.zram_audit["invalid_paths"]),
                )

            # E. Malformed /etc generator overrides (dangling symlink, dir, FIFO, unreadable, escaping symlink)
            #    must NOT fall back to vendor generator.
            for case_name, expected_status in (
                ("dangling", "dangling_symlink"),
                ("dir", "wrong_kind"),
                ("fifo", "wrong_kind"),
                ("unreadable", "unreadable"),
                ("escape", "blocked"),
            ):
                root_badg = _make_base(td, f"bad-gen-{case_name}")
                gen_target = root_badg / "etc/systemd/system-generators/zram-generator"
                gen_target.parent.mkdir(parents=True, exist_ok=True)
                if case_name == "dangling":
                    gen_target.symlink_to("/does/not/exist-gen")
                elif case_name == "dir":
                    gen_target.mkdir()
                elif case_name == "fifo":
                    os.mkfifo(gen_target)
                elif case_name == "unreadable":
                    gen_target.write_bytes(
                        build_elf64_bytes(
                            machine=EM_AARCH64, interp=None, elf_type=ET_EXEC
                        )
                    )
                    os.chmod(gen_target, 0o000)
                elif case_name == "escape":
                    gen_target.symlink_to("../../../../outside_host/evil_gen")

                try:
                    rep_badg = audit_rootfs(root_badg)
                finally:
                    if case_name == "unreadable":
                        os.chmod(gen_target, 0o600)

                self.assertFalse(rep_badg.zram_audit["generator_available"], case_name)
                self.assertEqual(
                    rep_badg.zram_audit["generator_status"],
                    "invalid_or_inconclusive",
                    case_name,
                )
                self.assertTrue(
                    any(
                        e["path"] == "/etc/systemd/system-generators/zram-generator"
                        and e["status"] == expected_status
                        for e in rep_badg.zram_audit["invalid_paths"]
                    ),
                    (case_name, rep_badg.zram_audit["invalid_paths"]),
                )

            # F. /dev/null-masked or escaping parent directories never probe host /dev/null, never produce a
            #    confident positive, and never emit repeated symlink diagnostics across multiple drop-ins.
            root_parent_devnull = _make_base(td, "parent-devnull")
            _write(
                root_parent_devnull,
                "usr/lib/systemd/zram-generator.conf.d/60-extra.conf",
                vendor_cfg,
            )
            (root_parent_devnull / "etc/systemd").symlink_to("/dev/null")
            with mock.patch.object(
                rootfs_audit_mod.os, "lstat", side_effect=_guarded_lstat
            ):
                rep_pd = audit_rootfs(root_parent_devnull)
            self.assertFalse(rep_pd.has_zram_config)
            self.assertEqual(
                rep_pd.zram_audit["config_status"], "invalid_or_inconclusive"
            )
            self.assertFalse(rep_pd.zram_audit["generator_available"])
            self.assertEqual(
                rep_pd.zram_audit["generator_status"], "invalid_or_inconclusive"
            )
            self.assertIn("/etc/systemd", rep_pd.zram_audit["masked_paths"])

            root_parent_esc = _make_base(td, "parent-escape")
            _write(
                root_parent_esc,
                "usr/lib/systemd/zram-generator.conf.d/60-extra.conf",
                vendor_cfg,
            )
            _write(
                root_parent_esc,
                "usr/lib/systemd/zram-generator.conf.d/70-more.conf",
                vendor_cfg,
            )
            (root_parent_esc / "etc/systemd").mkdir(parents=True, exist_ok=True)
            (root_parent_esc / "etc/systemd/zram-generator.conf.d").symlink_to(
                "../../../../outside_host"
            )
            rep_pe = audit_rootfs(root_parent_esc)
            self.assertFalse(rep_pe.has_zram_config)
            self.assertEqual(
                rep_pe.zram_audit["config_status"], "invalid_or_inconclusive"
            )
            self.assertEqual(rep_pe.zram_audit["effective_config_paths"], [])
            dropin_rejects = [
                r for r in rep_pe.rejected_symlinks if "zram-generator.conf.d" in r
            ]
            self.assertEqual(len(dropin_rejects), 1, rep_pe.rejected_symlinks)

    def test_zram_generator_elf_executable_static_and_interpreter_checks(self) -> None:
        os_rel = 'ID=steamos\nVERSION_ID="0.5.12"\nVARIANT_ID=steamframe\nPRETTY_NAME="SteamOS 0.5.12"\n'
        vendor_cfg = (
            "[zram0]\nzram-size = min(ram / 2, 4096)\ncompression-algorithm = zstd\n"
        )

        def _make_cfg_root(td: str, name: str) -> Path:
            root = Path(td) / name
            _populate_valid_base_rootfs(root, os_release=os_rel)
            _write(
                root, "usr/lib/systemd/zram-generator.conf.d/50-pico4.conf", vendor_cfg
            )
            return root

        with tempfile.TemporaryDirectory() as td:
            # 1. Static ET_EXEC (no PT_INTERP) requires no external interpreter.
            root_static_exec = _make_cfg_root(td, "static-exec")
            _write_elf(
                root_static_exec,
                "usr/lib/systemd/system-generators/zram-generator",
                machine=EM_AARCH64,
                interp=None,
                elf_type=ET_EXEC,
            )
            os.chmod(
                root_static_exec / "usr/lib/systemd/system-generators/zram-generator",
                0o755,
            )
            rep_se = audit_rootfs(root_static_exec)
            self.assertTrue(rep_se.zram_audit["generator_available"])
            self.assertEqual(
                rep_se.zram_audit["generator_status"], "available_aarch64_elf"
            )
            self.assertEqual(
                rep_se.zram_audit["generator_interpreter_status"], "not_required_static"
            )
            self.assertFalse(rep_se.zram_audit["runtime_swap_activation_verified"])

            # 2. Stripped static-PIE ET_DYN (DF_1_PIE, no PT_INTERP, no section headers) requires no interpreter.
            root_static_pie = _make_cfg_root(td, "static-pie")
            _write_elf(
                root_static_pie,
                "usr/lib/systemd/system-generators/zram-generator",
                machine=EM_AARCH64,
                interp=None,
                elf_type=ET_DYN,
                dt_flags_1=DF_1_PIE,
                include_section_headers=False,
            )
            os.chmod(
                root_static_pie / "usr/lib/systemd/system-generators/zram-generator",
                0o755,
            )
            rep_sp = audit_rootfs(root_static_pie)
            self.assertTrue(rep_sp.zram_audit["generator_available"])
            self.assertEqual(
                rep_sp.zram_audit["generator_status"], "available_aarch64_elf"
            )
            self.assertEqual(
                rep_sp.zram_audit["generator_interpreter_status"], "not_required_static"
            )

            # 3. Reject ET_REL relocatable object even when +x.
            root_rel = _make_cfg_root(td, "et-rel")
            _write_elf(
                root_rel,
                "usr/lib/systemd/system-generators/zram-generator",
                machine=EM_AARCH64,
                interp=None,
                elf_type=ET_REL,
                entry_point=0,
                include_pt_load=False,
            )
            os.chmod(
                root_rel / "usr/lib/systemd/system-generators/zram-generator", 0o755
            )
            rep_rel = audit_rootfs(root_rel)
            self.assertFalse(rep_rel.zram_audit["generator_available"])
            self.assertEqual(
                rep_rel.zram_audit["generator_status"], "non_executable_elf"
            )

            # 4. Reject plain ET_DYN shared object without entry point (e_entry=0) even when +x.
            root_so_zero = _make_cfg_root(td, "so-zero-entry")
            _write_elf(
                root_so_zero,
                "usr/lib/systemd/system-generators/zram-generator",
                machine=EM_AARCH64,
                interp=None,
                elf_type=ET_DYN,
                entry_point=0,
            )
            os.chmod(
                root_so_zero / "usr/lib/systemd/system-generators/zram-generator", 0o755
            )
            rep_so0 = audit_rootfs(root_so_zero)
            self.assertFalse(rep_so0.zram_audit["generator_available"])
            self.assertEqual(
                rep_so0.zram_audit["generator_status"], "non_executable_elf"
            )

            # 5. Reject plain ET_DYN shared object with non-zero e_entry but no PT_INTERP and no DF_1_PIE.
            root_so_plain = _make_cfg_root(td, "so-no-pie")
            _write_elf(
                root_so_plain,
                "usr/lib/systemd/system-generators/zram-generator",
                machine=EM_AARCH64,
                interp=None,
                elf_type=ET_DYN,
                needed_libs=["libc.so.6"],
            )
            os.chmod(
                root_so_plain / "usr/lib/systemd/system-generators/zram-generator",
                0o755,
            )
            rep_sop = audit_rootfs(root_so_plain)
            self.assertFalse(rep_sop.zram_audit["generator_available"])
            self.assertEqual(
                rep_sop.zram_audit["generator_status"], "non_executable_elf"
            )

            # 6. Reject non-executable AArch64 binary (0644) and wrong-arch x86_64 binary (0755).
            root_nonexec = _make_cfg_root(td, "nonexec-gen")
            _write_elf(
                root_nonexec,
                "usr/lib/ld-linux-aarch64.so.1",
                machine=EM_AARCH64,
                interp=None,
            )
            _write_elf(
                root_nonexec,
                "usr/lib/systemd/system-generators/zram-generator",
                machine=EM_AARCH64,
                interp="/usr/lib/ld-linux-aarch64.so.1",
            )
            os.chmod(
                root_nonexec / "usr/lib/systemd/system-generators/zram-generator", 0o644
            )
            rep_ne = audit_rootfs(root_nonexec)
            self.assertFalse(rep_ne.zram_audit["generator_available"])
            self.assertEqual(rep_ne.zram_audit["generator_status"], "non_executable")

            root_x86 = _make_cfg_root(td, "x86-gen")
            _write_elf(
                root_x86,
                "usr/lib/systemd/system-generators/zram-generator",
                machine=EM_X86_64,
                interp="/lib64/ld-linux-x86-64.so.2",
            )
            os.chmod(
                root_x86 / "usr/lib/systemd/system-generators/zram-generator", 0o755
            )
            rep_x86 = audit_rootfs(root_x86)
            self.assertFalse(rep_x86.zram_audit["generator_available"])
            self.assertEqual(rep_x86.zram_audit["generator_status"], "incompatible_elf")

            # 7. Reject dynamic generator with wrong-arch x86_64 PT_INTERP or escaping PT_INTERP symlink.
            root_bad_interp = _make_cfg_root(td, "bad-interp-arch")
            _write_elf(
                root_bad_interp,
                "usr/lib/ld-linux-aarch64.so.1",
                machine=EM_X86_64,
                interp=None,
            )
            _write_elf(
                root_bad_interp,
                "usr/lib/systemd/system-generators/zram-generator",
                machine=EM_AARCH64,
                interp="/usr/lib/ld-linux-aarch64.so.1",
            )
            os.chmod(
                root_bad_interp / "usr/lib/systemd/system-generators/zram-generator",
                0o755,
            )
            rep_bi = audit_rootfs(root_bad_interp)
            self.assertFalse(rep_bi.zram_audit["generator_available"])
            self.assertEqual(
                rep_bi.zram_audit["generator_status"], "incompatible_interpreter"
            )

            outside = Path(td) / "outside_interp"
            outside.mkdir()
            (outside / "ld.so").write_bytes(
                build_elf64_bytes(machine=EM_AARCH64, interp=None)
            )
            root_esc_interp = _make_cfg_root(td, "esc-interp")
            (root_esc_interp / "usr/lib/ld-linux-aarch64.so.1").symlink_to(
                "../../../../outside_interp/ld.so"
            )
            _write_elf(
                root_esc_interp,
                "usr/lib/systemd/system-generators/zram-generator",
                machine=EM_AARCH64,
                interp="/usr/lib/ld-linux-aarch64.so.1",
            )
            os.chmod(
                root_esc_interp / "usr/lib/systemd/system-generators/zram-generator",
                0o755,
            )
            rep_ei = audit_rootfs(root_esc_interp)
            self.assertFalse(rep_ei.zram_audit["generator_available"])
            self.assertEqual(
                rep_ei.zram_audit["generator_status"], "interpreter_blocked"
            )
            self.assertTrue(
                any("ld-linux-aarch64.so.1" in r for r in rep_ei.rejected_symlinks)
            )


if __name__ == "__main__":
    unittest.main()
