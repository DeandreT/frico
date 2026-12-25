# SPDX-License-Identifier: MIT
"""Unit tests for Pacman sync DB and local DB compatibility auditing."""

from __future__ import annotations

from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

from frico_steamframe import repo_audit as repo_audit_mod
from frico_steamframe.catalog import (
    DISPOSITION_INCOMPATIBLE_DECKARD_HARDWARE,
    DISPOSITION_INCOMPATIBLE_SM8650_KERNEL_BOOT,
    DISPOSITION_PROPRIETARY_OWNER_ONLY,
    DISPOSITION_REUSABLE_FOSS,
    DISPOSITION_UNKNOWN_REVIEW,
    LICENSE_STATUS_AMBIGUOUS,
    LICENSE_STATUS_MISSING,
    LICENSE_STATUS_PROPRIETARY,
    LICENSE_STATUS_UNAMBIGUOUS_FOSS,
)
from frico_steamframe.repo_audit import RepoAuditError, audit_pacman_repo
from tests.fixtures import (
    compress_zstd_bytes,
    format_pacman_desc,
    write_pacman_db_tar_xz,
    write_pacman_db_tar_zst,
)


class TestRepoAudit(unittest.TestCase):
    def test_conservative_licensing_and_deckard_classification(self) -> None:
        pkgs = [
            (
                "gamescope-3.16.30-4",
                format_pacman_desc("gamescope", "3.16.30-4", "aarch64", ["MIT"]),
            ),
            # Familiar package names with ambiguous licenses ('custom', 'Various') MUST stay non-redistributable!
            (
                "deckard-mesa-linux-aarch64-27.0-2",
                format_pacman_desc(
                    "deckard-mesa-linux-aarch64", "27.0-2", "aarch64", ["custom"]
                ),
            ),
            (
                "deckard-mesa-linux-deps-x86_64-20260820-4",
                format_pacman_desc(
                    "deckard-mesa-linux-deps-x86_64",
                    "20260820-4",
                    "aarch64",
                    ["Various"],
                ),
            ),
            (
                "deckard-steam-rel-r1797-1",
                format_pacman_desc(
                    "deckard-steam-rel",
                    "r1797-1",
                    "aarch64",
                    ["LicenseRef-steam-subscriber-agreement", "Proprietary"],
                ),
            ),
            (
                "deckard-steamvr-rel-r2730-1",
                format_pacman_desc(
                    "deckard-steamvr-rel",
                    "r2730-1",
                    "aarch64",
                    ["LicenseRef-steam-subscriber-agreement", "Proprietary"],
                ),
            ),
            # Board-specific packages MUST stay non-redistributable even when license text is MIT/GPL!
            (
                "linux-72-deckard-7.2.0-1",
                format_pacman_desc(
                    "linux-72-deckard", "7.2.0-1", "aarch64", ["GPL-2.0-only"]
                ),
            ),
            (
                "deckard-fan-control-20261110.1-1",
                format_pacman_desc(
                    "deckard-fan-control", "20261110.1-1", "any", ["MIT"]
                ),
            ),
            (
                "deckard-fpga-20261221.1-2",
                format_pacman_desc(
                    "deckard-fpga", "20261221.1-2", "aarch64", ["Proprietary"]
                ),
            ),
            (
                "linux-firmware-deckard-20261023-1",
                format_pacman_desc(
                    "linux-firmware-deckard", "20261023-1", "any", ["custom"]
                ),
            ),
            (
                "steamos-manager-26.4.1-9",
                format_pacman_desc("steamos-manager", "26.4.1-9", "aarch64", ["MIT"]),
            ),
            # Unknown package with non-empty license MUST stay conservatively non-redistributable!
            (
                "unknown-tool-1.0-1",
                format_pacman_desc("unknown-tool", "1.0-1", "aarch64", ["MIT"]),
            ),
            (
                "mystery-blob-1.0-1",
                format_pacman_desc("mystery-blob", "1.0-1", "aarch64", []),
            ),
            (
                "systemd-debug-262.1-2.5",
                format_pacman_desc(
                    "systemd-debug", "262.1-2.5", "aarch64", ["LGPL-2.1-or-later"]
                ),
            ),
        ]
        with tempfile.TemporaryDirectory() as td:
            db = write_pacman_db_tar_xz(Path(td) / "deckard.db", pkgs)
            report = audit_pacman_repo(db)

        self.assertFalse(report.boot_ready)
        self.assertEqual(report.skipped_debug_packages, 1)
        by_name = {p.name: p for p in report.packages}

        # Only gamescope (MIT) and steamos-manager (MIT) are known unambiguous FOSS
        self.assertTrue(by_name["gamescope"].redistributable_by_frico)
        self.assertEqual(
            by_name["gamescope"].license_status, LICENSE_STATUS_UNAMBIGUOUS_FOSS
        )
        self.assertTrue(by_name["steamos-manager"].redistributable_by_frico)

        # Ambiguous licenses on familiar packages -> conservative False
        self.assertFalse(by_name["deckard-mesa-linux-aarch64"].redistributable_by_frico)
        self.assertEqual(
            by_name["deckard-mesa-linux-aarch64"].license_status,
            LICENSE_STATUS_AMBIGUOUS,
        )
        self.assertFalse(
            by_name["deckard-mesa-linux-deps-x86_64"].redistributable_by_frico
        )
        self.assertEqual(
            by_name["deckard-mesa-linux-deps-x86_64"].license_status,
            LICENSE_STATUS_AMBIGUOUS,
        )

        # Board-specific packages -> conservative False even if MIT/GPL-2.0-only
        self.assertFalse(by_name["linux-72-deckard"].redistributable_by_frico)
        self.assertEqual(
            by_name["linux-72-deckard"].disposition,
            DISPOSITION_INCOMPATIBLE_SM8650_KERNEL_BOOT,
        )
        self.assertFalse(by_name["deckard-fan-control"].redistributable_by_frico)
        self.assertEqual(
            by_name["deckard-fan-control"].disposition,
            DISPOSITION_INCOMPATIBLE_DECKARD_HARDWARE,
        )
        self.assertFalse(by_name["linux-firmware-deckard"].redistributable_by_frico)

        # Unknown packages -> fail-closed non-redistributable even with MIT text or empty license
        self.assertFalse(by_name["unknown-tool"].redistributable_by_frico)
        self.assertEqual(
            by_name["unknown-tool"].disposition, DISPOSITION_UNKNOWN_REVIEW
        )
        self.assertFalse(by_name["mystery-blob"].redistributable_by_frico)
        self.assertEqual(by_name["mystery-blob"].license_status, LICENSE_STATUS_MISSING)

        # Proprietary SSA packages
        self.assertEqual(
            by_name["deckard-steam-rel"].license_status, LICENSE_STATUS_PROPRIETARY
        )
        self.assertEqual(
            by_name["deckard-steam-rel"].disposition, DISPOSITION_PROPRIETARY_OWNER_ONLY
        )

    def test_version_specific_systemd_kernel_baselines(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db257 = write_pacman_db_tar_xz(
                Path(td) / "sd257.db",
                [
                    (
                        "systemd-257.7-2.5",
                        format_pacman_desc(
                            "systemd", "257.7-2.5", "aarch64", ["LGPL-2.1-or-later"]
                        ),
                    )
                ],
            )
            db258 = write_pacman_db_tar_xz(
                Path(td) / "sd258.db",
                [
                    (
                        "systemd-258.2-2",
                        format_pacman_desc(
                            "systemd", "258.2-2", "aarch64", ["LGPL-2.1-or-later"]
                        ),
                    )
                ],
            )
            db262 = write_pacman_db_tar_xz(
                Path(td) / "sd262.db",
                [
                    (
                        "systemd-262.1-2.5",
                        format_pacman_desc(
                            "systemd", "262.1-2.5", "aarch64", ["LGPL-2.1-or-later"]
                        ),
                    )
                ],
            )
            r257 = audit_pacman_repo(db257)
            r258 = audit_pacman_repo(db258)
            r262 = audit_pacman_repo(db262)

        # v257 (Frame 0.5.x): min 3.15, rec 5.4 — MUST NOT claim 5.10 hard floor!
        self.assertEqual(r257.compatibility_gaps, [])
        self.assertTrue(any("3.15" in w and "5.4" in w for w in r257.warnings))
        self.assertFalse(any("5.10" in w for w in r257.warnings))

        # v258 (Holo Core preview): min 5.4, rec 5.7
        self.assertTrue(
            any("5.4" in g and "v258" in g for g in r258.compatibility_gaps)
        )

        # v262.1 (Frame 0.6.x): min 5.10, rec 5.14
        self.assertTrue(
            any("5.10" in g and "v262.1" in g for g in r262.compatibility_gaps)
        )

    @unittest.skipUnless(
        sys.version_info >= (3, 14), "Python 3.14 stdlib compression.zstd test"
    )
    def test_python314_zstd_real_fixture_and_bomb_and_corrupt_guards(self) -> None:
        pkgs = [
            (
                "gamescope-3.16.30-4",
                format_pacman_desc("gamescope", "3.16.30-4", "aarch64", ["MIT"]),
            ),
            (
                "openxr-1.1.53-1",
                format_pacman_desc("openxr", "1.1.53-1", "aarch64", ["Apache-2.0"]),
            ),
        ]
        with tempfile.TemporaryDirectory() as td:
            zdb = write_pacman_db_tar_zst(Path(td) / "core.db.tar.zst", pkgs)
            rep = audit_pacman_repo(zdb)
            self.assertEqual(rep.total_packages, 2)
            self.assertEqual(rep.compatibility_gaps, [])
            self.assertEqual(rep.counts_by_disposition[DISPOSITION_REUSABLE_FOSS], 2)

            # Oversized zstd bomb rejected cleanly under small cap
            bomb = Path(td) / "bomb.db.tar.zst"
            bomb.write_bytes(compress_zstd_bytes(b"\x00" * 65536))
            with self.assertRaises(RepoAuditError) as ctx_bomb:
                audit_pacman_repo(bomb, max_decompressed_bytes=4096)
            self.assertIn("safety cap", str(ctx_bomb.exception))

            # Corrupt zstd frame rejected cleanly as RepoAuditError
            corrupt = Path(td) / "corrupt.db.tar.zst"
            corrupt.write_bytes(b"\x28\xb5\x2f\xfd\x00\xff\xff\x00")
            with self.assertRaises(RepoAuditError):
                audit_pacman_repo(corrupt)

    def test_zstd_db_refusal_below_python314(self) -> None:
        pkgs = [
            (
                "gamescope-3.16.30-4",
                format_pacman_desc("gamescope", "3.16.30-4", "aarch64", ["MIT"]),
            ),
        ]
        with tempfile.TemporaryDirectory() as td:
            zdb = write_pacman_db_tar_zst(Path(td) / "core.db.tar.zst", pkgs)
            if sys.version_info < (3, 14):
                with self.assertRaises(RepoAuditError) as ctx:
                    audit_pacman_repo(zdb)
            else:
                with (
                    mock.patch.object(repo_audit_mod.sys, "version_info", (3, 13, 0)),
                    self.assertRaises(RepoAuditError) as ctx,
                ):
                    audit_pacman_repo(zdb)
            self.assertIn("Python 3.14+ stdlib compression.zstd", str(ctx.exception))

    def test_streaming_tar_member_limit_and_traversal_rejected(self) -> None:
        pkgs = [
            (
                f"pkg{i}-1.0-1",
                format_pacman_desc(f"pkg{i}", "1.0-1", "aarch64", ["MIT"]),
            )
            for i in range(4)
        ]
        with tempfile.TemporaryDirectory() as td:
            db_many = write_pacman_db_tar_xz(Path(td) / "many.db", pkgs)
            with self.assertRaises(RepoAuditError) as ctx_lim:
                audit_pacman_repo(db_many, max_members=2)
            self.assertIn("maximum member count", str(ctx_lim.exception))

            db_trav = write_pacman_db_tar_xz(
                Path(td) / "hostile.db",
                pkgs[:1],
                bad_member_name="../../etc/passwd",
            )
            with self.assertRaises(RepoAuditError) as ctx_trav:
                audit_pacman_repo(db_trav)
            self.assertIn("unsafe archive member path", str(ctx_trav.exception))

    def test_steamdeck_x86_64_repo_flagged_as_wrong_arch(self) -> None:
        pkgs = [
            (
                "gamescope-3.16-1",
                format_pacman_desc("gamescope", "3.16-1", "x86_64", ["MIT"]),
            ),
            ("mesa-25.2-1", format_pacman_desc("mesa", "25.2-1", "x86_64", ["MIT"])),
        ]
        with tempfile.TemporaryDirectory() as td:
            db = write_pacman_db_tar_xz(Path(td) / "jupiter-rel.db", pkgs)
            report = audit_pacman_repo(db)

        self.assertEqual(report.incompatible_arch_count, 2)
        self.assertTrue(any("non-aarch64" in g for g in report.compatibility_gaps))


if __name__ == "__main__":
    unittest.main()
