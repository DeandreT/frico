# SPDX-License-Identifier: MIT
"""End-to-end regression tests for rootfs auditing, confinement, templates, and CLI."""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from frico_steamframe.catalog import PICO4_BOARD_COMPATIBLE, PICO4_IGNORE_PKGS
from frico_steamframe.cli import main as cli_main
from frico_steamframe.elf_audit import EM_AARCH64, EM_X86_64, ET_DYN
from frico_steamframe.overlay import OverlayStageError, stage_pico4_overlay
import frico_steamframe.rootfs_audit as rootfs_audit_mod
from frico_steamframe.rootfs_audit import audit_rootfs
from tests.fixtures import (
    build_elf64_bytes,
    format_pacman_desc,
    write_pacman_db_tar_xz,
    write_steamframe_gpt_fixture,
)

GENERIC_SM8250_TOML = """\
[[device]]
dt.compatible = "qcom,sm8250"
device = "generic_sm8250"
variant = "generic"
"""

INCOMPLETE_PICO_PHOENIX_TOML = f"""\
[[device]]
dt.compatible = "{PICO4_BOARD_COMPATIBLE}"
"""

EXACT_PICO_PHOENIX_TOML = f"""\
[[device]]
dt.compatible = "{PICO4_BOARD_COMPATIBLE}"
device = "pico_4"
variant = "phoenix"
friendly_name = "PICO 4"
"""


def _write(root: Path, rel: str, text: str) -> None:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")


def _write_elf(
    root: Path,
    rel: str,
    *,
    machine: int = EM_AARCH64,
    interp: str | None = None,
    elf_type: int = ET_DYN,
    entry_point: int | None = None,
    include_pt_load: bool = True,
    dt_flags_1: int = 0,
    needed_libs: list[str] | None = None,
    include_section_headers: bool = True,
) -> None:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(
        build_elf64_bytes(
            machine=machine,
            interp=interp,
            elf_type=elf_type,
            entry_point=entry_point,
            include_pt_load=include_pt_load,
            dt_flags_1=dt_flags_1,
            needed_libs=needed_libs,
            include_section_headers=include_section_headers,
        )
    )


def _active_strict_pacman_conf(extra_servers: str = "") -> str:
    return (
        "[options]\n"
        "Architecture = aarch64\n"
        "SigLevel = Required DatabaseRequired\n"
        f"IgnorePkg = {' '.join(PICO4_IGNORE_PKGS)}\n"
        f"{extra_servers}\n"
    )


def _populate_valid_base_rootfs(
    root: Path, *, os_release: str, extra_pacman: str = ""
) -> None:
    """Create a complete rootfs fixture with real ARM64 ELF binary, Turnip .so, and OpenXR .so."""
    _write(root, "etc/os-release", os_release)
    _write(root, "etc/pacman.conf", _active_strict_pacman_conf(extra_pacman))
    _write(
        root,
        "usr/share/steamos-manager/devices/pico-phoenix.toml",
        EXACT_PICO_PHOENIX_TOML,
    )
    _write_elf(
        root,
        "usr/bin/gamescope",
        machine=EM_AARCH64,
        interp="/usr/lib/ld-linux-aarch64.so.1",
    )
    # Real native ARM64 shared objects + contained symlink
    _write_elf(
        root, "usr/lib/libvulkan_freedreno.so.1", machine=EM_AARCH64, interp=None
    )
    (root / "usr/lib/libvulkan_freedreno.so").symlink_to("libvulkan_freedreno.so.1")
    _write(
        root,
        "usr/share/vulkan/icd.d/freedreno_icd.aarch64.json",
        json.dumps({"ICD": {"library_path": "/usr/lib/libvulkan_freedreno.so"}}),
    )
    _write_elf(root, "usr/lib/libopenxr_monado.so", machine=EM_AARCH64, interp=None)
    _write(
        root,
        "etc/xdg/openxr/1/active_runtime.aarch64.json",
        json.dumps(
            {
                "runtime": {
                    "name": "monado",
                    "library_path": "/usr/lib/libopenxr_monado.so",
                }
            }
        ),
    )


class TestRootfsAndOverlay(unittest.TestCase):
    def test_stage_overlay_blocks_symlinked_higher_ancestor_and_dotdot_and_uses_private_mode(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            # Exact regression: tmp/accepted/sub exists, tmp/alias -> tmp/accepted
            (tmp / "accepted" / "sub").mkdir(parents=True)
            (tmp / "alias").symlink_to(tmp / "accepted")
            with self.assertRaises(OverlayStageError):
                stage_pico4_overlay(tmp / "alias" / "sub" / "new")
            self.assertFalse((tmp / "accepted" / "sub" / "new").exists())

            # Reject '..' path ambiguities
            (tmp / "real_dir").mkdir()
            with self.assertRaises(OverlayStageError):
                stage_pico4_overlay(tmp / "real_dir" / ".." / "fresh_out")
            self.assertFalse((tmp / "fresh_out").exists())

            # Fresh private output mode (0700 dirs, 0600 files)
            out_min = tmp / "skeleton-default"
            m_min = stage_pico4_overlay(out_min)
            self.assertEqual(stat.S_IMODE(out_min.stat().st_mode), 0o700)
            self.assertEqual(
                stat.S_IMODE((out_min / "manifest.json").stat().st_mode), 0o600
            )
            self.assertFalse(m_min["contains_active_system_configs"])
            self.assertFalse(m_min["contains_proprietary_blobs"])
            self.assertFalse(m_min["boot_ready"])
            self.assertEqual(len(m_min["staged_files"]), 1)

            pacman_tpl = (
                out_min / "templates/pacman/frico-holo-aarch64-foss.conf.template"
            ).read_text(encoding="utf-8")
            self.assertIn("SigLevel = Required DatabaseRequired", pacman_tpl)
            self.assertNotIn("TrustAll", pacman_tpl)
            self.assertNotIn("SigLevel = Optional", pacman_tpl)
            self.assertNotIn("SigLevel = Never", pacman_tpl)
            self.assertNotIn("steamdeck-images.steamos.cloud", pacman_tpl)

            # Opt-in templates: exact pico,phoenix compatible, NO unverified CPU/GPU/power tuning
            out_opt = tmp / "skeleton-optin"
            m_opt = stage_pico4_overlay(out_opt, include_unverified_templates=True)
            self.assertEqual(len(m_opt["staged_files"]), 4)
            for entry in m_opt["staged_files"]:
                self.assertFalse(entry["active"])
                fpath = out_opt / entry["relative_path"]
                self.assertEqual(stat.S_IMODE(fpath.stat().st_mode), 0o600)
                self.assertEqual(
                    hashlib.sha256(fpath.read_bytes()).hexdigest(), entry["sha256"]
                )

            prof_tpl = (
                out_opt / "templates/steamos-manager/pico-phoenix.toml.template"
            ).read_text(encoding="utf-8")
            self.assertIn('dt.compatible = "pico,phoenix"', prof_tpl)
            self.assertNotIn("pico,pico4", prof_tpl)
            self.assertNotIn("[gpu_performance", prof_tpl)
            self.assertNotIn("[performance_profile", prof_tpl)
            self.assertNotIn("3d00000.gpu", prof_tpl)

            # Auditing a staged skeleton MUST FAIL with missing-OS gaps
            rep = audit_rootfs(out_opt)
            self.assertEqual(rep.os_classification, "unknown")
            self.assertTrue(any("os-release" in g for g in rep.compatibility_gaps))
            self.assertTrue(
                any(
                    "Missing active /etc/pacman.conf" in g
                    for g in rep.compatibility_gaps
                )
            )
            self.assertTrue(any("pico,phoenix" in g for g in rep.compatibility_gaps))
            self.assertTrue(
                any("Missing Vulkan ICD" in g for g in rep.compatibility_gaps)
            )
            self.assertTrue(
                any(
                    "Missing active system-scope OpenXR runtime" in g
                    for g in rep.compatibility_gaps
                )
            )
            self.assertTrue(
                any("No native aarch64 ELF" in g for g in rep.compatibility_gaps)
            )

            # Existing directory refused (fresh output only)
            with self.assertRaises(OverlayStageError):
                stage_pico4_overlay(out_min)

    def test_incomplete_profile_and_missing_manifest_libraries_reproduction_fails(
        self,
    ) -> None:
        """Exact reproduction: incomplete DeviceMatch + manifests pointing to missing .so files MUST fail."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "repro-rootfs"
            root.mkdir()
            _write(
                root,
                "etc/os-release",
                'ID=steamos\nVERSION_ID="0.5"\nVARIANT_ID=steamframe\n',
            )
            _write(root, "etc/pacman.conf", _active_strict_pacman_conf())
            _write(
                root,
                "usr/share/steamos-manager/devices/pico-phoenix.toml",
                INCOMPLETE_PICO_PHOENIX_TOML,
            )
            _write_elf(
                root,
                "usr/bin/gamescope",
                machine=EM_AARCH64,
                interp="/usr/lib/ld-linux-aarch64.so.1",
            )
            _write(
                root,
                "usr/share/vulkan/icd.d/freedreno_icd.aarch64.json",
                json.dumps({"ICD": {"library_path": "/missing/driver.so"}}),
            )
            _write(
                root,
                "etc/xdg/openxr/1/active_runtime.json",
                json.dumps(
                    {
                        "runtime": {
                            "name": "monado",
                            "library_path": "/missing/runtime.so",
                        }
                    }
                ),
            )

            rep = audit_rootfs(root)

        self.assertTrue(
            any(
                "missing required non-empty string field 'device'" in g
                for g in rep.compatibility_gaps
            )
        )
        self.assertTrue(
            any(
                "missing required non-empty string field 'variant'" in g
                for g in rep.compatibility_gaps
            )
        )
        self.assertTrue(
            any(
                "/missing/driver.so" in g and "does not exist" in g
                for g in rep.compatibility_gaps
            )
        )
        self.assertTrue(
            any(
                "/missing/runtime.so" in g and "does not exist" in g
                for g in rep.compatibility_gaps
            )
        )
        self.assertIsNotNone(rep.openxr_runtime)
        assert rep.openxr_runtime is not None
        self.assertEqual(rep.openxr_runtime["status"], "missing")
        self.assertEqual(rep.vulkan_icds[0]["status"], "missing")

    def test_openxr_loader_search_order_relative_paths_bare_soname_wrong_arch_and_escape(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as td:
            # 1. Arch-specific (/etc/xdg/openxr/1/active_runtime.aarch64.json) beats plain active_runtime.json,
            #    and relative library_path + contained symlink resolve & verify real ARM64 .so!
            root_ok = Path(td) / "order-ok"
            _populate_valid_base_rootfs(
                root_ok,
                os_release='ID=steamos\nVERSION_ID="0.5"\nVARIANT_ID=steamframe\n',
            )
            # Plain active_runtime.json points to broken path; aarch64 manifest uses relative path to real .so
            _write(
                root_ok,
                "etc/xdg/openxr/1/active_runtime.json",
                json.dumps(
                    {
                        "runtime": {
                            "name": "broken",
                            "library_path": "/does/not/exist.so",
                        }
                    }
                ),
            )
            _write(
                root_ok,
                "etc/xdg/openxr/1/active_runtime.aarch64.json",
                json.dumps(
                    {
                        "runtime": {
                            "name": "monado",
                            "library_path": "../../../../usr/lib/libopenxr_monado.so",
                        }
                    }
                ),
            )
            # Relative Turnip ICD path from /etc/vulkan/icd.d/
            (root_ok / "usr/share/vulkan/icd.d/freedreno_icd.aarch64.json").unlink()
            _write(
                root_ok,
                "etc/vulkan/icd.d/freedreno_icd.aarch64.json",
                json.dumps(
                    {"ICD": {"library_path": "../../../usr/lib/libvulkan_freedreno.so"}}
                ),
            )
            rep_ok = audit_rootfs(root_ok)
            self.assertEqual(rep_ok.compatibility_gaps, [])
            self.assertIsNotNone(rep_ok.openxr_runtime)
            assert rep_ok.openxr_runtime is not None
            self.assertEqual(
                rep_ok.openxr_runtime["manifest"],
                "/etc/xdg/openxr/1/active_runtime.aarch64.json",
            )
            self.assertEqual(rep_ok.openxr_runtime["status"], "verified_aarch64_elf")
            self.assertEqual(rep_ok.vulkan_icds[0]["status"], "verified_aarch64_elf")

            # 2. /usr/share/openxr/1/ alone is NOT active at system scope; /etc/openxr/1/ IS active
            root_share = Path(td) / "usr-share-only"
            _populate_valid_base_rootfs(
                root_share,
                os_release='ID=steamos\nVERSION_ID="0.5"\nVARIANT_ID=steamframe\n',
            )
            (root_share / "etc/xdg/openxr/1/active_runtime.aarch64.json").unlink()
            _write(
                root_share,
                "usr/share/openxr/1/active_runtime.json",
                json.dumps(
                    {
                        "runtime": {
                            "name": "monado",
                            "library_path": "/usr/lib/libopenxr_monado.so",
                        }
                    }
                ),
            )
            rep_share = audit_rootfs(root_share)
            self.assertIsNone(rep_share.openxr_runtime)
            self.assertTrue(
                any(
                    "non-active data manifest" in g
                    for g in rep_share.compatibility_gaps
                )
            )

            # Moving it to SYSCONFDIR (/etc/openxr/1/active_runtime.json) makes it active!
            _write(
                root_share,
                "etc/openxr/1/active_runtime.json",
                json.dumps(
                    {
                        "runtime": {
                            "name": "monado",
                            "library_path": "/usr/lib/libopenxr_monado.so",
                        }
                    }
                ),
            )
            rep_sysconf = audit_rootfs(root_share)
            self.assertEqual(rep_sysconf.compatibility_gaps, [])
            self.assertIsNotNone(rep_sysconf.openxr_runtime)
            assert rep_sysconf.openxr_runtime is not None
            self.assertEqual(
                rep_sysconf.openxr_runtime["manifest"],
                "/etc/openxr/1/active_runtime.json",
            )

            # 3. Bare soname, wrong-arch ELF, non-ELF, and escaping library_path all emit gaps
            root_bad = Path(td) / "bad-libs"
            _populate_valid_base_rootfs(
                root_bad,
                os_release='ID=steamos\nVERSION_ID="0.5"\nVARIANT_ID=steamframe\n',
            )
            _write(
                root_bad,
                "etc/xdg/openxr/1/active_runtime.aarch64.json",
                json.dumps(
                    {
                        "runtime": {
                            "name": "monado",
                            "library_path": "libopenxr_monado.so",
                        }
                    }
                ),
            )
            _write_elf(
                root_bad, "usr/lib/libvulkan_freedreno_x86.so", machine=EM_X86_64
            )
            _write(
                root_bad,
                "usr/share/vulkan/icd.d/freedreno_icd.aarch64.json",
                json.dumps(
                    {"ICD": {"library_path": "/usr/lib/libvulkan_freedreno_x86.so"}}
                ),
            )
            rep_bad = audit_rootfs(root_bad)
            self.assertIsNotNone(rep_bad.openxr_runtime)
            assert rep_bad.openxr_runtime is not None
            self.assertEqual(rep_bad.openxr_runtime["status"], "unresolved_bare_soname")
            self.assertEqual(rep_bad.vulkan_icds[0]["status"], "incompatible_elf")
            self.assertTrue(any("Bare soname" in g for g in rep_bad.compatibility_gaps))
            self.assertTrue(
                any(
                    "incompatible with native PICO 4" in g
                    for g in rep_bad.compatibility_gaps
                )
            )

            # Escaping relative path & non-ELF file
            _write(
                root_bad,
                "etc/xdg/openxr/1/active_runtime.aarch64.json",
                json.dumps(
                    {
                        "runtime": {
                            "name": "monado",
                            "library_path": "../../../../../../outside.so",
                        }
                    }
                ),
            )
            (root_bad / "usr/lib/not_an_elf.so").write_text(
                "plain text", encoding="utf-8"
            )
            _write(
                root_bad,
                "usr/share/vulkan/icd.d/freedreno_icd.aarch64.json",
                json.dumps({"ICD": {"library_path": "/usr/lib/not_an_elf.so"}}),
            )
            rep_esc = audit_rootfs(root_bad)
            self.assertIsNotNone(rep_esc.openxr_runtime)
            assert rep_esc.openxr_runtime is not None
            self.assertEqual(rep_esc.openxr_runtime["status"], "escaping_path")
            self.assertEqual(rep_esc.vulkan_icds[0]["status"], "invalid_elf")
            self.assertTrue(
                any("escapes target rootfs" in g for g in rep_esc.compatibility_gaps)
            )
            self.assertTrue(
                any("not a valid ELF" in g for g in rep_esc.compatibility_gaps)
            )

    def test_missing_tomllib_reports_unverified_schema(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "no-tomllib"
            _populate_valid_base_rootfs(
                root, os_release='ID=steamos\nVERSION_ID="0.5"\nVARIANT_ID=steamframe\n'
            )
            with mock.patch.object(rootfs_audit_mod, "tomllib", None):
                rep = audit_rootfs(root)
        self.assertTrue(
            any("TOML parser unavailable" in g for g in rep.compatibility_gaps)
        )

    def test_holo_core_preview_distinguished_from_frame_even_with_deckard_in_ignorepkg(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "holo-preview-rootfs"
            _populate_valid_base_rootfs(
                root,
                os_release='ID=holo-core\nVARIANT_ID=aarch64-preview\nPRETTY_NAME="Holo Core aarch64 Preview"\n',
            )
            rep = audit_rootfs(root)

        self.assertEqual(rep.os_classification, "holo_core_aarch64_preview")
        self.assertEqual(rep.compatibility_gaps, [])
        self.assertTrue(
            any("distinct from Steam Frame OS proper" in w for w in rep.warnings)
        )
        self.assertFalse(rep.boot_ready)

    def test_generic_sm8250_profile_permissive_siglevel_and_malformed_json_flagged(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "bad-rootfs"
            root.mkdir()
            _write(
                root,
                "etc/os-release",
                'ID=steamos\nVERSION_ID="0.5.12"\nVARIANT_ID=steamframe\n',
            )
            _write(root, "etc/pacman.conf", "[options]\nSigLevel = Optional TrustAll\n")
            _write(
                root,
                "usr/share/steamos-manager/devices/generic.toml",
                GENERIC_SM8250_TOML,
            )
            _write(
                root, "usr/share/vulkan/icd.d/bad_list.json", '["not", "an", "object"]'
            )
            _write(root, "etc/xdg/openxr/1/active_runtime.json", "12345")

            rep = audit_rootfs(root)

        self.assertTrue(
            any(
                "Permissive Pacman signature setting" in g
                for g in rep.compatibility_gaps
            )
        )
        self.assertTrue(
            any(
                "generic SoC 'qcom,sm8250'" in g and "pico,phoenix" in g
                for g in rep.compatibility_gaps
            )
        )
        self.assertTrue(
            any("Invalid Vulkan ICD schema" in g for g in rep.compatibility_gaps)
        )
        self.assertTrue(
            any("Invalid OpenXR manifest" in g for g in rep.compatibility_gaps)
        )
        self.assertTrue(
            any("No native aarch64 ELF" in g for g in rep.compatibility_gaps)
        )

    def test_intermediate_symlink_escapes_blocked_across_all_scans_without_host_probes(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as td:
            outside = Path(td) / "outside_host"
            outside.mkdir()
            (outside / "freedreno_icd.aarch64.json").write_text(
                json.dumps(
                    {"ICD": {"library_path": "/usr/lib/libvulkan_freedreno.so"}}
                ),
                encoding="utf-8",
            )
            (outside / "pico-phoenix.toml").write_text(
                EXACT_PICO_PHOENIX_TOML, encoding="utf-8"
            )
            (outside / "gamescope").write_bytes(build_elf64_bytes(machine=EM_AARCH64))
            pkg_dir = outside / "gamescope-1-1"
            pkg_dir.mkdir()
            (pkg_dir / "desc").write_text(
                format_pacman_desc("gamescope", "1-1", "aarch64", ["MIT"]),
                encoding="utf-8",
            )

            root = Path(td) / "confined-rootfs"
            (root / "etc").mkdir(parents=True)
            (root / "usr/share/vulkan").mkdir(parents=True)
            (root / "usr/share/steamos-manager").mkdir(parents=True)
            (root / "var/lib/pacman").mkdir(parents=True)
            (root / "usr/bin").mkdir(parents=True)

            _write(
                root,
                "etc/os-release",
                'ID=steamos\nVERSION_ID="0.5"\nVARIANT_ID=steamframe\n',
            )
            (root / "usr/share/vulkan/icd.d").symlink_to("../../../../outside_host")
            (root / "usr/share/steamos-manager/devices").symlink_to(
                "../../../../outside_host"
            )
            (root / "var/lib/pacman/local").symlink_to("../../../../outside_host")
            (root / "usr/bin/escape_elf").symlink_to("../../../outside_host/gamescope")
            (root / "usr/bin/self_loop").symlink_to("self_loop")
            (root / "usr/bin/abs_host").symlink_to(str(outside / "gamescope"))

            rep = audit_rootfs(root)

        self.assertEqual(rep.vulkan_icds, [])
        self.assertEqual(rep.steamos_manager_profiles, [])
        self.assertIsNone(rep.pacman_local_summary)
        self.assertEqual(rep.elf_summary["sampled_count"], 0)
        self.assertGreaterEqual(len(rep.rejected_symlinks), 5)

    def test_overpressure_steamos3_branding_with_deckard_hotfixes_and_driver_monado(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "overpressure-like"
            _populate_valid_base_rootfs(
                root,
                os_release='ID=steamos\nVERSION_ID="3.9"\nPRETTY_NAME="SteamOS"\n',
                extra_pacman=(
                    "[deckard-arch-hotfixes-release-0.3]\n"
                    "Server = https://steamdeck-packages.steamos.cloud/archlinux-deckard-hotfixes/release/0.3.x\n"
                ),
            )
            (root / "opt/steamvr/drivers/monado").mkdir(parents=True)
            rep = audit_rootfs(root)

        self.assertEqual(rep.os_classification, "steam_frame_os")
        self.assertEqual(rep.compatibility_gaps, [])
        self.assertTrue(any("driver_monado" in w for w in rep.warnings))

    def test_steamdeck_x86_64_rootfs_flagged_as_wrong_platform(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "deck-rootfs"
            root.mkdir()
            _write(
                root,
                "etc/os-release",
                'ID=steamos\nVERSION_ID="3.8"\nVARIANT_ID=steamdeck\nPRETTY_NAME="SteamOS 3.8"\n',
            )
            _write(
                root,
                "etc/pacman.d/mirrorlist",
                "Server = https://steamdeck-packages.steamos.cloud/archlinux-mirror/$repo/os/$arch\n",
            )
            _write(
                root,
                "usr/share/vulkan/icd.d/radeon_icd.x86_64.json",
                json.dumps({"ICD": {"library_path": "/usr/lib/libvulkan_radeon.so"}}),
            )
            _write_elf(
                root,
                "usr/bin/gamescope",
                machine=EM_X86_64,
                interp="/lib64/ld-linux-x86-64.so.2",
            )

            rep = audit_rootfs(root)

        self.assertEqual(rep.os_classification, "steam_deck_os")
        self.assertTrue(any("Steam Deck OS" in g for g in rep.compatibility_gaps))
        self.assertTrue(any("archlinux-mirror" in g for g in rep.compatibility_gaps))
        self.assertTrue(any("AMD/Radeon" in g for g in rep.compatibility_gaps))
        self.assertTrue(any("x86_64/i386" in g for g in rep.compatibility_gaps))

    def test_cli_channels_no_direct_restricted_links_and_clean_io_errors(self) -> None:
        src_dir = Path(__file__).resolve().parents[1] / "src"
        proc = subprocess.run(
            [sys.executable, "-m", "frico_steamframe", "channels", "--format", "json"],
            env={"PYTHONPATH": str(src_dir)},
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertNotIn("steamdeck-images.steamos.cloud", proc.stdout)
        data = json.loads(proc.stdout)
        self.assertFalse(data["boot_ready"])
        urls = {c["url"] for c in data["channels"]}
        self.assertIn(
            "https://store.steampowered.com/steamos/download/?ver=steamframe", urls
        )

        with tempfile.TemporaryDirectory() as td:
            for args in (
                ["audit-image", "/nonexistent/path/recovery.img.bz2"],
                ["audit-image", td],
                ["audit-kernel", td],
                ["audit-elf", td],
            ):
                err_buf = io.StringIO()
                with contextlib.redirect_stderr(err_buf):
                    rc = cli_main(args)
                self.assertEqual(rc, 1)
                self.assertIn("error:", err_buf.getvalue())
                self.assertNotIn("Traceback", err_buf.getvalue())

            bz2_img = write_steamframe_gpt_fixture(
                Path(td) / "frame.img.bz2", compress_bz2=True
            )
            out_buf = io.StringIO()
            with contextlib.redirect_stdout(out_buf):
                rc_img = cli_main(["audit-image", str(bz2_img), "--format", "json"])
            self.assertEqual(rc_img, 2)

            foss_db = write_pacman_db_tar_xz(
                Path(td) / "foss.db",
                [
                    (
                        "gamescope-3.16.30-4",
                        format_pacman_desc(
                            "gamescope", "3.16.30-4", "aarch64", ["MIT"]
                        ),
                    )
                ],
            )
            out_buf = io.StringIO()
            with contextlib.redirect_stdout(out_buf):
                rc_repo = cli_main(["audit-repo", str(foss_db), "--format", "json"])
            self.assertEqual(rc_repo, 0)

            ov_dir = Path(td) / "staged"
            out_buf = io.StringIO()
            with contextlib.redirect_stdout(out_buf):
                rc_stage = cli_main(
                    [
                        "stage-overlay",
                        "--out",
                        str(ov_dir),
                        "--include-unverified-templates",
                        "--format",
                        "json",
                    ]
                )
            self.assertEqual(rc_stage, 0)
            self.assertTrue((ov_dir / "manifest.json").is_file())


if __name__ == "__main__":
    unittest.main()
