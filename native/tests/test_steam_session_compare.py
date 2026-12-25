# SPDX-License-Identifier: MIT
"""Native CLI tests for the offline Steam launch gate, with no owner payloads."""

from contextlib import redirect_stderr, redirect_stdout
from functools import partial
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import stat
import struct
import tempfile
from typing import Any
import unittest
from unittest import mock

from fixtures import (
    build_synthetic_kernel_dir,
    build_synthetic_target_pkg_dir,
    make_minimal_elf64,
    populate_minimal_steamframe_base,
)
from frico_native import build_native_bundle, compare_bundle_to_base
from frico_native._imports import import_frico_steamframe, import_steam_launch_graph
from frico_native.cli import main

TARGET = "gamescope-session.target"
GAMESCOPE = "gamescope-session.service"
STEAMVR = "steamvr.service"
STEAM = "steam.service"
CLIENT = "usr/lib/steam/steamrtarm64/steam"
VR_BIN = "opt/steamvr/bin/linuxarm64"
PRIVATE = "fixture-private-sentinel"


def write(path: Path, data: bytes, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    path.chmod(mode)


def executable_elf(
    *,
    machine: int = 183,
    extra: bytes = b"",
    entry: int = 0x10100,
    flags: int = 5,
    file_size: int = 4096,
) -> bytes:
    # File offset zero maps to virtual address 0x10000.
    image = bytearray(
        make_minimal_elf64(machine=machine, extra=extra).ljust(4096, b"\x00")
    )
    struct.pack_into("<Q", image, 24, entry)
    struct.pack_into(
        "<IIQQQQQQ", image, 64, 1, flags, 0, 0x10000, 0, file_size, 4096, 4096
    )
    return bytes(image)


def fingerprint(
    root: Path,
) -> dict[Path, tuple[int, int, int, int, str | bytes | None]]:
    result: dict[Path, tuple[int, int, int, int, str | bytes | None]] = {}
    for path in (root, *root.rglob("*")):
        info = path.lstat()
        value: str | bytes | None = None
        if stat.S_ISLNK(info.st_mode):
            value = os.readlink(path)
        elif stat.S_ISREG(info.st_mode):
            value = hashlib.sha256(path.read_bytes()).digest()
        result[path.relative_to(root)] = (
            info.st_mode,
            info.st_uid,
            info.st_gid,
            info.st_mtime_ns,
            value,
        )
    return result


class TestSteamSessionCompare(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if shutil.which("dtc") is None:
            raise unittest.SkipTest("dtc not available")
        scratch = tempfile.TemporaryDirectory(prefix="frico-steam-session-")
        cls.addClassCleanup(scratch.cleanup)
        cls.root = Path(scratch.name)
        kernel, packages = cls.root / "kernel", cls.root / "packages"
        cls.kpin = build_synthetic_kernel_dir(kernel)
        selections, sums, sums_sha = build_synthetic_target_pkg_dir(packages)
        cls.bundle = cls.root / "native"
        build_native_bundle(
            kernel_dir=kernel,
            pkg_dir=packages,
            out_dir=cls.bundle,
            sha256sums_path=sums,
            kernel_pin_spec=cls.kpin,
            target_selections_override=selections,
            expected_sha256sums_sha256=sums_sha,
        )

    def setUp(self) -> None:
        scratch = tempfile.TemporaryDirectory(dir=self.root, prefix=f"{PRIVATE}-")
        self.addCleanup(scratch.cleanup)
        self.base = populate_minimal_steamframe_base(Path(scratch.name) / "base")
        self.vendor = self.base / "usr/lib/systemd/user"
        self.local = self.base / "etc/systemd/user"
        self.client = self.base / CLIENT
        commands = {
            GAMESCOPE: "/usr/bin/gamescope --backend openvr --xwayland-count 2",
            STEAMVR: f"/{VR_BIN}/vrstartup",
            STEAM: f"/{CLIENT} -deckard -steamos3 -vrgamepadui",
        }
        write(self.vendor / TARGET, b"[Unit]\nWants=gamescope-session.service\n")
        for name, command in commands.items():
            write(
                self.vendor / name,
                f"[Service]\nExecStart={command}\nEnvironment=TOKEN={PRIVATE}\n".encode(),
            )
        self.link(f"{TARGET}.requires/{STEAMVR}", f"/usr/lib/systemd/user/{STEAMVR}")
        self.link(f"{TARGET}.wants/{STEAM}", f"../{STEAM}")
        markers = import_steam_launch_graph().GAMESCOPE_OPENVR_MARKERS
        write(
            self.base / "usr/bin/gamescope",
            executable_elf(extra=b"\0".join(markers)),
            0o755,
        )
        for name in ("vrstartup", "vrserver", "vrcompositor"):
            write(self.base / VR_BIN / name, executable_elf(), 0o755)
        write(self.client, executable_elf(), 0o755)

    def link(self, relative: str, target: str) -> None:
        link = self.vendor / relative
        link.parent.mkdir(parents=True, exist_ok=True)
        link.symlink_to(target)

    def cli(
        self,
        *flags: str,
        base: Path | str | None = None,
        bundle: Path | str | None = None,
        fixture_pins: bool = True,
        fmt: str = "json",
    ) -> tuple[int, str, str]:
        args = [
            "compare-base",
            "--bundle",
            str(bundle or self.bundle),
            "--base-dir",
            str(base or self.base),
            "--format",
            fmt,
            *flags,
        ]
        stdout, stderr = io.StringIO(), io.StringIO()
        compare = (
            partial(compare_bundle_to_base, kernel_pin_spec=self.kpin)
            if fixture_pins
            else compare_bundle_to_base
        )
        with (
            mock.patch("frico_native.cli.compare_bundle_to_base", compare),
            redirect_stdout(stdout),
            redirect_stderr(stderr),
        ):
            rc = main(args)
        return rc, stdout.getvalue(), stderr.getvalue()

    def session(self, expected: str, *flags: str) -> dict[str, Any]:
        rc, stdout, stderr = self.cli("--check-steam-session", *flags)
        self.assertEqual(stderr, "")
        self.assertNotIn(PRIVATE, stdout)
        report = json.loads(stdout)
        self.assertEqual(report["steam_session"]["status"], expected, report)
        self.assertFalse(report["steam_session"]["runtime_verified"])
        ok = report["steam_session"]["passed"] and report.get("firmware_stage", {}).get(
            "passed", True
        )
        self.assertEqual(rc, 0 if ok else 2)
        return report

    def test_cli_positive_and_no_flag_output_unchanged(self) -> None:
        baseline = self.cli()
        self.assertEqual(baseline[0], 0)
        self.assertNotIn("steam_session", json.loads(baseline[1]))
        before = [fingerprint(path) for path in (self.bundle, self.base)]
        session = self.session("static_launch_contract_satisfied")["steam_session"]
        self.assertEqual(session["steam_client"], "arm64_present")
        self.assertEqual(
            session["target"]["edges"],
            {GAMESCOPE: ["wants"], STEAMVR: ["requires"], STEAM: ["wants"]},
        )
        self.assertEqual(set(session["services"].values()), {"ok_aarch64"})
        rc, text, error = self.cli("--check-steam-session", fmt="text")
        self.assertEqual((rc, error), (0, ""))
        self.assertIn("offline static check only", text)
        self.assertNotIn(PRIVATE, text)
        self.assertEqual(self.cli(), baseline)
        self.assertEqual(
            [fingerprint(path) for path in (self.bundle, self.base)], before
        )

    def test_missing_edge_and_dangling_dependency_link(self) -> None:
        edge = self.vendor / f"{TARGET}.wants/{STEAM}"
        edge.unlink()
        session = self.session("blocked")["steam_session"]
        self.assertEqual(session["target"]["status"], "missing_dependency")
        self.assertEqual(session["services"][STEAM], "ok_aarch64")
        edge.symlink_to(f"/usr/lib/systemd/user/{PRIVATE}/{STEAM}")
        self.assertEqual(
            self.session("blocked")["steam_session"]["target"]["status"],
            "invalid_dependency_link",
        )
        edge.unlink()
        self.link(f"{PRIVATE}.service", STEAM)
        edge.symlink_to(f"../{PRIVATE}.service")
        self.assertEqual(
            self.session("blocked")["steam_session"]["target"]["status"],
            "invalid_dependency_link",
        )
        edge.unlink()
        edge.symlink_to("../../../../../../etc/passwd")
        self.assertEqual(
            self.session("blocked")["steam_session"]["issue"], "base_incompatible"
        )

    def test_effective_dropins_masks_and_known_unit_override(self) -> None:
        write(
            self.vendor / f"{GAMESCOPE}.d/80-mode.conf",
            b"[Service]\nExecStart=\nExecStart=/usr/bin/gamescope --backend drm\n",
        )
        self.assertEqual(
            self.session("blocked")["steam_session"]["services"][GAMESCOPE],
            "wrong_gamescope_backend",
        )
        mask = self.local / f"{GAMESCOPE}.d/80-mode.conf"
        mask.parent.mkdir(parents=True)
        mask.symlink_to("/dev/null")
        self.session("static_launch_contract_satisfied")
        write(
            self.local / f"{TARGET}.d/80-guard.conf",
            b"[Unit]\nConditionPathExists=/dev/fake\n",
        )
        self.assertEqual(
            self.session("inconclusive")["steam_session"]["target"]["status"],
            "unsupported_unit_directive",
        )
        (self.local / f"{TARGET}.d/80-guard.conf").unlink()
        (self.local / STEAM).symlink_to("/dev/null")
        self.assertEqual(
            self.session("blocked")["steam_session"]["services"][STEAM], "masked"
        )

    def test_arm64_client_bootstrap_and_wrong_elf(self) -> None:
        write(self.client, executable_elf(machine=62), 0o755)
        session = self.session("blocked")["steam_session"]
        self.assertEqual(session["services"][STEAM], "wrong_elf_arch")
        self.assertEqual(session["steam_client"], "incompatible")
        write(self.client, b"\x7fELF truncated", 0o755)
        self.assertEqual(
            self.session("blocked")["steam_session"]["steam_client"], "incompatible"
        )
        self.client.unlink()
        self.assertEqual(
            self.session("blocked")["steam_session"]["steam_client"], "missing"
        )
        write(
            self.base / "usr/lib/steam/steam.tar.zst",
            b"\x28\xb5\x2f\xfd\x20\x00\x01\x00\x00",
        )
        write(self.vendor / STEAM, b"[Service]\nExecStart=/usr/bin/steam\n")
        write(self.base / "usr/bin/steam", b"#!/bin/sh\nexit 1\n", 0o755)
        self.assertEqual(
            self.session("inconclusive")["steam_session"]["steam_client"],
            "bootstrap_only",
        )

    def test_direct_exec_requires_a_file_backed_aarch64_instruction(self) -> None:
        vrserver = self.base / VR_BIN / "vrserver"
        for label, elf in (
            ("data-only load", executable_elf(flags=4)),
            ("shared object with zero entry", executable_elf(entry=0)),
            ("unaligned entry", executable_elf(entry=0x10101)),
            (
                "entry given as file offset instead of virtual address",
                executable_elf(entry=0x100),
            ),
            (
                "entry crosses into zero-filled memory",
                executable_elf(entry=0x10FFC, file_size=4094),
            ),
        ):
            with self.subTest(label=label):
                write(self.client, elf, 0o755)
                write(vrserver, elf, 0o755)
                session = self.session("blocked")["steam_session"]
                self.assertEqual(session["services"][STEAM], "invalid_elf_entry")
                self.assertEqual(session["steam_client"], "incompatible")
                self.assertEqual(
                    session["steamvr_binaries"]["vrserver"], "invalid_elf_entry"
                )
        write(self.client, executable_elf(), 0o755)
        # An instruction ending exactly at the last file-backed byte is valid.
        write(vrserver, executable_elf(entry=0x10FFC), 0o755)
        self.session("static_launch_contract_satisfied")

    def test_strict_launch_path_does_not_infer_usr_merge_alias(self) -> None:
        write(
            self.vendor / GAMESCOPE,
            b"[Service]\nExecStart=/bin/gamescope --backend openvr\n",
        )
        alias = self.base / "bin"
        alias.unlink()
        self.assertEqual(
            self.session("blocked")["steam_session"]["services"][GAMESCOPE],
            "unusable_launcher",
        )
        alias.symlink_to("usr/bin")
        self.session("static_launch_contract_satisfied")

    def test_merged_lookup_and_overlay_conflict(self) -> None:
        game = self.base / "usr/bin/gamescope"
        extra = self.base.parent / "extra-overlay"
        write(extra / "usr/bin/gamescope", game.read_bytes(), 0o755)
        game.unlink()
        graph = import_steam_launch_graph()
        session = graph.inspect_static_launch_graph(
            self.base,
            self.bundle / "target/overlay",
            additional_overlays=(("fixture_extra", extra),),
        )
        self.assertTrue(session["passed"], session)
        write(self.base / "usr/bin/monado-service", b"would require replacement", 0o755)
        report = self.session("blocked")
        self.assertEqual(report["steam_session"]["issue"], "overlay_conflict")
        self.assertGreater(report["comparison"]["overlay_conflicts"], 0)

    def test_preflight_pin_order_and_home_privacy(self) -> None:
        alias = self.base.parent / "alias"
        alias.symlink_to(self.base)
        nested = self.base / "nested"
        nested.mkdir()
        for base, bundle in (
            (alias, self.bundle),
            (f"/{self.base}", self.bundle),
            (self.base, f"{self.base}/../native"),
            (self.base, nested),
        ):
            with (
                self.subTest(base=base, bundle=bundle),
                mock.patch("frico_native.builder.verify_native_bundle") as verify,
            ):
                rc, stdout, stderr = self.cli(
                    "--check-steam-session", base=base, bundle=bundle
                )
                self.assertEqual((rc, stdout), (2, ""))
                self.assertNotIn(PRIVATE, stderr)
                verify.assert_not_called()
        with mock.patch("frico_native.builder.compare_base_rootfs") as compare:
            rc, stdout, stderr = self.cli("--check-steam-session", fixture_pins=False)
            self.assertEqual((rc, stdout), (2, ""))
            self.assertIn("valid, verified native bundle", stderr)
            compare.assert_not_called()
        home = self.base / "home"
        var_home = self.base / "var/home"
        write(
            home / "steamos/.config/systemd/user/steam.service",
            b"not an inspected unit",
        )
        write(
            var_home / "steamos/.config/systemd/user/steam.service",
            b"not an inspected unit",
        )
        scandir = os.scandir

        def forbid_home_walk(
            path: str | bytes | os.PathLike[str] | os.PathLike[bytes] | int = ".",
        ) -> object:
            if not isinstance(path, int):
                self.assertFalse(
                    any(
                        Path(os.fsdecode(path)).is_relative_to(tree)
                        for tree in (home, var_home)
                    )
                )
            return scandir(path)

        with mock.patch("os.scandir", side_effect=forbid_home_walk):
            self.session("static_launch_contract_satisfied")
        (self.base / "etc" / "alias").symlink_to(f"/home/{PRIVATE}")
        rc, stdout, stderr = self.cli("--check-steam-session")
        self.assertEqual((rc, stdout), (2, ""))
        self.assertNotIn(PRIVATE, stderr)

    def test_combined_firmware_gate_keeps_independent_status_and_inputs(self) -> None:
        stage = self.base.parent / "synthetic-stage"
        stage.mkdir(mode=0o700)
        before = [fingerprint(path) for path in (self.bundle, self.base, stage)]
        report = self.session(
            "static_launch_contract_satisfied", "--firmware-stage", str(stage)
        )
        self.assertFalse(report["firmware_stage"]["passed"])
        self.assertIn(
            "Missing firmware-manifest.json", report["firmware_stage"]["errors"][0]
        )
        self.assertEqual(
            [fingerprint(path) for path in (self.bundle, self.base, stage)], before
        )

    def test_incomplete_home_screening_stops_before_following_audit(self) -> None:
        os_release = self.base / "etc/os-release"
        original = os_release.read_bytes()
        home = self.base / "home"
        write(home / PRIVATE, original)
        os_release.unlink()
        os_release.symlink_to(f"/home/{PRIVATE}")
        stage = self.base.parent / "synthetic-stage"
        stage.mkdir(mode=0o700)
        _, rootfs, _ = import_frico_steamframe()
        with mock.patch("frico_native.base_compare.MAX_BASE_ENTRIES", 1):
            with mock.patch.object(rootfs, "audit_rootfs") as audit:
                for flags in ((), ("--firmware-stage", str(stage))):
                    rc, stdout, stderr = self.cli("--check-steam-session", *flags)
                    self.assertEqual((rc, stdout), (2, ""))
                    self.assertIn("base path screening was incomplete", stderr)
                    self.assertNotIn(PRIVATE, stderr)
                audit.assert_not_called()
            # The existing lanes still run the ordinary audit, with their old exit semantics.
            os_release.unlink()
            write(os_release, original)
            with mock.patch.object(
                rootfs, "audit_rootfs", wraps=rootfs.audit_rootfs
            ) as audit:
                rc, stdout, stderr = self.cli()
                self.assertEqual((rc, stderr), (0, ""))
                self.assertTrue(json.loads(stdout)["tree_scan_truncated"])
                rc, stdout, stderr = self.cli("--firmware-stage", str(stage))
                self.assertEqual((rc, stderr), (2, ""))
                self.assertFalse(json.loads(stdout)["firmware_stage"]["passed"])
                self.assertEqual(audit.call_count, 2)

    def test_masks_changed_aliases_and_symlink_escapes_preserve_static_contract(
        self,
    ) -> None:
        graph = import_steam_launch_graph()
        overlay = self.bundle / "target/overlay"

        # 0-byte drop-in mask neutralizes a lower-tier bad drop-in; continuations and resets work.
        write(
            self.vendor / f"{GAMESCOPE}.d/10-bad.conf",
            b"[Service]\nExecStart=\nExecStart=/usr/bin/gamescope --backend drm\n",
        )
        write(self.local / f"{GAMESCOPE}.d/10-bad.conf", b"")
        write(
            self.local / f"{GAMESCOPE}.d/20-reset.conf",
            b"[Service]\nExecStart=\nExecStart=/usr/bin/gamescope \\\n; comment\n--backend=openvr -- --backend=drm\n",
        )
        self.session("static_launch_contract_satisfied")
        (self.local / f"{GAMESCOPE}.d/10-bad.conf").unlink()
        (self.vendor / f"{GAMESCOPE}.d/10-bad.conf").unlink()
        (self.local / f"{GAMESCOPE}.d/20-reset.conf").unlink()

        # Broad drop-in directory is inconclusive.
        (self.local / "service.d").mkdir(parents=True)
        self.assertEqual(
            self.session("inconclusive")["steam_session"]["services"][GAMESCOPE],
            "unsupported_broad_dropins",
        )
        (self.local / "service.d").rmdir()

        # 0-byte unit mask blocks the service.
        write(self.local / STEAMVR, b"")
        self.assertEqual(
            self.session("blocked")["steam_session"]["services"][STEAMVR], "masked"
        )
        (self.local / STEAMVR).unlink()

        # Changed unit alias outside unit tiers is inconclusive; launcher alias to matching file passes,
        # while launcher alias to a different binary or payload link to another directory is inconclusive.
        alt_unit = self.base / "etc/custom-steamvr.service"
        write(alt_unit, (self.vendor / STEAMVR).read_bytes())
        (self.local / STEAMVR).symlink_to("/etc/custom-steamvr.service")
        self.assertEqual(
            self.session("inconclusive")["steam_session"]["services"][STEAMVR],
            "unsupported_unit_alias",
        )
        (self.local / STEAMVR).unlink()
        alt_unit.unlink()

        steam_alias = self.base / "usr/bin/steam"
        steam_alias.symlink_to("../lib/steam/steamrtarm64/steam")
        write(self.local / STEAM, b"[Service]\nExecStart=/usr/bin/steam -vrgamepadui\n")
        self.session("static_launch_contract_satisfied")
        steam_alias.unlink()
        write(steam_alias, executable_elf(), 0o755)
        self.assertEqual(
            self.session("inconclusive")["steam_session"]["services"][STEAM],
            "unsupported_launcher",
        )
        steam_alias.unlink()
        (self.local / STEAM).unlink()

        vrserver = self.base / VR_BIN / "vrserver"
        vrserver_bytes = vrserver.read_bytes()
        vrserver.unlink()
        vrserver.symlink_to("/usr/bin/gamescope")
        self.assertEqual(
            self.session("inconclusive")["steam_session"]["steamvr_binaries"][
                "vrserver"
            ],
            "unsupported_payload_link",
        )
        vrserver.unlink()
        write(vrserver, vrserver_bytes, 0o755)

        # Shebang wrapper at expected launcher path is unsupported_launcher (inconclusive).
        vrstartup = self.base / VR_BIN / "vrstartup"
        vrstartup_bytes = vrstartup.read_bytes()
        write(vrstartup, b"#!/bin/sh\nexit 0\n", 0o755)
        self.assertEqual(
            self.session("inconclusive")["steam_session"]["services"][STEAMVR],
            "unsupported_launcher",
        )
        write(vrstartup, vrstartup_bytes, 0o755)

        # Non-symlink regular file in .wants is invalid_dependency_link (blocked).
        wants_steam = self.vendor / f"{TARGET}.wants/{STEAM}"
        wants_target = os.readlink(wants_steam)
        wants_steam.unlink()
        write(wants_steam, b"[Service]\n")
        self.assertEqual(
            self.session("blocked")["steam_session"]["target"]["status"],
            "invalid_dependency_link",
        )
        wants_steam.unlink()
        wants_steam.symlink_to(wants_target)

        # Direct launch_graph checks for escaping symlink, symlink loop, private tree exclusion and runtime tree.
        (self.local / STEAMVR).symlink_to("../../../../../../etc/passwd")
        escaped = graph.inspect_static_launch_graph(self.base, overlay)
        self.assertEqual(
            (escaped["status"], escaped["services"][STEAMVR]),
            ("blocked", "escaping_symlink"),
        )
        (self.local / STEAMVR).unlink()

        (self.local / STEAMVR).symlink_to("loop.service")
        (self.local / "loop.service").symlink_to(STEAMVR)
        looped = graph.inspect_static_launch_graph(self.base, overlay)
        self.assertEqual(
            (looped["status"], looped["services"][STEAMVR]), ("blocked", "symlink_loop")
        )
        (self.local / STEAMVR).unlink()
        (self.local / "loop.service").unlink()

        (self.local / STEAMVR).symlink_to(f"/home/{PRIVATE}/steamvr.service")
        excluded = graph.inspect_static_launch_graph(self.base, overlay)
        self.assertEqual(
            (excluded["status"], excluded["services"][STEAMVR]),
            ("blocked", "excluded_path"),
        )
        (self.local / STEAMVR).unlink()

        (self.base / "run/systemd/user").mkdir(parents=True)
        runtime_tree = graph.inspect_static_launch_graph(self.base, overlay)
        self.assertEqual(
            (runtime_tree["status"], runtime_tree["issue"]),
            ("inconclusive", "runtime_unit_tree_present"),
        )
        (self.base / "run/systemd/user").rmdir()

    def test_unpaired_or_malformed_rust_engine_refuses_without_python_fallback(
        self,
    ) -> None:
        graph = import_steam_launch_graph()
        overlay = self.bundle / "target/overlay"
        with tempfile.TemporaryDirectory() as empty_prefix:
            empty_base = Path(empty_prefix) / "empty-base"
            empty_base.mkdir()
            with (
                mock.patch.dict(os.environ),
                mock.patch("sys.prefix", empty_prefix),
            ):
                os.environ.pop("FRICO_RS_BIN", None)
                for tree in (self.base, empty_base):
                    unpaired = graph.inspect_static_launch_graph(tree, overlay)
                    self.assertEqual(
                        unpaired,
                        {
                            "status": "inconclusive",
                            "passed": False,
                            "runtime_verified": False,
                            "inputs_executed": False,
                            "issue": "rust_launch_policy_unavailable",
                        },
                    )
        bad_reply = mock.Mock(returncode=0, stdout=b'{"protocol":"wrong","result":{}}')
        with mock.patch.object(graph, "run_engine", return_value=bad_reply):
            malformed = graph.inspect_static_launch_graph(self.base, overlay)
            self.assertEqual(
                (malformed["status"], malformed["issue"]),
                ("inconclusive", "rust_launch_policy_unavailable"),
            )
        with mock.patch.object(
            graph, "run_engine", side_effect=graph.EngineUnavailable()
        ):
            report = self.session("inconclusive")
            self.assertEqual(
                report["steam_session"]["issue"], "rust_launch_policy_unavailable"
            )
            rc, text, stderr = self.cli("--check-steam-session", fmt="text")
            self.assertEqual((rc, stderr), (2, ""))
            self.assertIn("rust_launch_policy_unavailable", text)
            self.assertNotIn(PRIVATE, text)
