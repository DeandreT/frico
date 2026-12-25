# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Offline tests for the opt-in Stage 1 ARM64 PipeWire 1:1.6.8 IPC diagnostic."""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
from pathlib import Path
import struct
import tempfile
from typing import Any
import unittest
from unittest.mock import patch

import check_audio_stack as audio

_ = (
    audio.REPO_ROOT
)  # Ensures sibling src roots are on sys.path before internal imports.

from _frico_audio_ipc import (
    IPC_NETWORK_PINS_REL,
    IPC_QUANTUM_CONF_REL,
    IPC_READBACK_BINARIES,
    IPC_REQUIRED_PACKAGES,
    ExtractPinnedMembers,
    _load_reused_network_pins,
    build_ipc_sandbox_command,
    verify_pipewire_ipc,
)
from _frico_audio_packages import normalize_audio_foss_licenses
from _frico_audio_probe import ProbeBuildInfo


def _aarch64_elf_stub() -> bytes:
    header = bytearray(64)
    header[0:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<HHI", header, 16, 3, 183, 1)
    return bytes(header)


def _positive_stdout(**overrides: str) -> str:
    fields: dict[str, str] = {
        "pipewire_library_version": "1.6.8",
        "scenario": "stereo-transfer",
        "verdict": "pass",
        "unprivileged_uid": "1000",
        "default_sink_ports": "0",
        "format": "F32LE",
        "rate": "48000",
        "channels": "2",
        "positions": "FL,FR",
        "requested_latency_frames": "256",
        "requested_target_frames": "4096",
        "observed_min_quantum": "1024",
        "observed_max_quantum": "1024",
        "producer_min_quantum": "1024",
        "pico4_min_quantum_enforced": "true",
        "start_frame": "1024",
        "priming_frames": "2048",
        "verified_frames": "4096",
        "left_samples": "4096",
        "right_samples": "4096",
        "producer_frames_sent": "6144",
        "left_sha256": "a" * 64,
        "right_sha256": "b" * 64,
        "independent_digests_verified": "true",
        "consumer_exit_code": "0",
        "producer_exit_code": "0",
        "daemon_exit_code": "0",
        "daemon_clean_exit": "true",
        "producer_clean_exit": "true",
        "socket_cleaned": "true",
        "clean_teardown": "true",
    }
    fields.update(overrides)
    return "".join(f"{k}={v}\n" for k, v in fields.items())


def _control_stdout(scenario: str, consumer_error: str, **overrides: str) -> str:
    fields: dict[str, str] = {
        "pipewire_library_version": "1.6.8",
        "scenario": scenario,
        "verdict": "pass",
        "control_refused": "true",
        "consumer_error": consumer_error,
        "consumer_exit_code": "31",
        "verified_frames": "0",
        "clean_teardown": "true",
    }
    if scenario == "missing-server":
        fields["producer_error"] = "missing_server"
        fields["producer_exit_code"] = "31"
    else:
        fields["producer_exit_code"] = "0"
        fields["daemon_exit_code"] = "0"
        fields["daemon_clean_exit"] = "true"
        fields["producer_clean_exit"] = "true"
        fields["socket_cleaned"] = "true"
    fields.update(overrides)
    return "".join(f"{k}={v}\n" for k, v in fields.items())


class TestAudioPipeWireIpc(unittest.TestCase):
    def setUp(self) -> None:
        scratch = tempfile.TemporaryDirectory(prefix="frico-audio-ipc-test-")
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)

    def _prepare_fake_inputs(
        self,
    ) -> tuple[Path, Path, dict[str, Any], dict[str, bytes]]:
        pkg_dir = self.root / "pkgs"
        work_dir = self.root / "work"
        pkg_dir.mkdir(mode=0o700)
        work_dir.mkdir(mode=0o700)
        elf = _aarch64_elf_stub()
        quantum_conf = (
            b"context.properties = {\n    default.clock.min-quantum = 1024\n}\n"
        )
        staged_payloads = {
            **{rel: elf for rel in IPC_READBACK_BINARIES},
            IPC_QUANTUM_CONF_REL: quantum_conf,
        }
        pkgs = []
        for name in IPC_REQUIRED_PACKAGES:
            fname = f"{name}-1.0-aarch64.pkg.tar.zst"
            body = f"pkg:{name}".encode()
            (pkg_dir / fname).write_bytes(body)
            pkgs.append(
                {
                    "pkgname": name,
                    "filename": fname,
                    "sha256": hashlib.sha256(body).hexdigest(),
                }
            )
        pins: dict[str, Any] = {
            "abi_contract": {"required_pipewire_library_version": "1.6.8"},
            "packages": pkgs,
            "expected_member_digests": {
                "usr/lib/libpipewire-0.3.so.0.1608.0": {
                    "sha256": hashlib.sha256(elf).hexdigest(),
                    "require_aarch64_elf": True,
                },
                IPC_QUANTUM_CONF_REL: {
                    "sha256": hashlib.sha256(quantum_conf).hexdigest(),
                    "require_aarch64_elf": False,
                },
            },
        }
        return pkg_dir, work_dir, pins, staged_payloads

    def _fake_extractor(
        self,
        staged_payloads: dict[str, bytes],
        *,
        inject_alsa_dir: bool = False,
    ) -> ExtractPinnedMembers:
        def extract(
            _pkg_path: Path,
            _expected_sha256: str,
            root: Path,
            /,
            *,
            only_prefixes: tuple[str, ...] = (),
            only_exact: frozenset[str] = frozenset(),
            expected_member_digests: dict[str, dict[str, Any]] | None = None,
        ) -> dict[str, str]:
            del only_prefixes, only_exact, expected_member_digests
            for rel, data in staged_payloads.items():
                target = root / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(data)
            (root / "usr/lib/pipewire-0.3").mkdir(parents=True, exist_ok=True)
            (root / "usr/lib/spa-0.2/support").mkdir(parents=True, exist_ok=True)
            if inject_alsa_dir:
                (root / "usr/lib/spa-0.2/alsa").mkdir(parents=True, exist_ok=True)
            return {}

        return extract

    def _fake_compile(self, out_bin: Path, _cache: Path) -> ProbeBuildInfo:
        out_bin.parent.mkdir(parents=True, exist_ok=True)
        out_bin.write_bytes(_aarch64_elf_stub())
        out_bin.chmod(0o755)
        return {"compiler": "synthetic", "elf": {"arch": "aarch64", "bits": 64}}

    def _fake_host_tools(self) -> tuple[Path, Path]:
        bwrap = self.root / "bwrap"
        qemu = self.root / "qemu-aarch64"
        for tool in (bwrap, qemu):
            tool.write_bytes(b"#!/bin/sh\n")
            tool.chmod(0o700)
        return bwrap, qemu

    def test_ipc_sandbox_command_is_network_free_device_free_and_excludes_alsa(
        self,
    ) -> None:
        arm64_root = self.root / "arm64root"
        cmd = build_ipc_sandbox_command(
            arm64_root,
            "stereo-transfer",
            qemu_bin=Path("/usr/bin/qemu-aarch64"),
            bwrap_bin=Path("/usr/bin/bwrap"),
            host_binds=["/usr/bin/qemu-aarch64"],
            target_frames=4096,
        )
        self.assertEqual(cmd[0], "/usr/bin/bwrap")
        self.assertIn("--unshare-all", cmd)
        self.assertIn("--die-with-parent", cmd)
        self.assertIn("--clearenv", cmd)
        joined = " ".join(cmd)
        self.assertIn("--tmpfs /dev/shm", joined)
        self.assertIn("--tmpfs /run", joined)
        self.assertIn("--setenv XDG_CONFIG_HOME /tmp/empty-xdg", joined)
        self.assertIn("--ipc-supervisor stereo-transfer", joined)
        for forbidden in (
            "/dev/snd",
            "/dev/dri",
            "/dev/kvm",
            "overpressure-spa-alsa",
            "wireplumber",
            "/run/user",
        ):
            self.assertNotIn(forbidden, joined)

    def test_verify_pipewire_ipc_accepts_valid_rust_receipts_and_is_path_free(
        self,
    ) -> None:
        pkg_dir, work_dir, pins, payloads = self._prepare_fake_inputs()
        bwrap, qemu = self._fake_host_tools()
        seen_scenarios: list[str] = []

        def run_scenario(cmd: list[str], *, timeout_s: int) -> tuple[int, str, str]:
            del timeout_s
            scenario = cmd[cmd.index("--ipc-supervisor") + 1]
            seen_scenarios.append(scenario)
            if scenario == "stereo-transfer":
                return 0, _positive_stdout(), ""
            if scenario == "missing-server":
                return 0, _control_stdout("missing-server", "missing_server"), ""
            if scenario == "channel-swap":
                return 0, _control_stdout("channel-swap", "channel_swap"), ""
            if scenario == "missing-channel":
                return (
                    0,
                    _control_stdout("missing-channel", "missing_right_channel"),
                    "",
                )
            raise AssertionError(f"unexpected scenario {scenario}")

        report = verify_pipewire_ipc(
            pkg_dir,
            work_dir,
            load_resolved_pins=lambda: pins,
            discover_qemu_host_binds=lambda _q: [str(qemu)],
            extract_pinned_members=self._fake_extractor(payloads),
            compile_arm64_probe=self._fake_compile,
            run_scenario=run_scenario,
            bwrap_bin=bwrap,
            qemu_bin=qemu,
        )
        self.assertEqual(
            seen_scenarios,
            ["stereo-transfer", "missing-server", "channel-swap", "missing-channel"],
        )
        self.assertTrue(report["passed"])
        self.assertFalse(report["wireplumber_tested"])
        self.assertFalse(report["hardware_audio_tested"])
        self.assertFalse(report["media_files_generated"])
        self.assertEqual(report["positive_transfer"]["verified_frames"], 4096)
        self.assertTrue(report["positive_transfer"]["pico4_min_quantum_enforced"])
        self.assertEqual(list(work_dir.iterdir()), [])
        serialized = json.dumps(report)
        self.assertNotIn(str(self.root), serialized)
        self.assertNotIn(str(pkg_dir), serialized)
        self.assertNotIn(str(work_dir), serialized)

    def test_verify_pipewire_ipc_refuses_bad_inputs_readback_and_weak_receipts(
        self,
    ) -> None:
        pkg_dir, work_dir, pins, payloads = self._prepare_fake_inputs()
        bwrap, qemu = self._fake_host_tools()

        # 1. Target window bounds enforced early across all edges (no clamping/overflow)
        for bad_frames in (0, -1, 2048, 4095, 65537, 262144, 1 << 64):
            with (
                self.subTest(bad_frames=bad_frames),
                self.assertRaisesRegex(
                    audio.AudioDiagError,
                    r"target_frames must be an integer in \[4096, 65536\]",
                ),
            ):
                verify_pipewire_ipc(
                    pkg_dir,
                    work_dir,
                    target_frames=bad_frames,
                    load_resolved_pins=lambda: pins,
                    discover_qemu_host_binds=lambda _q: [],
                    extract_pinned_members=self._fake_extractor(payloads),
                    compile_arm64_probe=self._fake_compile,
                    bwrap_bin=bwrap,
                    qemu_bin=qemu,
                )
            with (
                self.subTest(cmd_bad_frames=bad_frames),
                self.assertRaisesRegex(
                    audio.AudioDiagError,
                    r"target_frames must be an integer in \[4096, 65536\]",
                ),
            ):
                build_ipc_sandbox_command(
                    self.root,
                    "stereo-transfer",
                    host_binds=[],
                    target_frames=bad_frames,
                )

        # 2. Symlinked work_dir refused
        sym_work = self.root / "sym-work"
        sym_work.symlink_to(work_dir)
        with self.assertRaises(audio.AudioDiagError):
            verify_pipewire_ipc(
                pkg_dir,
                sym_work,
                load_resolved_pins=lambda: pins,
                discover_qemu_host_binds=lambda _q: [],
                extract_pinned_members=self._fake_extractor(payloads),
                compile_arm64_probe=self._fake_compile,
                bwrap_bin=bwrap,
                qemu_bin=qemu,
            )

        # 3. Unexpected SPA-ALSA directory in Stage 1 root refused
        with self.assertRaisesRegex(
            audio.AudioDiagError, "unexpectedly contains SPA-ALSA"
        ):
            verify_pipewire_ipc(
                pkg_dir,
                work_dir,
                load_resolved_pins=lambda: pins,
                discover_qemu_host_binds=lambda _q: [str(qemu)],
                extract_pinned_members=self._fake_extractor(
                    payloads, inject_alsa_dir=True
                ),
                compile_arm64_probe=self._fake_compile,
                bwrap_bin=bwrap,
                qemu_bin=qemu,
            )
        self.assertEqual(list(work_dir.iterdir()), [])

        # 4. Tampered 51-pico4-quantum.conf readback refused
        tampered = {**payloads, IPC_QUANTUM_CONF_REL: b"context.properties = {}\n"}
        with self.assertRaisesRegex(
            audio.AudioDiagError, "Runtime readback pin mismatch"
        ):
            verify_pipewire_ipc(
                pkg_dir,
                work_dir,
                load_resolved_pins=lambda: pins,
                discover_qemu_host_binds=lambda _q: [str(qemu)],
                extract_pinned_members=self._fake_extractor(tampered),
                compile_arm64_probe=self._fake_compile,
                bwrap_bin=bwrap,
                qemu_bin=qemu,
            )

        # 5. Weak / failing Rust receipts rejected by strict parser
        bad_cases: tuple[tuple[str, str], ...] = (
            (
                "short_window",
                _positive_stdout(
                    verified_frames="2048", left_samples="2048", right_samples="2048"
                ),
            ),
            ("mismatched_target", _positive_stdout(requested_target_frames="8192")),
            ("nonzero_consumer_exit", _positive_stdout(consumer_exit_code="1")),
            ("nonzero_producer_exit", _positive_stdout(producer_exit_code="15")),
            ("nonzero_daemon_exit", _positive_stdout(daemon_exit_code="137")),
            ("quantum_below_1024", _positive_stdout(observed_min_quantum="256")),
            ("identical_lr_digest", _positive_stdout(right_sha256="a" * 64)),
            ("default_sink_present", _positive_stdout(default_sink_ports="2")),
            ("dirty_teardown", _positive_stdout(clean_teardown="false")),
            ("wrong_pw_version", _positive_stdout(pipewire_library_version="1.4.9")),
        )
        for label, bad_pos in bad_cases:

            def fixed_runner(
                _cmd: list[str], *, timeout_s: int, out: str = bad_pos
            ) -> tuple[int, str, str]:
                del timeout_s
                return 0, out, ""

            with self.subTest(case=label), self.assertRaises(audio.AudioDiagError):
                verify_pipewire_ipc(
                    pkg_dir,
                    work_dir,
                    load_resolved_pins=lambda: pins,
                    discover_qemu_host_binds=lambda _q: [str(qemu)],
                    extract_pinned_members=self._fake_extractor(payloads),
                    compile_arm64_probe=self._fake_compile,
                    run_scenario=fixed_runner,
                    bwrap_bin=bwrap,
                    qemu_bin=qemu,
                )

        # 6. Receipt reporting 4096 when 8192 frames were requested is rejected
        def short_for_8192(_cmd: list[str], *, timeout_s: int) -> tuple[int, str, str]:
            del timeout_s
            return 0, _positive_stdout(), ""

        with self.assertRaises(audio.AudioDiagError):
            verify_pipewire_ipc(
                pkg_dir,
                work_dir,
                target_frames=8192,
                load_resolved_pins=lambda: pins,
                discover_qemu_host_binds=lambda _q: [str(qemu)],
                extract_pinned_members=self._fake_extractor(payloads),
                compile_arm64_probe=self._fake_compile,
                run_scenario=short_for_8192,
                bwrap_bin=bwrap,
                qemu_bin=qemu,
            )

        # 7. Negative control with signaled/unexpected consumer or daemon exit code is rejected
        for ctrl_label, bad_ms, bad_cs in (
            (
                "missing_server_wrong_exit",
                _control_stdout(
                    "missing-server", "missing_server", consumer_exit_code="137"
                ),
                _control_stdout("channel-swap", "channel_swap"),
            ),
            (
                "channel_swap_dirty_daemon_exit",
                _control_stdout("missing-server", "missing_server"),
                _control_stdout("channel-swap", "channel_swap", daemon_exit_code="15"),
            ),
        ):

            def ctrl_runner(
                cmd: list[str],
                *,
                timeout_s: int,
                ms_out: str = bad_ms,
                cs_out: str = bad_cs,
            ) -> tuple[int, str, str]:
                del timeout_s
                scenario = cmd[cmd.index("--ipc-supervisor") + 1]
                if scenario == "stereo-transfer":
                    return 0, _positive_stdout(), ""
                if scenario == "missing-server":
                    return 0, ms_out, ""
                if scenario == "channel-swap":
                    return 0, cs_out, ""
                return (
                    0,
                    _control_stdout("missing-channel", "missing_right_channel"),
                    "",
                )

            with self.subTest(case=ctrl_label), self.assertRaises(audio.AudioDiagError):
                verify_pipewire_ipc(
                    pkg_dir,
                    work_dir,
                    load_resolved_pins=lambda: pins,
                    discover_qemu_host_binds=lambda _q: [str(qemu)],
                    extract_pinned_members=self._fake_extractor(payloads),
                    compile_arm64_probe=self._fake_compile,
                    run_scenario=ctrl_runner,
                    bwrap_bin=bwrap,
                    qemu_bin=qemu,
                )

        # 8. CLI rejects --target-frames 262144 early with status 1
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            rc = audio.main(
                [
                    "verify-ipc",
                    "--pkg-dir",
                    str(pkg_dir),
                    "--work-dir",
                    str(work_dir),
                    "--target-frames",
                    "262144",
                    "--format",
                    "json",
                ]
            )
        self.assertEqual(rc, 1)
        self.assertIn("4096, 65536", stderr.getvalue())

    def test_cli_verify_ipc_dispatches_cleanly(self) -> None:
        sample = {
            "schema_version": 1,
            "passed": True,
            "positive_transfer": {
                "format": "F32LE",
                "rate": 48000,
                "channels": 2,
                "positions": ["FL", "FR"],
                "requested_latency_frames": 256,
                "observed_min_quantum": 1024,
                "observed_max_quantum": 1024,
                "pico4_min_quantum_enforced": True,
                "start_frame": 0,
                "verified_frames": 4096,
                "left_samples": 4096,
                "right_samples": 4096,
                "left_sha256": "a" * 64,
                "right_sha256": "b" * 64,
            },
            "negative_controls": {
                "missing_server": {"refused": True},
                "channel_swap": {"refused": True},
                "missing_channel": {"refused": True},
            },
        }
        for fmt in ("json", "text"):
            stdout, stderr = io.StringIO(), io.StringIO()
            with (
                patch.object(
                    audio, "verify_pipewire_ipc", return_value=sample
                ) as mock_ipc,
                contextlib.redirect_stdout(stdout),
                contextlib.redirect_stderr(stderr),
            ):
                rc = audio.main(
                    [
                        "verify-ipc",
                        "--pkg-dir",
                        str(self.root),
                        "--work-dir",
                        str(self.root),
                        "--format",
                        fmt,
                    ]
                )
            self.assertEqual(rc, 0)
            self.assertEqual(stderr.getvalue(), "")
            mock_ipc.assert_called_once_with(self.root, self.root, target_frames=4096)
            if fmt == "json":
                self.assertEqual(json.loads(stdout.getvalue()), sample)
            else:
                self.assertIn(
                    "PipeWire IPC Stereo Verification: PASS", stdout.getvalue()
                )

    def test_reused_network_pins_and_pcre2_license_normalization(self) -> None:
        reused = _load_reused_network_pins(IPC_NETWORK_PINS_REL)
        self.assertEqual(set(reused.keys()), {"glib2", "pcre2"})
        self.assertEqual(
            reused["glib2"]["filename"], "glib2-2.86.1-1-aarch64.pkg.tar.zst"
        )
        self.assertEqual(
            reused["pcre2"]["filename"], "pcre2-10.47-1-aarch64.pkg.tar.zst"
        )
        self.assertEqual(
            normalize_audio_foss_licenses(["BSD-3-Clause WITH PCRE2-exception"]),
            ["BSD-3-Clause"],
        )


if __name__ == "__main__":
    unittest.main()
