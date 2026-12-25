# SPDX-License-Identifier: MIT
"""Offline unit tests for frico_vm.runner isolation, kernel checks, XR verification, and CLI."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import struct
import sys
import tempfile
import unittest

from frico_vm.cli import main as cli_main
from frico_vm.manifest import ARM64_IMAGE_MAGIC, DEFAULT_MANIFEST_PATH, load_manifest
from frico_vm.runner import (
    RunnerError,
    build_qemu_command,
    run_qemu_boot_probe,
)


def _make_arm64_image(size: int = 256) -> bytes:
    buf = bytearray(size)
    struct.pack_into("<Q", buf, 16, size)
    struct.pack_into("<Q", buf, 24, 1 << 1)  # LE + 4K
    buf[56:60] = ARM64_IMAGE_MAGIC
    return bytes(buf)


def _write_mock_qemu(script_path: Path, body: str) -> Path:
    script = f"#!{sys.executable}\n{body}\n"
    script_path.write_text(script, encoding="utf-8")
    script_path.chmod(0o755)
    return script_path


MOCK_QEMU_BODY = r"""
import json, os, sys, time

argv = sys.argv[1:]
append = ""
if "-append" in argv:
    append = argv[argv.index("-append") + 1]

mode = "normal"
for token in append.split():
    if token.startswith("FRICO_VM_PROBE_MODE="):
        mode = token.split("=", 1)[1]

behavior = os.environ.get("MOCK_QEMU_BEHAVIOR", "pass")
emit_xr = os.environ.get("MOCK_QEMU_XR", "0") == "1"

if behavior == "hang":
    sys.stdout.write("FRICO_VM_BOOT_START=1\n")
    sys.stdout.flush()
    time.sleep(30)
    sys.exit(0)

bash_sha = "e2c3e8bd1eff2f7b3f867a84cafb7d419ce0d4f627705d81c9bf03a92bee770f"
if behavior == "tamper_sha":
    bash_sha = "0" * 64

lines = [
    "FRICO_VM_BOOT_START=1",
    "FRICO_VM_UNAME_S=Linux",
    "FRICO_VM_UNAME_M=aarch64",
    "FRICO_VM_UNAME_R=6.12.117+deb13-arm64",
    "FRICO_VM_PROC_VERSION=Linux version 6.12.117+deb13-arm64 (debian-kernel@lists.debian.org)",
    "FRICO_VM_CPU_ARCH=8",
    "FRICO_VM_CPU_FEATURES=fp asimd atomics crc32",
    "FRICO_VM_PAGESIZE=4096",
    "FRICO_VM_LONG_BIT=64",
    "FRICO_VM_GLIBC_CONF=glibc 2.42",
    "FRICO_VM_BASH_VERSION=5.3.3(1)-release",
    "FRICO_VM_MACHTYPE=aarch64-unknown-linux-gnu",
    "FRICO_VM_OS_RELEASE_ID=arch",
    "FRICO_VM_BASH_BANNER=GNU bash, version 5.3.3(1)-release (aarch64-unknown-linux-gnu)",
    "FRICO_VM_LDSO_BANNER=ld.so (GNU libc) stable release version 2.42.",
    "FRICO_VM_LIBC_BANNER=GNU C Library (GNU libc) stable release version 2.42.",
    "FRICO_VM_BUSYBOX_BANNER=BusyBox v1.36.1-2.2 multi-call binary.",
    f"FRICO_VM_BASH_SHA256={bash_sha}",
    "FRICO_VM_LIBC_SHA256=ed2e29411d8f82e2860458d0e1f281333a98509f5d47234c9cb5d6e3f925a18e",
    "FRICO_VM_LDSO_SHA256=a814ebde7a77b799144a08d790de3d9e7defdaf6df3396131d06e89214d0c3e1",
    "FRICO_VM_BUSYBOX_SHA256=29c8eb905313f8a7cac187f827c8911d9b1a3d989f3c0bf5b777458b63a6f0e9",
    "FRICO_VM_LDD_BASH_BEGIN",
    "\tlibreadline.so.8 => /usr/lib/libreadline.so.8 (0x0000ffff0001)",
    "\tlibc.so.6 => /usr/lib/libc.so.6 (0x0000ffff0002)",
    "\t/lib/ld-linux-aarch64.so.1 => /usr/lib/ld-linux-aarch64.so.1 (0x0000ffff0003)",
    "\tlibncursesw.so.6 => /usr/lib/libncursesw.so.6 (0x0000ffff0004)",
    "FRICO_VM_LDD_BASH_END",
    "FRICO_VM_HANDSHAKE_READY",
]
sys.stdout.write("\n".join(lines) + "\n")
sys.stdout.flush()

ping = sys.stdin.readline().strip()
nonce = ping.split(" ", 1)[1] if ping.startswith("FRICO_PING ") else "missing"
if behavior == "bad_nonce":
    nonce = "wrong-nonce"

tail = [
    f"FRICO_VM_HANDSHAKE_PONG={nonce}",
    "FRICO_VM_FAIL_EXIT_RC=42",
    "FRICO_VM_FAIL_MISSING_RC=127",
]

if emit_xr:
    loader_sha = "4bcd5e266abc06e99758e73ea92512332c810be6a19bdcdb43424af99daefc23"
    if behavior == "xr_bad_loader_sha":
        loader_sha = "f" * 64

    pos_obj = {
        "loader": {"available": True, "mode": "dlopen"},
        "runtime": {
            "available": True,
            "name": "Wrong Runtime" if behavior == "xr_wrong_runtime" else "Frico Mock SteamFrame Ref",
            "version": "2.19.0",
            "negotiated_api_version": "1.1",
        },
        "hmd": {
            "available": True,
            "tracking_capabilities": {
                "orientation_tracking": True,
                "position_tracking": True,
                "hand_tracking_supported": True,
                "eye_gaze_interaction_supported": True,
                "user_presence_supported": True,
            },
        },
        "stereo_view_configuration": {
            "available": True,
            "view_count": 2,
            "views": [{"recommended_image_rect_width": 2160, "recommended_image_rect_height": 2160}],
        },
        "display_refresh_rate": {
            "extension_advertised": True,
            "query_status": "enumerated_headless",
            "supported_rates_hz": [72.0, 90.0, 120.0, 144.0],
        },
        "interaction_profile_checks": {
            "profiles": [
                {"profile": "/interaction_profiles/khr/simple_controller", "status": "accepted"},
                {"profile": "/interaction_profiles/bytedance/pico4_controller", "status": "accepted"},
                {"profile": "/interaction_profiles/valve/index_controller", "status": "accepted"},
                {"profile": "/interaction_profiles/khr/generic_controller", "status": "accepted"},
            ]
        },
        "validation_scope": {
            "privacy_and_safety": {"read_only_no_settings_changes": True},
        },
    }
    if behavior == "xr_leak_canary":
        pos_obj["leaked"] = "CANARY-SERIAL-DO-NOT-LEAK-998877"

    neg_obj = {
        "loader": {"available": True, "mode": "dlopen"},
        "runtime": {
            "available": True if behavior == "xr_bad_neg" else False,
            "enumerate_extensions_result": "XR_ERROR_RUNTIME_UNAVAILABLE",
        },
        "hmd": {"available": False},
        "display_refresh_rate": {"query_status": "skipped_no_runtime"},
    }

    tail.extend([
        "FRICO_VM_XR_ENABLED=1",
        f"FRICO_VM_XR_LOADER_SHA256={loader_sha}",
        "FRICO_VM_XR_JSONCPP_SHA256=9936f1ffec1475f25d1ee72a7732158c383a1571c0d003ba873daefdde24d411",
        "FRICO_VM_XR_LIBSTDCXX_SHA256=63b134b2792b915eaa6b50574e22fb35cd2c1e6fbcc8e4547646eb2a3a06dbd4",
        "FRICO_VM_XR_LIBGCC_SHA256=9c722d8340e2a6f02bd2f901ea547965fb0376a6720789e079983eb6baebe794",
        "FRICO_VM_XR_LIBM_SHA256=ec15fe0eff89161d7c3144337c207ceb52c6dc2b6c97968af3dd014202bd1a03",
        "FRICO_VM_XR_LIBDL_SHA256=f1769585bed03564cd2f75f490a9e2a50af479fc5f645d9920bea19727883ceb",
        "FRICO_VM_XR_LDD_LOADER_BEGIN",
        "\tlibjsoncpp.so.26 => /usr/lib/libjsoncpp.so.26",
        "\tlibstdc++.so.6 => /usr/lib/libstdc++.so.6",
        "\tlibgcc_s.so.1 => /usr/lib/libgcc_s.so.1",
        "\tlibm.so.6 => /usr/lib/libm.so.6",
        "\tlibc.so.6 => /usr/lib/libc.so.6",
        "\t/lib/ld-linux-aarch64.so.1 => /usr/lib/ld-linux-aarch64.so.1",
        "FRICO_VM_XR_LDD_LOADER_END",
        "FRICO_VM_XR_LDD_PROBE_BEGIN",
        "\tlibc.so.6 => /usr/lib/libc.so.6",
        "\t/lib/ld-linux-aarch64.so.1 => /usr/lib/ld-linux-aarch64.so.1",
        "FRICO_VM_XR_LDD_PROBE_END",
    ])
    if behavior != "xr_missing_pos_json":
        tail.append("FRICO_VM_XR_POS_JSON_BEGIN")
        tail.append("{broken json" if behavior == "xr_broken_pos_json" else json.dumps(pos_obj))
        tail.append("FRICO_VM_XR_POS_JSON_END")
    tail.append("FRICO_VM_XR_POS_RC=0")
    tail.append("FRICO_VM_XR_NEG_JSON_BEGIN")
    tail.append(json.dumps(neg_obj))
    tail.append("FRICO_VM_XR_NEG_JSON_END")
    tail.append("FRICO_VM_XR_NEG_RC=1")

result = "FAIL" if mode == "force-fail" else "PASS"
tail.extend([
    f"FRICO_VM_PROBE_MODE={mode}",
    f"FRICO_VM_RESULT={result}",
    "FRICO_VM_SHUTDOWN_REQUEST=1",
    "[    0.500000] reboot: Power down",
])
sys.stdout.write("\n".join(tail) + "\n")
sys.stdout.flush()
sys.exit(0)
"""


class RunnerTests(unittest.TestCase):
    def test_qemu_command_enforces_strict_isolation_and_gicv3(self) -> None:
        cmd = build_qemu_command(
            qemu_bin="/usr/bin/qemu-system-aarch64",
            kernel_path=Path("/tmp/k"),
            initramfs_path=Path("/tmp/i"),
        )
        self.assertIn("-nodefaults", cmd)
        self.assertIn("-nographic", cmd)
        self.assertIn("-no-reboot", cmd)
        self.assertEqual(cmd[cmd.index("-machine") + 1], "virt,gic-version=3")
        self.assertEqual(cmd[cmd.index("-nic") + 1], "none")
        self.assertEqual(cmd[cmd.index("-display") + 1], "none")
        self.assertEqual(cmd[cmd.index("-monitor") + 1], "none")
        joined = " ".join(cmd)
        for forbidden in (
            "-drive",
            "-fsdev",
            "-virtfs",
            "-netdev",
            "-usb",
            "virtio-9p",
            "virtio-net",
            "vfio",
        ):
            self.assertNotIn(forbidden, joined)

        with self.assertRaises(RunnerError):
            build_qemu_command(
                qemu_bin="q",
                kernel_path=Path("/tmp/k"),
                initramfs_path=Path("/tmp/i"),
                cpu="host",
            )
        with self.assertRaises(RunnerError):
            build_qemu_command(
                qemu_bin="q",
                kernel_path=Path("/tmp/k"),
                initramfs_path=Path("/tmp/i"),
                memory_mb=4096,
            )
        with self.assertRaises(RunnerError):
            build_qemu_command(
                qemu_bin="q",
                kernel_path=Path("/tmp/k"),
                initramfs_path=Path("/tmp/i"),
                probe_mode="evil",
            )

    def test_boot_probe_enforces_pinned_kernel_and_image_header_and_provenance(
        self,
    ) -> None:
        manifest = load_manifest(DEFAULT_MANIFEST_PATH)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            initrd = root / "initrd.cpio.gz"
            initrd.write_bytes(b"fake-initrd")
            mock_qemu = _write_mock_qemu(root / "mock-qemu", MOCK_QEMU_BODY)

            # 1. Valid ARM64 Image but NOT pinned digest -> MUST FAIL without --allow-unpinned-kernel
            unpinned_kern = root / "unpinned-Image"
            unpinned_kern.write_bytes(_make_arm64_image(size=512))
            with self.assertRaises(RunnerError) as ctx:
                run_qemu_boot_probe(
                    manifest,
                    kernel_path=unpinned_kern,
                    initramfs_path=initrd,
                    qemu_bin=str(mock_qemu),
                )
            self.assertIn("Kernel integrity check failed", str(ctx.exception))

            # 2. Invalid non-ARM64 file -> MUST FAIL EVEN WITH --allow-unpinned-kernel
            not_a_kernel = root / "not-kernel.bin"
            not_a_kernel.write_bytes(b"definitely-not-a-kernel" * 8)
            with self.assertRaises(RunnerError) as ctx2:
                run_qemu_boot_probe(
                    manifest,
                    kernel_path=not_a_kernel,
                    initramfs_path=initrd,
                    qemu_bin=str(mock_qemu),
                    allow_unpinned_kernel=True,
                )
            self.assertIn("not an ARM64 Linux Image", str(ctx2.exception))

            # 3. Valid ARM64 Image with explicit --allow-unpinned-kernel -> PASSES, marks caller_provided & kernel_pinned=False
            rep = run_qemu_boot_probe(
                manifest,
                kernel_path=unpinned_kern,
                initramfs_path=initrd,
                qemu_bin=str(mock_qemu),
                allow_unpinned_kernel=True,
                nonce="prov-nonce-1",
            )
            self.assertTrue(rep.overall_passed, rep.failures)
            self.assertFalse(rep.kernel_pinned)
            self.assertEqual(rep.initramfs_provenance, "caller_provided")
            self.assertEqual(
                rep.kernel_sha256,
                hashlib.sha256(unpinned_kern.read_bytes()).hexdigest(),
            )
            self.assertEqual(
                rep.initramfs_sha256, hashlib.sha256(initrd.read_bytes()).hexdigest()
            )

            # 4. Gzipped ARM64 Image with explicit --allow-unpinned-kernel auto-decompresses into temp dir
            gz_kern = root / "unpinned-Image.gz"
            with (
                gz_kern.open("wb") as f,
                gzip.GzipFile(filename="", mode="wb", fileobj=f, mtime=0) as gz,
            ):
                gz.write(_make_arm64_image(size=512))
            rep_gz = run_qemu_boot_probe(
                manifest,
                kernel_path=gz_kern,
                initramfs_path=initrd,
                qemu_bin=str(mock_qemu),
                allow_unpinned_kernel=True,
                nonce="prov-nonce-gz",
                workdir=root,
            )
            self.assertTrue(rep_gz.overall_passed, rep_gz.failures)
            self.assertEqual(list(root.glob("frico-vm-kern-*")), [])

    def test_mock_qemu_pass_force_fail_tamper_and_timeout(self) -> None:
        manifest = load_manifest(DEFAULT_MANIFEST_PATH)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            kern = root / "kernel"
            initrd = root / "initrd.cpio.gz"
            kern.write_bytes(_make_arm64_image(size=512))
            initrd.write_bytes(b"i")
            mock_qemu = _write_mock_qemu(root / "mock-qemu", MOCK_QEMU_BODY)

            old_beh = os.environ.get("MOCK_QEMU_BEHAVIOR")
            old_xr = os.environ.get("MOCK_QEMU_XR")
            try:
                os.environ["MOCK_QEMU_XR"] = "0"
                os.environ["MOCK_QEMU_BEHAVIOR"] = "pass"

                rep = run_qemu_boot_probe(
                    manifest,
                    kernel_path=kern,
                    initramfs_path=initrd,
                    qemu_bin=str(mock_qemu),
                    allow_unpinned_kernel=True,
                    nonce="test-nonce-1234",
                    timeout_sec=10.0,
                )
                self.assertTrue(rep.overall_passed, rep.failures)
                self.assertTrue(rep.handshake_sent)
                self.assertEqual(rep.qemu_exit_code, 0)
                self.assertFalse(rep.timed_out)
                self.assertFalse(rep.to_dict()["boot_ready"])

                fail_rep = run_qemu_boot_probe(
                    manifest,
                    kernel_path=kern,
                    initramfs_path=initrd,
                    qemu_bin=str(mock_qemu),
                    allow_unpinned_kernel=True,
                    probe_mode="force-fail",
                    nonce="test-nonce-5678",
                    timeout_sec=10.0,
                )
                self.assertFalse(fail_rep.overall_passed)
                self.assertFalse(fail_rep.checks["guest_probe_result_pass"])
                self.assertTrue(fail_rep.checks["serial_handshake"])

                os.environ["MOCK_QEMU_BEHAVIOR"] = "bad_nonce"
                bad_hs = run_qemu_boot_probe(
                    manifest,
                    kernel_path=kern,
                    initramfs_path=initrd,
                    qemu_bin=str(mock_qemu),
                    allow_unpinned_kernel=True,
                    nonce="expected-nonce",
                    timeout_sec=10.0,
                )
                self.assertFalse(bad_hs.overall_passed)
                self.assertFalse(bad_hs.checks["serial_handshake"])

                os.environ["MOCK_QEMU_BEHAVIOR"] = "tamper_sha"
                tamper_rep = run_qemu_boot_probe(
                    manifest,
                    kernel_path=kern,
                    initramfs_path=initrd,
                    qemu_bin=str(mock_qemu),
                    allow_unpinned_kernel=True,
                    nonce="sha-nonce",
                    timeout_sec=10.0,
                )
                self.assertFalse(tamper_rep.overall_passed)
                self.assertFalse(tamper_rep.checks["in_guest_binary_digests"])

                os.environ["MOCK_QEMU_BEHAVIOR"] = "hang"
                hang_rep = run_qemu_boot_probe(
                    manifest,
                    kernel_path=kern,
                    initramfs_path=initrd,
                    qemu_bin=str(mock_qemu),
                    allow_unpinned_kernel=True,
                    timeout_sec=1.0,
                )
                self.assertFalse(hang_rep.overall_passed)
                self.assertTrue(hang_rep.timed_out)
                self.assertFalse(hang_rep.checks["not_timed_out"])
            finally:
                if old_beh is None:
                    os.environ.pop("MOCK_QEMU_BEHAVIOR", None)
                else:
                    os.environ["MOCK_QEMU_BEHAVIOR"] = old_beh
                if old_xr is None:
                    os.environ.pop("MOCK_QEMU_XR", None)
                else:
                    os.environ["MOCK_QEMU_XR"] = old_xr

    def test_xr_probe_verification_pass_and_failure_modes(self) -> None:
        manifest = load_manifest(DEFAULT_MANIFEST_PATH)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            kern = root / "kernel"
            initrd = root / "initrd.cpio.gz"
            kern.write_bytes(_make_arm64_image(size=512))
            initrd.write_bytes(b"i")
            mock_qemu = _write_mock_qemu(root / "mock-qemu", MOCK_QEMU_BODY)

            old_beh = os.environ.get("MOCK_QEMU_BEHAVIOR")
            old_xr = os.environ.get("MOCK_QEMU_XR")
            try:
                os.environ["MOCK_QEMU_XR"] = "1"
                os.environ["MOCK_QEMU_BEHAVIOR"] = "pass"
                ok = run_qemu_boot_probe(
                    manifest,
                    kernel_path=kern,
                    initramfs_path=initrd,
                    qemu_bin=str(mock_qemu),
                    allow_unpinned_kernel=True,
                    expect_xr=True,
                    nonce="xr-ok-1",
                )
                self.assertTrue(ok.overall_passed, ok.failures)
                self.assertIsNotNone(ok.xr_positive_report)
                self.assertIsNotNone(ok.xr_negative_report)
                assert ok.xr_positive_report is not None
                self.assertEqual(
                    ok.xr_positive_report["runtime"]["name"],
                    "Frico Mock SteamFrame Ref",
                )

                failure_cases = [
                    ("xr_missing_pos_json", "xr_probe_positive_json"),
                    ("xr_broken_pos_json", "xr_probe_positive_json"),
                    ("xr_wrong_runtime", "xr_probe_positive_json"),
                    ("xr_bad_neg", "xr_probe_negative_no_runtime"),
                    ("xr_leak_canary", "xr_probe_privacy_canaries"),
                    ("xr_bad_loader_sha", "xr_loader_digests"),
                ]
                for beh, expected_failed_check in failure_cases:
                    os.environ["MOCK_QEMU_BEHAVIOR"] = beh
                    rep = run_qemu_boot_probe(
                        manifest,
                        kernel_path=kern,
                        initramfs_path=initrd,
                        qemu_bin=str(mock_qemu),
                        allow_unpinned_kernel=True,
                        expect_xr=True,
                        nonce=f"xr-{beh}",
                    )
                    self.assertFalse(rep.overall_passed, f"{beh} should have failed")
                    self.assertFalse(
                        rep.checks[expected_failed_check],
                        f"{beh} expected check {expected_failed_check} to fail, checks={rep.checks}",
                    )
            finally:
                if old_beh is None:
                    os.environ.pop("MOCK_QEMU_BEHAVIOR", None)
                else:
                    os.environ["MOCK_QEMU_BEHAVIOR"] = old_beh
                if old_xr is None:
                    os.environ.pop("MOCK_QEMU_XR", None)
                else:
                    os.environ["MOCK_QEMU_XR"] = old_xr

    def test_cli_manifest_and_boot_probe_provenance(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main(["manifest", "--format", "json"])
        self.assertEqual(rc, 0)
        parsed = json.loads(buf.getvalue())
        self.assertEqual(parsed["name"], "holo-core-aarch64-preview-mash-20251118.3")
        self.assertIn("phoenix-7.2-15", parsed["alternate_kernels"])
        self.assertIn("xr_profile", parsed)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            kern = root / "kernel"
            initrd = root / "initrd.cpio.gz"
            kern.write_bytes(_make_arm64_image(size=512))
            initrd.write_bytes(b"i")
            mock_qemu = _write_mock_qemu(root / "mock-qemu", MOCK_QEMU_BODY)

            # Without --allow-unpinned-kernel, unpinned kernel is rejected cleanly (rc=1, no traceback)
            err_buf = io.StringIO()
            with redirect_stderr(err_buf):
                rc_refused = cli_main(
                    [
                        "boot-probe",
                        "--kernel",
                        str(kern),
                        "--initramfs",
                        str(initrd),
                        "--qemu-bin",
                        str(mock_qemu),
                    ]
                )
            self.assertEqual(rc_refused, 1)
            self.assertIn("error:", err_buf.getvalue())
            self.assertNotIn("Traceback", err_buf.getvalue())

            # With --allow-unpinned-kernel, valid ARM64 Image passes and marks caller_provided
            buf2 = io.StringIO()
            with redirect_stdout(buf2):
                rc2 = cli_main(
                    [
                        "boot-probe",
                        "--kernel",
                        str(kern),
                        "--initramfs",
                        str(initrd),
                        "--qemu-bin",
                        str(mock_qemu),
                        "--allow-unpinned-kernel",
                        "--format",
                        "json",
                    ]
                )
            self.assertEqual(rc2, 0)
            out = json.loads(buf2.getvalue())
            self.assertTrue(out["overall_passed"])
            self.assertFalse(out["boot_ready"])
            self.assertFalse(out["kernel_pinned"])
            self.assertEqual(out["initramfs_provenance"], "caller_provided")

            buf3 = io.StringIO()
            with redirect_stdout(buf3):
                rc3 = cli_main(
                    [
                        "boot-probe",
                        "--kernel",
                        str(kern),
                        "--initramfs",
                        str(initrd),
                        "--qemu-bin",
                        str(mock_qemu),
                        "--allow-unpinned-kernel",
                        "--probe-mode",
                        "force-fail",
                        "--format",
                        "json",
                    ]
                )
            self.assertEqual(rc3, 2)
            out3 = json.loads(buf3.getvalue())
            self.assertFalse(out3["overall_passed"])


if __name__ == "__main__":
    unittest.main()
