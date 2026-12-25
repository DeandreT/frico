# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Offline tests for the static ARM64 Gamescope PID 1 adapter and console parity."""

from __future__ import annotations

import gzip
import importlib.util
import os
from pathlib import Path
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from frico_vm import _guest_gamescope_init as init_mod
from frico_vm import guest_gamescope as smoke
from frico_vm._guest_gamescope_init import (
    GuestGamescopeInitError,
    build_guest_gamescope_init,
    validate_init_elf,
)
from frico_vm.manifest import (
    ELF_CLASS_64,
    ELF_DATA_LSB,
    ELF_MACHINE_AARCH64,
    ELF_MAGIC,
)

if __package__:
    from . import test_guest_gamescope as _gamescope_tests
    from . import test_initramfs as _initramfs_tests
else:
    import test_guest_gamescope as _gamescope_tests
    import test_initramfs as _initramfs_tests

_HAS_PILLOW = importlib.util.find_spec("PIL") is not None

INIT_ERROR_CODES = (
    "devtmpfs",
    "guest_shm_directory",
    "guest_posix_shm",
    "proc",
    "runtime_tmpfs",
    "temp_tmpfs",
    "hostname",
    "unexpected_gpu_or_kvm",
    "guest_swap",
    "inspect_guest_links",
    "active_guest_link",
    "inspect_guest_addresses",
    "configured_guest_ip",
    "missing_guest_udmabuf",
    "stock_udmabuf_permissions",
    "incorrect_guest_node_policy",
    "runtime_dirs",
    "x11_socket_directory",
    "private_runtime_permissions",
    "wrong_identity",
)


def _synthetic_static_elf() -> bytes:
    image = bytearray(128)
    image[0:4] = ELF_MAGIC
    image[4] = ELF_CLASS_64
    image[5] = ELF_DATA_LSB
    image[6] = 1
    struct.pack_into(
        "<HHIQQQIHHHHHH",
        image,
        16,
        2,
        ELF_MACHINE_AARCH64,
        1,
        0x400000,
        64,
        0,
        0,
        64,
        56,
        1,
        0,
        0,
        0,
    )
    struct.pack_into(
        "<IIQQQQQQ", image, 64, 1, 5, 0, 0x400000, 0x400000, 128, 128, 4096
    )
    return bytes(image)


def _assemble_with_fake_runtime(
    scratch: Path,
    *,
    guest_run: bytes | None = None,
    guest_scripts: dict[str, bytes] | None = None,
) -> Path:
    raw = b"synthetic kernel"
    kernel = SimpleNamespace(
        filename="kernel.gz",
        decompressed_size=len(raw),
        decompressed_sha256=smoke.sha256(raw),
    )
    pins: dict[str, dict[str, str]] = {"expected_members": {}, "runtime_links": {}}

    def runtime_members(
        _path: Path,
        _pin: dict[str, object],
        initrd: smoke.Initrd,
        _expected: dict[str, str],
    ) -> set[str]:
        for name in (
            "usr/share/vulkan/icd.d/lvp_icd.json",
            "usr/share/X11/xkb",
            "usr/share/xkeyboard-config-2/rules/evdev",
            "usr/share/X11/app-defaults/XLogo",
        ):
            initrd.file(name, b"")
        return set()

    (scratch / "pinned").mkdir(parents=True, exist_ok=True)
    (scratch / "pinned" / kernel.filename).write_bytes(gzip.compress(raw))
    with patch.object(smoke, "extract_package", side_effect=runtime_members):
        return smoke.assemble(
            scratch,
            pins,
            [{"filename": "inert"}],
            kernel,
            guest_run=guest_run,
            guest_scripts=guest_scripts,
        )


class GuestGamescopeInitTests(unittest.TestCase):
    def test_no_shell_init_fallback_remains(self) -> None:
        source_path = Path(smoke.__file__)
        self.assertFalse(source_path.with_name("guest_gamescope_init.sh").exists())
        self.assertNotIn(
            "guest_gamescope_init.sh", source_path.read_text(encoding="utf-8")
        )

    def test_validate_init_elf_accepts_static_and_rejects_invalid_headers(self) -> None:
        valid = _synthetic_static_elf()
        validate_init_elf(valid)

        # Foreign arch (x86_64=62), ET_DYN (3), PT_DYNAMIC (2), PT_INTERP (3),
        # non-exec load flags (4), unaligned entry (121)
        for offset, value in ((18, 62), (16, 3), (64, 2), (64, 3), (68, 4), (24, 121)):
            mutated = bytearray(valid)
            mutated[offset] = value
            with (
                self.subTest(offset=offset, value=value),
                self.assertRaises(GuestGamescopeInitError) as raised,
            ):
                validate_init_elf(bytes(mutated))
            self.assertEqual(raised.exception.code, "guest_init_not_static_aarch64")

        for bad in (
            b"#!/bin/sh\n",
            b"",
            valid + b"\0" * (init_mod._MAX_INIT_BYTES + 1),
        ):
            with self.assertRaises(GuestGamescopeInitError) as raised:
                validate_init_elf(bad)
            self.assertEqual(raised.exception.code, "guest_init_not_static_aarch64")

    def test_builder_errors_timeout_symlink_and_smoke_error_mapping(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            scratch = Path(tmp)

            # Missing cargo fails with fixed public code.
            with (
                patch.object(init_mod.shutil, "which", return_value=None),
                self.assertRaises(GuestGamescopeInitError) as raised,
            ):
                build_guest_gamescope_init(scratch)
            self.assertEqual(raised.exception.code, "missing_cargo")
            self.assertEqual(list(scratch.iterdir()), [])

            # Non-zero Cargo exit fails with fixed code and cleans private temp build dir.
            fake_fail = scratch / "cargo-fail"
            fake_fail.write_text(
                "#!/bin/sh\necho /secret/host/path >&2\nexit 1\n", encoding="utf-8"
            )
            fake_fail.chmod(0o700)
            with (
                patch.object(init_mod.shutil, "which", return_value=str(fake_fail)),
                self.assertRaises(GuestGamescopeInitError) as raised,
            ):
                build_guest_gamescope_init(scratch)
            self.assertEqual(raised.exception.code, "guest_init_build_failed")
            self.assertEqual([p.name for p in scratch.iterdir()], ["cargo-fail"])

            # Timeout reaps process group and cleans temp dir.
            fake_slow = scratch / "cargo-slow"
            fake_slow.write_text(
                f"#!{sys.executable}\nimport time\ntime.sleep(30)\n", encoding="utf-8"
            )
            fake_slow.chmod(0o700)
            with (
                patch.object(init_mod.shutil, "which", return_value=str(fake_slow)),
                patch.object(init_mod, "_BUILD_TIMEOUT", 0.2),
                self.assertRaises(GuestGamescopeInitError) as raised,
            ):
                build_guest_gamescope_init(scratch)
            self.assertEqual(raised.exception.code, "guest_init_build_timeout")
            self.assertEqual(
                sorted(p.name for p in scratch.iterdir()), ["cargo-fail", "cargo-slow"]
            )

            # Symlinked output artifact is rejected via O_NOFOLLOW.
            fake_link = scratch / "cargo-link"
            fake_link.write_text(
                f"#!{sys.executable}\n"
                "import os, pathlib, sys\n"
                "target = pathlib.Path(sys.argv[sys.argv.index('--target-dir') + 1])\n"
                "out = target / 'aarch64-unknown-linux-musl/release/guest-gamescope-init'\n"
                "out.parent.mkdir(parents=True, exist_ok=True)\n"
                "real = out.with_name('real-bin')\n"
                "real.write_bytes(b'not-followed')\n"
                "os.symlink(real, out)\n",
                encoding="utf-8",
            )
            fake_link.chmod(0o700)
            with (
                patch.object(init_mod.shutil, "which", return_value=str(fake_link)),
                self.assertRaises(GuestGamescopeInitError) as raised,
            ):
                build_guest_gamescope_init(scratch)
            self.assertEqual(raised.exception.code, "guest_init_not_regular")

            # assemble() maps GuestGamescopeInitError to fixed SmokeError code without leaking details.
            stage = scratch / "stage"
            stage.mkdir()
            with (
                patch.object(
                    smoke,
                    "build_guest_gamescope_init",
                    side_effect=GuestGamescopeInitError(
                        "guest_init_build_failed", "/private/host/stderr"
                    ),
                ),
                self.assertRaisesRegex(smoke.SmokeError, "^guest_init_build_failed$"),
            ):
                _assemble_with_fake_runtime(stage, guest_run=b"inert-run")
            self.assertFalse((stage / "guest").exists())

    def test_real_compiled_arm64_init_binary_assemble_and_qemu_guard(self) -> None:
        if os.environ.get("FRICO_GAMESCOPE_INIT_BUILD_TEST") != "1":
            self.skipTest("FRICO_GAMESCOPE_INIT_BUILD_TEST not enabled")
        with tempfile.TemporaryDirectory() as tmp:
            scratch = Path(tmp)
            init_bytes = build_guest_gamescope_init(scratch)
            self.assertEqual(list(scratch.iterdir()), [])
            validate_init_elf(init_bytes)
            # No host repo paths embedded in the compiled release binary.
            self.assertNotIn(str(smoke.REPO).encode(), init_bytes)

            guest = _assemble_with_fake_runtime(scratch, guest_run=b"inert-run")
            parsed = _initramfs_tests._parse_cpio_newc(
                gzip.decompress((guest / "initrd.gz").read_bytes())
            )
            self.assertEqual(parsed["init"][0], stat.S_IFREG | 0o755)
            self.assertEqual(parsed["init"][1], init_bytes)
            self.assertEqual(parsed["guest-run"][0], stat.S_IFREG | 0o755)
            self.assertEqual(parsed["guest-run"][1], b"inert-run")

            qemu = shutil.which("qemu-aarch64", path="/usr/bin:/bin")
            self.assertIsNotNone(
                qemu, "qemu-aarch64 is required for ARM64 execution check"
            )
            assert qemu is not None
            binary = scratch / "guest-gamescope-init"
            binary.write_bytes(init_bytes)
            binary.chmod(0o700)
            result = subprocess.run(
                [qemu, str(binary)],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=10,
                check=False,
            )
            self.assertEqual(result.returncode, 1)
            self.assertEqual(result.stdout, b"")
            self.assertEqual(result.stderr, b"")

    @unittest.skipUnless(
        _HAS_PILLOW, "Pillow is required for evaluate_guest parity checks"
    )
    def test_real_arm64_init_transcripts_pass_unchanged_host_evaluator(self) -> None:
        raw_dir = os.environ.get("FRICO_GAMESCOPE_INIT_TRANSCRIPT_DIR")
        if not raw_dir:
            self.skipTest("FRICO_GAMESCOPE_INIT_TRANSCRIPT_DIR not set")
        tdir = Path(raw_dir)

        frame = _gamescope_tests.image_bytes(_gamescope_tests.client_pixels())
        full_reference = _gamescope_tests.transcript(frame)
        body_start = full_reference.index(b"FRICO_IDENTITY=")
        body_end = full_reference.index(b"FRICO_INIT_RESULT=")
        guest_run_body = full_reference[body_start:body_end]

        happy_template = (tdir / "happy.console").read_bytes()
        self.assertIn(b"__GUEST_RUN_BODY__\n", happy_template)
        happy_console = (
            happy_template.replace(b"__GUEST_RUN_BODY__\n", guest_run_body)
            + b"[   19.425312] reboot: Power down\n"
        )
        report = smoke.evaluate_guest(0, happy_console)
        self.assertEqual(
            (report["width"], report["height"], report["pattern"]), (320, 240, "xlogo")
        )

        guest_err_console = (tdir / "guest_error.console").read_bytes()
        with self.assertRaisesRegex(smoke.SmokeError, "^udmabuf_open_as_test_user$"):
            smoke.evaluate_guest(0, guest_err_console)

        for code in INIT_ERROR_CODES:
            with self.subTest(code=code):
                console = (tdir / "errors" / f"{code}.console").read_bytes()
                with self.assertRaisesRegex(smoke.SmokeError, f"^{code}$"):
                    smoke.evaluate_guest(0, console)


if __name__ == "__main__":
    unittest.main()
