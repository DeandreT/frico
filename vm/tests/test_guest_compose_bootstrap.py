# SPDX-License-Identifier: MIT
"""Exercise ext4 bootstrap admission and static Rust PID 1 staging offline."""

from argparse import Namespace
from collections.abc import Callable, Generator, Sequence
from contextlib import AbstractContextManager, contextmanager
import gzip
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import DEFAULT, patch

from frico_vm import guest_compose as compose
from test_guest_compose import raw_header, synthetic_static_aarch64_elf

NONCE = "a" * 32


def parse_cpio_newc(raw: bytes) -> dict[str, tuple[int, bytes]]:
    """Decode a newc CPIO archive into {path: (mode, payload)}."""
    entries: dict[str, tuple[int, bytes]] = {}
    offset = 0
    while offset < len(raw):
        header = raw[offset : offset + 110]
        if len(header) != 110 or header[:6] != b"070701":
            raise AssertionError(f"invalid CPIO header at {offset}")
        mode = int(header[14:22], 16)
        filesize = int(header[54:62], 16)
        namesize = int(header[94:102], 16)
        offset += 110
        name = raw[offset : offset + namesize - 1].decode("utf-8")
        offset = (offset + namesize + 3) & ~3
        data = raw[offset : offset + filesize]
        offset = (offset + filesize + 3) & ~3
        if name == "TRAILER!!!":
            break
        entries[name] = (mode, data)
    return entries


class BootstrapTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.bundle = self.root / "bundle"
        (self.bundle / "board").mkdir(parents=True)
        self.disk = self.root / "system.ext4"
        self.disk.write_bytes(raw_header())
        self.disk_pin = sha256(self.disk.read_bytes()).hexdigest()
        self.image = b"synthetic decompressed kernel"
        self.kernel_source = self.bundle / "board/Image.gz"
        self.kernel_source.write_bytes(gzip.compress(self.image, mtime=0))
        self.kernel = Namespace(
            decompressed_size=len(self.image),
            decompressed_sha256=sha256(self.image).hexdigest(),
        )
        self.pin_kernel()
        self.init_elf = synthetic_static_aarch64_elf()

    def pin_kernel(self) -> None:
        data = self.kernel_source.read_bytes()
        self.kernel.size = len(data)
        self.kernel.sha256 = sha256(data).hexdigest()

    def run_bootstrap(
        self,
        *,
        inputs_dir: Path | None = None,
        metadata_fixture: bool = False,
        real_init_build: bool = False,
    ) -> dict[str, object]:
        args = Namespace(
            system=self.disk,
            system_sha256=self.disk_pin,
            work_dir=self.root,
            bundle_dir=self.bundle,
            bundle_manifest_sha256="0" * 64,
            inputs_dir=inputs_dir,
            timeout=5,
            metadata_fixture=metadata_fixture,
        )
        self.initramfs_entries: dict[str, tuple[int, bytes]] = {}
        fixture_flag = "1" if metadata_fixture else "0"

        def run_tool(
            command: list[str], *, fd: int, cwd: Path, timeout: float
        ) -> tuple[int, None, bytes]:
            del fd, timeout
            if command[0] == "e2fsck-fixture":
                return 0, None, b""
            self.assertEqual(command[0], "qemu-fixture")
            image = Path(command[command.index("-kernel") + 1])
            initrd = Path(command[command.index("-initrd") + 1])
            self.assertEqual(image.read_bytes(), self.image)
            self.initramfs_entries = parse_cpio_newc(
                gzip.decompress(initrd.read_bytes())
            )
            self.assertEqual(set(cwd.iterdir()), {image, initrd})
            console = (
                f"FRICO_COMPOSE {NONCE} pass 0 1 {fixture_flag}\n"
                f"FRICO_COMPOSE {NONCE} shutdown\n"
                "reboot: Power down\n"
            )
            return 0, None, console.encode()

        tools: dict[str, str | None] = {
            "e2fsck": "e2fsck-fixture",
            "qemu-system-aarch64": "qemu-fixture",
        }
        if real_init_build:
            tools["cargo"] = shutil.which("cargo")
        build_ctx = (
            patch.object(compose, "_build_compose_init", return_value=self.init_elf)
            if not real_init_build
            else patch.object(
                compose, "_build_compose_init", wraps=compose._build_compose_init
            )
        )
        with (
            build_ctx,
            patch.object(compose, "load_manifest") as manifest,
            patch.object(
                compose, "checked_bundle", return_value=([], b"synthetic index\n", 0, 0)
            ),
            patch.object(compose.secrets, "token_hex", return_value=NONCE),
            patch.object(compose.shutil, "which", side_effect=tools.get),
            patch.object(compose, "run_bounded", side_effect=run_tool) as tool,
        ):
            manifest.return_value.select_kernel.return_value = self.kernel
            result = compose.run(args)
            manifest.return_value.select_kernel.assert_called_once_with(
                "phoenix-7.2-15"
            )
        self.assertTrue(result["system_byte_identical"])
        self.assertEqual(list(self.root.glob("frico-compose-*")), [])
        self.assertEqual(tool.call_count, 2 if result["qemu_started"] else 1)
        assert isinstance(result, dict)
        return dict[str, object](result)

    def assert_refused(self, reason: str) -> None:
        report = self.run_bootstrap()
        self.assertEqual(report["error"], reason)
        self.assertFalse(report["qemu_started"])
        self.assertNotIn(str(self.root), json.dumps(report))

    def assert_rust_initramfs(
        self, *, metadata_fixture: bool = False, expected_init: bytes | None = None
    ) -> None:
        entries = self.initramfs_entries
        self.assertTrue(entries)
        self.assertEqual(
            entries["init"],
            (stat.S_IFREG | 0o755, expected_init or self.init_elf),
        )
        self.assertEqual(
            entries["compose-options"],
            (
                stat.S_IFREG | 0o400,
                f"{NONCE} ext4 {1 if metadata_fixture else 0}\n".encode("ascii"),
            ),
        )
        self.assertEqual(
            entries["target-index"],
            (stat.S_IFREG | 0o400, b"synthetic index\n"),
        )
        self.assertEqual(entries["dev/console"][0], stat.S_IFCHR | 0o600)
        for forbidden in (
            "usr",
            "usr/bin",
            "usr/lib",
            "lib",
            "usr/bin/busybox",
            "usr/bin/getfattr",
            "usr/lib/libc.so.6",
            "usr/lib/ld-linux-aarch64.so.1",
            "usr/lib/libattr.so.1",
        ):
            self.assertNotIn(forbidden, entries)

    def test_stages_static_rust_init_without_shell_or_inputs_mutation(self) -> None:
        unused_inputs = self.root / "unused-inputs"
        unused_inputs.mkdir(mode=0o500)
        sentinel = unused_inputs / "marker"
        unused_inputs.chmod(0o700)
        sentinel.write_bytes(b"untouched")
        sentinel.chmod(0o400)
        unused_inputs.chmod(0o500)
        self.addCleanup(unused_inputs.chmod, 0o700)

        for inputs_dir, metadata in ((None, False), (unused_inputs, True)):
            with self.subTest(inputs_dir=inputs_dir, metadata=metadata):
                result = self.run_bootstrap(
                    inputs_dir=inputs_dir, metadata_fixture=metadata
                )
                self.assertTrue(result["passed"])
                self.assert_rust_initramfs(metadata_fixture=metadata)
        self.assertEqual(stat.S_IMODE(unused_inputs.stat().st_mode), 0o500)
        self.assertEqual(stat.S_IMODE(sentinel.stat().st_mode), 0o400)
        self.assertEqual(sentinel.read_bytes(), b"untouched")

    def test_kernel_decoder_uses_admitted_bytes_after_path_replacement(self) -> None:
        verify = compose.verified_package_path
        admitted_names: list[str] = []

        @contextmanager
        def replacing(
            candidate: Path,
            size: int,
            digest: str,
            *,
            follow_symlinks: bool,
            directory: Path,
        ) -> Generator[Path, None, None]:
            with verify(
                candidate,
                size,
                digest,
                follow_symlinks=follow_symlinks,
                directory=directory,
            ) as admitted:
                self.assertNotEqual(admitted, candidate)
                self.assertNotEqual(candidate, self.kernel_source)
                self.kernel_source.rename(self.kernel_source.with_suffix(".old"))
                self.kernel_source.write_bytes(b"replaced original")
                candidate.write_bytes(b"replaced candidate")
                admitted_names.append(admitted.name)
                yield admitted

        with patch.object(compose, "verified_package_path", replacing):
            self.assertTrue(self.run_bootstrap()["passed"])
        self.assertEqual(admitted_names, [self.kernel_source.name])
        self.assert_rust_initramfs()

    def test_wrong_digests_and_lengths_fail_before_decoding_kernel(self) -> None:
        original = self.kernel_source.read_bytes()
        for content, error in (
            (bytes([original[0] ^ 1]) + original[1:], "kernel_pin"),
            (original[:-1], "kernel_pin"),
            (original + b"x", "input_limit"),
        ):
            with self.subTest(error=error, size=len(content)):
                self.kernel_source.write_bytes(content)
                self.assert_refused(error)
        self.kernel_source.write_bytes(original)

    def test_leaf_and_ancestor_aliases_are_rejected(self) -> None:
        target = self.kernel_source.rename(self.kernel_source.with_suffix(".regular"))
        self.kernel_source.symlink_to(target.name)
        self.assert_refused("invalid_member")
        self.kernel_source.unlink()
        target.rename(self.kernel_source)

        board = self.bundle / "board"
        moved = board.rename(self.bundle / "real-board")
        board.symlink_to(moved.name, target_is_directory=True)
        self.assert_refused("bootstrap_failed")

    def test_missing_pair_and_bad_pin_syntax_refuse_kernel(self) -> None:
        with patch.dict(
            os.environ, {"FRICO_RS_BIN": str(self.root / "missing/frico-rs")}
        ):
            self.assert_refused("kernel_pin")
        self.kernel.sha256 += " "
        self.assert_refused("kernel_pin")

    def test_independent_image_pin_and_decode_errors(self) -> None:
        original_pin = self.kernel.decompressed_sha256
        self.kernel.decompressed_sha256 = "0" * 64
        self.assert_refused("kernel_pin")
        self.kernel.decompressed_sha256 = original_pin

        self.kernel_source.write_bytes(b"malformed private fixture bytes")
        self.pin_kernel()
        self.assert_refused("bootstrap_failed")

    def test_compose_init_build_refusals_fail_closed_and_clean_up(self) -> None:
        scratch = self.root / "build-scratch"
        scratch.mkdir(mode=0o700)

        with (
            patch.object(compose.shutil, "which", return_value=None),
            self.assertRaisesRegex(compose.ComposeError, "^missing_cargo$"),
        ):
            compose._build_compose_init(scratch)

        class FakeProc(AbstractContextManager["FakeProc"]):
            def __init__(self, *, returncode: int = 0, timeout: bool = False) -> None:
                self.returncode = returncode
                self._timeout = timeout
                self.pid = 999999

            def __exit__(self, *exc: object) -> None:
                return None

            def communicate(self, timeout: float | None = None) -> tuple[bytes, None]:
                if self._timeout and timeout is not None:
                    raise subprocess.TimeoutExpired(cmd=["cargo"], timeout=timeout)
                return b"private-secret-path-failure", None

            def poll(self) -> int | None:
                return None if self._timeout else self.returncode

        with (
            patch.object(compose.shutil, "which", return_value="/usr/bin/cargo"),
            patch.object(
                compose.subprocess, "Popen", return_value=FakeProc(returncode=101)
            ),
            self.assertRaisesRegex(compose.ComposeError, "^init_build_failed$"),
        ):
            compose._build_compose_init(scratch)
        self.assertEqual(list(scratch.iterdir()), [])

        with (
            patch.object(compose.shutil, "which", return_value="/usr/bin/cargo"),
            patch.object(
                compose.subprocess, "Popen", return_value=FakeProc(timeout=True)
            ),
            patch.object(compose, "_terminate_process_group") as kill_pg,
            self.assertRaisesRegex(compose.ComposeError, "^init_build_timeout$"),
        ):
            compose._build_compose_init(scratch)
        kill_pg.assert_called_once()
        self.assertEqual(list(scratch.iterdir()), [])

        real_popen = compose.subprocess.Popen

        def write_artifact(
            payload: bytes | None, *, symlink_target: str | None = None
        ) -> Callable[..., object]:
            def popen(
                command: Sequence[str],
                **_options: object,
            ) -> object:
                if not command or command[0] != "/usr/bin/cargo":
                    return DEFAULT
                target_dir = Path(command[command.index("--target-dir") + 1])
                out = target_dir / compose.COMPOSE_INIT_TRIPLE / "release/compose-init"
                out.parent.mkdir(parents=True, exist_ok=True)
                if symlink_target is not None:
                    out.symlink_to(symlink_target)
                else:
                    assert payload is not None
                    out.write_bytes(payload)
                return FakeProc(returncode=0)

            return popen

        for label, factory, expected in (
            (
                "shell",
                write_artifact(b"#!/usr/bin/busybox sh\n"),
                "^init_not_static_aarch64$",
            ),
            (
                "oversize",
                write_artifact(self.init_elf + b"\0" * (compose.MAX_INIT_BYTES + 1)),
                "^init_not_static_aarch64$",
            ),
            (
                "symlink",
                write_artifact(None, symlink_target="/etc/passwd"),
                "^init_build_failed$",
            ),
        ):
            with (
                self.subTest(case=label),
                patch.object(compose.shutil, "which", return_value="/usr/bin/cargo"),
                patch.object(
                    compose.subprocess, "Popen", wraps=real_popen, side_effect=factory
                ),
                self.assertRaisesRegex(compose.ComposeError, expected),
            ):
                compose._build_compose_init(scratch)
            self.assertEqual(list(scratch.iterdir()), [])

    @unittest.skipUnless(shutil.which("cargo"), "cached nightly Cargo is required")
    def test_real_compiled_arm64_compose_init_stages_and_executes_under_qemu_user(
        self,
    ) -> None:
        result = self.run_bootstrap(metadata_fixture=True, real_init_build=True)
        self.assertTrue(result["passed"], result)
        init_mode, init_bytes = self.initramfs_entries["init"]
        self.assertEqual(init_mode, stat.S_IFREG | 0o755)
        compose._validate_compose_init_elf(init_bytes)
        self.assert_rust_initramfs(metadata_fixture=True, expected_init=init_bytes)
        qemu_user = shutil.which("qemu-aarch64")
        if qemu_user is not None:
            probe = self.root / "compose-init-aarch64"
            probe.write_bytes(init_bytes)
            probe.chmod(0o500)
            proc = subprocess.run(
                [qemu_user, str(probe)],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=15,
                check=False,
            )
            # Compiled ARM64 PID 1 refuses non-PID-1 execution with exit code 2.
            self.assertEqual(proc.returncode, 2, proc.stderr)
            self.assertEqual(proc.stdout, b"")
