# SPDX-License-Identifier: MIT
"""Synthetic Phoenix archives and the genuine paired snapshot engine."""

from __future__ import annotations

from collections.abc import Callable
import contextlib
import fcntl
import io
import os
from pathlib import Path
import shutil
import stat
import sys
import tarfile
import tempfile
from typing import BinaryIO, ClassVar, Literal, NoReturn, Protocol
import unittest
from unittest.mock import patch

import phoenix_kernel as kernel
import virt_usb_fixture as virt


class _KernelBuilder(Protocol):
    def build(
        self, archive: Path, workspace: Path, bundle: Path, jobs: int
    ) -> None: ...


class ReachedKbuild(Exception):
    """Stop at the stub consumer, after extraction and before any Kbuild call."""


def archive_bytes(
    payload: bytes, *, commit: str | None = kernel.COMMIT, member: str | None = None
) -> bytes:
    stream = io.BytesIO()
    headers = {} if commit is None else {"comment": commit}
    with tarfile.open(
        fileobj=stream, mode="w:gz", format=tarfile.PAX_FORMAT, pax_headers=headers
    ) as archive:
        info = tarfile.TarInfo(member or f"linux-{kernel.COMMIT}/Makefile")
        info.size = len(payload)
        archive.addfile(info, io.BytesIO(payload))
    return stream.getvalue()


@unittest.skipUnless(
    os.environ.get("FRICO_RS_BIN"), "set FRICO_RS_BIN to paired frico-rs"
)
class PhoenixSourceCustodyTests(unittest.TestCase):
    builder: ClassVar[_KernelBuilder] = kernel
    consumer: ClassVar[str] = "plan_kernel_build"

    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory(prefix="phoenix-source-test-")
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.work = self.root / "work"
        self.work.mkdir(mode=0o700)
        self.bundle = self.root / "bundle"
        self.archive = self.root / "source.tar.gz"
        self.original = archive_bytes(b"original")
        self.archive.write_bytes(self.original)
        self.pin = kernel.digest(self.original)
        self.plan = self.enterContext(
            patch.object(self.builder, self.consumer, side_effect=self.observe_tree)
        )

    def tearDown(self) -> None:
        self.assertEqual(list(self.work.iterdir()), [])
        self.assertFalse(self.bundle.exists())

    def observe_tree(
        self, tree: Path, output: Path, *args: object, **kwargs: object
    ) -> NoReturn:
        del args, kwargs
        self.assertEqual((tree / "Makefile").read_bytes(), b"original")
        self.assertEqual(stat.S_IMODE(tree.parent.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o700)
        raise ReachedKbuild

    def build(self, source: Path | None = None) -> None:
        self.builder.build(source or self.archive, self.work, self.bundle, 2)

    def test_in_place_change_after_admission(self) -> None:
        replacement = archive_bytes(b"replacement")
        self.assert_original_reaches_consumer(
            lambda: self.overwrite_source(replacement)
        )

    def test_path_replacement_after_admission(self) -> None:
        substitute = self.root / "substitute.tar.gz"
        substitute.write_bytes(archive_bytes(b"replacement"))
        self.assert_original_reaches_consumer(lambda: substitute.replace(self.archive))

    def overwrite_source(self, replacement: bytes) -> None:
        with self.archive.open("r+b") as source:
            source.write(replacement)
            source.truncate()

    def assert_original_reaches_consumer(self, change: Callable[[], object]) -> None:
        open_tar = tarfile.open
        streams: list[BinaryIO] = []

        def change_then_open(
            *, fileobj: BinaryIO, mode: Literal["r:gz"]
        ) -> tarfile.TarFile:
            streams.append(fileobj)
            metadata = os.fstat(fileobj.fileno())
            flags = fcntl.fcntl(fileobj.fileno(), fcntl.F_GETFL)
            self.assertEqual(flags & os.O_ACCMODE, os.O_RDONLY)
            self.assertEqual(
                (metadata.st_nlink, stat.S_IMODE(metadata.st_mode)), (0, 0o400)
            )
            self.assertEqual(fileobj.tell(), 0)
            self.assertEqual(mode, "r:gz")
            change()
            self.assertNotEqual(self.archive.read_bytes(), self.original)
            return open_tar(fileobj=fileobj, mode=mode)

        with (
            patch.object(kernel, "SOURCE_SHA256", self.pin),
            patch.object(
                kernel.tarfile, "open", side_effect=change_then_open
            ) as opener,
            self.assertRaises(ReachedKbuild),
        ):
            self.build()
        opener.assert_called_once()
        self.plan.assert_called_once()
        self.assertTrue(streams[0].closed)

    def test_source_alias_is_allowed(self) -> None:
        leaf = self.root / "alias.tar.gz"
        leaf.symlink_to(self.archive.name)
        parent = self.root / "alias-dir"
        parent.symlink_to(self.root, target_is_directory=True)
        with (
            patch.object(kernel, "SOURCE_SHA256", self.pin),
            self.assertRaises(ReachedKbuild),
        ):
            self.build(parent / leaf.name)
        self.plan.assert_called_once()

    def test_bad_pins_and_size_stop_before_tar(self) -> None:
        for pin, limit, error in (
            ("invalid", kernel.SOURCE_MAX_BYTES, "Invalid .* sha256 pin"),
            (
                "0" * 64,
                kernel.SOURCE_MAX_BYTES,
                "does not match the pinned codeload archive",
            ),
            (self.pin, len(self.original) - 1, "exceeds size limit"),
        ):
            with (
                self.subTest(error=error),
                patch.object(kernel, "SOURCE_SHA256", pin),
                patch.object(kernel, "SOURCE_MAX_BYTES", limit),
                patch.object(kernel.tarfile, "open") as opener,
                self.assertRaisesRegex(ValueError, error),
            ):
                self.build()
            opener.assert_not_called()
        self.plan.assert_not_called()

    def test_missing_and_wrong_helper_stop_before_tar(self) -> None:
        wrong = self.root / "frico-rs"
        for case, env_bin in (
            ("unpaired", None),
            ("missing", str(wrong)),
            ("incompatible", str(wrong)),
        ):
            if case == "incompatible":
                shutil.copyfile("/usr/bin/true", wrong)
                wrong.chmod(0o700)
            env = os.environ.copy()
            if env_bin is None:
                env.pop("FRICO_RS_BIN", None)
            else:
                env["FRICO_RS_BIN"] = env_bin
            with (
                self.subTest(case=case),
                patch.dict(os.environ, env, clear=True),
                patch.object(sys, "prefix", str(self.root)),
                patch.object(kernel, "SOURCE_SHA256", self.pin),
                patch.object(kernel.tarfile, "open") as opener,
                self.assertRaisesRegex(
                    ValueError, "engine is unavailable or incompatible"
                ),
            ):
                self.build()
            opener.assert_not_called()
        self.plan.assert_not_called()

    def test_admitted_archive_still_needs_independent_commit_id(self) -> None:
        for comment in (None, "0" * 40):
            data = archive_bytes(b"original", commit=comment)
            self.archive.write_bytes(data)
            with (
                self.subTest(comment=comment),
                patch.object(kernel, "SOURCE_SHA256", kernel.digest(data)),
                patch.object(tarfile.TarFile, "extractall") as extract,
                self.assertRaisesRegex(
                    kernel.AuditError, "source archive commit ID mismatch"
                ),
            ):
                self.build()
            extract.assert_not_called()
        self.plan.assert_not_called()

    def test_admitted_archive_still_uses_data_filter(self) -> None:
        data = archive_bytes(b"original", member="../outside")
        self.archive.write_bytes(data)
        with (
            patch.object(kernel, "SOURCE_SHA256", kernel.digest(data)),
            self.assertRaises(tarfile.OutsideDestinationError),
        ):
            self.build()
        self.plan.assert_not_called()
        self.assertFalse((self.work / "outside").exists())


class VirtUsbSourceCustodyTests(PhoenixSourceCustodyTests):
    builder: ClassVar[_KernelBuilder] = virt
    consumer: ClassVar[str] = "build_sandbox_command"

    def observe_tree(
        self, tree: Path, output: Path, *args: object, **kwargs: object
    ) -> NoReturn:
        self.assertEqual(len(args), 1)
        command = args[0]
        self.assertIsInstance(command, list)
        assert isinstance(command, list)
        self.assertEqual(set(kwargs), {"ro_extra_binds"})
        self.assertTrue(tree.parent.name.startswith("usb-fixture-"))
        self.assertIn("KBUILD_BUILD_HOST=virt-usb-test", command)
        self.assertEqual(
            command[-2:],
            ["KCONFIG_ALLCONFIG=/frico-inputs/virt.config", "allnoconfig"],
        )
        self.assertEqual(
            kwargs["ro_extra_binds"], {"/frico-inputs/virt.config": virt.FRAGMENT}
        )
        super().observe_tree(tree, output)


class ReadOnlyEntryTests(unittest.TestCase):
    def test_help_and_bundle_audit_do_not_load_bridge(self) -> None:
        with (
            tempfile.TemporaryDirectory(prefix="phoenix-audit-test-") as directory,
            patch.dict(sys.modules, {"frico_system._file_integrity": None}),
            patch.dict(os.environ, {"FRICO_RS_BIN": "/unavailable/frico-rs"}),
            contextlib.redirect_stdout(io.StringIO()) as stdout,
            contextlib.redirect_stderr(io.StringIO()) as stderr,
        ):
            for args in (["--help"], ["build", "--help"]):
                with (
                    patch.object(sys, "argv", ["phoenix_kernel.py", *args]),
                    self.assertRaises(SystemExit) as exc,
                ):
                    kernel.main()
                self.assertEqual(exc.exception.code, 0)
            self.assertIn("--source-archive", stdout.getvalue())

            bundle = Path(directory)
            for name in kernel.LIMITS:
                (bundle / name).write_bytes(b"{}")
            with patch.object(
                sys, "argv", ["phoenix_kernel.py", "audit", "--bundle", directory]
            ):
                self.assertEqual(kernel.main(), 1)
            self.assertEqual(stderr.getvalue(), "phoenix-kernel: wrong source pin\n")

            for args in (["--help"], ["build", "--help"]):
                with (
                    patch.object(sys, "argv", ["virt_usb_fixture.py", *args]),
                    self.assertRaises(SystemExit) as exc,
                ):
                    virt.main()
                self.assertEqual(exc.exception.code, 0)
            with patch.object(
                sys, "argv", ["virt_usb_fixture.py", "audit", "--bundle", directory]
            ):
                self.assertEqual(virt.main(), 1)
            self.assertEqual(
                stderr.getvalue(),
                "phoenix-kernel: wrong source pin\n"
                "virt-usb-fixture: unexpected fixture bundle members\n",
            )
