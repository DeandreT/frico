# SPDX-License-Identifier: MIT
"""Verified directory identities must survive both ext4 materialization backends."""

from collections.abc import Callable, Generator
from contextlib import (
    AbstractContextManager,
    contextmanager,
    redirect_stderr,
    redirect_stdout,
)
from functools import partial
import hashlib
import io
import json
import os
from pathlib import Path
import tempfile
from typing import ParamSpec, TypeVar
import unittest
from unittest.mock import patch

from frico_system import _vfs_tar, assembler, ext4, native_boundary
from frico_system.cli import main as cli_main
from frico_system.integrity import IntegrityError
from frico_system.vfs import VfsEntry, VirtualRootFS
from tests.fixtures import make_minimal_elf64

_PAYLOAD = make_minimal_elf64(e_machine=183, extra=b"verified overlay")
_OTHER_ELF = make_minimal_elf64(e_machine=183, extra=b"tampered overlay")
_REL = "usr/bin/probe"
_P = ParamSpec("_P")
_T = TypeVar("_T")


def _overlay(root: Path) -> tuple[Path, Path, Path]:
    overlay = root / "overlay"
    payload = overlay / _REL
    payload.parent.mkdir(parents=True)
    payload.write_bytes(_PAYLOAD)
    payload.chmod(0o755)
    manifest = overlay / "manifest.json"
    manifest.write_text(
        json.dumps(
            {
                "schema_version": 2,
                "staged_files": [
                    {
                        "relative_path": _REL,
                        "sha256": hashlib.sha256(_PAYLOAD).hexdigest().upper(),
                    }
                ],
            }
        )
        + "\n",
        encoding="utf-8",
    )
    return overlay, payload, manifest


def _mutate(change: str, root: Path, payload: Path, manifest: Path) -> None:
    match change:
        case "missing-payload":
            payload.unlink()
        case "missing-manifest":
            manifest.unlink()
        case "missing-directory":
            payload.parent.rename(root / "saved")
        case "extra":
            manifest.with_name("extra").touch()
        case "symlink":
            original = root / "original"
            payload.rename(original)
            payload.symlink_to(original)
        case "mode":
            payload.chmod(0o4755)
        case "same-size":
            manifest.write_bytes(manifest.read_bytes()[:-1] + b" ")
        case "symlink-parent":
            saved = root / "saved"
            payload.parent.rename(saved)
            payload.parent.symlink_to(saved, target_is_directory=True)
        case _:
            raise AssertionError(change)


def _before_call(
    change: Callable[[], None], call: Callable[_P, _T]
) -> Callable[_P, _T]:
    def change_then_call(*args: _P.args, **kwargs: _P.kwargs) -> _T:
        change()
        return call(*args, **kwargs)

    return change_then_call


class VerifiedOverlayHandoffTests(unittest.TestCase):
    def setUp(self) -> None:
        temp_dir = tempfile.TemporaryDirectory(prefix="verified-overlay-")
        self.addCleanup(temp_dir.cleanup)
        self.root = Path(temp_dir.name)

    @contextmanager
    def _after_verification(
        self, change: Callable[[], object]
    ) -> Generator[None, None, None]:
        verify = native_boundary.verify_overlay_manifest

        def verify_then_change(
            path: Path, pin: str | None
        ) -> native_boundary.OverlayReport:
            result = verify(path, pin)
            change()
            return result

        with patch.object(
            native_boundary, "verify_overlay_manifest", verify_then_change
        ):
            yield

    def _assemble(
        self, root: Path, overlay: Path, backend: str, *, verified: bool = True
    ) -> tuple[int, str, str, Path]:
        output = root / "output.ext4"
        stdout = io.StringIO()
        stderr = io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            code = cli_main(
                [
                    "assemble",
                    "--verified-overlay-dir" if verified else "--overlay-dir",
                    f"{overlay}:opt/fixture",
                    "--backend",
                    backend,
                    "--output",
                    str(output),
                    "--work-dir",
                    str(root / "work"),
                    "--require-aarch64-elf",
                    "--check-all-bytes",
                    "--format",
                    "json",
                ]
            )
        return code, stdout.getvalue(), stderr.getvalue(), output

    def _backends(self) -> list[str]:
        backends = ["dir-debugfs"]
        if ext4.discover_e2fs_tools().supports_tarball_input:
            backends.append("tarball")
        return backends

    def _assert_refused(
        self, result: tuple[int, str, str, Path], diagnostic: str
    ) -> None:
        code, stdout, stderr, output = result
        self.assertEqual(code, 1, (stdout, stderr))
        self.assertIn(diagnostic.casefold(), stderr.casefold())
        self.assertFalse(output.exists())
        self.assertFalse(Path(f"{output}.manifest.json").exists())

    def test_vfs_keeps_manifest_and_file_identities_and_same_read_elf(self) -> None:
        overlay, payload, manifest = _overlay(self.root)
        vfs = VirtualRootFS(self.root / "blobs")
        manifest_pin = hashlib.sha256(manifest.read_bytes()).hexdigest()
        with patch(
            "frico_system._vfs_local.check_files", side_effect=AssertionError("rehash")
        ):
            vfs.add_local_directory(
                overlay, target_prefix="opt/fixture", manifest_sha256=manifest_pin
            )
        entry = vfs.entries[f"opt/fixture/{_REL}"]
        self.assertEqual(entry.content_path, payload)
        self.assertEqual(entry.sha256, hashlib.sha256(_PAYLOAD).hexdigest())
        self.assertEqual(entry.size, len(_PAYLOAD))
        self.assertEqual(entry.elf_info and entry.elf_info["arch"], "aarch64")
        own = vfs.entries["opt/fixture/manifest.json"]
        self.assertEqual(own.sha256, manifest_pin)
        self.assertEqual(own.size, manifest.stat().st_size)
        self.assertIsNotNone(own.verified_source)

    def test_vfs_refuses_changed_shape_and_metadata_after_verification(self) -> None:
        for change, diagnostic in (
            ("missing-payload", "entry missing"),
            ("missing-manifest", "entry missing"),
            ("missing-directory", "entry missing"),
            ("extra", "unlisted file"),
            ("symlink", "unlisted/disallowed entry"),
            ("mode", "changed after verification"),
        ):
            with self.subTest(change=change):
                root = self.root / change
                overlay, payload, manifest = _overlay(root)

                mutate = partial(_mutate, change, root, payload, manifest)
                with (
                    self._after_verification(mutate),
                    self.assertRaisesRegex(IntegrityError, diagnostic),
                ):
                    VirtualRootFS(root / "blobs").add_local_directory(
                        overlay, verify_manifest=True
                    )

    def test_assemble_refuses_same_size_replacements_after_verification(self) -> None:
        for backend in self._backends():
            for name in ("payload", "manifest"):
                with self.subTest(backend=backend, name=name):
                    root = self.root / f"{backend}-{name}"
                    overlay, payload, manifest = _overlay(root)
                    path = payload if name == "payload" else manifest
                    old = path.read_bytes()
                    changed = _OTHER_ELF if name == "payload" else old[:-1] + b" "
                    self.assertEqual(len(changed), len(old))
                    with self._after_verification(partial(path.write_bytes, changed)):
                        result = self._assemble(root, overlay, backend)
                    self._assert_refused(result, "changed after verification")

    def test_assemble_preserves_pins_for_recipe_overlay_and_programmatic_base(
        self,
    ) -> None:
        overlay, payload, manifest = _overlay(self.root)
        pin = hashlib.sha256(manifest.read_bytes()).hexdigest()
        recipe = self.root / "overlay-recipe.json"
        recipe.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "overlays": [{"path": "overlay", "manifest_sha256": pin}],
                }
            ),
            encoding="utf-8",
        )
        output = self.root / "recipe-output.ext4"
        stdout = io.StringIO()
        stderr = io.StringIO()
        with (
            self._after_verification(partial(payload.write_bytes, _OTHER_ELF)),
            redirect_stdout(stdout),
            redirect_stderr(stderr),
        ):
            code = cli_main(
                [
                    "assemble",
                    "--recipe",
                    str(recipe),
                    "--output",
                    str(output),
                    "--format",
                    "json",
                ]
            )
        self._assert_refused(
            (code, stdout.getvalue(), stderr.getvalue(), output),
            "changed after verification",
        )

        payload.write_bytes(_PAYLOAD)
        config = assembler.AssemblyConfig(
            base_dir=assembler.DirectoryLayerSpec(overlay, manifest_sha256=pin)
        )
        direct_output = self.root / "base-output.ext4"
        with (
            self._after_verification(partial(payload.write_bytes, _OTHER_ELF)),
            self.assertRaisesRegex(
                assembler.AssemblyError, "changed after verification"
            ),
        ):
            assembler.assemble_ext4(config, direct_output)
        self.assertFalse(direct_output.exists())
        self.assertFalse(Path(f"{direct_output}.manifest.json").exists())

    def test_assemble_refuses_path_changes_between_walk_and_copy(self) -> None:
        build = assembler.build_ext4_image
        for backend in self._backends():
            for change in ("same-size", "missing-payload", "symlink-parent"):
                with self.subTest(backend=backend, change=change):
                    root = self.root / f"{backend}-{change}"
                    overlay, payload, manifest = _overlay(root)

                    mutate = partial(_mutate, change, root, payload, manifest)
                    with patch.object(
                        assembler, "build_ext4_image", _before_call(mutate, build)
                    ):
                        result = self._assemble(root, overlay, backend)
                    self._assert_refused(result, "verified overlay source")

    def test_assemble_checks_the_stream_after_open_in_both_backends(self) -> None:
        for backend in self._backends():
            with self.subTest(backend=backend):
                root = self.root / backend
                overlay, payload, _ = _overlay(root)
                consumer = _vfs_tar if backend == "tarball" else ext4
                open_content = consumer.open_content

                @contextmanager
                def open_then_change(
                    entry: VfsEntry,
                    *,
                    payload: Path = payload,
                    open_content: Callable[
                        [VfsEntry], AbstractContextManager[int]
                    ] = open_content,
                ) -> Generator[int, None, None]:
                    with open_content(entry) as fd:
                        if entry.content_path == payload:
                            self.assertEqual(os.fstat(fd).st_size, len(_OTHER_ELF))
                            payload.write_bytes(_OTHER_ELF)
                        yield fd

                with patch.object(consumer, "open_content", open_then_change):
                    result = self._assemble(root, overlay, backend)
                self._assert_refused(result, "changed content")

    def test_assemble_clean_bytes_paths_elf_and_unverified_compatibility(self) -> None:
        for backend in self._backends():
            with self.subTest(backend=backend):
                root = self.root / backend
                overlay, _, _ = _overlay(root)
                code, stdout, stderr, output = self._assemble(root, overlay, backend)
                self.assertEqual(code, 0, stderr)
                report = json.loads(stdout)
                self.assertTrue(report["verification"]["verified"])
                self.assertEqual(
                    report["elf_summary"]["counts_by_arch"], {"aarch64": 1}
                )
                files = {
                    entry["path"]: entry["sha256"]
                    for entry in report["entries"]
                    if entry["kind"] == "file"
                }
                self.assertEqual(
                    files[f"/opt/fixture/{_REL}"], hashlib.sha256(_PAYLOAD).hexdigest()
                )
                self.assertIn("/opt/fixture/manifest.json", files)
                other = root / "unverified"
                other.mkdir()
                code, stdout, stderr, _ = self._assemble(
                    other, overlay, backend, verified=False
                )
                self.assertEqual(code, 0, stderr)
                self.assertTrue(output.is_file())
                self.assertFalse(
                    json.loads(stdout)["layers_applied"][0]["overlay_manifest_verified"]
                )
