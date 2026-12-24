# SPDX-License-Identifier: MIT
"""Exercise real archive intake and both profile callers without a guest."""

from __future__ import annotations

from contextlib import redirect_stdout
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import struct
import sys
import tarfile
from tempfile import TemporaryDirectory
from typing import NoReturn
import unittest
from unittest.mock import patch

from test_offline_inputs import Pin

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
try:
    from _guest_graphics import inputs, profiles, sandbox
    import run_arm64_guest_lavapipe as runner
finally:
    sys.path.pop(0)

if sys.version_info >= (3, 14):
    try:
        from compression import zstd
    except ImportError:
        zstd = None
else:
    zstd = None

LICENSE = "usr/share/licenses/deckard-mesa-linux-aarch64/LICENSE"
ICD = "usr/share/vulkan/icd.d/synthetic.json"
LIBS = (
    "ld-linux-aarch64.so.1",
    "libvulkan.so.1.0",
    "libvulkan_freedreno.so",
    "libvulkan_lvp.so",
    "libsystemd.so.0.40.0",
    "libudev.so.1.7.10",
    "libdisplay-info.so.0.1.1",
)
ELF_HEADER = struct.pack(
    "<16sHHIQQQIHHHHHH",
    b"\x7fELF\x02\x01\x01",
    3,
    183,
    1,
    0,
    0,
    0,
    0,
    64,
    56,
    0,
    64,
    0,
    0,
)


def archive_bytes(
    marker: bytes, *, vulkan_link: str | None = "libvulkan.so.1.0"
) -> bytes:
    archive = io.BytesIO()
    with tarfile.open(fileobj=archive, mode="w") as tar:
        for name, data in {
            **{f"usr/lib/{library}": ELF_HEADER for library in LIBS},
            "usr/lib/libfixture.so": marker,
            "usr/lib/libVkLayer_unselected.so": b"must not be extracted",
            LICENSE: b"The Mesa 3D Graphics Library\nPermission is hereby granted, free of charge",
            ICD: json.dumps(
                {
                    "ICD": {
                        "library_path": "/usr/lib/libvulkan_freedreno.so",
                        "library_arch": "64",
                        "api_version": "1.3.0",
                    }
                }
            ).encode(),
        }.items():
            entry = tarfile.TarInfo(name)
            entry.size = len(data)
            tar.addfile(entry, io.BytesIO(data))
        links = {
            "libvulkan.so.1": vulkan_link,
            "libsystemd.so.0": "libsystemd.so.0.40.0",
            "libudev.so.1": "libudev.so.1.7.10",
            "libdisplay-info.so.1": "libdisplay-info.so.0.1.1",
        }
        for name, target in links.items():
            if target is not None:
                entry = tarfile.TarInfo(f"usr/lib/{name}")
                entry.type = tarfile.SYMTYPE
                entry.linkname = target
                tar.addfile(entry)
    raw = archive.getvalue()
    return zstd.compress(raw) if zstd is not None else raw


class GuestBoundaryReached(Exception):
    """Stop after staging and host-side destination checks."""


class ArchiveSnapshotTests(unittest.TestCase):
    def setUp(self) -> None:
        scratch = TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.inputs_dir = self.root / "inputs"
        self.inputs_dir.mkdir()
        self.scratch = self.root / "scratch"
        self.scratch.mkdir()
        self.path = self.inputs_dir / "synthetic.pkg.tar.zst"

    def write_fixture(self, payload: bytes) -> Pin:
        self.path.write_bytes(payload)
        return Pin(self.path.name, len(payload), hashlib.sha256(payload).hexdigest())

    def manifest(self) -> inputs.GuestManifest:
        return {
            "icd_manifest_path": f"/{ICD}",
            "icd_library_path": "/usr/lib/libvulkan_freedreno.so",
            "expected_icd_api_version": "1.3.0",
            "packages": [{"filename": self.path.name, "license_file": LICENSE}],
        }

    @unittest.skipUnless(
        all(shutil.which(tool) for tool in ("bsdtar", "file", "readelf")),
        "requires the graphics verifier's host archive and ELF tools",
    )
    def test_runner_profiles_extract_verified_bytes_after_source_replacement(
        self,
    ) -> None:
        for profile, ephemeral in (
            ("turnip", False),
            ("lavapipe", False),
            ("lavapipe", True),
        ):
            with self.subTest(profile=profile, ephemeral=ephemeral):
                self._exercise_runner(profile, ephemeral=ephemeral)

    def _exercise_runner(self, profile: str, *, ephemeral: bool) -> None:
        good = archive_bytes(b"original verified contents")
        changed = archive_bytes(b"replacement source contents")
        pin = self.write_fixture(good)
        items: list[inputs.PinnedPackage] = [pin]
        plan = ({profile: (self.manifest(), items)}, items, len(good))
        active = self.path

        def synthetic_fetch(
            _tools: inputs.DevTools,
            _items: list[inputs.PinnedPackage],
            dest: Path,
            *,
            timeout: float,
        ) -> int:
            nonlocal active
            self.assertTrue(ephemeral)
            active = dest / self.path.name
            active.write_bytes(good)
            return len(good)

        def replace_source_at_build(
            out_bin: Path, work: Path, *, timeout: float
        ) -> None:
            replacement = work / "replacement"
            replacement.write_bytes(changed)
            replacement.replace(active)
            out_bin.write_bytes(ELF_HEADER)

        def stop_before_guest(
            _bwrap: str,
            _qemu: str,
            _host_ldso: str,
            guest_usr: Path,
            *args: object,
            **kwargs: object,
        ) -> NoReturn:
            self.assertEqual(active.read_bytes(), changed)
            self.assertEqual(
                (guest_usr / "lib/libfixture.so").read_bytes(),
                b"original verified contents",
            )
            self.assertEqual(
                os.readlink(guest_usr / "lib/libvulkan.so.1"), "libvulkan.so.1.0"
            )
            self.assertTrue((guest_usr / LICENSE.removeprefix("usr/")).is_file())
            self.assertFalse((guest_usr / "lib/libVkLayer_unselected.so").exists())
            raise GuestBoundaryReached

        mode = (
            ["--fetch-ephemeral"]
            if ephemeral
            else ["--inputs-dir", str(self.inputs_dir)]
        )
        stdout = io.StringIO()
        with (
            patch.dict(os.environ, {"TMPDIR": str(self.scratch)}),
            patch.object(runner, "deduplicate_plan", return_value=plan),
            patch.object(
                runner, "fetch_pinned_plan", side_effect=synthetic_fetch
            ) as fetch,
            patch.object(runner, "require_tool", side_effect=lambda name: name),
            patch.object(runner, "find_host_ldso", return_value="/unused/ldso"),
            patch.object(
                runner, "build_arm64_binary", side_effect=replace_source_at_build
            ),
            patch.object(profiles, "run_in_bwrap", side_effect=stop_before_guest),
            redirect_stdout(stdout),
            self.assertRaises(GuestBoundaryReached),
        ):
            runner.main(["--profile", profile, *mode])
        self.assertEqual(fetch.call_count, int(ephemeral))
        self.assertIn(
            "PASS: Verified 1 pinned FOSS ARM64 archives offline", stdout.getvalue()
        )
        self.assertIn(f"PASS: [{profile}] Verified 3 ARM64 ELFs", stdout.getvalue())
        self.assertEqual(list(self.scratch.iterdir()), [])

    @unittest.skipUnless(shutil.which("bsdtar"), "requires bsdtar")
    def test_reuse_stream_and_keep_destination_checks(self) -> None:
        pin = self.write_fixture(archive_bytes(b"unchanged"))
        with inputs.snapshot_offline_inputs(self.inputs_dir, [pin], self.scratch) as (
            total,
            archives,
        ):
            self.assertEqual(total, pin.expected_size)
            for name in ("first", "second"):
                guest_usr = sandbox.stage_guest_rootfs(
                    self.manifest(), [pin], archives, self.scratch / name, timeout=5
                )
                self.assertEqual(
                    (guest_usr / "lib/libfixture.so").read_bytes(), b"unchanged"
                )
        self.assertTrue(archives[pin.filename].closed)

        for link, refusal in (
            (None, "Missing ARM64 libvulkan.so.1"),
            ("../outside.so", "Unsafe symlink target"),
        ):
            with self.subTest(link=link):
                pin = self.write_fixture(archive_bytes(b"negative", vulkan_link=link))
                with (
                    inputs.snapshot_offline_inputs(
                        self.inputs_dir, [pin], self.scratch
                    ) as (_, archives),
                    self.assertRaisesRegex(RuntimeError, refusal),
                ):
                    sandbox.stage_guest_rootfs(
                        self.manifest(),
                        [pin],
                        archives,
                        self.scratch / ("missing" if link is None else "unsafe"),
                        timeout=5,
                    )

    def test_change_during_admission_never_yields_an_archive(self) -> None:
        admitted = inputs.verify_offline_inputs
        for change, refusal in (
            ("tamper", "SHA-256 mismatch"),
            ("long", "Size mismatch"),
            ("missing", "Missing required pinned archive"),
            ("leaf-link", "Refusing symlinked input file"),
            ("directory-link", "Refusing symlink in --inputs-dir"),
        ):
            with self.subTest(change=change):
                pin = self.write_fixture(b"synthetic original")

                def replace_input(
                    directory: Path,
                    items: list[inputs.PinnedPackage],
                    *,
                    change: str = change,
                ) -> int:
                    size = admitted(directory, items)
                    if change == "directory-link":
                        moved = self.root / "moved"
                        self.inputs_dir.rename(moved)
                        self.inputs_dir.symlink_to(moved, target_is_directory=True)
                    else:
                        self.path.unlink()
                        if change == "tamper":
                            self.path.write_bytes(b"synthetic replaced")
                        elif change == "long":
                            self.path.write_bytes(b"synthetic archive exceeds its pin")
                        elif change == "leaf-link":
                            target = self.root / "original"
                            target.write_bytes(b"synthetic original")
                            self.path.symlink_to(target)
                    return size

                with (
                    patch.object(
                        inputs, "verify_offline_inputs", side_effect=replace_input
                    ),
                    self.assertRaisesRegex(RuntimeError, refusal),
                    inputs.snapshot_offline_inputs(
                        self.inputs_dir, [pin], self.scratch
                    ),
                ):
                    self.fail("unsafe input yielded a snapshot")
                if self.path.is_symlink():
                    self.path.unlink()

    def test_missing_engine_refuses_before_staging(self) -> None:
        pin = self.write_fixture(b"synthetic archive")
        with (
            patch.dict(os.environ, {"FRICO_RS_BIN": str(self.root / "frico-rs")}),
            self.assertRaisesRegex(
                RuntimeError, "offline Rust artifact engine is unavailable"
            ),
            inputs.snapshot_offline_inputs(self.inputs_dir, [pin], self.scratch),
        ):
            self.fail("unpaired input yielded a snapshot")
        self.assertEqual(list(self.scratch.iterdir()), [])
