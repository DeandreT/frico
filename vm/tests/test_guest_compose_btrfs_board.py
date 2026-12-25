# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Host unit tests for Btrfs + separate board-layer ext4 composition."""

from __future__ import annotations

from collections.abc import Generator, Mapping
from contextlib import contextmanager, redirect_stdout
from dataclasses import dataclass
import fcntl
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

from frico_vm import _board_layer as board_mod
from frico_vm import guest_compose_btrfs as btrfs
from frico_vm import guest_compose_btrfs_launcher as launcher
from frico_vm.guest_compose import ComposeError
from frico_vm.guest_compose_btrfs import Bootstrap, VerifiedVolume
from frico_vm.guest_compose_btrfs_launcher import Selector
from frico_vm.guest_compose_btrfs_receiver import SelectionPins

_TEST_UUID = "11111111-2222-4333-8444-555555555555"
_TEST_HASH_SEED = "66666666-7777-4888-8999-aaaaaaaaaaaa"
_TEST_TREE_SHA = "1" * 64
_TEST_TARGET_TREE_SHA = "2" * 64
_TEST_VOL_SHA = "a" * 64
_TEST_SEL_SHA = "b" * 64
_TEST_IMG_SHA = "c" * 64


@dataclass(frozen=True)
class _FakeEntry:
    kind: str
    relative_path: str


@dataclass(frozen=True)
class _FakeParsedIndex:
    features: tuple[str, ...]
    audio_units: tuple[str, ...]
    entries: tuple[_FakeEntry, ...]


def _parse_fake_index(raw: bytes) -> _FakeParsedIndex:
    """Minimal deterministic test parser matching frico_native.board_layer's contract."""
    if not raw.endswith(b"\n"):
        raise ValueError("missing final LF")
    lines = raw.decode("utf-8").split("\n")[:-1]
    if len(lines) < 4 or lines[0] != "frico-board-layer-index-v1":
        raise ValueError("bad header")
    if not lines[1].startswith("features=") or not lines[2].startswith("audio_units="):
        raise ValueError("bad metadata headers")
    f_val = lines[1].removeprefix("features=")
    u_val = lines[2].removeprefix("audio_units=")
    features = () if f_val == "none" else tuple(f_val.split(","))
    units = () if u_val == "none" else tuple(u_val.split(","))
    entries: list[_FakeEntry] = []
    for row in lines[3:]:
        parts = row.split("\t")
        if len(parts) != 6 or parts[0] not in ("dir", "file", "symlink"):
            raise ValueError("bad row")
        entries.append(_FakeEntry(parts[0], parts[5]))
    return _FakeParsedIndex(features, units, tuple(entries))


def _mke2fs_bin() -> str:
    usr_bin = Path("/usr/bin/mke2fs")
    if usr_bin.is_file():
        return str(usr_bin)
    found = shutil.which("mke2fs")
    if found is None:
        raise unittest.SkipTest("mke2fs unavailable")
    return found


def _make_board_ext4(
    root: Path,
    *,
    name: str = "board-layer.ext4",
    uuid_str: str = _TEST_UUID,
    label: str = board_mod.BOARD_VOLUME_LABEL,
    journal: bool = False,
    size_bytes: int | None = None,
) -> Path:
    src = root / f"_src_{name}"
    (src / "overlay" / "usr" / "bin").mkdir(parents=True)
    (src / "overlay" / "usr" / "bin" / "hello").write_bytes(b"hello\n")
    image = root / name
    actual_size = (
        (8 * 1024 * 1024 if journal else 2 * 1024 * 1024)
        if size_bytes is None
        else size_bytes
    )
    with image.open("wb") as fh:
        fh.truncate(actual_size)
    features = (
        "has_journal" if journal else "^has_journal,^orphan_file,^metadata_csum_seed"
    )
    cmd = [
        _mke2fs_bin(),
        "-q",
        "-t",
        "ext4",
        "-b",
        "4096",
        "-O",
        features,
        "-U",
        uuid_str,
        "-L",
        label,
        "-d",
        str(src),
        str(image),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"mke2fs failed: {proc.stderr}")
    sb = image.read_bytes()[1024:2048]
    has_journal = bool(struct.unpack_from("<I", sb, 92)[0] & 0x4)
    if has_journal != journal:
        raise RuntimeError(f"mke2fs journal flag mismatch: expected {journal}")
    os.chmod(image, 0o600)
    return image


def _canonical_index(
    *,
    features: str = "none",
    audio_units: str = "none",
    extra_rows: tuple[str, ...] = (),
) -> bytes:
    file_sha = hashlib.sha256(b"hello\n").hexdigest()
    rows = [
        "frico-board-layer-index-v1",
        f"features={features}",
        f"audio_units={audio_units}",
        "dir\t0755\t0:0\t0\t-\tusr",
        "dir\t0755\t0:0\t0\t-\tusr/bin",
        f"file\t0644\t0:0\t6\t{file_sha}\tusr/bin/hello",
        *extra_rows,
    ]
    return ("\n".join(rows) + "\n").encode("utf-8")


def _build_manifest(
    *,
    image_bytes: bytes,
    index_bytes: bytes,
    features: list[str] | None = None,
    audio_units: list[str] | None = None,
    directories: int = 2,
    files: int = 1,
    symlinks: int = 0,
    overrides: Mapping[str, object] | None = None,
) -> dict[str, object]:
    manifest: dict[str, object] = {
        "schema": board_mod.BOARD_LAYER_SCHEMA,
        "schema_version": board_mod.BOARD_LAYER_SCHEMA_VERSION,
        "generator": board_mod.BOARD_LAYER_GENERATOR,
        "license": board_mod.BOARD_LAYER_LICENSE,
        "artifact_kind": board_mod.BOARD_LAYER_ARTIFACT_KIND,
        "image_filename": board_mod.BOARD_LAYER_IMAGE,
        "index_filename": board_mod.BOARD_LAYER_INDEX,
        "overlay_root": board_mod.BOARD_LAYER_OVERLAY_ROOT,
        "layout": board_mod.BOARD_LAYER_LAYOUT,
        "source_date_epoch": 1700000000,
        "features": [] if features is None else features,
        "audio_units": [] if audio_units is None else audio_units,
        "image_sha256": hashlib.sha256(image_bytes).hexdigest(),
        "image_size_bytes": len(image_bytes),
        "filesystem_uuid": _TEST_UUID,
        "volume_label": board_mod.BOARD_VOLUME_LABEL,
        "hash_seed": _TEST_HASH_SEED,
        "tree_sha256": _TEST_TREE_SHA,
        "index_sha256": hashlib.sha256(index_bytes).hexdigest(),
        "index_size_bytes": len(index_bytes),
        "target_overlay_tree_sha256": _TEST_TARGET_TREE_SHA,
        "entry_counts": {
            "directories": directories,
            "files": files,
            "symlinks": symlinks,
            "total": directories + files + symlinks,
        },
        "boot_ready": False,
        "flashable_image": False,
        "services_activated": False,
        "metadata_is_not_authentication": True,
    }
    if overrides:
        manifest.update(overrides)
    return manifest


def _write_export_dir(
    root: Path,
    *,
    export_name: str = "export",
    journal: bool = False,
    label: str = board_mod.BOARD_VOLUME_LABEL,
    uuid_str: str = _TEST_UUID,
    index_bytes: bytes | None = None,
    manifest_overrides: Mapping[str, object] | None = None,
    dir_mode: int = 0o700,
    file_mode: int = 0o600,
) -> tuple[Path, Path, dict[str, object], str]:
    bundle = root / f"bundle_{export_name}"
    bundle.mkdir(mode=0o700)
    export = root / export_name
    export.mkdir(mode=0o700)
    img_path = _make_board_ext4(
        root,
        name=f"_raw_{export_name}.ext4",
        uuid_str=uuid_str,
        label=label,
        journal=journal,
    )
    img_bytes = img_path.read_bytes()
    img_path.unlink()
    idx_bytes = _canonical_index() if index_bytes is None else index_bytes
    manifest = _build_manifest(
        image_bytes=img_bytes,
        index_bytes=idx_bytes,
        overrides=manifest_overrides,
    )
    manifest_raw = (json.dumps(manifest, sort_keys=True, indent=2) + "\n").encode(
        "utf-8"
    )
    manifest_sha = hashlib.sha256(manifest_raw).hexdigest()
    (export / board_mod.BOARD_LAYER_IMAGE).write_bytes(img_bytes)
    (export / board_mod.BOARD_LAYER_INDEX).write_bytes(idx_bytes)
    (export / board_mod.BOARD_LAYER_MANIFEST).write_bytes(manifest_raw)
    for fname in board_mod.BOARD_EXPORT_FILES:
        os.chmod(export / fname, file_mode)
    os.chmod(export, dir_mode)
    return export, bundle, manifest, manifest_sha


def _fake_board_module(
    verified_return: dict[str, object],
    *,
    side_effect: object | None = None,
) -> SimpleNamespace:
    def _verify(
        export_dir: Path,
        *,
        bundle: Path,
        expected_manifest_sha256: str | None = None,
    ) -> dict[str, object]:
        del export_dir, bundle, expected_manifest_sha256
        if callable(side_effect):
            side_effect()
        return verified_return

    return SimpleNamespace(
        verify_board_layer=_verify,
        parse_board_layer_index=_parse_fake_index,
    )


def _make_sealed_memfd(payload: bytes) -> int:
    writer = os.memfd_create("test-sealed", os.MFD_ALLOW_SEALING | os.MFD_CLOEXEC)
    try:
        os.write(writer, payload)
        fcntl.fcntl(writer, board_mod.F_ADD_SEALS, board_mod.REQUIRED_SEALS)
        return os.open(f"/proc/self/fd/{writer}", os.O_RDONLY | os.O_CLOEXEC)
    finally:
        os.close(writer)


def _fake_static_aarch64_elf() -> bytes:
    e_ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + (b"\x00" * 8)
    ehdr = e_ident + struct.pack(
        "<HHIQQQIHHHHHH", 2, 183, 1, 0x400078, 64, 0, 0, 64, 56, 1, 64, 0, 0
    )
    phdr = struct.pack("<IIQQQQQQ", 1, 5, 0, 0x400000, 0x400000, 136, 136, 4096)
    return ehdr + phdr + (b"\x00" * 16)


def _decode_cpio_names(initrd_path: Path) -> dict[str, bytes]:
    raw = gzip.decompress(initrd_path.read_bytes())
    entries: dict[str, bytes] = {}
    pos = 0
    while pos < len(raw):
        assert raw[pos : pos + 6] == b"070701"
        namesize = int(raw[pos + 94 : pos + 102], 16)
        filesize = int(raw[pos + 54 : pos + 62], 16)
        pos += 110
        name = raw[pos : pos + namesize - 1].decode("utf-8")
        pos = (pos + namesize + 3) & ~3
        data = raw[pos : pos + filesize]
        pos = (pos + filesize + 3) & ~3
        if name == "TRAILER!!!":
            break
        entries[name] = data
    return entries


def _fake_manifest_pin(manifest_raw: bytes, expected: str, *, mismatch: str) -> str:
    observed = hashlib.sha256(manifest_raw).hexdigest()
    if observed != expected:
        raise ComposeError(mismatch)
    return observed


class TestManifestAndIndexContract(unittest.TestCase):
    def test_validate_manifest_allows_exact_overlay_root_and_rejects_host_paths(
        self,
    ) -> None:
        img = b"\x00" * 4096
        idx = _canonical_index()
        summary = board_mod.BoardIndexSummary((), (), 2, 1, 0)
        manifest = _build_manifest(image_bytes=img, index_bytes=idx)
        msha = hashlib.sha256(b"m").hexdigest()
        verified = {**manifest, "manifest_sha256": msha}

        got = board_mod.validate_verified_manifest(
            verified,
            disk_manifest=manifest,
            observed_manifest_sha256=msha,
            summary=summary,
            image_size=len(img),
            index_size=len(idx),
            index_sha256=hashlib.sha256(idx).hexdigest(),
        )
        self.assertEqual(
            got,
            (hashlib.sha256(img).hexdigest(), _TEST_UUID, board_mod.BOARD_VOLUME_LABEL),
        )

        # Reject any other leading slash on overlay_root or any other string key.
        for bad_overrides in (
            {"overlay_root": "/etc"},
            {"overlay_root": "/overlay/"},
            {"image_filename": "/tmp/board-layer.ext4"},
            {"index_filename": "/home/user/board-layer.index"},
            {"volume_label": "/mnt/host"},
        ):
            bad_disk = _build_manifest(
                image_bytes=img, index_bytes=idx, overrides=bad_overrides
            )
            bad_verified = {**bad_disk, "manifest_sha256": msha}
            with self.assertRaises(ComposeError) as ctx:
                board_mod.validate_verified_manifest(
                    bad_verified,
                    disk_manifest=bad_disk,
                    observed_manifest_sha256=msha,
                    summary=summary,
                    image_size=len(img),
                    index_size=len(idx),
                    index_sha256=hashlib.sha256(idx).hexdigest(),
                )
            self.assertEqual(str(ctx.exception), "board_manifest_schema")

    def test_validate_manifest_rejects_path_dependent_keys_missing_keys_and_flag_mutations(
        self,
    ) -> None:
        img = b"\x00" * 4096
        idx = _canonical_index()
        summary = board_mod.BoardIndexSummary((), (), 2, 1, 0)
        msha = hashlib.sha256(b"m").hexdigest()

        for extra_key in ("source_bundle_manifest_sha256", "target_manifest_sha256"):
            bad_disk = _build_manifest(
                image_bytes=img, index_bytes=idx, overrides={extra_key: "f" * 64}
            )
            with self.assertRaises(ComposeError) as ctx:
                board_mod.validate_verified_manifest(
                    {**bad_disk, "manifest_sha256": msha},
                    disk_manifest=bad_disk,
                    observed_manifest_sha256=msha,
                    summary=summary,
                    image_size=len(img),
                    index_size=len(idx),
                    index_sha256=hashlib.sha256(idx).hexdigest(),
                )
            self.assertEqual(str(ctx.exception), "board_manifest_schema")

        # Missing required key.
        missing = _build_manifest(image_bytes=img, index_bytes=idx)
        del missing["overlay_root"]
        with self.assertRaises(ComposeError):
            board_mod.validate_verified_manifest(
                {**missing, "manifest_sha256": msha},
                disk_manifest=missing,
                observed_manifest_sha256=msha,
                summary=summary,
                image_size=len(img),
                index_size=len(idx),
                index_sha256=hashlib.sha256(idx).hexdigest(),
            )

        # Safety flags and entry_counts schema mutations.
        for bad_flag in (
            {"boot_ready": True},
            {"flashable_image": True},
            {"services_activated": True},
            {"metadata_is_not_authentication": False},
            {"source_date_epoch": True},
            {"entry_counts": {"directories": 2, "files": 1, "symlinks": 0}},
            {"entry_counts": {"directories": 2, "files": 1, "symlinks": 0, "total": 9}},
        ):
            bad_disk = _build_manifest(
                image_bytes=img, index_bytes=idx, overrides=bad_flag
            )
            with self.assertRaises(ComposeError):
                board_mod.validate_verified_manifest(
                    {**bad_disk, "manifest_sha256": msha},
                    disk_manifest=bad_disk,
                    observed_manifest_sha256=msha,
                    summary=summary,
                    image_size=len(img),
                    index_size=len(idx),
                    index_sha256=hashlib.sha256(idx).hexdigest(),
                )

    def test_parse_board_index_summary_delegates_and_enforces_bounds(self) -> None:
        idx = _canonical_index(
            features="audio,wifi",
            audio_units="pipewire.service,wireplumber.service",
        )
        fake_mod = _fake_board_module({})
        with mock.patch.object(
            board_mod, "_import_frico_board_layer", return_value=fake_mod
        ):
            summary = board_mod.parse_board_index_summary(idx)
            self.assertEqual(summary.features, ("audio", "wifi"))
            self.assertEqual(
                summary.audio_units, ("pipewire.service", "wireplumber.service")
            )
            self.assertEqual(
                (summary.directories, summary.files, summary.symlinks), (2, 1, 0)
            )
            self.assertEqual(summary.leaves, 1)

            # Audio without units rejected.
            bad_audio = _canonical_index(features="audio", audio_units="none")
            with self.assertRaises(ComposeError) as ctx:
                board_mod.parse_board_index_summary(bad_audio)
            self.assertEqual(str(ctx.exception), "board_index")

            # Units without audio rejected.
            bad_units = _canonical_index(
                features="none", audio_units="pipewire.service,wireplumber.service"
            )
            with self.assertRaises(ComposeError) as ctx:
                board_mod.parse_board_index_summary(bad_units)
            self.assertEqual(str(ctx.exception), "board_index")

        with (
            mock.patch.object(
                board_mod,
                "_import_frico_board_layer",
                side_effect=ComposeError("board_verifier_unavailable"),
            ),
            self.assertRaises(ComposeError) as ctx,
        ):
            board_mod.parse_board_index_summary(idx)
        self.assertEqual(str(ctx.exception), "board_verifier_unavailable")


class TestOpenVerifiedBoardLayer(unittest.TestCase):
    def test_open_verified_board_layer_seals_ro_memfd_for_0700_and_0500(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-vm-bl-") as td:
            root = Path(td)
            scratch = root / "scratch"
            scratch.mkdir(mode=0o700)
            for dmode, fmode, tag in ((0o700, 0o600, "rw"), (0o500, 0o400, "ro")):
                export, bundle, manifest, msha = _write_export_dir(
                    root, export_name=f"exp_{tag}", dir_mode=dmode, file_mode=fmode
                )
                try:
                    verified = {**manifest, "manifest_sha256": msha}
                    fake_mod = _fake_board_module(verified)
                    with (
                        mock.patch.object(
                            board_mod, "_require_manifest_pin", _fake_manifest_pin
                        ),
                        mock.patch.object(
                            board_mod,
                            "_import_frico_board_layer",
                            return_value=fake_mod,
                        ),
                        board_mod.open_verified_board_layer(
                            export,
                            bundle=bundle,
                            expected_manifest_sha256=msha,
                            scratch=scratch,
                        ) as layer,
                    ):
                        seals = fcntl.fcntl(layer.image_fd, board_mod.F_GET_SEALS)
                        self.assertEqual(
                            seals & board_mod.REQUIRED_SEALS, board_mod.REQUIRED_SEALS
                        )
                        self.assertEqual(
                            layer.volume_label, board_mod.BOARD_VOLUME_LABEL
                        )
                        self.assertEqual(layer.filesystem_uuid, _TEST_UUID)
                        self.assertEqual(layer.index_summary.leaves, 1)
                finally:
                    os.chmod(export, 0o700)
                    for fname in board_mod.BOARD_EXPORT_FILES:
                        os.chmod(export / fname, 0o600)

    def test_open_verified_board_layer_refuses_tampering_journal_toctou_and_bad_modes(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-vm-bl-neg-") as td:
            root = Path(td)
            scratch = root / "scratch"
            scratch.mkdir(mode=0o700)

            # 1. Non-private directory mode rejected.
            exp_perm, bundle_perm, _, msha_perm = _write_export_dir(
                root, export_name="exp_perm", dir_mode=0o755
            )
            with (
                mock.patch.object(
                    board_mod, "_require_manifest_pin", _fake_manifest_pin
                ),
                self.assertRaises(ComposeError) as ctx,
                board_mod.open_verified_board_layer(
                    exp_perm,
                    bundle=bundle_perm,
                    expected_manifest_sha256=msha_perm,
                    scratch=scratch,
                ),
            ):
                pass
            self.assertEqual(str(ctx.exception), "board_export_dir")

            # 2. Extra file rejected.
            exp_extra, bundle_extra, _, msha_extra = _write_export_dir(
                root, export_name="exp_extra"
            )
            (exp_extra / "extra.txt").write_bytes(b"x")
            with (
                self.assertRaises(ComposeError) as ctx,
                board_mod.open_verified_board_layer(
                    exp_extra,
                    bundle=bundle_extra,
                    expected_manifest_sha256=msha_extra,
                    scratch=scratch,
                ),
            ):
                pass
            self.assertEqual(str(ctx.exception), "board_export_dir")

            # 3. Hardlinked export file rejected.
            exp_hl, bundle_hl, _, msha_hl = _write_export_dir(
                root, export_name="exp_hl"
            )
            os.link(exp_hl / board_mod.BOARD_LAYER_MANIFEST, root / "hardlink-copy")
            with (
                self.assertRaises(ComposeError) as ctx,
                board_mod.open_verified_board_layer(
                    exp_hl,
                    bundle=bundle_hl,
                    expected_manifest_sha256=msha_hl,
                    scratch=scratch,
                ),
            ):
                pass
            self.assertEqual(str(ctx.exception), "board_manifest")

            # 4. Symlink export dir rejected.
            link_exp = root / "exp_symlink"
            link_exp.symlink_to(exp_extra)
            with (
                self.assertRaises(ComposeError),
                board_mod.open_verified_board_layer(
                    link_exp,
                    bundle=bundle_extra,
                    expected_manifest_sha256=msha_extra,
                    scratch=scratch,
                ),
            ):
                pass

            # 5. TOCTOU manifest replacement during verify_board_layer rejected.
            exp_toctou, bundle_toctou, manifest_toctou, msha_toctou = _write_export_dir(
                root, export_name="exp_toctou"
            )

            def _mutate_manifest() -> None:
                p = exp_toctou / board_mod.BOARD_LAYER_MANIFEST
                p.write_bytes(p.read_bytes() + b" ")

            fake_toctou = _fake_board_module(
                {**manifest_toctou, "manifest_sha256": msha_toctou},
                side_effect=_mutate_manifest,
            )
            with (
                mock.patch.object(
                    board_mod, "_require_manifest_pin", _fake_manifest_pin
                ),
                mock.patch.object(
                    board_mod, "_import_frico_board_layer", return_value=fake_toctou
                ),
                self.assertRaises(ComposeError) as ctx,
                board_mod.open_verified_board_layer(
                    exp_toctou,
                    bundle=bundle_toctou,
                    expected_manifest_sha256=msha_toctou,
                    scratch=scratch,
                ),
            ):
                pass
            self.assertEqual(str(ctx.exception), "board_export_changed")

            # 6. Journaled ext4 rejected even if manifest digests match.
            exp_j, bundle_j, manifest_j, msha_j = _write_export_dir(
                root, export_name="exp_journal", journal=True
            )
            fake_j = _fake_board_module({**manifest_j, "manifest_sha256": msha_j})
            with (
                mock.patch.object(
                    board_mod, "_require_manifest_pin", _fake_manifest_pin
                ),
                mock.patch.object(
                    board_mod, "_import_frico_board_layer", return_value=fake_j
                ),
                self.assertRaises(ComposeError) as ctx,
                board_mod.open_verified_board_layer(
                    exp_j,
                    bundle=bundle_j,
                    expected_manifest_sha256=msha_j,
                    scratch=scratch,
                ),
            ):
                pass
            self.assertEqual(str(ctx.exception), "board_unsupported_journal")

            # 7. Wrong volume label in superblock rejected.
            exp_lbl, bundle_lbl, manifest_lbl, msha_lbl = _write_export_dir(
                root, export_name="exp_label", label="wrong-label"
            )
            fake_lbl = _fake_board_module({**manifest_lbl, "manifest_sha256": msha_lbl})
            with (
                mock.patch.object(
                    board_mod, "_require_manifest_pin", _fake_manifest_pin
                ),
                mock.patch.object(
                    board_mod, "_import_frico_board_layer", return_value=fake_lbl
                ),
                self.assertRaises(ComposeError) as ctx,
                board_mod.open_verified_board_layer(
                    exp_lbl,
                    bundle=bundle_lbl,
                    expected_manifest_sha256=msha_lbl,
                    scratch=scratch,
                ),
            ):
                pass
            self.assertEqual(str(ctx.exception), "board_ext4_identity")

            # 8. Corrupted ext4 filesystem caught by e2fsck -fn.
            exp_corrupt, bundle_corrupt, _, _ = _write_export_dir(
                root, export_name="exp_corrupt"
            )
            img_file = exp_corrupt / board_mod.BOARD_LAYER_IMAGE
            corrupted = bytearray(img_file.read_bytes())
            # Zero the block group descriptor table (block 1) while leaving superblock intact.
            corrupted[4096:8192] = b"\xff" * 4096
            img_file.write_bytes(bytes(corrupted))
            idx_raw = (exp_corrupt / board_mod.BOARD_LAYER_INDEX).read_bytes()
            c_manifest = _build_manifest(
                image_bytes=bytes(corrupted), index_bytes=idx_raw
            )
            c_manifest_raw = (json.dumps(c_manifest, sort_keys=True) + "\n").encode(
                "utf-8"
            )
            c_msha = hashlib.sha256(c_manifest_raw).hexdigest()
            (exp_corrupt / board_mod.BOARD_LAYER_MANIFEST).write_bytes(c_manifest_raw)
            os.chmod(exp_corrupt / board_mod.BOARD_LAYER_MANIFEST, 0o600)
            fake_c = _fake_board_module({**c_manifest, "manifest_sha256": c_msha})
            with (
                mock.patch.object(
                    board_mod, "_require_manifest_pin", _fake_manifest_pin
                ),
                mock.patch.object(
                    board_mod, "_import_frico_board_layer", return_value=fake_c
                ),
                self.assertRaises(ComposeError) as ctx,
                board_mod.open_verified_board_layer(
                    exp_corrupt,
                    bundle=bundle_corrupt,
                    expected_manifest_sha256=c_msha,
                    scratch=scratch,
                ),
            ):
                pass
            self.assertEqual(str(ctx.exception), "board_e2fsck_failed")


class TestWireConsoleAndLauncher(unittest.TestCase):
    def test_qemu_command_attaches_two_read_only_nvme_namespaces(self) -> None:
        cmd = board_mod.board_qemu_command(
            "/usr/bin/qemu-system-aarch64",
            Path("/work/Image"),
            Path("/work/initramfs.cpio.gz"),
            volume_fd=11,
            board_fd=12,
        )
        self.assertIn("tcg,thread=single", cmd)
        self.assertIn("fd=11,set=1", cmd)
        self.assertIn("fd=12,set=2", cmd)
        self.assertIn("nvme-ns,drive=frico-board-raw,bus=nvme0,nsid=2", cmd)
        board_nodes = [
            json.loads(arg)
            for arg in cmd
            if arg.startswith("{") and "frico-board-" in arg
        ]
        self.assertEqual(len(board_nodes), 2)
        self.assertTrue(all(node.get("read-only") is True for node in board_nodes))

    def test_parse_board_evidence_pass_refusals_and_forgeries(self) -> None:
        nonce = "0123456789abcdef0123456789abcdef"
        idx = _canonical_index(
            features="audio,wifi",
            audio_units="pipewire.service,wireplumber.service",
        )
        summary = board_mod.BoardIndexSummary(
            ("audio", "wifi"), ("pipewire.service", "wireplumber.service"), 2, 1, 0
        )
        layer = board_mod.VerifiedBoardLayer(
            image_fd=-1,
            image_bytes=2 * 1024 * 1024,
            image_sha256="d" * 64,
            index_bytes=idx,
            index_sha256=hashlib.sha256(idx).hexdigest(),
            manifest_sha256="e" * 64,
            filesystem_uuid=_TEST_UUID,
            volume_label=board_mod.BOARD_VOLUME_LABEL,
            index_summary=summary,
        )
        receipt = board_mod.compute_board_receipt_sha256(
            nonce=nonce,
            subvolid=5,
            volume_sha256=_TEST_VOL_SHA,
            board_image_bytes=layer.image_bytes,
            board_image_sha256=layer.image_sha256,
            board_index_sha256=layer.index_sha256,
            features_csv=summary.features_csv,
            leaves=summary.leaves,
            shared=2,
            metadata_fixture=True,
        )
        good_console = (
            f"FRICO_COMPOSE_BTRFS_BOARD {nonce} pass 5 1 2 1 {receipt}\n"
            f"FRICO_COMPOSE_BTRFS_BOARD {nonce} shutdown\n"
            "[    1.234567] reboot: Power down\n"
        ).encode("ascii")
        ev = board_mod.parse_board_evidence(
            good_console,
            nonce=nonce,
            subvolid=5,
            volume_sha256=_TEST_VOL_SHA,
            board_layer=layer,
            metadata_fixture=True,
            allowed_failures=btrfs.GUEST_FAILURES | board_mod.BOARD_GUEST_FAILURES,
        )
        self.assertEqual(ev.result, "pass")
        self.assertTrue(ev.shutdown)
        self.assertEqual(ev.shared, 2)
        self.assertEqual(ev.receipt_sha256, receipt)

        # Wrong receipt hash, wrong nonce, foreign marker, bad shared count all refused.
        for bad_console in (
            good_console.replace(receipt.encode("ascii"), b"0" * 64),
            good_console.replace(nonce.encode("ascii"), b"f" * 32),
            b"FRICO_COMPOSE_BTRFS stray\n" + good_console,
            good_console.replace(b"pass 5 1 2 1", b"pass 5 1 9 1"),
        ):
            bad_ev = board_mod.parse_board_evidence(
                bad_console,
                nonce=nonce,
                subvolid=5,
                volume_sha256=_TEST_VOL_SHA,
                board_layer=layer,
                metadata_fixture=True,
                allowed_failures=btrfs.GUEST_FAILURES | board_mod.BOARD_GUEST_FAILURES,
            )
            self.assertEqual(bad_ev.result, "invalid_evidence")

        # Every new board refusal code is recognized cleanly.
        for code in sorted(board_mod.BOARD_GUEST_FAILURES):
            fail_console = (
                f"FRICO_COMPOSE_BTRFS_BOARD {nonce} fail {code}\n"
                f"FRICO_COMPOSE_BTRFS_BOARD {nonce} shutdown\n"
                "reboot: Power down\n"
            ).encode("ascii")
            fail_ev = board_mod.parse_board_evidence(
                fail_console,
                nonce=nonce,
                subvolid=5,
                volume_sha256=_TEST_VOL_SHA,
                board_layer=layer,
                metadata_fixture=False,
                allowed_failures=btrfs.GUEST_FAILURES | board_mod.BOARD_GUEST_FAILURES,
            )
            self.assertEqual(fail_ev.result, code)
            self.assertTrue(fail_ev.shutdown)

    def test_compose_verified_volume_with_board_layer_initramfs_and_redaction(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-vm-bl-compose-") as td:
            root = Path(td)
            work = root / "work"
            work.mkdir(mode=0o700)
            kernel = root / "Image.gz"
            kernel.write_bytes(gzip.compress(b"KERNEL-IMAGE-TEST"))
            init_elf = _fake_static_aarch64_elf()
            init_path = root / "compose-init"
            init_path.write_bytes(init_elf)
            init_sha = hashlib.sha256(init_elf).hexdigest()

            vol_bytes = b"B" * 65536
            vol_sha = hashlib.sha256(vol_bytes).hexdigest()
            vol_fd = _make_sealed_memfd(vol_bytes)

            board_img = _make_board_ext4(root, name="board.ext4").read_bytes()
            board_sha = hashlib.sha256(board_img).hexdigest()
            board_fd = _make_sealed_memfd(board_img)

            idx = _canonical_index()
            idx_sha = hashlib.sha256(idx).hexdigest()
            summary = board_mod.BoardIndexSummary((), (), 2, 1, 0)
            layer = board_mod.VerifiedBoardLayer(
                image_fd=board_fd,
                image_bytes=len(board_img),
                image_sha256=board_sha,
                index_bytes=idx,
                index_sha256=idx_sha,
                manifest_sha256="e" * 64,
                filesystem_uuid=_TEST_UUID,
                volume_label=board_mod.BOARD_VOLUME_LABEL,
                index_summary=summary,
            )
            volume = VerifiedVolume(vol_fd, len(vol_bytes), vol_sha, 5)
            captured: dict[str, object] = {}

            def _fake_run(
                command: list[str],
                *,
                fds: tuple[int, ...],
                cwd: Path,
                timeout: float,
                clean_env: bool = False,
            ) -> tuple[int, None, bytes]:
                del cwd, timeout, clean_env
                captured["command"] = list(command)
                captured["fds"] = fds
                initrd = Path(command[command.index("-initrd") + 1])
                cpio = _decode_cpio_names(initrd)
                captured["cpio"] = cpio
                opts = cpio["compose-options"].decode("ascii")
                nonce = opts.split(" ", 1)[0]
                receipt = board_mod.compute_board_receipt_sha256(
                    nonce=nonce,
                    subvolid=5,
                    volume_sha256=vol_sha,
                    board_image_bytes=len(board_img),
                    board_image_sha256=board_sha,
                    board_index_sha256=idx_sha,
                    features_csv="none",
                    leaves=1,
                    shared=2,
                    metadata_fixture=True,
                )
                console = (
                    f"FRICO_COMPOSE_BTRFS_BOARD {nonce} pass 5 1 2 1 {receipt}\n"
                    f"FRICO_COMPOSE_BTRFS_BOARD {nonce} shutdown\n"
                    "reboot: Power down\n"
                ).encode("ascii")
                return 0, None, console

            try:
                fake_mod = _fake_board_module({})
                with (
                    mock.patch.object(
                        board_mod, "_import_frico_board_layer", return_value=fake_mod
                    ),
                    mock.patch.object(
                        btrfs,
                        "_kernel_image",
                        side_effect=lambda _src, dst: dst.write_bytes(b"KERNEL"),
                    ),
                    mock.patch.object(btrfs, "run_bounded_fds", side_effect=_fake_run),
                ):
                    report = btrfs.compose_verified_volume_with_board_layer(
                        volume,
                        Bootstrap(kernel, init_path, init_sha),
                        layer,
                        work,
                        timeout=20,
                        metadata_fixture=True,
                    )
            finally:
                os.close(vol_fd)
                os.close(board_fd)

            self.assertTrue(report["passed"], report)
            self.assertEqual(report["compose_mode"], "btrfs-board")
            self.assertTrue(report["board_byte_identical"])
            self.assertFalse(report["board_layer_executed"])
            self.assertEqual(report["board_leaves_checked"], 1)
            self.assertEqual(report["system_directories_checked"], 2)
            self.assertTrue(report["synthetic_metadata_checked"])
            self.assertNotIn(str(root), json.dumps(report))

            cpio_files = captured["cpio"]
            assert isinstance(cpio_files, dict)
            self.assertEqual(
                set(cpio_files.keys()),
                {
                    "dev",
                    "proc",
                    "sys",
                    "work",
                    "dev/console",
                    "init",
                    "compose-options",
                    "board-layer-context",
                    "board-index",
                },
            )
            self.assertNotIn("target", cpio_files)
            self.assertNotIn("target-index", cpio_files)
            ctx_lines = cpio_files["board-layer-context"].decode("ascii").splitlines()
            self.assertEqual(len(ctx_lines), 7)
            self.assertEqual(ctx_lines[0], board_mod.BOARD_LAYER_CONTEXT_HEADER)
            self.assertEqual(ctx_lines[3], f"volume_sha256={vol_sha}")
            self.assertEqual(ctx_lines[5], f"board_image_sha256={board_sha}")
            self.assertEqual(ctx_lines[6], f"board_index_sha256={idx_sha}")

    def test_launcher_cli_option_matrix_and_board_dispatch(self) -> None:
        base = [
            "--selector",
            "/tmp/sel",
            "--selector-sha256",
            _TEST_SEL_SHA,
            "--image",
            "/tmp/disk.img",
            "--image-sha256",
            _TEST_IMG_SHA,
            "--partition-name",
            "sys",
            "--partition-offset-bytes",
            "1048576",
            "--volume-bytes",
            "65536",
            "--volume-sha256",
            _TEST_VOL_SHA,
            "--subvolid",
            "5",
            "--kernel",
            "/tmp/Image.gz",
            "--init",
            "/tmp/compose-init",
            "--init-sha256",
            "1" * 64,
            "--work-dir",
            "/tmp/work",
        ]
        bad_combos: list[tuple[list[str], str]] = [
            ([], "invalid_arguments"),
            (["--board-layer", "/tmp/bl"], "invalid_arguments"),
            (
                ["--board-layer", "/tmp/bl", "--board-bundle", "/tmp/bd"],
                "invalid_arguments",
            ),
            (
                [
                    "--target-stage",
                    "/tmp/ts",
                    "--target-manifest-sha256",
                    "2" * 64,
                    "--board-layer",
                    "/tmp/bl",
                    "--board-bundle",
                    "/tmp/bd",
                    "--board-manifest-sha256",
                    "3" * 64,
                ],
                "invalid_arguments",
            ),
            (
                [
                    "--board-layer",
                    "/tmp/bl",
                    "--board-bundle",
                    "/tmp/bd",
                    "--board-manifest-sha256",
                    "3" * 64,
                    "--system-observation-profile",
                    "/tmp/obs.json",
                    "--system-observation-sha256",
                    "4" * 64,
                ],
                "board_incompatible_options",
            ),
            (
                [
                    "--board-layer",
                    "/tmp/bl",
                    "--board-bundle",
                    "/tmp/bd",
                    "--board-manifest-sha256",
                    "3" * 64,
                    "--session-binding-pins",
                    "/tmp/pins.json",
                    "--session-binding-sha256",
                    "5" * 64,
                ],
                "board_incompatible_options",
            ),
        ]
        for extra_args, expected_err in bad_combos:
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = launcher.main([*base, *extra_args])
            self.assertEqual(rc, 2)
            payload = json.loads(buf.getvalue())
            self.assertFalse(payload["passed"])
            self.assertEqual(payload["error"], expected_err)
            self.assertNotIn("/tmp/", buf.getvalue())

        # Valid board CLI dispatches through compose_with_selector cleanly.
        with tempfile.TemporaryDirectory(prefix="frico-vm-bl-cli-") as td:
            root = Path(td)
            work = root / "work"
            work.mkdir(mode=0o700)
            sel = root / "system-volume"
            sel.write_bytes(b"\x7fELF" + b"\x00" * 64)
            sel_sha = hashlib.sha256(sel.read_bytes()).hexdigest()
            dummy_layer = board_mod.VerifiedBoardLayer(
                image_fd=-1,
                image_bytes=4096,
                image_sha256="d" * 64,
                index_bytes=b"",
                index_sha256="e" * 64,
                manifest_sha256="f" * 64,
                filesystem_uuid=_TEST_UUID,
                volume_label=board_mod.BOARD_VOLUME_LABEL,
                index_summary=board_mod.BoardIndexSummary((), (), 2, 1, 0),
            )

            @contextmanager
            def _open_board(
                *_a: object, **_k: object
            ) -> Generator[board_mod.VerifiedBoardLayer, None, None]:
                yield dummy_layer

            @contextmanager
            def _open_vol(
                *_a: object, **_k: object
            ) -> Generator[VerifiedVolume, None, None]:
                yield VerifiedVolume(-1, 65536, _TEST_VOL_SHA, 5)

            passed_report = btrfs.empty_report()
            passed_report["passed"] = True
            passed_report["compose_mode"] = "btrfs-board"

            with (
                mock.patch.object(launcher, "open_verified_board_layer", _open_board),
                mock.patch.object(launcher, "_select_volume", _open_vol),
                mock.patch.object(
                    launcher,
                    "compose_verified_volume_with_board_layer",
                    return_value=passed_report,
                ) as mock_compose,
            ):
                res = launcher.compose_with_selector(
                    Selector(
                        sel,
                        sel_sha,
                        root / "disk.img",
                        "sys",
                        SelectionPins(_TEST_IMG_SHA, 1048576, 65536, _TEST_VOL_SHA, 5),
                    ),
                    Bootstrap(root / "Image.gz", root / "init", "1" * 64),
                    board_layer=root / "bl",
                    board_bundle=root / "bd",
                    board_manifest_sha256="f" * 64,
                    work_dir=work,
                    metadata_fixture=True,
                )
            self.assertTrue(res["passed"])
            mock_compose.assert_called_once()


if __name__ == "__main__":
    unittest.main()
