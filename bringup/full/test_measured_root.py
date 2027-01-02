# SPDX-License-Identifier: MIT
"""Host-only generated tests for opt-in measured Frame root selection."""

from collections.abc import Callable
import gzip
import hashlib
import io
from pathlib import Path
import stat
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import uuid

from frico_vm.initramfs import CpioEntry, encode_cpio_newc
import measured_root
from measured_root import (
    BLOCK,
    CAPABILITY,
    LEGACY_MAX_ROOT_BYTES,
    MEASURED_MAX_ROOT_BYTES,
    MeasuredRoot,
    bind,
    from_cli,
    inspect,
    inspect_boot,
    inspect_volume,
    measure_file,
    measure_stream,
    parse,
    read_cpio_entries,
    require_measured_root_init,
    validate_binding,
)
from pack import wrap_boot
from provision import Layout
from provision import inspect as inspect_legacy
from state_spec import GUARD, StateSpec
from storage import verity_digest

MIB = 1 << 20
INIT_BYTES = b"FRICO_STATE_V2 guard verified\n" + CAPABILITY + b"\n"


def _make_guarded_ext4(
    content: Path,
    disk: Path,
    identity: uuid.UUID,
    prefix: int,
    *,
    tail: bytes = b"",
) -> None:
    extent = prefix - len(GUARD)
    with disk.open("wb") as out:
        out.truncate(extent)
    subprocess.run(
        [
            "mkfs.ext4",
            "-q",
            "-b",
            "4096",
            "-O",
            "verity",
            "-E",
            "root_owner=0:0",
            "-U",
            str(identity),
            "-L",
            "frico-state",
            "-d",
            content,
            disk,
        ],
        check=True,
    )
    with disk.open("r+b") as out:
        out.seek(extent)
        out.write(GUARD)
        if tail:
            out.write(tail)


def _write_boot_media(
    media: Path,
    *,
    init: bytes,
    root_spec: bytes,
    state_spec: bytes,
    measured_spec: bytes | None,
    extra_entries: list[CpioEntry] | None = None,
) -> None:
    archive = [
        CpioEntry("init", stat.S_IFREG | 0o755, init),
        CpioEntry("root.spec", stat.S_IFREG | 0o400, root_spec),
        CpioEntry("state.spec", stat.S_IFREG | 0o400, state_spec),
    ]
    if measured_spec is not None:
        archive.append(
            CpioEntry("measured-root.spec", stat.S_IFREG | 0o400, measured_spec)
        )
    if extra_entries:
        archive.extend(extra_entries)
    ramdisk = gzip.compress(encode_cpio_newc(archive), compresslevel=1, mtime=0)
    (media / "initramfs.gz").write_bytes(ramdisk)
    (media / "state.spec").write_bytes(state_spec)
    if measured_spec is not None:
        (media / "measured-root.spec").write_bytes(measured_spec)
    wrap_boot(media, b"kernel-fixture", b"dtb-fixture", ramdisk)


class MeasuredRootSpecTests(unittest.TestCase):
    def test_shared_vectors(self) -> None:
        sha = "a" * 64
        verity = "b" * 64
        for line in (
            Path(__file__).with_name("measured_root.vectors").read_text().splitlines()
        ):
            expected, data = line.split(" ", 1)
            raw = (
                data.replace("\\n", "\n")
                .replace("\\r", "\r")
                .replace("{s}", sha)
                .replace("{S}", "A" * 64)
                .replace("{m}", verity)
                .replace("{M}", "B" * 64)
                .encode("ascii")
            )
            with self.subTest(line=line):
                if expected == "bad":
                    with self.assertRaises(ValueError):
                        parse(raw)
                else:
                    parsed = parse(raw)
                    self.assertEqual(parsed.length, int(expected))
                    self.assertEqual(parsed.name, f"frame-{verity}.btrfs")
                    self.assertEqual(parsed.state_dir, f"state-{verity}")
                    self.assertEqual(parsed.home_dir, f"state-{verity}/home")
                    self.assertEqual(parsed.upper_dir, f"state-{verity}/upper")
                    self.assertEqual(parsed.work_dir, f"state-{verity}/work")
                    self.assertEqual(parsed.sha256, sha)
                    self.assertEqual(parsed.measurement, verity)
                    self.assertEqual(parsed.encode(), raw)

    def test_from_cli_and_capability(self) -> None:
        sha = "a" * 64
        verity = "b" * 64
        self.assertIsNone(from_cli(None, None, None))
        for args in (
            (4096, None, None),
            (None, sha, None),
            (None, None, verity),
            (4096, sha, None),
        ):
            with self.assertRaises(ValueError):
                from_cli(*args)
        spec = from_cli(MEASURED_MAX_ROOT_BYTES, sha, verity)
        assert spec is not None
        self.assertEqual(spec.length, 10_737_418_240)
        require_measured_root_init(INIT_BYTES)
        with self.assertRaisesRegex(ValueError, "guarded"):
            require_measured_root_init(CAPABILITY)
        with self.assertRaisesRegex(ValueError, "compatible"):
            require_measured_root_init(b"FRICO_STATE_V2 guard verified")

    def test_bind_and_validate_binding(self) -> None:
        identity = "1" * 32
        old_verity = "d" * 64
        sha = "a" * 64
        new_verity = "b" * 64
        other = "c" * 64
        prefix = 64 * MIB
        original_state = StateSpec(identity, old_verity, prefix).encode()
        original_pin = hashlib.sha256(original_state).hexdigest()
        legacy_state = StateSpec(identity, old_verity).encode()

        for size in (
            4096,
            (4 << 30) + 4096,
            5 << 30,
            LEGACY_MAX_ROOT_BYTES,
            LEGACY_MAX_ROOT_BYTES + 4096,
            MEASURED_MAX_ROOT_BYTES,
        ):
            measured = MeasuredRoot(size, sha, new_verity)
            bound = bind(original_state, original_pin, measured)
            self.assertEqual(bound.state.identity, identity)
            self.assertEqual(bound.state.prefix, prefix)
            self.assertEqual(bound.state.measurement, new_verity)
            self.assertEqual(bound.subvolid, 5)
            self.assertEqual(bound.root_spec, f"btrfs\n{size}\n{sha}\n5\n".encode())
            self.assertEqual(
                validate_binding(
                    bound.root_spec, bound.state_spec, bound.measured_spec
                ),
                bound,
            )

        measured = MeasuredRoot(MEASURED_MAX_ROOT_BYTES, sha, new_verity)
        bound = bind(original_state, original_pin, measured)
        for bad_pin in ("", "0" * 64, original_pin.upper()):
            with self.assertRaises(ValueError):
                bind(original_state, bad_pin, measured)
        with self.assertRaisesRegex(ValueError, "guarded"):
            bind(legacy_state, hashlib.sha256(legacy_state).hexdigest(), measured)
        with self.assertRaisesRegex(ValueError, "guarded"):
            validate_binding(
                bound.root_spec,
                StateSpec(identity, new_verity).encode(),
                bound.measured_spec,
            )
        with self.assertRaisesRegex(ValueError, "state mismatch"):
            validate_binding(bound.root_spec, original_state, bound.measured_spec)
        for bad_root in (
            f"ext4\n{MEASURED_MAX_ROOT_BYTES}\n{sha}\n5\n".encode(),
            f"btrfs\n{MEASURED_MAX_ROOT_BYTES - 4096}\n{sha}\n5\n".encode(),
            f"btrfs\n{MEASURED_MAX_ROOT_BYTES}\n{other}\n5\n".encode(),
            f"btrfs\n{MEASURED_MAX_ROOT_BYTES}\n{new_verity}\n5\n".encode(),
            f"btrfs\n{MEASURED_MAX_ROOT_BYTES}\n{sha}\n0\n".encode(),
            f"btrfs\n{MEASURED_MAX_ROOT_BYTES}\n{sha}\n05\n".encode(),
            f"btrfs\n{MEASURED_MAX_ROOT_BYTES}\n{sha}\n5\r\n".encode(),
            f"btrfs\n{MEASURED_MAX_ROOT_BYTES}\n{sha}\n5\nextra\n".encode(),
        ):
            with self.assertRaisesRegex(ValueError, "root spec mismatch"):
                validate_binding(bad_root, bound.state_spec, bound.measured_spec)

    def test_measure_stream_matches_verity_digest_and_size_caps(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            for blocks in (1, 2, 128, 129):
                data = bytes((i * 37) & 0xFF for i in range(blocks * BLOCK))
                path = work / f"img-{blocks}"
                path.write_bytes(data)
                expected_sha = hashlib.sha256(data).hexdigest()
                expected_verity = verity_digest(path)
                measured = measure_file(path)
                self.assertEqual(measured.length, len(data))
                self.assertEqual(measured.sha256, expected_sha)
                self.assertEqual(measured.measurement, expected_verity)
                self.assertNotEqual(expected_sha, expected_verity)
                self.assertEqual(
                    measure_stream(io.BytesIO(data), len(data)),
                    (expected_sha, expected_verity),
                )
            with self.assertRaisesRegex(ValueError, "incomplete"):
                measure_stream(io.BytesIO(b"x" * 4095), 4096)
            with self.assertRaisesRegex(ValueError, "oversized"):
                measure_stream(io.BytesIO(b"x" * 4097), 4096)

            # Default verity_digest stays capped at 6 GiB; explicit cap allows 10 GiB only.
            sparse = work / "sparse"
            with sparse.open("wb") as out:
                out.truncate(LEGACY_MAX_ROOT_BYTES + BLOCK)
            with self.assertRaisesRegex(ValueError, "aligned Frame"):
                verity_digest(sparse)
            with sparse.open("wb") as out:
                out.truncate(MEASURED_MAX_ROOT_BYTES + BLOCK)
            with self.assertRaisesRegex(ValueError, "aligned Frame"):
                verity_digest(sparse, max_bytes=MEASURED_MAX_ROOT_BYTES)
            with self.assertRaisesRegex(ValueError, "invalid Frame size limit"):
                verity_digest(sparse, max_bytes=MEASURED_MAX_ROOT_BYTES + BLOCK)

    def test_cpio_rejects_duplicate_and_trailing_entries(self) -> None:
        entry = CpioEntry("measured-root.spec", stat.S_IFREG | 0o400, b"a")
        dup = gzip.compress(
            encode_cpio_newc(
                [entry, CpioEntry("./measured-root.spec", stat.S_IFREG | 0o400, b"b")]
            ),
            compresslevel=1,
            mtime=0,
        )
        with self.assertRaisesRegex(ValueError, "duplicate"):
            read_cpio_entries(dup)
        trailing = gzip.compress(
            encode_cpio_newc([entry]) + b"garbage", compresslevel=1, mtime=0
        )
        with self.assertRaisesRegex(ValueError, "trailing"):
            read_cpio_entries(trailing)


class MeasuredRootInspectionTests(unittest.TestCase):
    def _build_fixture(
        self,
        work: Path,
        *,
        mutate_content: Callable[[Path, MeasuredRoot], object] | None = None,
        tail: bytes = b"",
    ) -> tuple[Path, Path, Path, measured_root.BoundSpecs, Layout]:
        prefix = 16 * MIB
        identity = uuid.uuid4()
        old_root = work / "old.btrfs"
        new_root = work / "new.btrfs"
        old_root.write_bytes(b"\x11" * (256 * 1024))
        new_root.write_bytes(b"\x22" * (384 * 1024))
        old_verity = verity_digest(old_root)
        measured = measure_file(new_root)
        original_state = StateSpec(identity.hex, old_verity, prefix).encode()
        bound = bind(
            original_state,
            hashlib.sha256(original_state).hexdigest(),
            measured,
        )

        content = work / "content"
        content.mkdir()
        (content / "frame.btrfs").write_bytes(old_root.read_bytes())
        for legacy in ("home", "upper", "work"):
            (content / legacy).mkdir()
        (content / measured.name).write_bytes(new_root.read_bytes())
        state_dir = content / measured.state_dir
        state_dir.mkdir(mode=0o700)
        for child in ("home", "upper", "work"):
            (state_dir / child).mkdir()
        if mutate_content is not None:
            mutate_content(content, measured)

        media = work / "media"
        media.mkdir()
        _make_guarded_ext4(content, media / "state.ext4", identity, prefix, tail=tail)
        _write_boot_media(
            media,
            init=INIT_BYTES,
            root_spec=bound.root_spec,
            state_spec=bound.state_spec,
            measured_spec=bound.measured_spec,
        )
        target = Layout(64 * MIB, prefix + len(tail) + MIB, "generated")
        return media, old_root, new_root, bound, target

    def test_valid_measured_media_and_legacy_inspector_isolation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            media, _old_root, new_root, bound, target = self._build_fixture(work)
            disk = media / "state.ext4"
            before = hashlib.sha256(disk.read_bytes()).hexdigest()

            # Offline mkfs.ext4 cannot set kernel fs-verity; strict default must refuse it.
            with self.assertRaisesRegex(ValueError, "ext4 verity flag"):
                inspect(media, target, 0, root=new_root)

            # With verity-flag check relaxed for mkfs-only fixtures, all other checks pass.
            report = inspect(
                media,
                target,
                0,
                root=new_root,
                expected_state_spec_sha256=hashlib.sha256(bound.state_spec).hexdigest(),
                require_verity_flag=False,
            )
            self.assertEqual(report["mode"], "measured")
            self.assertEqual(report["root_name"], bound.measured.name)
            self.assertEqual(report["root_bytes"], bound.measured.length)
            self.assertEqual(report["root_sha256"], bound.measured.sha256)
            self.assertEqual(report["root_measurement"], bound.measured.measurement)
            self.assertEqual(report["state_dir"], bound.measured.state_dir)
            self.assertEqual(
                report["state_dirs"],
                {
                    "home": bound.measured.home_dir,
                    "upper": bound.measured.upper_dir,
                    "work": bound.measured.work_dir,
                },
            )
            self.assertEqual(report["root_verity_flag"], False)
            self.assertEqual(hashlib.sha256(disk.read_bytes()).hexdigest(), before)

            # Legacy provision.inspect must refuse measured-root media with or without sidecar.
            with self.assertRaisesRegex(ValueError, "measured_root.inspect"):
                inspect_legacy(media, new_root, target, 0)
            sidecar = media / "measured-root.spec"
            saved = sidecar.read_bytes()
            sidecar.unlink()
            with self.assertRaisesRegex(ValueError, "measured_root.inspect"):
                inspect_legacy(media, new_root, target, 0)
            sidecar.write_bytes(saved)

            # Verify guarded volume inspection with untouched partition tail.
            tail_work = work / "with-tail"
            tail_work.mkdir()
            tail = b"T" * (2 * MIB)
            tail_media, _, tail_root, tail_bound, tail_target = self._build_fixture(
                tail_work, tail=tail
            )
            tail_report = inspect(
                tail_media,
                tail_target,
                0,
                root=tail_root,
                require_verity_flag=False,
                expected_tail_bytes=len(tail),
            )
            self.assertEqual(tail_report["tail_bytes"], len(tail))
            self.assertEqual(tail_report["unused_partition_bytes"], MIB)
            with self.assertRaisesRegex(ValueError, "prefix length"):
                inspect_volume(
                    tail_media / "state.ext4",
                    tail_bound.state,
                    tail_bound.measured,
                    require_verity_flag=False,
                )

    def test_volume_rejects_missing_alias_partial_and_invalid_state(self) -> None:
        cases = [
            (
                "missing-root",
                lambda c, m: (c / m.name).unlink(),
                "missing selected measured root",
            ),
            (
                "symlink-root",
                lambda c, m: (
                    (c / m.name).unlink(),
                    (c / m.name).symlink_to("frame.btrfs"),
                ),
                "Frame image type",
            ),
            (
                "hardlink-root",
                lambda c, m: (
                    (c / m.name).unlink(),
                    (c / m.name).hardlink_to(c / "frame.btrfs"),
                ),
                "Frame image type",
            ),
            (
                "wrong-root-bytes",
                lambda c, m: (c / m.name).write_bytes(b"\x99" * m.length),
                "stored Frame bytes differ",
            ),
            (
                "missing-state-dir",
                lambda c, m: subprocess.run(["rm", "-rf", c / m.state_dir], check=True),
                "missing measured state directory",
            ),
            (
                "missing-state-home",
                lambda c, m: (c / m.home_dir).rmdir(),
                "missing measured state directory",
            ),
            (
                "missing-state-upper",
                lambda c, m: (c / m.upper_dir).rmdir(),
                "missing measured state directory",
            ),
            (
                "missing-state-work",
                lambda c, m: (c / m.work_dir).rmdir(),
                "missing measured state directory",
            ),
            (
                "partial-alongside-state",
                lambda c, m: (c / m.partial_state_dir).mkdir(),
                "ambiguous measured state",
            ),
            (
                "partial-only",
                lambda c, m: (
                    subprocess.run(["rm", "-rf", c / m.state_dir], check=True),
                    (c / m.partial_state_dir).mkdir(),
                ),
                "ambiguous measured state",
            ),
            (
                "extra-entry-in-state",
                lambda c, m: (c / m.state_dir / "stray").write_bytes(b"x"),
                "ambiguous measured state",
            ),
            (
                "symlink-state-home",
                lambda c, m: (
                    (c / m.home_dir).rmdir(),
                    (c / m.home_dir).symlink_to("../../home"),
                ),
                "invalid measured state directory",
            ),
            (
                "file-state-upper",
                lambda c, m: (
                    (c / m.upper_dir).rmdir(),
                    (c / m.upper_dir).write_bytes(b"not-a-dir"),
                ),
                "invalid measured state directory",
            ),
            (
                "symlink-state-dir",
                lambda c, m: (
                    subprocess.run(["rm", "-rf", c / m.state_dir], check=True),
                    (c / m.state_dir).symlink_to("."),
                ),
                "invalid measured state directory",
            ),
        ]
        for label, mutate, pattern in cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                media, _, _, bound, _ = self._build_fixture(
                    Path(tmp), mutate_content=mutate
                )
                with self.assertRaisesRegex(ValueError, pattern):
                    inspect_volume(
                        media / "state.ext4",
                        bound.state,
                        bound.measured,
                        require_verity_flag=False,
                    )

    def test_boot_and_guard_corruption_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            media, old_root, new_root, bound, target = self._build_fixture(work)
            with self.assertRaisesRegex(ValueError, "supplied measured root"):
                inspect_boot(media, root=old_root)
            with self.assertRaisesRegex(ValueError, "digest mismatch"):
                inspect_boot(media, expected_state_spec_sha256="0" * 64)
            # Corrupt guard page
            disk = media / "state.ext4"
            with disk.open("r+b") as out:
                out.seek(-1, 2)
                out.write(b"X")
            with self.assertRaisesRegex(ValueError, "guard"):
                inspect(media, target, 0, root=new_root, require_verity_flag=False)
            # Reject duplicate cpio entry inside boot media
            bad_media = work / "dup-media"
            bad_media.mkdir()
            _write_boot_media(
                bad_media,
                init=INIT_BYTES,
                root_spec=bound.root_spec,
                state_spec=bound.state_spec,
                measured_spec=bound.measured_spec,
                extra_entries=[
                    CpioEntry(
                        "./measured-root.spec",
                        stat.S_IFREG | 0o400,
                        bound.measured_spec,
                    )
                ],
            )
            with self.assertRaisesRegex(ValueError, "duplicate"):
                inspect_boot(bad_media)

    def test_inspect_volume_accepts_simulated_verity_flag(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            media, _, new_root, bound, target = self._build_fixture(Path(tmp))
            real_stat = measured_root._debugfs_stat

            def with_verity(disk: Path, name: str) -> measured_root._DebugfsStat | None:
                result = real_stat(disk, name)
                if result is not None and name == f"/{bound.measured.name}":
                    return measured_root._DebugfsStat(
                        inode=result.inode,
                        kind=result.kind,
                        links=result.links,
                        size=result.size,
                        flags=result.flags | measured_root.EXT4_VERITY_FL,
                    )
                return result

            with patch("measured_root._debugfs_stat", side_effect=with_verity):
                report = inspect(media, target, 0, root=new_root)
            self.assertEqual(report["root_verity_flag"], True)


if __name__ == "__main__":
    unittest.main()
