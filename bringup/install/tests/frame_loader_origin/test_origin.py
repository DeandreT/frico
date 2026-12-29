# SPDX-License-Identifier: MIT
"""Generated #1161 path controls. No mounted images, providers or external PIDs."""

from dataclasses import dataclass
import hashlib
import mmap
import os
from pathlib import Path
import shutil
import stat
import tempfile
from typing import BinaryIO
import unittest

LIB = Path("usr/lib")
SONAME = LIB / "libvulkan.so.1"
ELF = LIB / "libvulkan.so.1.4.309"
FRAME = "system"
HIGHER = ("ram/upper", "private", "board/overlay")
DATA = b"generated Frame stand-in; never executed\n"
PIN = hashlib.sha256(DATA).digest()
type Identity = tuple[int, int]


@dataclass(frozen=True)
class Marker:
    """Synthetic layer metadata, not actual overlay xattrs or special files."""

    layer: str
    path: Path
    kind: str


def first_conflict(root: Path, markers: tuple[Marker, ...] = ()) -> str | None:
    # Only this fixed chain. Ordinary directories merge; never follow a
    # competing symlink or silently look through a whiteout or redirect.
    for layer in HIGHER:
        for part in (Path("."), Path("usr"), LIB, SONAME, ELF):
            for marker in markers:
                if (marker.layer, marker.path) == (layer, part):
                    return f"{layer}:{part}:{marker.kind}"
            try:
                mode = (root / layer / part).lstat().st_mode
            except FileNotFoundError:
                continue
            if part in (SONAME, ELF) or not stat.S_ISDIR(mode):
                return f"{layer}:{part}:entry"
    return None


def identity(file: BinaryIO) -> Identity:
    st = os.fstat(file.fileno())
    return st.st_dev, st.st_ino


def measured_file(root: Path) -> BinaryIO:
    # Independent of the candidate. The generated package layout and complete
    # file digest are fixed before creating any higher-priority entries.
    lower = root / FRAME
    for part in (Path("."), Path("usr"), LIB):
        if not stat.S_ISDIR((lower / part).lstat().st_mode):
            raise ValueError("unexpected Frame ancestor")
    if os.readlink(lower / SONAME) != ELF.name:
        raise ValueError("unexpected Frame alias")
    if not stat.S_ISREG((lower / ELF).lstat().st_mode):
        raise ValueError("unexpected Frame leaf")
    file = (lower / ELF).open("rb")
    if hashlib.file_digest(file, "sha256").digest() != PIN:
        file.close()
        raise ValueError("unexpected Frame bytes")
    return file


def mapping(path: Path, mode: str) -> Identity:
    # Exactly one matching self mapping. Keep device components hexadecimal.
    rows = []
    for line in Path("/proc/self/maps").read_text().splitlines():
        fields = line.split(None, 5)
        if len(fields) == 6 and fields[1] == mode and fields[5] == str(path):
            major, minor = fields[3].split(":")
            rows.append((os.makedev(int(major, 16), int(minor, 16)), int(fields[4])))
    (result,) = rows
    return result


class Origin(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory(dir=os.environ["TMPDIR"])
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()
        for layer in (*HIGHER, FRAME):
            (self.root / layer / LIB).mkdir(parents=True)
        self.lower = self.root / FRAME
        (self.lower / ELF).write_bytes(DATA)
        (self.lower / SONAME).symlink_to(ELF.name)
        self.frame = self.enterContext(measured_file(self.root))
        self.upper = self.root / HIGHER[0]

    def compare(self, alias: Path, expected_origin: bool) -> None:
        path = alias.resolve(strict=True)
        with (
            alias.open("rb") as candidate,
            path.open("rb") as reference,
            mmap.mmap(
                candidate.fileno(),
                0,
                flags=mmap.MAP_PRIVATE,
                prot=mmap.PROT_READ | mmap.PROT_EXEC,
            ) as held,
            mmap.mmap(
                reference.fileno(), 0, flags=mmap.MAP_PRIVATE, prot=mmap.PROT_READ
            ) as witness,
        ):
            self.assertEqual(held[:], witness[:])
            self.assertEqual(hashlib.sha256(witness[:]).digest(), PIN)
            self.assertEqual(identity(candidate), identity(reference))
            self.assertEqual(mapping(path, "r-xp"), mapping(path, "r--p"))
            self.assertEqual(
                identity(reference) == identity(self.frame), expected_origin
            )

    def test_alias_and_identical_shadow(self) -> None:
        # A generated link models only the resolved provider choice, not a bind.
        host = self.root / "run/host"
        host.mkdir(parents=True)
        (host / "usr").symlink_to(self.lower / "usr")
        override = self.root / "overrides" / SONAME.name
        override.parent.mkdir()
        override.symlink_to(host / ELF)
        self.assertIsNone(first_conflict(self.root))
        self.compare(override, True)
        self.compare(host / SONAME, True)
        for layer in reversed(HIGHER):
            shadow = self.root / layer / ELF
            shutil.copyfile(self.lower / ELF, shadow)
            self.assertEqual(first_conflict(self.root), f"{layer}:{ELF}:entry")
            # Model the same override resolving to the higher layer.
            (host / "usr").unlink()
            (host / "usr").symlink_to(self.root / layer / "usr")
            self.compare(override, False)

    def test_wrong_lower(self) -> None:
        (self.lower / SONAME).unlink()
        (self.lower / SONAME).symlink_to(Path(".") / ".." / "lib" / ELF.name)
        with self.assertRaisesRegex(ValueError, "alias"):
            measured_file(self.root)
        (self.lower / SONAME).unlink()
        (self.lower / SONAME).symlink_to(ELF.name)
        (self.lower / ELF).write_bytes(b"other bytes")
        with self.assertRaisesRegex(ValueError, "bytes"):
            measured_file(self.root)

    def test_ancestors_and_layer_records(self) -> None:
        self.assertIsNone(first_conflict(self.root))
        for part, kind in (
            (LIB, "redirect"),
            (Path("usr"), "opaque"),
            (SONAME, "whiteout"),
            (ELF, "whiteout"),
        ):
            marker = Marker("private", part, kind)
            self.assertEqual(
                first_conflict(self.root, (marker,)), f"private:{part}:{kind}"
            )
        (self.upper / SONAME).symlink_to(self.lower / ELF)
        self.assertEqual(first_conflict(self.root), f"ram/upper:{SONAME}:entry")
        (self.upper / SONAME).unlink()
        (self.upper / LIB).rmdir()
        (self.upper / LIB).symlink_to(self.lower / LIB)
        self.assertEqual(first_conflict(self.root), f"ram/upper:{LIB}:entry")

    def test_fresh_and_final_do_not_cover_interval(self) -> None:
        fresh = first_conflict(self.root)
        shadow = self.upper / ELF
        shutil.copyfile(self.lower / ELF, shadow)
        during = first_conflict(self.root)
        shadow.unlink()
        final = first_conflict(self.root)
        self.assertEqual((fresh, final), (None, None))
        self.assertEqual(during, f"ram/upper:{ELF}:entry")
        # A persistent change is visible to the final snapshot alone.
        shutil.copyfile(self.lower / ELF, shadow)
        self.assertEqual(first_conflict(self.root), during)

    def test_held_original_and_colliding_visible_records(self) -> None:
        path = self.upper / ELF
        path.write_bytes(DATA)
        with (
            path.open("rb") as old,
            mmap.mmap(
                old.fileno(), 0, flags=mmap.MAP_PRIVATE, prot=mmap.PROT_READ
            ) as held,
        ):
            before = mapping(path, "r--p")
            replacement = self.upper / "new"
            replacement.write_bytes(DATA)
            replacement.replace(path)
            with (
                path.open("rb") as new,
                mmap.mmap(
                    new.fileno(), 0, flags=mmap.MAP_PRIVATE, prot=mmap.PROT_READ
                ) as current,
            ):
                self.assertEqual(held[:], current[:])
                self.assertNotEqual(identity(old), identity(new))
                self.assertNotEqual(before, mapping(path, "r--p"))
                self.assertEqual(mapping(Path(f"{path} (deleted)"), "r--p"), before)

    def test_synthetic_copy_up(self) -> None:
        # Hold the verified lower while creating a real independent copy.
        # Only the common visible identity is synthetic.
        shadow = self.upper / ELF
        with mmap.mmap(
            self.frame.fileno(), 0, flags=mmap.MAP_PRIVATE, prot=mmap.PROT_READ
        ) as held:
            visible = mapping(self.lower / ELF, "r--p")
            shadow.write_bytes(held[:])
            with shadow.open("rb") as copy:
                self.assertEqual(hashlib.file_digest(copy, "sha256").digest(), PIN)
                records = [(visible, identity(self.frame)), (visible, identity(copy))]
                origins = {origin for key, origin in records if key == visible}
                self.assertEqual(len(origins), 2)
                self.assertEqual(first_conflict(self.root), f"ram/upper:{ELF}:entry")


if __name__ == "__main__":
    unittest.main(verbosity=2)
