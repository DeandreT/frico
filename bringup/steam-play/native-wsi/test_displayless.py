# SPDX-License-Identifier: MIT
from contextlib import redirect_stdout
import io
import json
import os
from pathlib import Path
import subprocess as sp
import sys
import tempfile
import unittest
from unittest.mock import patch

import displayless as probe
from evidence import LIB, NAME
import seat


class Displayless(unittest.TestCase):
    def test_mounts(self) -> None:
        table = (
            "9 1 0:5 / / rw - overlay overlay rw,lowerdir=/private:/board/overlay:/system,"
            "upperdir=/ram/upper,workdir=/ram/work\n"
            "10 9 8:1 /home /home rw - ext4 /dev/test rw\n"
        )
        with (
            patch.object(Path, "samefile", return_value=True),
            patch.object(seat, "HOME", Path("/home/steamos")),
        ):
            with patch.object(Path, "read_text", return_value=table):
                probe.layout()
            for field in ("ext4", "/board/overlay", "/ram/upper"):
                with (
                    patch.object(
                        Path, "read_text", return_value=table.replace(field, "tmpfs")
                    ),
                    self.assertRaises(ValueError),
                ):
                    probe.layout()

    def run_pipe(self, root: Path, case: str) -> str:
        host = root / "run/host"
        path = host / probe.LOADER
        layer = path.with_name(LIB)
        source = host / seat.MANIFEST
        target = root / "share/vulkan/implicit_layer.d/2-aarch64-linux-gnu.json"
        for item in (path, source, target):
            item.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"provider")
        layer.write_bytes(b"library")
        policy = {"name": NAME, "library_path": "/usr/lib/" + LIB}
        source.write_text(json.dumps({"layer": policy}))
        policy.update(
            library_path=str(layer), library_arch="32" if case == "arch" else "64"
        )
        target.write_text(json.dumps({"layer": policy}))
        st = path.stat()
        dev = f"{os.major(st.st_dev):02x}:{os.minor(st.st_dev) + case.startswith('device'):02x}"
        row = f"1000-2000 r-xp 00000000 {dev} {st.st_ino + (case == 'inode')} {path}\n"
        if case == "duplicate":
            row += row.replace(str(path), str(root / path.name))
        owner = seat.identity(layer if case == "owner" else path)
        addr = "2000" if case.endswith("address") else "1234"
        script = f"""
import sys
print('OWNER {owner} {addr}')
print('INFO:             Found manifest file {target} (file version 1.0.0)')
if {case == "device-observed"}:
    with open({str(root / "loader.observation")!r}, 'x') as out:
        out.write('LOADER alias=host owner=1 file=frame rx=frame\\n')
print('HELD {int(case != "unlisted")}', flush=True)
assert sys.stdin.read(1) == 'A'
sys.exit({int(case == "exit")})
"""
        check = probe.Check()
        real = sp.Popen

        def spawn(*args: object, **kwargs: object) -> sp.Popen[bytes]:
            return real(
                [sys.executable, "-B", "-c", script],
                stdin=sp.PIPE,
                stdout=sp.PIPE,
                stderr=sp.STDOUT,
            )

        with (
            patch.multiple(
                seat,
                HOST=host,
                SO_PIN=seat.digest(layer),
                JSON_PIN=seat.digest(source),
                LOADER_PINS={
                    seat.digest(path): "steamrt4" if case == "provider" else "frame"
                },
            ),
            patch.object(probe, "CLIENT", Path(sys.executable)),
            patch.object(Path, "read_text", return_value=row),
            patch.object(sp, "Popen", spawn),
        ):
            try:
                check.observe({})
            except ValueError as error:
                return check.refusal(error)
        return probe.SUCCESS + check.listed

    def test_observation_does_not_override_mapping(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.assertEqual(
                self.run_pipe(root, "device-observed"),
                "STOP map-loader predicate map=01 owner=1 address=1 bytes=frame policy=1 listed=1",
            )
            self.assertEqual(
                (root / "loader.observation").read_bytes(),
                b"LOADER alias=host owner=1 file=frame rx=frame\n",
            )

    def test_pipe(self) -> None:
        for case, prefix in {
            "valid": probe.SUCCESS + "1",
            "unlisted": "STOP layer predicate map=11 owner=1 address=1 bytes=frame policy=1 listed=0",
            "device": "STOP map-loader predicate map=01 owner=1 address=1 bytes=frame",
            "device-address": "STOP map-loader predicate map=01 owner=1 address=0 bytes=frame",
            "inode": "STOP map-loader predicate map=10 owner=1 address=1 bytes=frame",
            "arch": "STOP architecture predicate map=11 owner=1 address=1 bytes=frame policy=0",
            "owner": "STOP symbol-owner predicate map=11 owner=0 address=1",
            "address": "STOP symbol-owner predicate map=11 owner=1 address=0",
            "provider": "STOP loader-pin predicate map=11 owner=1 address=1 bytes=steamrt4",
            "duplicate": "STOP loader-count predicate",
            "exit": "STOP exit predicate",
        }.items():
            with self.subTest(case=case), tempfile.TemporaryDirectory() as root:
                result = self.run_pipe(Path(root), case)
                self.assertTrue(result.startswith(prefix), result)
                with redirect_stdout(io.StringIO()) as out:
                    self.assertEqual(
                        probe.relay(result + "\n", int(case != "valid")),
                        case == "valid",
                    )
                self.assertEqual(out.getvalue(), result + "\n")
                self.assertNotIn(root, result)

    def test_early(self) -> None:
        real = sp.Popen
        owner = "OWNER 1:2 1234\n"
        for text, status, phase in (
            ("EARLY 1\n", 1, "loader-open"),
            ("EARLY 2\n", 2, "lookup"),
            (owner + "EARLY 3\n", 3, "enum-count"),
            (owner + "EARLY 4\n", 4, "enum-fill"),
            ("", 1, "early-unproven"),
            ("", 0, "early-unproven"),
            ("EARLY 1\n", 2, "early-unproven"),
            ("EARLY 4\n", 4, "early-unproven"),
            (owner + "EARLY 1\n", 1, "early-unproven"),
            ("EARLY 2\n/private\n", 2, "early-unproven"),
        ):
            with self.subTest(phase=phase, status=status, text=text):
                script = f"import sys;sys.stdout.write({text!r});sys.exit({status})"
                child = real(
                    [sys.executable, "-B", "-c", script], stdin=sp.PIPE, stdout=sp.PIPE
                )
                check = probe.Check()
                with (
                    patch.object(sp, "Popen", return_value=child),
                    self.assertRaises(ValueError) as ctx,
                ):
                    check.observe({})
                record = check.refusal(ctx.exception)
                self.assertTrue(record.startswith(f"STOP {phase} "), record)
                self.assertIn("map=-- owner=- address=-", record)
                with redirect_stdout(io.StringIO()) as out:
                    self.assertFalse(probe.relay(record + "\n", 1))
                self.assertEqual(out.getvalue(), record + "\n")
                self.assertNotIn("/private", record)

    def test_outer(self) -> None:
        for phase in ("layout", "verifier-pin", "verifier", "entry"):
            check = probe.Check()
            with (
                patch.object(Path, "is_file", return_value=True),
                patch.object(Path, "read_bytes", return_value=b"linux,dummy-virt\0"),
                patch.object(
                    probe,
                    "layout",
                    side_effect=ValueError("/private") if phase == "layout" else None,
                ),
                patch.object(
                    seat,
                    "digest",
                    return_value="" if phase == "verifier-pin" else probe.VERIFY,
                ),
                patch.object(
                    sp,
                    "run",
                    side_effect=sp.CalledProcessError(1, "/private")
                    if phase == "verifier"
                    else None,
                ),
                patch.object(seat, "identity", return_value="1:2"),
                patch.object(sp, "Popen", side_effect=FileNotFoundError("/private")),
                self.assertRaises(
                    (ValueError, sp.CalledProcessError, FileNotFoundError)
                ) as ctx,
            ):
                probe.outside(check)
            record = check.refusal(ctx.exception)
            self.assertTrue(record.startswith(f"STOP {phase} "), record)
            self.assertNotIn("/private", record)

    def test_wrapper(self) -> None:
        for text, status in [
            (probe.SUCCESS + "1\n", 1),
            (probe.SUCCESS + "1\n/private\n", 0),
            ("STOP maps /private\n", 1),
            ("", 0),
        ]:
            with redirect_stdout(io.StringIO()) as out:
                self.assertFalse(probe.relay(text, status))
            self.assertEqual(out.getvalue(), "STOP entry unproven\n")
