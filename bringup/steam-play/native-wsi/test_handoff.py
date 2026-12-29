# SPDX-License-Identifier: MIT
"""Generated files and renderer events, real inner and outer pipes."""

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

from evidence import LIB, NAME, Trace
import seat
from test_evidence import CHAIN, EVENTS, images


def mapping(path: Path, mismatch: bool) -> str:
    st = path.stat()
    dev = f"{os.major(st.st_dev):02x}:{os.minor(st.st_dev):02x}"
    return f"1000-2000 r-xp 00000000 {dev} {st.st_ino + mismatch} {path}\n"


def fixture(case: str) -> None:
    root = Path.cwd()
    host = root / "run/host"
    source = host / seat.MANIFEST
    layer = host / "usr/lib" / LIB
    loader = layer.with_name("libvulkan.so.1.4.309")
    icd = root / "sw/libvulkan_lvp.so"
    override = root / "usr/lib/pressure-vessel/overrides"
    link = override / "lib/aarch64-linux-gnu/libvulkan.so.1"
    target = override / "share/vulkan/implicit_layer.d/2-aarch64-linux-gnu.json"
    for path in (source, layer, icd, link, target):
        path.parent.mkdir(parents=True, exist_ok=True)
    layer.write_bytes(b"layer")
    loader.write_bytes(b"loader")
    icd.write_bytes(b"driver")
    link.symlink_to(loader)
    policy = {"name": NAME, "library_path": "/usr/lib/" + LIB}
    source.write_text(json.dumps({"layer": policy}))
    policy.update(library_arch="64", library_path=str(layer))
    target.write_text(json.dumps({"layer": policy}))
    if case == "json":
        target.write_text("/private/example")
    if case == "missing":
        target.unlink()
    inserted = case in ("inserted", "flip")
    maps = mapping(loader, case == "merged") + mapping(icd, False)
    if inserted:
        maps += mapping(layer, False)
    events = [
        EVENTS[0],
        "PROBE loader " + seat.identity(icd if case == "symbol" else link),
        f"INFO:             Found manifest file {target} (file version 1.0.0)",
        *(EVENTS[1:] if inserted else [CHAIN]),
    ]
    if case == "flip":
        events[5] = events[5].replace("true", "/private/example")
    # Use the actual child executable and mount namespace; generate only maps.
    (root / "present").symlink_to(sys.executable)
    (root / "300").write_text(f"""
import sys
for event in {events!r}:
    print(event, flush=True)
for phase in (1, 2):
    print('PROBE frame 42', phase, 299 + phase, 0, flush=True)
    assert sys.stdin.buffer.read(1) == bytes([64 + phase])
    print('PROBE timing', 299 + phase, 299 + phase, 1, flush=True)
sys.exit({int(case == "exit")})
""")

    def run(trace: Trace, *_: str) -> None:
        seat.observe(trace, dict(os.environ, PYTHONDONTWRITEBYTECODE="1"))

    with (
        patch.multiple(
            seat,
            HERE=root,
            HOST=host,
            ICD=icd,
            render=run,
            JSON_PIN=seat.digest(source),
            SO_PIN=seat.digest(layer),
            LOADER_PINS={seat.digest(loader): "frame"},
        ),
        patch.object(Path, "read_text", return_value=maps),
    ):
        seat.inner(300, "inherited" if inserted else "clean", "", "", "")


class Handoff(unittest.TestCase):
    def compare(self, case: str, refusal: str = "") -> None:
        real = sp.Popen
        choice = {seat.SOCKET: "gamescope-0", seat.ENABLE: "1"}
        mode = "inherited" if case in ("inserted", "flip") else "clean"
        counts: dict[str, int] = {"window": 0, "pixmap": 0, "full": 0}

        def sample(name: str) -> bytes:
            if name == "id":
                return b"42"
            counts[name] += 1
            return images(counts[name] - 1)[name]

        def wrapper(*args: object, **kwargs: object) -> sp.Popen[str]:
            return real(
                [sys.executable, "-B", __file__, case],
                cwd=root,
                text=True,
                stdin=sp.PIPE,
                stdout=sp.PIPE,
                stderr=sp.DEVNULL,
            )

        with (
            tempfile.TemporaryDirectory() as root,
            patch("seat.sp.Popen", wrapper),
            patch("seat.manager", return_value=choice),
            patch("seat.identity", return_value="1:2"),
            patch("seat.Path.is_socket", return_value=True),
            patch("seat.time.sleep"),
            patch("seat.sample", sample),
            redirect_stdout(io.StringIO()) as output,
        ):
            if refusal:
                with self.assertRaisesRegex(ValueError, "renderer stopped"):
                    seat.launch(300, mode, "test", choice, "1:2")
                self.assertEqual(
                    output.getvalue().splitlines()[-1], f"{mode} STOP 300 {refusal}"
                )
                if case != "exit":
                    self.assertEqual(sum(counts.values()), 0)
            else:
                self.assertEqual(
                    seat.launch(300, mode, "test", choice, "1:2"), (True, "frame")
                )
            self.assertNotIn("/private", output.getvalue())
            self.assertNotIn(root, output.getvalue())

    def test_success(self) -> None:
        for case in ("clean", "inserted"):
            self.compare(case)

    def test_refusal(self) -> None:
        first = "42 0 0 unknown 0 1 1 "
        for case, record in {
            "json": first + "runtime-json json 1100000 none 0",
            "missing": first + "runtime-json missing 1100000 none 0",
            "merged": first + "map-loader predicate 1110000 none 0",
            "symbol": first + "symbol-owner predicate 1111100 none 0",
            "flip": "42 1 1 unknown 0 0 0 events predicate 1100000 none 0",
            "exit": "42 0 0 unknown 0 1 2 exit predicate 1111110 frame 2",
        }.items():
            with self.subTest(case=case):
                self.compare(case, record)

    def test_record_boundary(self) -> None:
        line = "STOP 300 42 0 0 unknown 0 1 1 map-loader predicate 1110000 none 0\n"
        self.assertTrue(seat.stop_record(300, line))
        self.assertFalse(seat.stop_record(301, line))
        for token in ("map-loader", "predicate", "1110000", "none", "unknown"):
            self.assertFalse(seat.stop_record(300, line.replace(token, "/private")))


if __name__ == "__main__":
    fixture(sys.argv[1])
