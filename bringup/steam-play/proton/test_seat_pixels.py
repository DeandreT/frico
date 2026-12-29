# SPDX-License-Identifier: MIT
"""Synthetic source and PNG controls. Never connects to a display."""

from contextlib import redirect_stderr
import io
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile
import unittest
import zlib

from seat_identity import snapshot
from seat_pixels import decode, event, expected, score


def chunk(kind: bytes, data: bytes) -> bytes:
    return (
        struct.pack(">I", len(data))
        + kind
        + data
        + struct.pack(">I", zlib.crc32(kind + data))
    )


def png(left: int, width: int = 800) -> bytearray:
    rows = []
    for y in range(600):
        row = bytearray(b"\xff\0\0" * width)
        if 150 <= y < 450:
            row[left * 3 : (left + 200) * 3] = b"\0\xff\xff" * 200
        rows.append(b"\0" + row)
    return bytearray(
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", struct.pack(">IIBBBBB", width, 600, 8, 2, 0, 0, 0))
        + chunk(b"IDAT", zlib.compress(b"".join(rows)))
        + chunk(b"IEND", b"")
    )


class SeatPixels(unittest.TestCase):
    def test_service_identity(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proc = Path(tmp)
            client, compositor = proc / "steam", proc / "gamescope"
            for pid, name in enumerate(
                (
                    "gamescope",
                    "steam",
                    "steam",
                    "steamwebhelper",
                    "Xwayland",
                    "Xwayland",
                ),
                10,
            ):
                path = proc / str(pid)
                path.mkdir()
                (proc / name).touch()
                (path / "exe").symlink_to(proc / name)
                (path / "comm").write_text("renamed" if name == "Xwayland" else name)
                (path / "cmdline").write_bytes(b"steamwebhelper\0-steampid=11\0")
                (path / "stat").write_text(
                    f"{pid} ({name} main) S " + "0 " * 18 + "123"
                )
            self.assertEqual(
                snapshot(10, 11, proc, client, compositor, os.getuid()),
                "gamescope=10:123 steam=11:123 Xwayland=[14, 15]",
            )
            with self.assertRaisesRegex(ValueError, "steam: unexpected"):
                snapshot(10, 13, proc, client, compositor, os.getuid())
            (proc / "13/exe").unlink()
            with self.assertRaisesRegex(ValueError, "helper missing"):
                snapshot(10, 11, proc, client, compositor, os.getuid())
            (proc / "14/exe").unlink()
            with self.assertRaisesRegex(
                ValueError, "gamescope: .*steam: .*Xwayland count=1.*helper missing"
            ):
                snapshot(0, 0, proc, client, compositor, os.getuid())

    def test_exact_transition(self) -> None:
        a, b = decode(png(100)), decode(png(500))
        self.assertEqual(score(a, 0, None), (True, -1))
        self.assertEqual(score(b, 1, a), (True, 120000))
        self.assertEqual(score(a, 1, a), (False, 0))
        self.assertFalse(score(decode(png(499)), 1, a)[0])
        self.assertFalse(score(b, 1, None)[0])
        self.assertFalse(score(b"\0" + b[1:], 1, a)[0])

    def test_bad_capture(self) -> None:
        damaged = png(100)
        damaged[-15] ^= 1
        for data in (damaged, png(100)[:-1], png(100, 801)):
            with self.assertRaises(ValueError):
                decode(data)
        with self.assertRaises(ValueError):
            score(expected(0)[:-1], 0, None)

    def test_event_single_write_and_formatting(self) -> None:
        log = io.StringIO()
        with redirect_stderr(log):
            event("ack", "seen", timestamp=12.3)
            event(timestamp=12.3456)
            event(
                "runtime",
                "PRESENT fence=2 wrong=0 adapter=llvmpipe",
                timestamp=12.3454,
            )
        self.assertEqual(
            log.getvalue(),
            "12.3 ack seen\n"
            "12.346\n"
            "12.345 runtime PRESENT fence=2 wrong=0 adapter=llvmpipe\n",
        )

        probe = """
import io, json, sys
sys.path.insert(0, sys.argv[1])
import seat_pixels

write_through = sys.stderr.write_through
chunks = []
class SpyRaw(io.RawIOBase):
    def writable(self):
        return True
    def write(self, b):
        chunks.append(bytes(b))
        return len(b)

sys.stderr = io.TextIOWrapper(SpyRaw(), encoding="utf-8", write_through=True)
calls = []
for args, ts in (
    (("ack", "seen"), 12.3),
    (("runtime", "PRESENT fence=2 wrong=0 adapter=llvmpipe"), 12.4),
    (("typed-transfer", "ok", "request", 1, "bytes", 123), 12.5),
):
    chunks.clear()
    seat_pixels.event(*args, timestamp=ts)
    calls.append([c.decode() for c in chunks])
print(json.dumps({"write_through": write_through, "calls": calls}))
"""
        proton_dir = str(Path(__file__).resolve().parent)
        out = subprocess.check_output(
            [sys.executable, "-Bu", "-c", probe, proton_dir],
            text=True,
            timeout=15,
        )
        result = json.loads(out)
        self.assertTrue(result["write_through"])
        self.assertEqual(
            result["calls"],
            [
                ["12.3 ack seen\n"],
                ["12.4 runtime PRESENT fence=2 wrong=0 adapter=llvmpipe\n"],
                ["12.5 typed-transfer ok request 1 bytes 123\n"],
            ],
        )

    def test_d3d12_verify_single_write_markers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tool = root / "tool"
            wine = tool / "files/lib/wine"
            exe = root / "swap12.exe"
            exe.write_bytes(b"pe")
            mapped_files = [
                exe,
                wine / "aarch64-unix/ntdll.so",
                wine / "aarch64-unix/winevulkan.so",
                wine / "aarch64-windows/libarm64ecfex.dll",
                root / "sw/libvulkan_lvp.so",
                wine / "vkd3d-proton/aarch64-windows/d3d12.dll",
                wine / "vkd3d-proton/aarch64-windows/d3d12core.dll",
                wine / "dxvk/aarch64-windows/dxgi.dll",
            ]
            for path in mapped_files:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(path.name.encode())

            proc = root / "proc"
            pid_dir = proc / "4242"
            (pid_dir / "ns").mkdir(parents=True)
            (pid_dir / "ns/mnt").symlink_to("/proc/self/ns/mnt")
            (pid_dir / "maps").write_text(
                "".join(
                    f"0000-0001 r-xp 00000000 00:00 0 {path}\n" for path in mapped_files
                )
            )

            probe = """
import io, json, os, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import d3d12

root = Path(sys.argv[2])
tool = root / "tool"
exe = root / "swap12.exe"
fake_proc = root / "proc"
os.chdir(root)

write_through = sys.stdout.write_through
real_stdout = sys.stdout
chunks = []
class SpyRaw(io.RawIOBase):
    def writable(self):
        return True
    def write(self, b):
        chunks.append(bytes(b))
        return len(b)

real_path = d3d12.Path
class PatchedPath(type(Path())):
    def __new__(cls, *args):
        if args == ("/proc",):
            return fake_proc
        return real_path(*args)

d3d12.Path = PatchedPath
sys.stdout = io.TextIOWrapper(SpyRaw(), encoding="utf-8", write_through=True)
pid = d3d12.verify(tool, exe)
sys.stdout = real_stdout
print(json.dumps({
    "write_through": write_through,
    "pid": pid,
    "chunks": [c.decode() for c in chunks],
}))
"""
            proton_dir = str(Path(__file__).resolve().parent)
            out = subprocess.check_output(
                [sys.executable, "-Bu", "-c", probe, proton_dir, str(root)],
                text=True,
                timeout=15,
            )
            result = json.loads(out)
            self.assertTrue(result["write_through"])
            self.assertEqual(result["pid"], 4242)
            chunks = result["chunks"]
            self.assertTrue(
                all(chunk.endswith("\n") and chunk.count("\n") == 1 for chunk in chunks)
            )
            self.assertEqual(chunks[0], f"LIVE {pid_dir / 'maps'}\n")
            self.assertEqual(chunks[-1], "PACKAGED-VKD3D-PROTON\n")
            self.assertTrue(
                all(line.startswith("MAP ") for line in chunks[1:-1])
                and len(chunks) == len(mapped_files) + 2
            )

    def test_concurrent_unbuffered_pipe_writers(self) -> None:
        worker = """
import os, sys
sys.path.insert(0, sys.argv[1])
import d3d12
import seat_pixels

role = sys.argv[2]
count = int(sys.argv[3])
barrier = int(sys.argv[4])
os.read(barrier, 1)
os.close(barrier)
if role == "runtime":
    for _ in range(count):
        seat_pixels.event("runtime", "PRESENT fence=2 wrong=0 adapter=llvmpipe")
elif role == "ack":
    for _ in range(count):
        seat_pixels.event("ack", "seen")
else:
    for _ in range(count):
        d3d12._emit("PACKAGED-VKD3D-PROTON")
        d3d12._emit("MAP", "/tmp/d3d12.dll")
"""
        proton_dir = str(Path(__file__).resolve().parent)
        count = 600
        out_r, out_w = os.pipe()
        bar_r, bar_w = os.pipe()
        os.set_inheritable(bar_r, True)
        procs: list[subprocess.Popen[bytes]] = []
        try:
            for role in ("runtime", "ack", "renderer"):
                procs.append(
                    subprocess.Popen(
                        [
                            sys.executable,
                            "-Bu",
                            "-c",
                            worker,
                            proton_dir,
                            role,
                            str(count),
                            str(bar_r),
                        ],
                        stdout=out_w,
                        stderr=out_w,
                        pass_fds=(bar_r,),
                    )
                )
            os.close(out_w)
            out_w = -1
            os.close(bar_r)
            bar_r = -1
            os.close(bar_w)
            bar_w = -1
            collected: list[bytes] = []
            while True:
                data = os.read(out_r, 65536)
                if not data:
                    break
                collected.append(data)
            for proc in procs:
                self.assertEqual(proc.wait(timeout=15), 0)
        finally:
            for fd in (out_r, out_w, bar_r, bar_w):
                if fd >= 0:
                    os.close(fd)

        lines = b"".join(collected).decode().splitlines()
        patterns = {
            "runtime": re.compile(
                r"^\d+\.\d+ runtime PRESENT fence=2 wrong=0 adapter=llvmpipe$"
            ),
            "ack": re.compile(r"^\d+\.\d+ ack seen$"),
            "marker": re.compile(r"^PACKAGED-VKD3D-PROTON$"),
            "map": re.compile(r"^MAP /tmp/d3d12\.dll$"),
        }
        counts = {name: 0 for name in patterns}
        malformed: list[str] = []
        for line in lines:
            for name, pattern in patterns.items():
                if pattern.match(line):
                    counts[name] += 1
                    break
            else:
                malformed.append(line)
        self.assertEqual(malformed, [])
        self.assertEqual(counts, {name: count for name in patterns})
