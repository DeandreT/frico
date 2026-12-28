# SPDX-License-Identifier: MIT
import hashlib
import os
from pathlib import Path
import stat
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import route


class Controls(unittest.TestCase):
    def test_package_refusal(self) -> None:
        with patch.object(route, "extract") as extract:
            with self.assertRaises(ValueError):
                route.target(b"wrong", b"wrong")
            extract.assert_not_called()

    def test_holders(self) -> None:
        route.check_holders(1, 2, 3, [1, 3, 2])
        for held in ([2, 3], [1, 2], [1, 3], [1, 2, 3, 3]):
            with self.assertRaises(ValueError):
                route.check_holders(1, 2, 3, held)
        with self.assertRaises(ValueError):
            route.check_holders(1, 2, 2, [1, 2])

    def test_guest(self) -> None:
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))

        def path(name: str) -> Path:
            return root / name.lstrip("/")

        def put(name: str, data: bytes) -> Path:
            p = path(name)
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(data)
            return p

        def link(name: str, target: str) -> None:
            p = path(name)
            p.parent.mkdir(parents=True, exist_ok=True)
            p.symlink_to(path(target))

        put("/sys/firmware/devicetree/base/compatible", b"linux,dummy-virt\0")
        path("/sys/class/net/lo").mkdir(parents=True)
        put("/usr/bin/gamescope", b"test")
        link("/proc/42/exe", "/usr/bin/gamescope")
        put("/proc/42/stat", b"42 (fixture) S " + b"0 " * 18 + b"123 0")
        argv = put("/proc/42/cmdline", b"\0".join(map(os.fsencode, route.ARGS)) + b"\0")
        card = "/sys/class/drm/card3"
        link(card + "/device", "/pci")
        for driver in ("virtio-pci", "virtio_gpu"):
            path(driver).mkdir()
        link("/pci/driver", "/virtio-pci")
        link("/pci/virtio5/driver", "/virtio_gpu")
        kind = put("/pci/virtio5/device", b"0x0010\n")
        nodes = {}
        for i, node in enumerate(
            (card, "/sys/class/input/event9", "/sys/class/input/event2")
        ):
            if i:
                path(f"input{i}").mkdir()
                link(node + "/device", f"input{i}")
            put(node + "/dev", f"7:{i}".encode())
            name = ("/dev/input/" if i else "/dev/dri/") + Path(node).name
            nodes[put(name, b"")] = os.makedev(7, i)
            link(f"/proc/42/fd/{i}", name)
            put(f"/proc/42/fdinfo/{i}", b"flags:\t02\n")

        original = Path.stat

        def fake_stat(p: Path, **kwargs: bool) -> os.stat_result | SimpleNamespace:
            if p == path("/proc/42"):
                return SimpleNamespace(st_uid=1000)
            if p.parent == path("/proc/42/fd"):
                p = Path(os.readlink(p))
            if p in nodes:
                return SimpleNamespace(st_mode=stat.S_IFCHR, st_rdev=nodes[p])
            return original(p, **kwargs)

        env = SimpleNamespace(
            getuid=lambda: 1000,
            geteuid=lambda: 1000,
            uname=lambda: SimpleNamespace(release=route.RELEASE, machine="aarch64"),
            listdir=lambda n: os.listdir(path(n)),
            fsencode=os.fsencode,
            major=os.major,
            minor=os.minor,
            O_PATH=os.O_PATH,
            O_ACCMODE=os.O_ACCMODE,
            O_WRONLY=os.O_WRONLY,
        )
        with (
            patch.object(route, "Path", path),
            patch.object(route, "os", env),
            patch.object(route, "ELF", hashlib.sha256(b"test").hexdigest()),
            patch.object(Path, "stat", fake_stat),
        ):

            def run() -> tuple[int, int, int]:
                return route.snapshot(42, 123, "input1", "input2")

            self.assertEqual(run(), tuple(nodes.values()))
            for start, name in ((124, "input2"), (123, "input1"), (123, "input3")):
                with self.assertRaises(ValueError):
                    route.snapshot(42, start, "input1", name)
            for p, bad in (
                (kind, b"0x0001"),
                (argv, argv.read_bytes().replace(b"drm", b"headless")),
                (path("/proc/42/fdinfo/2"), b"flags:\t01\n"),
                (path("/usr/bin/gamescope"), b"other"),
            ):
                old = p.read_bytes()
                p.write_bytes(bad)
                with self.assertRaises(ValueError):
                    run()
                p.write_bytes(old)
            path("/sys/class/net/extra").mkdir()
            with self.assertRaises(ValueError):
                run()


if __name__ == "__main__":
    unittest.main()
