# SPDX-License-Identifier: MIT
"""Host-only synthetic entries and transport evidence. No package or guest access."""

from __future__ import annotations

from collections.abc import Generator
from contextlib import contextmanager
from dataclasses import replace
import fcntl
import gzip
import os
from pathlib import Path
import stat
from typing import BinaryIO
import unittest
from unittest.mock import patch

from frico_vm import _ram_android as vm
from frico_vm import _ram_root as root
from frico_vm.initramfs import CpioEntry, encode_cpio_newc


def link(name: str, target: str) -> CpioEntry:
    return CpioEntry(name, stat.S_IFLNK | 0o777, target.encode())


def file(name: str, body: str) -> CpioEntry:
    return CpioEntry(name, stat.S_IFREG | 0o755, b"\x7fELF" + body.encode())


def fake(data: bytes) -> str:
    return root.sha(data) + "\n" + data[4:].decode()


def fixture() -> list[CpioEntry]:
    dirs = [
        CpioEntry(p, stat.S_IFDIR | 0o755)
        for p in (
            "usr",
            "usr/lib",
            "usr/lib/systemd",
            "usr/bin",
            "etc",
            "var",
            "run",
            "dev",
        )
    ]
    dynamic = (
        "entry yes\npie yes\ninterp "
        + root.LOADER
        + "\nrun $ORIGIN\nneed libprivate.so\nneed shared.so"
    )
    return [
        *dirs,
        link("lib", "usr/lib"),
        link("var/run", "../run"),
        link("etc/os-release", "../usr/lib/os-release"),
        CpioEntry("usr/lib/os-release", stat.S_IFREG | 0o644, b"ID=fake"),
        CpioEntry("etc/passwd", stat.S_IFREG | 0o644, b"root:x:0:0::/root:/bin/bash\n"),
        CpioEntry("etc/group", stat.S_IFREG | 0o644, b"root:x:0:root\n"),
        file(root.SYSTEMD, dynamic),
        file(root.EXECUTOR, dynamic),
        file(
            "usr/lib/systemd/libprivate.so",
            "entry no\nsoname libprivate.so\nneed shared.so\nneed libc.so.6",
        ),
        file("usr/lib/systemd/shared.so", "entry no\nsoname shared.so"),
        file(root.LD, "entry yes\nsoname ld-linux-aarch64.so.1"),
        link("usr/lib/libc-link", "libc.so.6"),
        file(
            "usr/lib/libc.so.6",
            "entry yes\nsoname libc.so.6\ninterp /"
            + root.LD
            + "\nneed ld-linux-aarch64.so.1\nneed libcap.so.2",
        ),
        link("usr/lib/libcap.so.2", "libcap.so.2.77"),
        file(
            "usr/lib/libcap.so.2.77",
            "entry yes\nsoname libcap.so.2\ninterp " + root.LOADER,
        ),
        file(
            "usr/bin/getconf",
            "entry yes\npie yes\ninterp /" + root.LD + "\nneed not-installed.so",
        ),
    ]


class RootTests(unittest.TestCase):
    def setUp(self) -> None:
        loader = patch.object(
            root, "LD_PIN", root.sha(root.Guest(fixture()).nodes[root.LD].data)
        )
        loader.start()
        self.addCleanup(loader.stop)

    def test_accounts(self) -> None:
        base = fixture()
        final = root.Guest(root.accounts(base))
        expected = {
            "etc/passwd": (
                b"root:x:0:0::/root:/bin/bash\n",
                b"frico-user:!*:1000:1000:Frico user service proof:/run/frico-user:/usr/bin/false\n",
            ),
            "etc/group": (b"root:x:0:root\n", b"frico-user:!*:1000:\n"),
        }
        for path, (original, suffix) in expected.items():
            self.assertEqual(final.nodes[path].data, original + suffix)
            src = root.Guest(base).nodes[path]
            self.assertEqual(src.data, original)
            rest = [e for e in base if e.path != path]
            for bad in (
                [],
                [src, src],
                [replace(src, data=original + suffix)],
                [replace(src, mode=0o100666)],
                [link(path, "bad")],
            ):
                with self.assertRaisesRegex(ValueError, "account"):
                    root.accounts(rest + bad)

    def test_process_isolation(self) -> None:
        base = [*fixture(), file("init", "static")]
        nodes = root.Guest(base).nodes
        program = nodes["usr/bin/getconf"]
        self.assertIn(
            program.path, root.audit(root.Guest(base), fake, "fixture").optional
        )
        original = b"interp /usr/lib/ld-linux-aarch64.so.1"
        self.assertEqual(program.data.count(original), 1)
        changed = replace(
            program,
            data=program.data.replace(original, b"interp /lib64/ld-linux-aarch64.so.1"),
        )
        with self.assertRaisesRegex(
            ValueError,
            r"^program usr/bin/getconf: interpreter '/lib64/ld-linux-aarch64\.so\.1'$",
        ):
            root.audit(
                root.Guest([changed if e is program else e for e in base]),
                fake,
                "fixture",
            )
        for p, bad in (
            ("lib", link("lib", "usr/bin")),
            (root.LD, replace(nodes[root.LD], mode=0o100644)),
            (root.LD, replace(nodes[root.LD], data=b"replacement")),
            (
                root.EXECUTOR,
                replace(
                    nodes[root.EXECUTOR],
                    data=nodes[root.EXECUTOR].data.replace(b"\nneed shared.so", b""),
                ),
            ),
            (
                "usr/lib/systemd/shared.so",
                file("usr/lib/systemd/shared.so", "entry no\nsoname libprivate.so"),
            ),
            (
                "usr/lib/systemd/shared.so",
                file("usr/lib/systemd/shared.so", "entry no\nsoname wrong.so"),
            ),
            (
                "usr/lib/libcap.so.2.77",
                file("usr/lib/libcap.so.2.77", "entry yes\nsoname libcap.so.2"),
            ),
            (
                "usr/bin/getconf",
                file(
                    "usr/bin/getconf",
                    "entry yes\npie yes\ninterp "
                    + root.LOADER
                    + "\nrun /tmp\nneed libc.so.6",
                ),
            ),
        ):
            with self.subTest(p=p), self.assertRaises(ValueError):
                root.audit(
                    root.Guest([bad if e.path == p else e for e in base]),
                    fake,
                    "fixture",
                )
        with self.assertRaisesRegex(ValueError, "entry role"):
            root.audit(
                root.Guest(
                    [
                        *base,
                        file(
                            "usr/lib/extra", "entry yes\npie yes\ninterp " + root.LOADER
                        ),
                    ]
                ),
                fake,
                "fixture",
            )

    def test_image_gate(self) -> None:
        t = vm.transport
        payload = b"fixture"
        pin = root.sha(payload)
        events: list[str] = []
        image_fd: list[int] = []

        @contextmanager
        def snapshot(path: Path, size: int, digest: str) -> Generator[int, None, None]:
            events.append(path.name)
            if path.name == "u-boot.bin":
                self.assertEqual((size, digest), vm.virt_boot.LOADER)
                if missing_loader:
                    raise FileNotFoundError("synthetic absent loader")
            yield 123

        @contextmanager
        def generated(
            args: list[str], fds: tuple[int, ...], limit: int
        ) -> Generator[BinaryIO, None, None]:
            with os.fdopen(
                os.memfd_create("fixture", os.MFD_ALLOW_SEALING), "w+b"
            ) as stream:
                stream.write(payload)
                stream.flush()
                fcntl.fcntl(stream, vm.F_ADD_SEALS, vm.REQUIRED_SEALS)
                if fds:
                    self.assertIn(vm.ARGS, args)
                    self.assertEqual(
                        fcntl.fcntl(fds[1], fcntl.F_GET_SEALS), vm.REQUIRED_SEALS
                    )
                    image_fd.append(stream.fileno())
                yield stream

        def verifier(fd: int, args: list[str], source: BinaryIO | bytes) -> str:
            if isinstance(source, bytes):
                events.append("serial")
                return "loader=0x6f47b000 fixture"
            self.assertEqual(source.fileno(), image_fd[-1])
            events.append("verified")
            return pin if accept else "mismatch"

        pins = vm.Approved(1, pin, pin, pin)
        report = root.Report(pin, 4096, (), (), ())
        for accept, missing_loader in ((False, False), (True, True), (True, False)):
            events.clear()
            c = t.AndroidCapture()
            with (
                patch.dict(os.environ, FRICO_RS_BIN="/inputs/frico-rs"),
                patch.object(vm, "config"),
                patch.object(vm, "read_at", return_value=(payload, 0o400)),
                patch.object(t, "_TOOLS", {}),
                patch.object(t, "_DT", pin),
                patch.object(t, "_snapshot", snapshot),
                patch.object(t, "_generated", generated),
                patch.object(
                    vm, "verified_systemd_guest_entries", return_value=[]
                ) as select,
                patch.object(vm, "assemble", return_value=(payload, report)),
                patch.object(vm, "verify", verifier),
                patch.object(vm, "boot") as start,
                patch.object(vm, "completion") as completed,
            ):
                if missing_loader:
                    with self.assertRaisesRegex(FileNotFoundError, "absent loader"):
                        vm.qualify(pins, c)
                    self.assertEqual(
                        events, ["ram-verify", "Image", "verified", "u-boot.bin"]
                    )
                    self.assertFalse(c.layout)
                    self.assertIsNone(c.pid)
                    start.assert_not_called()
                    completed.assert_not_called()
                elif accept:
                    self.assertEqual(vm.qualify(pins, c), report)
                    start.assert_called_once_with(c, 123, image_fd[-1])
                    self.assertEqual(
                        events,
                        ["ram-verify", "Image", "verified", "u-boot.bin", "serial"],
                    )
                else:
                    with self.assertRaisesRegex(ValueError, "sealed image"):
                        vm.qualify(pins, c)
                    self.assertEqual(events, ["ram-verify", "Image", "verified"])
                    start.assert_not_called()
                self.assertEqual(select.call_count, 1)
                self.assertEqual(
                    select.call_args.kwargs,
                    {"include_smoke_units": False, "include_test_machine_id": False},
                )
                with self.assertRaisesRegex(ValueError, "consumed"):
                    vm.qualify(pins, c)

    def test_terminal_and_middle(self) -> None:
        g = root.Guest(fixture())
        self.assertEqual(g.resolve("lib/libc-link"), "usr/lib/libc.so.6")
        self.assertEqual(g.resolve("var/run"), "run")
        self.assertEqual(g.resolve("etc/os-release"), "usr/lib/os-release")
        self.assertIsNone(g.resolve("usr/lib/missing"))
        for path in ("", "/etc", "usr//lib", "usr/../etc", "./usr", "usr/", "x\0"):
            with self.assertRaises(ValueError):
                g.resolve(path)

    def test_bad_links(self) -> None:
        for target in (
            "../../etc",
            "../../../etc",
            "../absent",
            "loop",
            "../etc//os-release",
            "/host/bin/sh",
        ):
            with self.assertRaises(ValueError):
                root.Guest([*fixture(), link("etc/loop", target)])
        for entry in (
            file("lib/evil", ""),
            file("dev/../evil", ""),
            file("usr", ""),
            link("escape", "../usr"),
        ):
            with self.assertRaises(ValueError):
                root.Guest([*fixture(), entry])

    def test_closure_and_limits(self) -> None:
        base = fixture()
        pin = root.sha(encode_cpio_newc(base))
        init = b"\x7fELFstatic"
        with patch.object(root, "BASE", pin):
            data, report = root.assemble(base, init, fake)
            self.assertEqual(root.sha(gzip.decompress(data)), report.archive_sha256)
            self.assertEqual(data[4:8], bytes(4))
            self.assertEqual(data[3], 0)
            self.assertIn("usr/lib/libc.so.6", report.required)
            self.assertIn("usr/lib/systemd/shared.so", report.required)
            self.assertEqual(report.optional, ("usr/bin/getconf",))
            self.assertEqual(
                report.optional_missing, ("usr/bin/getconf: not-installed.so",)
            )
            self.assertEqual(report.resident, 15 * 4096)
            with (
                patch.object(root, "MAX_GZIP", root.page(len(data)) - 1),
                self.assertRaises(ValueError),
            ):
                root.assemble(base, init, fake)
            with (
                patch.object(root, "MAX_FILES", report.resident - 1),
                self.assertRaises(ValueError),
            ):
                root.assemble(base, init, fake)
            with self.assertRaisesRegex(ValueError, "selected root"):
                root.assemble(base[:-1], init, fake)
            with self.assertRaisesRegex(ValueError, "digest"):
                root.assemble(base, init, lambda _: "wrong")

    def test_mandatory_dependencies(self) -> None:
        for missing in (
            "usr/lib/ld-linux-aarch64.so.1",
            "usr/lib/systemd/libprivate.so",
            root.EXECUTOR,
        ):
            g = root.Guest(
                [e for e in fixture() if e.path != missing] + [file("init", "static")]
            )
            with self.assertRaises(ValueError):
                root.audit(g, fake, "fixture")
        for tag in (
            "need /host/evil",
            "need ..",
            "interp /tmp/ld",
            "run /tmp",
            "rpath /usr/lib:",
        ):
            with self.assertRaises(ValueError):
                root.decode(root.SYSTEMD, b"\x7fELFentry yes\n" + tag.encode(), fake)

    def test_transport(self) -> None:
        cmd = vm.command(10, 11, 12)
        self.assertEqual(cmd.count("-device"), 1)
        self.assertIn("loader,file=/proc/self/fd/11,addr=0x43fff000,force-raw=on", cmd)
        for arg, value in (
            ("-nic", "none"),
            ("-m", "768M"),
            ("-smp", "2"),
            ("-cpu", "cortex-a76"),
            ("-accel", "tcg,thread=single"),
        ):
            self.assertEqual(cmd[cmd.index(arg) + 1], value)
        for forbidden in (
            "-drive",
            "-blockdev",
            "-kernel",
            "-netdev",
            "-fsdev",
            "-virtfs",
            "-usb",
            "-initrd",
        ):
            self.assertNotIn(forbidden, cmd)
        self.assertEqual(0x44000000 + root.page(vm.RAW[0]), 0x48D38000)
        self.assertEqual(0x48D38000 + root.MAX_GZIP + (1 << 20), 0x49DE0000)
        with self.assertRaises(ValueError):
            vm.config(b"CONFIG_BLOCK=y\n")

    def test_completion(self) -> None:
        c = vm.transport.AndroidCapture(
            pid=42,
            nonce="a" * 32,
            initrd_bytes=4097,
            image_bytes=4096 + root.page(vm.RAW[0]) + 8192 + (1 << 20),
            initrd_sha256="b" * 64,
            image_sha256="c" * 64,
            sent=True,
            exit_code=0,
            launched_ns=1_000_000_000,
            completed_ns=3_000_000_000,
        )
        c.console.extend(b"Hit any key to stop autoboot: 2\r\n")
        for cmd in vm.transport._SETUP:
            c.console.extend(b"=> " + cmd + b"\r\n")
        c.qmp.extend(b"""{"QMP":{"version":{"qemu":{"major":11,"minor":1,"micro":4}},"capabilities":[]}}
{"return":{}}
{"event":"SHUTDOWN","data":{"guest":true,"reason":"guest-shutdown"},"timestamp":{"seconds":2,"microseconds":0}}
""")
        vm.completion(c)
        for key, value in (
            ("pid", None),
            ("nonce", ""),
            ("initrd_bytes", 0),
            ("image_bytes", 1),
            ("image_sha256", ""),
            ("layout", "stale"),
        ):
            with (
                patch.object(c, key, value),
                self.assertRaisesRegex(ValueError, "unready"),
            ):
                vm.completion(c)
        c.sent = False
        with self.assertRaises(ValueError):
            vm.completion(c)
        c.sent = True
        c.qmp = c.qmp.replace(b"guest-shutdown", b"host-signal")
        with self.assertRaises(vm.virt_boot.Failure):
            vm.completion(c)
