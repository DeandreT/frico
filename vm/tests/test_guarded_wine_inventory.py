# SPDX-License-Identifier: MIT
"""Synthetic rows and file boundaries only. No image, build or guest."""

from contextlib import ExitStack
import gzip
import io
import json
import os
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import patch
import zlib

from frico_vm import _wine_vulkan_archive as inv
from frico_vm import _wine_vulkan_inputs as inputs
from frico_vm import guest_fex_wine_vulkan as runner
from frico_vm.guest_gamescope import SmokeError, sha256

COLORS = b"abcdEFGH"


def synthetic() -> tuple[list[inv.Row], str]:
    rows: list[inv.Row] = [
        ("init", 0o100755, *inv.INIT),
        ("probe.exe", 0o100755, *inv.PE),
        (inv.HOST, 0o100755, *inv.STOCK),
        ("rootfs/usr/lib/libvulkan.so.1", 0o100755, 1, inv.GUEST),
        inv.row("lib", 0o120777, b"usr/lib"),
        inv.row("challenge", 0o100400, COLORS),
    ]
    rows.extend(inv.row(f"file{i}", 0o100644, b"text") for i in range(1839))
    rows.append(inv.row(inv.TRAILER, 0, b""))
    normal = [(n, m, z, "fresh" if n == "challenge" else h) for n, m, z, h in rows]
    return rows, sha256(json.dumps(normal, separators=(",", ":")).encode())


class Inventory(unittest.TestCase):
    def test_only_host_changes(self) -> None:
        rows, flat = synthetic()
        host = b"synthetic derivative"
        with (
            patch.object(inv, "FLAT", flat),
            patch.object(inv, "HOST_PIN", (len(host), sha256(host))),
        ):
            candidate = inv.select(rows, COLORS, host)
            self.assertEqual(
                [
                    before[0]
                    for before, after in zip(rows, candidate, strict=True)
                    if before != after
                ],
                [inv.HOST],
            )
            self.assertEqual(inv.commitment(candidate, COLORS, corrected=True), flat)
            for bad in (b"", b"stock", host + b"!"):
                with self.assertRaises(SmokeError):
                    inv.select(rows, COLORS, bad)
            for i in range(len(rows)):
                bad_rows = rows.copy()
                n, m, z, h = bad_rows[i]
                bad_rows[i] = (n, m, z, h + "!")
                with self.assertRaises(SmokeError):
                    inv.select(bad_rows, COLORS, host)
            for bad_rows in (
                candidate,
                rows[:-1],
                rows + [rows[-1]],
                rows[:6] + rows[7:9] + rows[6:7] + rows[9:],
            ):
                with self.assertRaises(SmokeError):
                    inv.select(bad_rows, COLORS, host)
            with self.assertRaises(SmokeError):
                inv.select(rows, COLORS[::-1], host)
            for i in (0, 1, 2, 3, 4, 5):
                n, m, z, h = rows[i]
                with self.assertRaises(SmokeError):
                    inv.select(
                        rows[:i] + [(n, m ^ 2, z, h)] + rows[i + 1 :], COLORS, host
                    )

    def test_decoder(self) -> None:
        # Two manually encoded records, independent of the stock writer.
        rows = [inv.row("x", 0o100644, b"A"), inv.row(inv.TRAILER, 0, b"")]

        def header(i: int, m: int, size: int, length: int) -> bytes:
            return b"070701" + b"".join(
                b"%08x" % v for v in (i, m, 0, 0, 1, 0, size, 0, 0, 0, 0, length, 0)
            )

        raw = (
            header(1, 0o100644, 1, 2)
            + b"x\0A\0\0\0"
            + header(2, 0, 0, 11)
            + b"TRAILER!!!\0\0\0\0"
        )
        clean = gzip.compress(raw)

        def decode(blob: bytes) -> list[inv.Row]:
            return [inv.row(*r) for r in inv.readback(io.BytesIO(blob), rows)]

        self.assertEqual(decode(clean), rows)
        for bad in (
            clean[:-1],
            clean + gzip.compress(b""),
            clean + b"x",
            gzip.compress(raw + b"x"),
            clean[:-6] + b"!!" + clean[-4:],
        ):
            with self.assertRaises((SmokeError, zlib.error)):
                decode(bad)
        for i in range(len(raw)):
            with self.assertRaises(SmokeError):
                decode(gzip.compress(raw[:i] + bytes([raw[i] ^ 1]) + raw[i + 1 :]))

    def test_catalog_and_artifacts(self) -> None:
        base, extra = inputs.catalogs()
        self.assertEqual((len(base), len(extra)), (11, 28))
        self.assertEqual(set(inputs.artifacts(True)), {"libvulkan-host.so"})
        with tempfile.TemporaryDirectory() as tmp, runner.directory(Path(tmp)) as fd:
            path = Path(tmp) / "item"
            path.write_bytes(b"abc")
            path.chmod(0o400)
            pin = (3, sha256(b"abc"))
            self.assertEqual(runner.pinned(fd, "item", pin), b"abc")
            with self.assertRaises(SmokeError):
                runner.pinned(fd, "item", (3, "wrong"))
            with (
                patch.object(inputs, "catalogs", return_value=({"item": pin}, {})),
                patch.object(inputs, "artifacts", return_value={}),
                self.assertRaises(SmokeError),
                inputs.custody(fd, fd, fd, True),
            ):
                path.chmod(0o600)
            (Path(tmp) / "link").symlink_to(path)
            with self.assertRaises(runner.f.ComposeError):
                runner.pinned(fd, "link", pin)
            os.link(path, Path(tmp) / "other")
            with self.assertRaises(SmokeError):
                runner.pinned(fd, "item", pin)

    def test_recipe(self) -> None:
        folder = runner.SOURCE / "host"
        self.assertEqual(
            sha256((folder / "noble.lock").read_bytes()),
            "941e25a61f6b60a03f8286559e52ff2b5f22773431e6524e34410c2a664f21d3",
        )
        self.assertEqual(
            sha256((folder / "commands.json").read_bytes()),
            "a370de945b9a1380f7b4673b3ada794f1d76ebbf06bb6d20038b30f207949372",
        )
        ranks = (folder / "host-order.lock").read_bytes()
        self.assertEqual(
            sha256(ranks),
            "17368dc4e2622a6c9af313a19797edde9abfdde4ede971ecb606cce3e3a18f98",
        )
        self.assertEqual(
            sorted(ranks.splitlines(keepends=True)),
            [f"{i:03d}\n".encode("ascii") for i in range(620)],
        )
        method = runpy.run_path(str(folder / "host_source.py"))
        with self.assertRaises(ValueError):
            method["transform"](b"bad source")
        fake = b"\n" * 153 + b"  int value;\ncall();\n  publish();\n"
        fake += b" " * (179115 - len(fake))
        result = fake.replace(b"value;", b"value = VK_NULL_HANDLE;").replace(
            b"  publish();\n", b"  if (ret == VK_SUCCESS) {\n    publish();\n  }\n"
        )
        with patch.dict(
            method["transform"].__globals__, BEFORE=sha256(fake), AFTER=sha256(result)
        ):
            self.assertEqual(method["transform"](fake), result)

    def test_build_boundaries(self) -> None:
        for path, digest in runner.BUILD_SOURCES.items():
            self.assertEqual(sha256(path.read_bytes()), digest)
        with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
            src = Path(tmp)
            use = stack.enter_context
            use(patch.object(runner.pwd, "getpwuid")).return_value.pw_dir = tmp
            version = use(
                patch.object(runner.f, "run_bounded", return_value=(0, b"wrong"))
            )
            compiler = use(patch.object(runner.subprocess, "run"))
            use(patch.object(runner.f, "tool"))
            use(patch.object(runner.tarfile, "open"))
            with self.assertRaisesRegex(SmokeError, "compiler_version"):
                runner.build(src)
            compiler.assert_not_called()
            pinned_version = (
                0,
                f"commit-hash: {runner.COMPILER}\nhost: x86_64-unknown-linux-gnu\n".encode(),
            )
            sysroot = src / ".rustup/toolchains/nightly-x86_64-unknown-linux-gnu"
            rustc = str(sysroot / "bin/rustc")
            reported = os.fsencode(sysroot) + b"\n"
            for bad in ((1, reported), (0, b"/other\n"), (0, reported + b"extra\n")):
                version.side_effect = [pinned_version, bad]
                with self.assertRaisesRegex(SmokeError, "compiler_sysroot"):
                    runner.build(src)
                self.assertEqual(
                    version.call_args.args[0], [rustc, "--print", "sysroot"]
                )
                compiler.assert_not_called()
            version.side_effect = [pinned_version, (0, reported)] * 2
            (src / "init").write_bytes(b"drift")
            with self.assertRaisesRegex(SmokeError, "init_identity"):
                runner.build(src)
            self.assertEqual(compiler.call_count, 1)
            self.assertEqual(
                compiler.call_args.args[0],
                [
                    rustc,
                    "-Zthreads=4",
                    "-Cpanic=abort",
                    "-Copt-level=z",
                    "--edition=2024",
                    "--target=aarch64-unknown-linux-musl",
                    "-Clinker=rust-lld",
                    "-Clinker-flavor=ld.lld",
                    "-Crelocation-model=static",
                    "-Ztranslate-remapped-path-to-local-path=no",
                    "--sysroot",
                    str(sysroot),
                    f"--remap-path-prefix={runner.SOURCE}=/frico/vm/guest-fex-wine-vulkan",
                    str(runner.SOURCE / "init.rs"),
                    "-o",
                    "init",
                ],
            )
            use(patch.object(inv, "INIT", (5, sha256(b"drift"))))
            (src / "probe.exe").write_bytes(b"wrong")
            with self.assertRaisesRegex(SmokeError, "probe_identity"):
                runner.build(src)
            self.assertIn("--target=x86_64-pc-windows-gnu", compiler.call_args.args[0])
            self.assertIn("-Zlocation-detail=none", compiler.call_args.args[0])
            for invocation in compiler.call_args_list[-2:]:
                args = invocation.args[0]
                self.assertIn("--target=x86_64-pc-windows-gnu", args)
                self.assertFalse(
                    any(
                        arg.startswith(
                            ("--sysroot", "--remap-path-prefix", "-Ztranslate")
                        )
                        for arg in args
                    )
                )

    def test_portable_inventory(self) -> None:
        self.assertEqual(
            inv.INIT,
            (
                5269568,
                "6302c913c62e89bad33e02b4d694eb6f9c156d1535b76864a37ca33b5d888ad5",
            ),
        )
        self.assertEqual(inv.NEWC, 668968504)
        self.assertEqual(inv.NEWC - inv.HOST_PIN[0] + inv.STOCK[0], 668968440)
        self.assertEqual(
            inv.FLAT, "45a9af6911a338b140c7a94be44f712e7e284eee19c4709469906429c58870f0"
        )
        rows, flat = synthetic()
        with patch.object(inv, "FLAT", flat):
            for size in (inv.INIT[0] - 1, inv.INIT[0] + 1, 5270552):
                rows[0] = ("init", 0o100755, size, inv.INIT[1])
                with self.assertRaisesRegex(SmokeError, "executables"):
                    inv.commitment(rows, COLORS, corrected=False)

    def test_bad_host_before_external_tools(self) -> None:
        with (
            patch.object(runner.elf, "inspect_elf") as inspect,
            self.assertRaises(SmokeError),
        ):
            runner.elf.check_host(b"wrong", Path("."))
        inspect.assert_not_called()

    def test_offline_and_opt_in(self) -> None:
        for case in (
            "offline",
            "guest",
            "wrong_host",
            "timeout",
            "changed_image",
            "bad_inventory",
        ):
            with self.subTest(case=case):
                self.simulate(case)

    def simulate(self, case: str) -> None:
        with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
            root = Path(tmp)
            base, extra, art, work = (
                root / n for n in ("base", "extra", "art", "work")
            )
            for p in (base, extra, art, work):
                p.mkdir(mode=0o700)
            rows, flat = synthetic()
            host = b"fixed"
            for name, data in [
                ("libvulkan-host.so", host),
                ("init", b"init"),
                ("probe.exe", b"pe"),
            ]:
                (art / name).write_bytes(data)
                (art / name).chmod(0o400)
            host_pin = (len(host), sha256(host))
            rows[2] = (inv.HOST, 0o100755, *host_pin)
            rows[0] = inv.row("init", 0o100755, b"init")
            rows[1] = inv.row("probe.exe", 0o100755, b"pe")
            flat = sha256(
                json.dumps(
                    [
                        (n, m, *inv.STOCK)
                        if n == inv.HOST
                        else (n, m, z, "fresh" if n == "challenge" else h)
                        for n, m, z, h in rows
                    ],
                    separators=(",", ":"),
                ).encode()
            )
            if case == "bad_inventory":
                rows.reverse()
            use = stack.enter_context
            use(
                patch.multiple(
                    inv,
                    INIT=rows[0][2:]
                    if case != "bad_inventory"
                    else (4, sha256(b"init")),
                    PE=(2, sha256(b"pe")),
                    HOST_PIN=host_pin if case != "wrong_host" else (5, "wrong"),
                    FLAT=flat,
                )
            )
            use(patch.object(inputs, "catalogs", return_value=({}, {})))
            use(patch.object(Path, "read_text", return_value="\n\nlo: 0"))
            use(patch.object(runner, "authenticate"))
            use(patch.object(runner.elf, "check_host"))
            use(patch.object(runner.elf, "static_init"))
            use(patch.object(runner, "pe_identity"))
            use(patch.object(runner.f, "tool"))
            use(patch.object(runner, "stock"))
            use(patch.object(runner.secrets, "token_bytes", return_value=COLORS))
            use(patch.object(runner, "_decompress_gzip_kernel"))
            use(patch.object(runner, "image", return_value=(1, "mock", rows)))
            use(
                patch.object(
                    runner,
                    "sha256_file",
                    side_effect=lambda p: (
                        runner.KERNEL
                        if p.name == "Image"
                        else (1, "wrong" if case == "changed_image" else "mock")
                    ),
                )
            )
            original = Path.iterdir
            use(
                patch.object(
                    Path,
                    "iterdir",
                    autospec=True,
                    side_effect=lambda p: (
                        iter([p / "Image", p / "initrd.gz"])
                        if p.name == "guest"
                        else original(p)
                    ),
                )
            )
            capture = use(
                patch.object(runner.clock, "capture", return_value=(0, b"synthetic"))
            )
            evaluate = use(patch.object(runner, "evaluate"))
            if case == "timeout":
                capture.side_effect = TimeoutError

            def run() -> dict[str, str | int]:
                return runner.prepare(
                    base,
                    extra,
                    art,
                    work,
                    corrected_host=True,
                    execute=case != "offline",
                )

            if case in ("guest", "offline"):
                self.assertEqual(
                    run()["status"], "passed" if case == "guest" else "prepared"
                )
            else:
                with self.assertRaises(
                    TimeoutError if case == "timeout" else SmokeError
                ):
                    run()
            with self.assertRaises(SmokeError):
                run()
            self.assertEqual(capture.call_count, int(case in ("guest", "timeout")))
            self.assertEqual(evaluate.call_count, int(case == "guest"))
            self.assertFalse(any(p.is_dir() for p in work.iterdir()))
