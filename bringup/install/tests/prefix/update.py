# SPDX-License-Identifier: MIT
"""Private generated pair, dummy installer executable and real host CLIs."""

from collections.abc import Callable
import os
from pathlib import Path
import shutil
import sys
from unittest.mock import patch

import boot_update
from installer import sha
import restore
import successor
import versioned as v


def select(name: str) -> None:
    for item in ("boot.img", "initramfs.gz"):
        shutil.copyfile(f"{name}.{item}", item)


def invoke(main: Callable[[], None], *args: str) -> None:
    with patch.object(sys, "argv", ["fixture", *args]):
        main()


def run(action: str) -> None:
    if action == "generate":
        successor.generate()
        shutil.copyfile("long.plan", "final.plan")
        Path("pins").write_text(
            sha(v.MANIFEST.read_bytes()).hex() + "\n" + sha(v.SPEC.read_bytes()).hex()
        )
        return
    capture, pin = Path("pins").read_text().splitlines()
    common = [
        "--images",
        str(v.IMAGES),
        "--media",
        str(v.MEDIA),
        "--root",
        str(v.ROOT),
        "--capture-sha256",
        capture,
        "--state-spec-sha256",
        pin,
    ]
    build = ["--init", "init", "--bundle", "."]
    if action == "prepare":
        select("short")
        Path("init").write_bytes(b"FRICO_GUARDED_INSTALL_V2 FRICO_INSTALL_V1\n")
        update = [
            *common,
            "--installer",
            "kit",
            "--boot-sha256",
            sha(v.BOOT.read_bytes()).hex(),
            "--geometry-sha256",
            sha(v.GEOMETRY.read_bytes()).hex(),
        ]
        invoke(boot_update.main, "prepare", *update, *build)
        feed = ["feed", *update, "--replace-boot", "--acm", "-"]
        # Refuse changes before endpoint selection, even outside the canonical extent.
        for path in (
            v.STOCK,
            v.MANIFEST,
            v.GEOMETRY,
            v.BOOT,
            v.SPEC,
            v.ROOT,
            Path("kit/boot.payload"),
            Path("kit/install.plan"),
            Path("kit/install.key"),
        ):
            old = path.read_bytes()
            path.write_bytes(old[:-1] + bytes([old[-1] ^ 1]))
            with (
                patch.object(sys.stdin, "readline", side_effect=AssertionError),
                v.check.assertRaises(ValueError),
            ):
                invoke(boot_update.main, *feed)
            path.write_bytes(old)
        Path("feed.args").write_text("\n".join(feed))
    elif action == "feed":
        feed = Path("feed.args").read_text().splitlines()
        invoke(boot_update.main, *feed[:-1], os.ttyname(0))
    elif action == "return":
        result = Path("result").read_text()
        args = [*common, "--installer", "return", "--boot-receipt"]
        for invalid in (
            "",
            "0" * 64,
            Path("completed").read_bytes().hex(),
            sha(Path("short.plan").read_bytes()).hex(),
        ):
            with v.check.assertRaisesRegex(
                ValueError, "wrong final boot installation receipt"
            ):
                invoke(
                    restore.main, "prepare", *args, invalid, "--stock-suffix", *build
                )
        with v.check.assertRaisesRegex(
            ValueError, "wrong final boot installation receipt"
        ):
            invoke(restore.main, "prepare", *args, result, *build)
        invoke(restore.main, "prepare", *args, result, "--stock-suffix", *build)
        Path("guarded.plan").write_bytes(Path("return/install.plan").read_bytes())
    elif action == "restore":
        invoke(
            restore.main,
            "feed",
            *common,
            "--installer",
            "return",
            "--boot-receipt",
            Path("result").read_text(),
            "--stock-suffix",
            "--acm",
            os.ttyname(0),
        )
    else:
        raise ValueError(action)


if __name__ == "__main__":
    assert __debug__ and Path("fixture-only").is_file()
    with (
        patch("frico_system.native_boundary.verify_static_aarch64_elf"),
        patch("pack.kernel_inputs", return_value=(b"kernel", b"dt")),
    ):
        run(sys.argv[1])
