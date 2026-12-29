# SPDX-License-Identifier: MIT
"""Protected capture against generated installed media, never a device."""

from collections.abc import Generator
from contextlib import contextmanager, redirect_stdout
from hashlib import sha256
from io import StringIO
import os
from pathlib import Path
import struct
import sys
from unittest import TestCase
from unittest.mock import patch

import backup
import backup_pack
import backup_receive
import installer
from measure import quiet_tools
import measure_peer as p
import pack
from paired_ram_peer import install, link
import preserve
from provision import embedded
from stock_peer import LINKS


def exercise(suffix: bool) -> None:
    args = install(suffix, init=Path(os.environ["BACKUP_INIT"]))
    saved = p.SAVED / "userdata.img"
    original = p.pin(saved)
    used = p.pin(p.CURRENT)
    assert used != original
    boot = Path("paired").read_bytes()
    stock = (p.IMAGES / "boot.img").read_bytes()
    canonical = (p.MEDIA / "boot.img").read_bytes()
    assert boot == canonical + stock[len(canonical) :] and stock != boot
    Path("bad-padding").write_bytes(boot[:-1] + b"?")
    common = [
        "--images",
        str(p.IMAGES),
        "--geometry-sha256",
        args.geometry_sha256,
        "--installed-sha256",
        args.installed_sha256,
        "--init",
        str(args.init),
        "--init-sha256",
        args.init_sha256,
    ]
    pair = [
        "--paired-linux",
        "--media",
        str(p.MEDIA),
        "--frame",
        str(p.FRAME),
        "--spec-sha256",
        args.spec_sha256,
        "--final-sha256",
        args.final_sha256,
    ]
    mode = ["--stock-suffix"] if suffix else []
    wrong = [] if suffix else ["--stock-suffix"]
    other = p.ROOT / "other.payload"
    other.write_bytes(canonical if suffix else boot)
    alternate = installer.plan(
        other,
        True,
        p.GEOMETRY,
        b"\x12" * 16,
        spec=(p.MEDIA / "state.spec").read_bytes(),
    )
    alt_pin = sha256(alternate).hexdigest()
    assert args.final_sha256 != alt_pin

    def run(phase: str) -> None:
        kit = p.ROOT / ("linux-kit-" + phase)
        options = [*common, "--root", str(kit)]
        prepare = ["prepare", *options, "--board", str(p.ROOT)]
        selected = [] if phase == "stock" else pair + mode
        bad = [
            pair + wrong,
            pair[:-2] + mode,
            pair[:-1] + ["00" * 32] + mode,
            pair[:-3] + ["00" * 32] + pair[-2:] + mode,
            ["--stock-suffix"],
        ]
        if phase == "capture":
            for flags in bad:
                assert backup.main(prepare + flags) == 1 and not kit.exists()
        # Reserve stdout for the Rust harness, including child tool output.
        with quiet_tools():
            assert backup.main(prepare + selected) == 0
        plan = embedded(kit, "backup.plan")
        assert plan == (kit / "backup.plan").read_bytes()
        assert len(embedded(kit, "paired.binding")) == (0 if phase == "stock" else 32)
        key = embedded(kit, backup_pack.DER)
        # Independent oracle from complete closed files, including padding.
        refs = [stock if phase == "stock" else boot]
        refs.extend(
            (p.IMAGES / f"{role}.img").read_bytes()
            for role in ("recovery", "dtbo", "vbmeta")
        )
        expected = b"".join(
            struct.pack("<Q32s", len(raw), sha256(raw).digest()) for raw in refs
        )
        assert plan[16:] == expected
        action = [
            "receive",
            *options,
            "--port",
            "generated",
            "--boot-sha256",
            p.pin(kit / "boot.img"),
            "--publish-observation",
        ]
        if phase == "capture":
            with patch.object(backup, "transition", side_effect=AssertionError):
                # Even a coherent alternate receipt and mode giving identical
                # boot bytes must not be substituted after preparation.
                for flags in [*bad, [], pair[:-1] + [alt_pin] + wrong]:
                    assert backup.main(action + flags) == 1
                assert not (kit / "attempted").exists()

        @contextmanager
        def transition(port: str) -> Generator[int, None, None]:
            assert port == "generated"
            with link(phase, plan, key) as fd:
                yield fd

        with patch.object(backup, "transition", transition):
            status = backup.main(action + selected)
        assert (kit / "attempted").exists()
        if phase.startswith("bad-"):
            assert (
                status == 1
                and not (kit / "preserved").exists()
                and not (kit / "observation").exists()
            )
            return
        assert status == 0 and p.pin(kit / "preserved/userdata.img") == used
        assert (kit / "preserved/geometry.txt").read_bytes() == p.GEOMETRY
        obs = (kit / "observation/capture.bin").read_bytes()
        assert obs == b"CAP1" + plan[:16] + sha256(
            p.GEOMETRY
        ).digest() + LINKS + expected + struct.pack("<Q", p.TOTAL)
        for offset in (4, 20, 52, 66, 106, 146, 186, 218):
            changed = bytearray(obs)
            changed[offset] ^= 1
            with TestCase().assertRaises(ValueError):
                backup_receive._check(bytes(changed), p.GEOMETRY, plan)
        with patch.object(backup, "transition", side_effect=AssertionError):
            assert backup.main(action + selected) == 1

    run("capture")
    if not suffix:
        for phase in ("bad-padding", "bad-companion", "stock"):
            run(phase)
    assert p.pin(saved) == original and p.pin(p.CURRENT) == used
    assert Path("paired").read_bytes() == boot
    os.write(1, b"DONE!")


if __name__ == "__main__":
    assert __debug__ and Path("generated-only").is_file()
    os.umask(0o077)
    with (
        patch.object(preserve, "CAPACITY", p.TOTAL),
        patch.object(pack, "kernel_inputs", return_value=(b"generated", b"dt")),
        redirect_stdout(StringIO()),
    ):
        exercise(sys.argv[1] == "suffix")
