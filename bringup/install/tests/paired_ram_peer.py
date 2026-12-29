# SPDX-License-Identifier: MIT
"""Generated paired installation, protected observation and independent RAM kits."""

from argparse import Namespace
from collections.abc import Generator
from contextlib import contextmanager, redirect_stdout
from io import StringIO
import os
from pathlib import Path
import sys
from unittest.mock import patch

import backup
import final_boot
import installer
import measure
import measure_peer as p
import pack
import paired_recovery as host
import preserve
from provision import embedded
import receive
import stock_measure_peer as fixture
from stock_peer import LINKS
from used_stock_peer import edit
from whole_peer import ready


@contextmanager
def link(phase: str, plan: bytes, key: bytes) -> Generator[int, None, None]:
    Path("phase").write_text(phase)
    Path("unpacked.plan").write_bytes(plan)
    Path("unpacked.key").write_bytes(key)
    with redirect_stdout(sys.__stdout__):
        peer = ready()
    try:
        with peer:
            yield peer.fileno()
    finally:
        assert os.read(0, 1) == b"+"


def install(suffix: bool, *, init: Path | None = None) -> Namespace:
    fixture.setup()
    stock = (p.IMAGES / "boot.img").read_bytes()
    image = p.MEDIA / "boot.img"
    canonical = image.read_bytes()
    padded = canonical + stock[len(canonical) :]
    assert len(canonical) < len(stock)
    Path("paired").write_bytes(stock)
    with p.CURRENT.open("r+b") as disk:
        disk.write(fixture.DISK.read_bytes())
    payload = image
    if suffix:
        payload = Path("full")
        payload.write_bytes(padded)
    spec = (p.MEDIA / "state.spec").read_bytes()
    plan = installer.plan(payload, True, p.GEOMETRY, b"\x12" * 16, spec=spec)
    key = os.urandom(32)
    with link("install", plan, key) as fd:
        installer.feed(
            fd, payload, plan, key, True, state_spec_sha256=installer.sha(spec).hex()
        )
    assert Path("paired").read_bytes() == padded
    if init is None:
        init = Path(os.environ["PAIRED_INIT"])
    args = Namespace(
        images=p.IMAGES,
        media=p.MEDIA,
        frame=p.FRAME,
        preserved=p.SAVED,
        init=init,
        init_sha256=p.pin(init),
        links=LINKS.hex(),
        geometry_sha256=installer.sha(p.GEOMETRY).hex(),
        installed_sha256=p.pin(p.IMAGES / "installed.json"),
        manifest_sha256=p.pin(p.SAVED / "manifest.json"),
        spec_sha256=installer.sha(spec).hex(),
        final_sha256=installer.sha(plan).hex(),
    )
    edit(fixture.DISK, Path("closed"), "save", os.urandom(5 << 20))
    with p.CURRENT.open("r+b") as disk:
        disk.write(Path("closed").read_bytes())
    geometry, context, _ = measure.reference(
        Namespace(**vars(args), cut=p.CUT, stock_suffix=suffix)
    )
    receive.prepare(p.ROOT)
    request = os.urandom(16) + context
    with link(
        "observe", request, Path("overlay/usr/lib/frico/ufs-recipient.der").read_bytes()
    ) as fd:
        report = measure.exchange(fd, p.ROOT, request, geometry)
    assert report[82:114] == p.oracle()["whole"]
    Path("observation").write_bytes(request + report)
    return args


def exercise(suffix: bool) -> None:
    args = install(suffix)
    common = []
    for name, value in vars(args).items():
        common.extend(["--" + name.replace("_", "-"), str(value)])
    if suffix:
        common.append("--stock-suffix")
    saved = (p.SAVED / "userdata.img").read_bytes()
    used = p.CURRENT.read_bytes()
    paired = Path("paired")
    boot = paired.read_bytes()
    stock = (p.IMAGES / "boot.img").read_bytes()
    claims = Path("claims")
    observation = p.ROOT / "observation"
    pin = p.pin(observation)

    def invoke(name: str, action: str, *options: str) -> tuple[int, str]:
        log = StringIO()
        with (
            patch.object(sys, "argv", ["paired_recovery.py", name, action, *options]),
            redirect_stdout(log),
        ):
            status = host.main()
        return status, log.getvalue()

    def attempt(name: str, phase: str, expected: str = "") -> None:
        kit = p.ROOT / ("kit-" + phase)
        options = [*common, "--kit", str(kit)]
        if name == "userdata":
            options.extend(
                [
                    "--cut",
                    str(p.CUT),
                    "--report",
                    str(observation),
                    "--report-sha256",
                    pin,
                ]
            )
        board = ["--board", str(p.ROOT)]
        if phase == "userdata":
            wrong = options.copy()
            wrong[wrong.index("--final-sha256") + 1] = "00" * 32
            assert invoke(name, "prepare", *wrong, *board)[0] and not kit.exists()
            wrong = options.copy()
            if suffix:
                wrong.remove("--stock-suffix")
            else:
                wrong.append("--stock-suffix")
            assert invoke(name, "prepare", *wrong, *board)[0] and not kit.exists()
        assert invoke(name, "prepare", *options, *board)[0] == 0
        raw = embedded(kit, "paired.plan")
        key = embedded(kit, "paired.key")
        assert key == (kit / "paired.key").read_bytes()
        feed = [
            *options,
            "--port",
            "generated",
            "--boot-sha256",
            p.pin(kit / "boot.img"),
        ]
        if name != "classify":
            feed.append("--restore-original-" + name)
        if phase == "userdata":
            wrong = feed.copy()
            wrong[wrong.index("--boot-sha256") + 1] = "00" * 32
            with patch.object(backup, "transition", side_effect=AssertionError):
                assert invoke(name, "feed", *wrong)[0] == 1
            assert not (kit / "attempted").exists()
        claims.unlink(missing_ok=True)
        send = installer.send

        def interrupt(fd: int, data: bytes) -> None:
            if len(data) == installer.BLOCK:
                send(fd, data[:512])
                raise ConnectionAbortedError
            send(fd, data)

        def lose_reply(fd: int, receipt: bytes) -> None:
            assert installer.read(fd, 32) == receipt
            raise EOFError

        answers = 0

        def boot_fault(fd: int, data: bytes) -> None:
            nonlocal answers
            if phase == "lost" and data == b".":
                raise EOFError
            if phase == "late" and len(data) == 32:
                answers += 1
                if answers == 2:
                    with p.CURRENT.open("r+b") as disk:
                        disk.seek(-1, 2)
                        disk.write(b"?")
            send(fd, data)

        @contextmanager
        def transition(port: str, *, paired: bool) -> Generator[int, None, None]:
            assert paired and port == "generated"
            with link(phase, raw, key) as fd:
                yield fd

        with (
            patch.object(backup, "transition", transition),
            patch.object(installer, "send", interrupt if phase == "partial" else send),
            patch.object(final_boot, "send", boot_fault),
            patch.object(
                installer,
                "finish",
                lose_reply if phase == "unconfirmed" else installer.finish,
            ),
        ):
            status, message = invoke(name, "feed", *feed)
        assert (kit / "attempted").exists()
        assert status == (0 if expected and phase != "unknown" else 1), (phase, message)
        assert expected in message if expected else "Verified" not in message
        access = claims.read_bytes() if claims.exists() else b""
        assert access == {
            "partial": b"UU",
            "userdata": b"UUU",
            "unconfirmed": b"UUU",
            "boot": b"B",
            "lost": b"B",
        }.get(phase, b""), (phase, access)
        if phase == "userdata":
            with patch.object(backup, "transition", side_effect=AssertionError):
                assert invoke(name, "feed", *feed)[0] == 1

    if not suffix:
        attempt("boot", "premature")
        assert paired.read_bytes() == boot
        p.CURRENT.write_bytes(used[:-1] + b"?")
        attempt("userdata", "drift")
        assert p.CURRENT.read_bytes() == used[:-1] + b"?"
        p.CURRENT.write_bytes(used)
        attempt("userdata", "partial")
        assert p.CURRENT.read_bytes() == used[: p.END] + b"X" * 4096 + used[p.PREFIX :]
        attempt("boot", "excluded")
        assert paired.read_bytes() == boot
        # Independent fixture reset, never a production retry.
        p.CURRENT.write_bytes(used)
        attempt("userdata", "unconfirmed")
        assert p.CURRENT.read_bytes() == saved and paired.read_bytes() == boot
        p.CURRENT.write_bytes(used)
    attempt("userdata", "userdata", "Verified whole userdata")
    assert p.CURRENT.read_bytes() == saved and paired.read_bytes() == boot
    attempt("classify", "classify", "Read-only classification: Paired")
    if not suffix:
        paired.write_bytes(boot[:-1] + b"?")
        attempt("classify", "unknown", "Read-only classification: Unknown")
        attempt("boot", "padding")
        assert paired.read_bytes() == boot[:-1] + b"?"
        paired.write_bytes(boot)
        attempt("boot", "companion")
        attempt("boot", "late")
        assert (
            paired.read_bytes() == boot and p.CURRENT.read_bytes() == saved[:-1] + b"?"
        )
        p.CURRENT.write_bytes(saved)
        attempt("boot", "boot", "Verified final boot")
    else:
        attempt("boot", "lost")
    assert paired.read_bytes() == stock and p.CURRENT.read_bytes() == saved
    attempt("classify", "original", "Read-only classification: Original")
    attempt("boot", "already")
    assert p.pin(observation) == pin
    os.write(1, b"DONE!")


if __name__ == "__main__":
    assert __debug__ and Path("generated-only").is_file()
    os.umask(0o077)
    with (
        patch.object(preserve, "CAPACITY", p.TOTAL),
        patch.object(pack, "kernel_inputs", return_value=(b"generated", b"dt")),
    ):
        exercise(sys.argv[1] == "suffix")
