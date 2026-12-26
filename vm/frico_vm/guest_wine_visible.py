# SPDX-License-Identifier: MIT
"""Verify two Windows OpenXR challenges at the Gamescope output."""

from __future__ import annotations

import argparse
import gzip
import json
from pathlib import Path
import re
import stat
import tempfile

from . import guest_fex_visible as output
from . import guest_gamescope as gfx
from . import guest_wine_openxr as win
from . import guest_xr_visible_evidence as capture
from .guest_compose import directory
from .guest_gamescope import require


def stage_windows(
    tmp: Path,
    runtime: Path,
    outer: gfx.Initrd,
    supervisor: bytes,
    first: bytes,
    second: bytes,
) -> None:
    inner = output.Inner(outer)
    win.prepare(tmp, inner, runtime, visible=True)
    inner.put("tmp/.X11-unix", stat.S_IFDIR | 0o755)
    inner.file("opt/xr-run", supervisor, 0o755)
    inner.file("challenge", first + second, 0o444)
    manifest = "".join(
        f"{digest}  /{name}\n" for name, digest in sorted(inner.digests.items())
    ).encode()
    inner.file("opt/xr-sha256", manifest)


def wine_layer(src: Path, dest: Path) -> None:
    # Only the byte-pinned #427 archive is accepted. Re-emit regular files
    # under /xr so the outer graphics stack never loads the Wine libraries.
    with (
        gzip.open(src, "rb") as source,
        gzip.open(dest, "ab", compresslevel=2) as stream,
    ):
        layer = gfx.Initrd(stream)
        for _ in range(gfx.MAX_MEMBERS):
            header = source.read(110)
            require(len(header) == 110 and header.startswith(b"070701"), "wine_header")
            mode, size, length = (int(header[i : i + 8], 16) for i in (14, 54, 94))
            require(1 <= length <= 4097 and size <= 256 << 20, "wine_size")
            name = source.read(length)[:-1].decode()
            source.read((-110 - length) % 4)
            if name == "TRAILER!!!":
                require(
                    not source.read(1) and "xr/usr/bin/wine" in layer.entries,
                    "wine_end",
                )
                layer.put("TRAILER!!!", 0)
                return
            if stat.S_ISDIR(mode):
                require(size == 0, "wine_directory")
                continue
            require(stat.S_ISREG(mode), "wine_member")
            layer.put("xr/" + name, mode, source, size)
            source.read(-size % 4)
    raise gfx.SmokeError("wine_limit")


def evaluate(
    code: int, console: bytes, first: bytes, second: bytes
) -> dict[str, object]:
    expected = [*output.words(first), *output.words(second)]
    require(
        all(
            (a ^ b).bit_count() >= 8
            for a, b in zip(expected[:2], expected[2:], strict=True)
        ),
        "unchanged_eye",
    )
    lines = console.splitlines()
    require(
        code == 0
        and len(console) <= gfx.MAX_CONSOLE_BYTES
        and console.count(b"reboot: Power down") == 1
        and re.fullmatch(rb"\[\s*\d+\.\d+\] reboot: Power down", lines[-1]),
        "shutdown",
    )
    records = [
        (i, s)
        for i, s in enumerate(lines)
        if s.startswith((b"FRICO_VISIBLE_", b"WX ", b"SX "))
    ]
    require(len(records) == 21, "visible_records")

    def line(i: int) -> bytes:
        return records[i][1]

    def packet(i: int, name: bytes) -> bytes:
        raw, end = capture.packet(lines, records[i][0], name, gfx.MAX_CAPTURE_BYTES)
        require(end == records[i + 1][0], "packet_order")
        return raw

    require(
        line(0) == b"FRICO_VISIBLE_IDENTITY 12345 992 0 0660"
        and line(3) == b"WX absent XR_ERROR_RUNTIME_FAILURE",
        "control",
    )
    baseline = capture.capture(packet(1, b"BASELINE"), baseline=True)
    rounds = []
    progress = []
    for idx, nonce in [(4, first), (10, second)]:
        live = re.fullmatch(
            rb"WX live ([1-9]\d*) ([1-9]\d*) [0-9a-f]+:[0-9a-f]+ ([1-9]\d*)", line(idx)
        )
        require(
            live
            and live[1] != live[2]
            and line(idx) == line(4)
            and line(idx + 1) == b"FRICO_VISIBLE_XCB verified",
            "ipc",
        )
        front = re.fullmatch(rb"FRICO_VISIBLE_FRONT (\d{1,3})", line(idx + 2))
        counts = re.fullmatch(
            rb"FRICO_VISIBLE_PROGRESS (\d{1,3}) (\d{1,3}) (\d{1,3})", line(idx + 5)
        )
        if not front or not counts:
            raise gfx.SmokeError("progress")
        before, complete, after = map(int, counts.groups())
        require(
            8 <= int(front[1]) <= before <= complete < after <= 128
            and after - before >= 3,
            "progress",
        )
        progress.append((int(front[1]), before, complete, after))
        rounds.append(output.screenshot(packet(idx + 3, b"CAPTURE"), nonce))
    require(
        line(16) == b"SX reaped"
        and re.fullmatch(rb"FRICO_VISIBLE_CLEAN monado 0 gamescope (0|143)", line(19))
        and line(20) == b"FRICO_VISIBLE_SHUTDOWN poweroff",
        "teardown",
    )
    report = json.loads(packet(17, b"CLIENT"))
    keys = [
        "first",
        "last",
        "frames",
        "switch",
        "skipped",
        "separation_um",
        "rotation_mdeg",
    ]
    require(
        type(report) is dict
        and all(type(report.get(k)) is int for k in keys)
        and report.get("words") == expected
        and 0 < report["first"] < report["last"]
        and 62000 <= report["separation_um"] <= 64000
        and 0 < report["rotation_mdeg"] <= 180000
        and 0 <= report["skipped"]
        and progress[0][3] <= report["switch"] <= progress[1][0] - 8
        and progress[1][3] <= report["frames"] <= 128 - report["skipped"],
        "client_report",
    )
    diagnostics = [s for s in lines if s.startswith(b"Monado frame diagnostics ")]
    require(
        len(diagnostics) == 1
        and re.fullmatch(rb"Monado frame diagnostics \d+ \d+ \d+", diagnostics[0]),
        "timing",
    )
    missed, dropped, inactive = map(int, diagnostics[0].split()[-3:])
    return {
        "monado_log_lines": {
            "missed": missed,
            "dropped": dropped,
            "visible_inactive": inactive,
        },
        "baseline": baseline,
        "captures": rounds,
        "progress": progress,
        "client": report,
        "clean_shutdown": True,
    }


def smoke(
    inputs: Path,
    arm: Path,
    runtime: Path,
    display: Path,
    windows_inputs: Path,
    wine: Path,
    work: Path,
) -> dict[str, object]:
    output.private_work(work, (inputs, arm, runtime, display, windows_inputs, wine))
    with tempfile.TemporaryDirectory(dir=work.absolute()) as d:
        tmp = Path(d)
        saved = tmp / "wine-desktop.cpio.gz"
        with directory(wine) as fd:
            win.copy_layer(fd, saved)
        win.windows(windows_inputs, tmp)
        win.build(tmp, visible=True)
        (tmp / "supervisor").write_bytes(
            output.visible._compile_supervisor(tmp, wine=True)
        )
        first, second = output.challenge(), output.challenge()
        while any(
            (a ^ b).bit_count() < 8
            for a, b in zip(output.words(first), output.words(second), strict=True)
        ):
            second = output.challenge()
        guest = output.assemble(
            tmp, inputs, arm, runtime, display, first, windows_challenge=second
        )
        wine_layer(saved, guest / "initrd.gz")
        args = gfx.qemu_command(guest)
        args[args.index("-cpu") + 1] = "cortex-a76"
        args[args.index("-m") + 1] = "4096"
        code, log = gfx.run_bounded(
            args, timeout=760, limit=gfx.MAX_CONSOLE_BYTES, label="guest"
        )
        return evaluate(code, log, first, second)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for key in (
        "inputs",
        "arm",
        "runtime",
        "display",
        "windows-inputs",
        "wine",
        "work",
    ):
        parser.add_argument("--" + key, type=Path, required=True)
    print(json.dumps(smoke(**vars(parser.parse_args()))))
