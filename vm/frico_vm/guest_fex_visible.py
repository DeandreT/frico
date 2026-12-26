# SPDX-License-Identifier: MIT
"""Opt-in diskless FEX OpenXR presentation through stock XCB and Gamescope."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import secrets
import stat
import tempfile

from . import _fex_guard as guard
from . import _fex_stereo_evidence as evidence
from . import guest_fex as fex
from . import guest_fex_openxr as xr
from . import guest_fex_openxr_stereo as stereo
from . import guest_gamescope as gfx
from . import guest_xr_visible as visible
from . import guest_xr_visible_evidence as capture
from .guest_compose import directory
from .guest_gamescope import require
from .guest_xr import _stereo_helpers

# Four corner fiducials distinguish both mirror axes. The remaining 28
# bits per eye are independent, freshly sampled host challenges.
CORNERS = 0x81000081


def challenge() -> bytes:
    return b"".join(
        ((secrets.randbits(32) & ~CORNERS) | 1).to_bytes(4, "little") for _ in range(2)
    )


def words(nonce: bytes) -> tuple[int, int]:
    result = (int.from_bytes(nonce[:4], "little"), int.from_bytes(nonce[4:], "little"))
    require(len(nonce) == 8 and all(x & CORNERS == 1 for x in result), "challenge")
    return result


def _black_border(raw: bytes, width: int, height: int) -> set[int]:
    """Pixel offsets in complete, narrow black runs normal to an eye edge."""
    border: set[int] = set()

    def scan(start: int, step: int, dimension: int) -> None:
        # Inspect one pixel beyond the cap. Never clip an over-wide run
        # to an apparently valid prefix. Opacity was checked on the PNG.
        for depth in range((dimension + 99) // 100 + 1):
            index = start + step * depth
            if raw[3 * index : 3 * index + 3] != bytes(3):
                border.update(range(start, index, step))
                return

    for y in range(height):
        scan(y * width, 1, width)
        scan((y + 1) * width - 1, -1, width)
    for x in range(width):
        scan(x, width, height)
        scan((height - 1) * width + x, -width, height)
    return border


def screenshot(png: bytes, nonce: bytes) -> dict[str, object]:
    image = gfx.decode_png_rgba(png, capture.SIZE)
    require(image.getchannel("A").getextrema() == (255, 255), "capture_transparency")
    rgb = image.convert("RGB")
    coverage: list[int] = []
    eyes: list[dict[str, int]] = []
    for eye, word in enumerate(words(nonce)):
        offset = 320 * eye

        def region(
            x: int,
            y: int,
            width: int,
            height: int,
            color: tuple[int, int, int],
            origin: int = offset,
        ) -> None:
            data = rgb.crop((origin + x, y, origin + x + width, y + height)).tobytes()
            hits = sum(
                all(
                    c >= 150 if on else c <= 70
                    for c, on in zip(pixel, color, strict=True)
                )
                for pixel in zip(data[::3], data[1::3], data[2::3], strict=True)
            )
            require(hits * 100 >= 95 * width * height, "challenge_region")
            coverage.append(hits)

        bg = (1, 0, 0) if eye == 0 else (0, 1, 0)
        for box in (
            (26, 24, 36, 192),
            (258, 24, 36, 192),
            (90, 18, 140, 24),
            (90, 198, 140, 24),
        ):
            region(*box, bg)
        # Count the full eye too: isolated patches on an empty surface cannot pass.
        raw = rgb.crop((offset, 0, offset + 320, 240)).tobytes()
        border = _black_border(raw, 320, 240)
        counts = [0, 0, 0]
        for r, g, b in zip(raw[::3], raw[1::3], raw[2::3], strict=True):
            if any(70 < c < 150 for c in (r, g, b)):
                continue
            channels = (r >= 150, g >= 150, b >= 150)
            if channels == bg:
                counts[0] += 1
            elif channels in (
                ((False, False, True), (False, True, True))
                if eye == 0
                else ((True, True, False), (True, False, True))
            ):
                counts[1] += 1
            else:
                counts[2] += 1
        # Exact black always falls in the wrong-color bucket above. Remove
        # only qualifying edge pixels, without crediting either palette.
        counts[2] -= len(border)
        eyes.append(
            {
                "background": counts[0],
                "grid": counts[1],
                "wrong": counts[2],
                "border_black": len(border),
            }
        )
        require(
            49000 <= counts[0] <= 64000
            and 13000 <= counts[1] <= 24500
            and counts[0] + counts[1] >= 72000
            and counts[2] < 400,
            "eye_coverage",
        )
        # Project the central half into 8x4 cells. Avoid filtered edges;
        # every cell must independently pass, including the orientation marks.
        for row in range(4):
            for column in range(8):
                bit = (word >> (8 * row + column)) & 1
                region(
                    86 + 20 * column,
                    67 + 30 * row,
                    8,
                    16,
                    (0, bit, 1) if eye == 0 else (1, 1 - bit, bit),
                )
    return {
        "sha256": gfx.sha256(png),
        "challenge": nonce.hex(),
        "region_matches": coverage,
        "eyes": eyes,
    }


def evaluate(code: int, console: bytes, nonce: bytes) -> evidence.Report:
    require(
        len(console) <= gfx.MAX_CONSOLE_BYTES
        and console.count(b"reboot: Power down") == 1,
        "console",
    )
    records = [
        line
        for line in console.splitlines()
        if line.startswith((b"SX ", b"FRICO_VISIBLE_"))
    ]
    require(len(records) == 19, "observers")
    # The six observer lines follow BASELINE/END. The worker must be reaped
    # between PROGRESS and CLIENT, before PID 1 reports a clean shutdown.
    require(
        records[2] == capture.PACKET_END
        and records[9] == b"FRICO_VISIBLE_XCB verified"
        and records[13].startswith(b"FRICO_VISIBLE_PROGRESS ")
        and records[14] == b"SX reaped",
        "observer_order",
    )
    require(all(line.isascii() for line in records[3:9]), "observer_encoding")
    result, last = evidence.observations(
        [line.decode("ascii") for line in records[3:9]]
    )
    require(last.sizes == (capture.EYE_SIZE, capture.EYE_SIZE), "source_size")
    receipt = capture.qualify(
        code,
        console,
        _stereo_helpers(),
        check_capture=lambda png: screenshot(png, nonce),
        view_charts=True,
        check_report=lambda report, n: guard.verify(report, last, n, words(nonce)),
    )
    return {**result, **receipt}


class Inner(stereo.StereoInitrd):
    """Keep relative link checks chroot-local and charge one shared newc writer."""

    def __init__(self, outer: gfx.Initrd) -> None:
        self.outer = outer
        self.digests: dict[str, str] = {}

    def put(
        self, name: str, mode: int, source: gfx._ByteReader | None = None, size: int = 0
    ) -> None:
        self.outer.put("xr/" + name, mode, source, size)

    def file(self, name: str, data: bytes, mode: int = 0o644) -> None:
        super().file(name, data, mode)
        path = stereo.BRIDGE if name == "rootfs/lib64/libvulkan.so.1" else name
        self.digests[path] = gfx.sha256(data)


def build(tmp: Path) -> None:
    stereo.build_client(tmp, visible=True)
    stereo.check_probe(tmp / "probe")
    (tmp / "supervisor").write_bytes(visible._compile_supervisor(tmp, translated=True))


def stage(
    tmp: Path, runtime: Path, outer: gfx.Initrd, supervisor: bytes, nonce: bytes
) -> None:
    words(nonce)
    inner = Inner(outer)
    xr.stage(tmp, inner)
    inner.put("tmp/.X11-unix", stat.S_IFDIR | 0o755)
    stereo.check_probe(tmp / "probe")
    probe = (tmp / "probe").read_bytes()
    require(len(probe) <= 2 * gfx.MIB, "client_size")
    inner.file("probe", probe, 0o755)
    inner.file("opt/xr-run", supervisor, 0o755)
    inner.file("challenge", nonce, 0o444)
    inner.file("rootfs/lib64/" + xr.RUNTIME, xr.runtime_bytes(runtime))
    xr.check_abi(tmp, runtime / xr.RUNTIME)
    manifest = "".join(
        f"{digest}  /{name}\n" for name, digest in sorted(inner.digests.items())
    ).encode()
    require(len(manifest) <= 128 << 10, "inner_manifest")
    inner.file("opt/xr-sha256", manifest)
    entries = outer.entries
    require(
        stat.S_ISLNK(entries.get("xr/lib", 0))
        and "xr/" + stereo.BRIDGE in entries
        and "xr/run/gfx/bridge" not in entries
        and not any(
            n.startswith("xr/rootfs/") and Path(n).name.startswith("libvulkan.so")
            for n in entries
        ),
        "bridge_isolation",
    )
    for name in (
        "init",
        "guest-run",
        "xr/opt/xr-run",
        "xr/probe",
        "xr/" + xr.ARM_INTERP,
        "xr/" + xr.SERVICE,
        "xr/usr/bin/FEX",
        "xr/usr/bin/FEXServer",
        "xr/rootfs" + fex.INTERP,
    ):
        require(
            entries.get(name) == stat.S_IFREG | 0o755
            and all(
                stat.S_ISDIR(entries.get(str(p), 0)) and entries[str(p)] & 1
                for p in Path(name).parents
                if p != Path(".")
            ),
            "launch_path",
        )
    for so in (
        "libX11.so.6",
        "libX11-xcb.so.1",
        "libXau.so.6",
        "libXdmcp.so.6",
        "libxcb.so.1",
        "libxcb-randr.so.0",
        "libxcb-dri3.so.0",
        "libxcb-present.so.0",
        "libxcb-shm.so.0",
        "libxcb-sync.so.1",
        "libxcb-xfixes.so.0",
        "libxcb-keysyms.so.1",
        "libxshmfence.so.1",
        "libLLVM.so.21.1",
        "libvulkan.so.1.4.328",
        "libvulkan_lvp.so",
    ):
        require("xr/usr/lib/" + so in entries, "inner_graphics")
    require(
        "usr/lib/libLLVM.so.23.1" in entries
        and "usr/lib/libvulkan.so.1.4.370" in entries
        and "usr/lib/libLLVM.so.21.1" not in entries
        and "xr/usr/lib/libLLVM.so.23.1" not in entries,
        "graphics_roots",
    )


def assemble(
    tmp: Path,
    inputs: Path,
    arm: Path,
    runtime: Path,
    display: Path,
    nonce: bytes,
    *,
    windows_challenge: bytes | None = None,
) -> Path:
    """Separate verification and assembly boundary; no guest execution here."""
    words(nonce)
    private_work(tmp, (inputs, arm, runtime, display))
    supervisor = (tmp / "supervisor").read_bytes()
    visible.validate_supervisor_elf(supervisor)
    pins, packages, kernel, busy, _ = visible.source_pins()
    require(
        (kernel.filename, kernel.size, kernel.sha256)
        == (fex.IMAGE, *fex.PINS[fex.IMAGE])
        and len(
            {
                kernel.filename,
                busy["filename"],
                *(item["filename"] for item in packages),
            }
        )
        == 97
        and sum(item["size"] for item in packages) + busy["size"] + kernel.size
        <= gfx.MAX_INPUT_BYTES,
        "display_pins",
    )
    pinned = tmp / "pinned"
    pinned.mkdir(mode=0o700)
    with directory(display) as fd:
        for item in [*packages, busy]:
            gfx.verified_copy(
                fd,
                item["filename"],
                item["size"],
                item["sha256"],
                pinned / item["filename"],
            )
    with directory(arm) as fd:
        gfx.verified_copy(
            fd, kernel.filename, kernel.size, kernel.sha256, pinned / kernel.filename
        )
    xr.signed_inputs(inputs, tmp)
    xr.service(arm.absolute(), tmp)

    def inner(outer: gfx.Initrd) -> None:
        if windows_challenge is None:
            stage(tmp, runtime, outer, supervisor, nonce)
        else:
            from .guest_wine_visible import stage_windows

            stage_windows(tmp, runtime, outer, supervisor, nonce, windows_challenge)

    guest = gfx.assemble(
        tmp,
        pins,
        [*packages, busy],
        kernel,
        guest_scripts={"init": supervisor, "guest-run": supervisor},
        extend=inner,
    )
    require(
        (guest / "initrd.gz").stat().st_size <= 384 * gfx.MIB, "compressed_initrd_size"
    )
    return guest


def private_work(work: Path, sources: tuple[Path, ...]) -> None:
    physical = work.resolve(strict=True)
    require(
        not physical.is_relative_to(gfx.REPO)
        and all(
            not physical.is_relative_to(path.resolve(strict=True))
            and not path.resolve(strict=True).is_relative_to(physical)
            for path in sources
        ),
        "work",
    )
    with directory(work) as fd:
        st = os.fstat(fd)
        require(
            st.st_uid == os.getuid() and stat.S_IMODE(st.st_mode) == 0o700,
            "private_work",
        )


def smoke(
    inputs: Path, arm: Path, runtime: Path, display: Path, work: Path
) -> evidence.Report:
    private_work(work, (inputs, arm, runtime, display))
    with tempfile.TemporaryDirectory(
        dir=work.absolute(), prefix="frico-fex-visible-"
    ) as temp:
        tmp = Path(temp)
        build(tmp)
        nonce = challenge()
        guest = assemble(tmp, inputs, arm, runtime, display, nonce)
        args = gfx.qemu_command(guest)
        args[args.index("-cpu") + 1] = "cortex-a76"
        code, log = gfx.run_bounded(
            args, timeout=gfx.GUEST_TIMEOUT, limit=gfx.MAX_CONSOLE_BYTES, label="guest"
        )
        return evaluate(code, log, nonce)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("inputs", "arm", "runtime", "display", "work"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    try:
        result = smoke(
            args.inputs.absolute(),
            args.arm.absolute(),
            args.runtime.absolute(),
            args.display.absolute(),
            args.work.absolute(),
        )
    except gfx.SmokeError as exc:
        parser.exit(1, f"Visible stereo check failed: {exc}\n")
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
