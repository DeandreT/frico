# SPDX-License-Identifier: MIT
"""Generated Proton wrapper streams. No display, Steam or Vulkan."""

from pathlib import Path
import tempfile
import unittest

import host
import sources
import wsi

LOAD = b"0050:trace:loaddll: Loaded C:\\swap12.exe\n"
HEADER = b"[Vulkan Loader] LAYER:          "
INSERT = (
    b'[Vulkan Loader] INFO | LAYER:   Insert instance layer "'
    + wsi.LAYER
    + b'" (/generated/layer.so)\n'
)
SURFACE = (
    b"[Gamescope WSI] Creating Gamescope surface: xid: 0x2a\n"
    b"[Gamescope WSI] Made gamescope surface for xid: 0x2a\n"
    b"[Gamescope WSI] Creating swapchain for xid: 0x2a - oldSwapchain: (nil)"
    b" - provided minImageCount: 2 - minImageCount: 3 - format: VK_FORMAT_B8G8R8A8_UNORM"
    b" - colorspace: VK_COLOR_SPACE_SRGB_NONLINEAR_KHR - flip: true\n"
    b"[Gamescope WSI] Created swapchain for xid: 0x2a swapchain: 0x33 - imageCount: 3\n"
)


def stream(mapped: bool) -> bytes:
    fields = [
        b"vkCreateInstance layer callstack setup to:",
        b"   <Application>",
        b"     ||",
        b"   <Loader>",
        b"     ||",
    ]
    if mapped:
        fields.extend(
            [wsi.LAYER, b"Type: Implicit", b"Library: /generated/layer.so", b"||"]
        )
    fields.append(b"   <Drivers>")
    stack = b"".join(HEADER + field + b"\n" for field in fields)
    fields[0] = b"vkCreateDevice layer callstack setup to:"
    fields[-1] = b"   <Device>"
    for index, field in enumerate(fields):
        prefix = (
            HEADER
            if 5 <= index < len(fields) - 1
            else HEADER.replace(b"LAYER:", b"DRIVER:")
        )
        stack += prefix + field + b"\n"
    return LOAD + INSERT + stack + SURFACE if mapped else LOAD + stack


def pair(size: int, mapped: bool = True) -> list[str]:
    rows = []
    for fence, phase in enumerate(("first", "second"), 1):
        rows.extend(
            [
                f"{fence}.0 wsi-boundary {phase} {size}",
                f"{fence}.1 runtime PRESENT fence={fence} wrong=0 adapter=llvmpipe",
                f"{fence}.2 renderer 27 gamescope-wsi-mapped {mapped}",
                f"{fence}.3 runtime XID b'42'",
            ]
        )
    return rows


class Routing(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.home = Path(directory.name)
        self.log = self.home / "readback.log"

    def test_supported_paths(self) -> None:
        for data, mapped, expected in (
            (stream(False), False, "direct"),
            (stream(True).replace(b"flip: true", b"flip: false"), True, "fallback"),
            (
                stream(True)
                + b"[Gamescope WSI] Swapchain received new refresh cycle: 16.67ms\n",
                True,
                "override-requested",
            ),
        ):
            self.log.write_bytes(
                data
                + (
                    b"[Gamescope WSI] Destroying swapchain: 0x33\n[Gamescope WSI] Destroyed swapchain: 0x33\n"
                    if mapped
                    else b""
                )
            )
            self.assertEqual(wsi.route(self.home, pair(len(data), mapped)), expected)

    def test_callback_lifetime_and_timing_conflicts(self) -> None:
        refresh = b"[Gamescope WSI] Swapchain received new refresh cycle: 16.67ms\n"
        start = b"[Gamescope WSI] Destroying swapchain: 0x33\n"
        end = b"[Gamescope WSI] Destroyed swapchain: 0x33\n"
        for flip, expected in ((b"false", "fallback"), (b"true", "override-requested")):
            data = stream(True).replace(b"flip: true", b"flip: " + flip)
            before = data.index(b"[Gamescope WSI] Creating Gamescope surface")
            created = data.index(b"[Gamescope WSI] Created swapchain")
            for position in (before, created):
                early = data[:position] + refresh + data[position:]
                self.log.write_bytes(early + start + end)
                self.assertEqual(wsi.route(self.home, pair(len(early))), "unknown")
            for suffix, verdict in (
                (refresh + start + end, expected),
                (start + refresh + end, "unknown"),
                (start + end + refresh, "unknown"),
                (
                    b"[Gamescope WSI] GetPastPresentationTimingGOOGLE: Not a gamescope swapchain.\n",
                    "unknown",
                ),
                (
                    b"[Gamescope WSI] GetRefreshCycleDurationGOOGLE: Not a gamescope swapchain.\n",
                    "unknown",
                ),
            ):
                with self.subTest(flip=flip, suffix=suffix):
                    self.log.write_bytes(data + suffix)
                    self.assertEqual(wsi.route(self.home, pair(len(data))), verdict)

    def test_gaps_do_not_prove_direct(self) -> None:
        for data in (
            LOAD,
            stream(False) * 2,
            stream(False).replace(b"<Drivers>", b""),
            stream(False).replace(b"<Device>", b""),
            stream(True),
            stream(False) + SURFACE,
        ):
            self.log.write_bytes(data)
            self.assertEqual(wsi.route(self.home, pair(len(data), False)), "unknown")

    def test_reject_ambiguous_or_failed_layer(self) -> None:
        good = stream(True)
        for data in (
            good.replace(INSERT, b""),
            good.replace(b"0x2a", b"0x2b", 1),
            good.replace(b"0x2a", b"0x2b"),
            good.replace(b"imageCount: 3", b"imageCount: 0"),
            good.replace(b"flip: true", b"flip: ?"),
            good.replace(b"(nil)", b"0x44"),
            good + SURFACE,
            good + b"[Gamescope WSI] Swapchain retired\n",
            good + b"[Gamescope WSI] Failed to create swapchain\n",
            good + b"[Gamescope WSI] Destroying swapchain: 0x33\n",
            good[: good.rindex(b"[Gamescope")],
            good[:-1],
        ):
            self.log.write_bytes(data)
            self.assertEqual(wsi.route(self.home, pair(len(data))), "unknown")

    def test_phase_binding(self) -> None:
        data = stream(True)
        self.log.write_bytes(data)
        rows = pair(len(data))
        for i, value in enumerate(
            (
                "first 1",
                "fence=2",
                "renderer 28",
                "b'43'",
                "second 1",
                "wrong=1",
                "mapped False",
                "b'44'",
            )
        ):
            bad = rows.copy()
            old = (
                f"first {len(data)}",
                "fence=1",
                "renderer 27",
                "b'42'",
                f"second {len(data)}",
                "wrong=0",
                "mapped True",
                "b'42'",
            )[i]
            bad[i] = bad[i].replace(old, value)
            self.assertEqual(wsi.route(self.home, bad), "unknown")
        self.assertEqual(wsi.route(self.home, rows[:-1]), "unknown")
        self.assertEqual(wsi.route(self.home, rows * 2), "unknown")
        self.log.write_bytes(
            data
            + b"[Gamescope WSI] Destroying swapchain: 0x44\n[Gamescope WSI] Destroyed swapchain: 0x44\n"
        )
        self.assertEqual(wsi.route(self.home, rows), "unknown")
        with self.log.open("wb") as log:
            log.truncate(wsi.LIMIT + 1)
        self.assertEqual(wsi.route(self.home, rows), "unknown")
        self.log.unlink()
        self.assertEqual(wsi.route(self.home, rows), "unknown")
        self.log.symlink_to("missing")
        self.assertEqual(wsi.route(self.home, rows), "unknown")

    def test_serial_whitelist(self) -> None:
        details = host.Details()
        details.read(b"SWAP_DETAIL wsi direct\n")
        self.assertEqual(details.values[b"wsi"], b"direct")
        details.read(b"SWAP_DETAIL wsi fallback\n")
        self.assertEqual(details.values[b"wsi"], b"unknown")
        for token in (b"override-confirmed", b"PRIVATE_CANARY"):
            details = host.Details()
            details.read(b"SWAP_DETAIL wsi " + token + b"\n")
            self.assertEqual(details.values[b"wsi"], b"unknown")

    def test_opt_in_export(self) -> None:
        original = (sources.PROTON / "seat_swap.py").read_bytes()
        diagnostic = sources.diagnostic_swap(original)
        compile(diagnostic, "seat_swap.py", "exec")
        self.assertEqual(diagnostic.count(b"VK_LOADER_DEBUG"), 1)
        self.assertEqual(diagnostic.count(b"wsi-boundary"), 1)
        with self.assertRaises(ValueError):
            sources.diagnostic_swap(original * 2)
