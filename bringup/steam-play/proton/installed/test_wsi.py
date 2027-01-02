# SPDX-License-Identifier: MIT
"""Generated Proton wrapper streams. No display, Steam or Vulkan."""

from contextlib import redirect_stdout
import io
from pathlib import Path
import re
import tempfile
import unittest

import host
import sources
import wsi

LOAD = b'101.234:0050:trace:loaddll:build_module Loaded L"C:\\\\swap12.exe" at 140000000: native\n'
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
            [
                b"   " + wsi.LAYER,
                b"           Type: Implicit",
                b"           Enabled By: Implicit Layer",
                b"               Disable Env Var:  DISABLE_GAMESCOPE_WSI",
                b"               This layer was enabled because Env Var ENABLE_GAMESCOPE_WSI was set to Value 1",
                b"           Manifest: /generated/layer.json",
                b"           Library:  /generated/layer.so",
                b"     ||",
            ]
        )
    fields.append(b"   <Drivers>")
    stack = b"".join(HEADER + field + b"\n" for field in fields)
    if mapped:
        stack += (
            b'[Vulkan Loader] INFO | LAYER:   Inserted device layer "'
            + wsi.LAYER
            + b'" (/generated/layer.so)\n'
        )
        fields = [f for f in fields if not f.strip().startswith(b"This layer ")]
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
            self.assertEqual(
                wsi.route(self.home, pair(len(data), mapped)), (expected, None)
            )

    def test_first_rejection(self) -> None:
        good = stream(True)
        for data, reason in (
            (good.replace(LOAD, b""), "executable"),
            (
                b"[Vulkan Loader] DRIVER:         vkCreateDevice layer callstack setup to:\n"
                + good,
                "executable",
            ),
            (good.replace(b"INFO | LAYER:", b"INFO:"), "insertion-syntax"),
            (
                good.replace(
                    HEADER + b"   <Loader>", b"[Vulkan Loader] DRIVER:   <Loader>"
                ),
                "instance",
            ),
            (
                good.replace(b"DRIVER:             <Device>", b"LAYER:   <Device>"),
                "device",
            ),
            (good.replace(SURFACE, b""), "surface"),
            (good.replace(b"flip: true", b"flip: PRIVATE_CANARY"), "swapchain"),
            (
                good + wsi.PREFIX + b"Swapchain received new refresh cycle: ?\n",
                "refresh",
            ),
            (good + LOAD + SURFACE, "executable"),
            (good[:-1], "truncated"),
        ):
            with self.subTest(reason=reason):
                self.log.write_bytes(data)
                self.assertEqual(
                    wsi.route(self.home, pair(len(data))), ("unknown", reason)
                )
        self.log.write_bytes(good)
        rows = pair(len(good))
        rows[0] = "1.0 wsi-boundary first unavailable"
        self.assertEqual(wsi.route(self.home, rows), ("unknown", "boundary"))

    def test_insertion_localization(self) -> None:
        good = stream(True)
        plain = stream(False)
        for bad_row, kind in (
            (
                b'Insert instance layer "VK_LAYER_FROG_gamescope_wsi_aarch64" (/lib/a.so)\n',
                "no-loader",
            ),
            (b"0050:trace:loaddll: " + INSERT, "interleaved"),
            (INSERT.replace(b"INFO | LAYER:", b"INFO:"), "bad-tag"),
            (INSERT.replace(b" (/generated/layer.so)", b""), "bad-body"),
            (INSERT.rstrip(b"\n") + b" trailing (PRIVATE_CANARY)\n", "bad-body"),
        ):
            data = good.replace(INSERT, bad_row)
            with self.subTest(syntax=kind):
                self.log.write_bytes(data)
                verdict, stage, detail = wsi.diagnose(self.home, pair(len(data)))
                self.assertEqual(
                    (verdict, stage, detail),
                    ("unknown", "insertion-syntax", f"pre {kind} 001011"),
                )
        for layer, kind in (
            (b"VK_LAYER_FROG_gamescope_wsi_x86_64", "gamescope-arch"),
            (b"VK_LAYER_MESA_device_select", "mesa-select"),
            (b"VK_LAYER_MESA_overlay", "mesa-other"),
            (b"VK_LAYER_VALVE_steam_overlay_64", "valve-overlay"),
            (b"VK_LAYER_VALVE_steam_fossilize_64", "valve-fossilize"),
            (b"VK_LAYER_VALVE_other", "valve-other"),
            (b"VK_LAYER_PRIVATE_CANARY", "other-layer"),
        ):
            extra = (
                b'[Vulkan Loader] INFO | LAYER:   Insert instance layer "'
                + layer
                + b'" (/private/PRIVATE_CANARY.so)\n'
            )
            data = LOAD + extra + good[len(LOAD) :]
            with self.subTest(layer=kind):
                self.log.write_bytes(data)
                verdict, stage, detail = wsi.diagnose(self.home, pair(len(data)))
                self.assertEqual(
                    (verdict, stage, detail),
                    ("unknown", "insertion-layer", f"pre {kind} 110011"),
                )
                self.assertNotIn("PRIVATE_CANARY", detail or "")
        # Duplicate before first callstack, across a second VkInstance, and after device.
        inst_end = good.index(b"   <Drivers>\n") + len(b"   <Drivers>\n")
        dev_end = good.index(b"   <Device>\n") + len(b"   <Device>\n")
        inst_block = good[len(LOAD) : inst_end]
        for label, data, expected in (
            (
                "pre-dup",
                LOAD + INSERT + INSERT + good[len(LOAD) + len(INSERT) :],
                "pre gamescope 200011",
            ),
            (
                "post-inst-dup",
                good[:inst_end] + INSERT + good[inst_end:],
                "post-inst gamescope 200011",
            ),
            (
                "two-instances-one-device",
                good[:inst_end] + inst_block + good[inst_end:],
                "post-inst gamescope 200021",
            ),
            (
                "post-dev-dup",
                good[:dev_end] + INSERT + good[dev_end:],
                "post-dev gamescope 200011",
            ),
            (
                "ten-dup",
                LOAD + INSERT * 10 + good[len(LOAD) + len(INSERT) :],
                "pre gamescope +00011",
            ),
        ):
            with self.subTest(case=label):
                self.log.write_bytes(data)
                self.assertEqual(
                    wsi.diagnose(self.home, pair(len(data))),
                    ("unknown", "insertion-duplicate", expected),
                )
        # Late duplicates and late first insertions across A and B boundaries.
        data = good + INSERT
        self.log.write_bytes(data)
        rows_after_a = pair(len(good))
        rows_after_a[4] = f"2.0 wsi-boundary second {len(data)}"
        self.assertEqual(
            wsi.diagnose(self.home, rows_after_a),
            ("unknown", "insertion-duplicate", "after-a gamescope 100111"),
        )
        self.assertEqual(
            wsi.diagnose(self.home, pair(len(good))),
            ("unknown", "insertion-duplicate", "after-b gamescope 100111"),
        )
        late_first = plain + INSERT
        self.log.write_bytes(late_first)
        rows_plain_a = pair(len(plain))
        rows_plain_a[4] = f"2.0 wsi-boundary second {len(late_first)}"
        self.assertEqual(
            wsi.diagnose(self.home, rows_plain_a),
            ("unknown", "insertion-boundary", "after-a gamescope 000111"),
        )
        self.assertEqual(
            wsi.diagnose(self.home, pair(len(plain))),
            ("unknown", "insertion-boundary", "after-b gamescope 000111"),
        )
        # Out-of-order first insertion inside/after instance and device callstacks.
        p_in_inst = plain.index(HEADER + b"   <Loader>\n")
        p_post_inst = plain.index(b"   <Drivers>\n") + len(b"   <Drivers>\n")
        p_in_dev = plain.index(HEADER.replace(b"LAYER:", b"DRIVER:") + b"   <Device>\n")
        p_post_dev = len(plain)
        for ctx, pos in (
            ("in-inst", p_in_inst),
            ("post-inst", p_post_inst),
            ("in-dev", p_in_dev),
            ("post-dev", p_post_dev),
        ):
            ordered = plain[:pos] + INSERT + plain[pos:]
            with self.subTest(order=ctx):
                self.log.write_bytes(ordered)
                self.assertEqual(
                    wsi.diagnose(self.home, pair(len(ordered))),
                    ("unknown", "insertion-order", f"{ctx} gamescope 100011"),
                )
        # Worst-case wire lines must fit within host.Details' 80-byte serial cap.
        for row in (
            b"SWAP_DETAIL wsi unknown insertion-duplicate\r\n",
            b"SWAP_DETAIL wsi-insert post-inst valve-fossilize ++++++\r\n",
        ):
            self.assertLessEqual(len(row), 80)
            self.assertTrue(
                re.fullmatch(
                    rb"SWAP_DETAIL (?:wsi (?:"
                    + wsi.ROUTE_PATTERN
                    + rb")|wsi-insert (?:"
                    + wsi.INSERT_DETAIL_PATTERN
                    + rb"))\r\n",
                    row,
                )
            )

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
                self.assertEqual(
                    wsi.route(self.home, pair(len(early))), ("unknown", "refresh")
                )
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
                    self.assertEqual(wsi.route(self.home, pair(len(data)))[0], verdict)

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
            self.assertEqual(wsi.route(self.home, pair(len(data), False))[0], "unknown")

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
            self.assertEqual(wsi.route(self.home, pair(len(data)))[0], "unknown")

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
            self.assertEqual(wsi.route(self.home, bad)[0], "unknown")
        self.assertEqual(wsi.route(self.home, rows[:-1]), ("unknown", "renderer"))
        self.assertEqual(wsi.route(self.home, rows * 2), ("unknown", "renderer"))
        self.log.write_bytes(
            data
            + b"[Gamescope WSI] Destroying swapchain: 0x44\n[Gamescope WSI] Destroyed swapchain: 0x44\n"
        )
        self.assertEqual(wsi.route(self.home, rows), ("unknown", "teardown"))
        with self.log.open("wb") as log:
            log.truncate(wsi.LIMIT + 1)
        self.assertEqual(wsi.route(self.home, rows), ("unknown", "log"))
        self.log.unlink()
        self.assertEqual(wsi.route(self.home, rows), ("unknown", "log"))
        self.log.symlink_to("missing")
        self.assertEqual(wsi.route(self.home, rows), ("unknown", "log"))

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
        # wsi-insert must not collide with wsi and must stay bounded and paired.
        details = host.Details()
        details.read(b"SWAP_DETAIL wsi unknown insertion-layer\r\n")
        details.read(b"SWAP_DETAIL wsi-insert pre mesa-select 110011\r\n")
        with redirect_stdout(io.StringIO()) as out:
            details.report()
        report = out.getvalue()
        self.assertIn("detail wsi unknown\n", report)
        self.assertIn("detail wsi-rejection insertion-layer\n", report)
        self.assertIn(
            "detail wsi-insert context pre kind mesa-select gamescope 1 other 1 syntax 0 late 0 instances 1 devices 1\n",
            report,
        )
        # Orphan or non-insertion wsi-insert never surfaces in host output.
        for rows in (
            (b"SWAP_DETAIL wsi-insert pre mesa-select 110011\n",),
            (
                b"SWAP_DETAIL wsi override-requested\n",
                b"SWAP_DETAIL wsi-insert pre mesa-select 110011\n",
            ),
            (
                b"SWAP_DETAIL wsi unknown swapchain\n",
                b"SWAP_DETAIL wsi-insert pre mesa-select 110011\n",
            ),
        ):
            details = host.Details()
            for row in rows:
                details.read(row)
            with redirect_stdout(io.StringIO()) as out:
                details.report()
            self.assertNotIn("wsi-insert", out.getvalue())

    def test_opt_in_export(self) -> None:
        original = (sources.PROTON / "seat_swap.py").read_bytes()
        diagnostic = sources.diagnostic_swap(original)
        compile(diagnostic, "seat_swap.py", "exec")
        self.assertEqual(diagnostic.count(b"VK_LOADER_DEBUG"), 1)
        self.assertEqual(diagnostic.count(b"wsi-boundary"), 1)
        self.assertIn(b'extent = "unavailable"', diagnostic)
        with self.assertRaises(ValueError):
            sources.diagnostic_swap(original * 2)
