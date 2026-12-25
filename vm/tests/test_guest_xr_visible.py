# SPDX-License-Identifier: MIT
from __future__ import annotations

import base64
from collections.abc import Sequence
from contextlib import redirect_stdout
from functools import partial
import hashlib
from importlib import import_module
import io
import json
from pathlib import Path
import stat
import struct
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import DEFAULT, Mock, patch

from frico_vm import guest_xr_visible as visible
from frico_vm.guest_xr_visible_evidence import SmokeError, capture, qualify

try:
    Image = import_module("PIL.Image")
    ImageDraw = import_module("PIL.ImageDraw")
except ImportError:
    Image = None
    ImageDraw = None


PRIVATE_PATH = "/synthetic/private-visible-input"
OPTIONS = [
    value
    for flag in (
        "base",
        "target",
        "gamescope-inputs",
        "holo-inputs",
        "boot-inputs",
        "work-dir",
    )
    for value in ("--" + flag, PRIVATE_PATH)
]


def png(kind: str, *, right_top_misses: int = 0) -> bytes:
    assert Image is not None
    image = Image.new("RGBA", (640, 240), (32, 32, 32, 255))
    if kind != "neutral":
        assert ImageDraw is not None
        draw = ImageDraw.Draw(image)
        colors = [("red", "blue"), ("lime", "yellow")]
        if kind == "swapped":
            colors.reverse()
        if kind == "wrong_right":
            colors[1] = ("red", "yellow")
        for index, (bg, middle) in enumerate(colors):
            x = 320 * index
            draw.rectangle((x, 0, x + 319, 239), fill=bg)
            # The shifted impostor has the correct four color areas in the
            # correct halves, but moves both center quadrants off center.
            y = (
                0
                if kind == "impostor" or (kind == "impostor_right" and index == 1)
                else 56
            )
            draw.rectangle((x + 80, y, x + 239, y + 119), fill=middle)
        for index in range(right_top_misses):
            image.putpixel((410 + index % 140, 18 + index // 140), (32, 32, 32, 255))
        if kind == "transparent":
            image.putpixel((0, 0), (255, 0, 0, 0))
    buffer = io.BytesIO()
    image.save(buffer, format="PNG")
    return buffer.getvalue()


def packet(tag: str, value: bytes) -> bytes:
    sha = hashlib.sha256(value).hexdigest()
    return (
        f"FRICO_VISIBLE_{tag} {len(value)} {sha}\n".encode()
        + base64.encodebytes(value)
        + b"FRICO_VISIBLE_END\n"
    )


def console(
    *,
    progress: bytes = b"FRICO_VISIBLE_PROGRESS 43 63 65\n",
    frames: int = 66,
    screenshot: bytes | None = None,
) -> bytes:
    report = {
        "rendered_frames_submitted": frames,
        "recommended_view_size": [896, 1007],
        "frames": [
            {
                "left_eye": {"width": 896, "height": 1007},
                "right_eye": {"width": 896, "height": 1007},
            }
        ]
        * frames,
    }
    return (
        b"FRICO_VISIBLE_IDENTITY 12345 992 0 0660\n"
        + packet("BASELINE", png("neutral"))
        + b"FRICO_VISIBLE_XCB verified\nFRICO_VISIBLE_FRONT 36\n"
        + packet("CAPTURE", png("stereo") if screenshot is None else screenshot)
        + progress
        + packet("CLIENT", json.dumps(report).encode())
        + b"FRICO_VISIBLE_CLEAN monado 0 gamescope 0\nFRICO_VISIBLE_SHUTDOWN poweroff\n"
        b"[   30.196557] reboot: Power down\n"
    )


def synthetic_static_aarch64_elf(
    *, extra_phdr_type: int | None = None, entry: int = 0x400080
) -> bytes:
    phnum = 2 if extra_phdr_type is not None else 1
    code_offset = 64 + 56 * phnum
    code = b"\x00\x00\x00\xd4" * 4
    header = struct.pack(
        "<16sHHIQQQIHHHHHH",
        b"\x7fELF\x02\x01\x01" + bytes(9),
        2,  # ET_EXEC
        183,  # EM_AARCH64
        1,
        entry,
        64,  # e_phoff
        0,
        0,
        64,
        56,
        phnum,
        0,
        0,
        0,
    )
    phdr_load = struct.pack(
        "<IIQQQQQQ",
        1,  # PT_LOAD
        5,  # PF_R | PF_X
        code_offset,
        0x400080,
        0x400080,
        len(code),
        len(code),
        0x1000,
    )
    phdrs = phdr_load
    if extra_phdr_type is not None:
        phdrs += struct.pack(
            "<IIQQQQQQ", extra_phdr_type, 4, code_offset, 0x401000, 0x401000, 4, 4, 8
        )
    return header + phdrs + code


@unittest.skipIf(Image is None, "Pillow unavailable")
class VisibleEvidenceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.stereo = Mock()
        self.stereo.evaluate_stereo_frame_outcome.return_value = (True, [], {})

    def test_real_protocol_and_region_shape(self) -> None:
        receipt = qualify(0, console(), self.stereo)
        self.assertEqual(receipt["capture_between_submissions"], [43, 65])
        self.assertEqual(receipt["image_complete_submission"], 63)
        self.assertEqual(receipt["post_image_submission"], 65)
        self.assertEqual(receipt["source_eye_size"], [896, 1007])
        screenshot = png("stereo")
        self.assertEqual(
            receipt["capture"],
            {
                "width": 640,
                "height": 240,
                "sha256": hashlib.sha256(screenshot).hexdigest(),
                "left_right_colors": [
                    {"red": 57600, "blue": 19200, "green": 0, "yellow": 0},
                    {"red": 0, "blue": 0, "green": 57600, "yellow": 19200},
                ],
            },
        )
        self.assertNotIn("capture_detail", receipt)
        self.stereo.evaluate_stereo_frame_outcome.assert_called_once()

    def assert_refusal_json(
        self, raw: bytes, reason: str, detail: dict[str, object] | None = None
    ) -> None:
        output = io.StringIO()
        with (
            patch.object(
                visible,
                "run",
                side_effect=lambda _args: qualify(0, raw, self.stereo),
            ),
            redirect_stdout(output),
        ):
            self.assertEqual(visible.main(OPTIONS), 1)
        expected: dict[str, object] = {
            "schema_version": 1,
            "passed": False,
            "hardware_tested": False,
            "flashable_image": False,
            "reason": reason,
        }
        if detail is not None:
            expected["capture_detail"] = detail
        self.assertEqual(json.loads(output.getvalue()), expected)

    def test_whole_eye_refusal_reports_only_local_color_counts(self) -> None:
        for tag, side, background, middle, counts in (
            (
                "swapped",
                "left",
                "red",
                "blue",
                {"red": 0, "blue": 0, "green": 57600, "yellow": 19200},
            ),
            (
                "wrong_right",
                "right",
                "green",
                "yellow",
                {"red": 57600, "blue": 0, "green": 0, "yellow": 19200},
            ),
        ):
            with self.subTest(tag=tag):
                raw = b"untrusted guest log /private/raw-data\n" + console(
                    screenshot=png(tag)
                )
                self.assert_refusal_json(
                    raw,
                    "capture_eye_colors",
                    {
                        "eye": side,
                        "region": "full_eye",
                        "expected_background": background,
                        "expected_center": middle,
                        "counts": counts,
                    },
                )

    def test_misplaced_regions_report_first_failing_eye(self) -> None:
        for tag, side, expected in (
            ("impostor", "left", "blue"),
            ("impostor_right", "right", "yellow"),
        ):
            with self.subTest(tag=tag):
                self.assert_refusal_json(
                    console(screenshot=png(tag)),
                    "capture_eye_regions",
                    {
                        "eye": side,
                        "region": "center",
                        "expected": expected,
                        "matching": 5828,
                        "required": 11074,
                    },
                )

    def test_region_accepts_exactly_95_percent(self) -> None:
        exact = png("stereo", right_top_misses=168)
        self.assertEqual(
            qualify(0, console(screenshot=exact), self.stereo)["capture"],
            capture(exact, baseline=False),
        )
        below = png("stereo", right_top_misses=169)
        raw = console(screenshot=below)
        with self.assertRaisesRegex(SmokeError, "^capture_eye_regions$"):
            qualify(0, raw, self.stereo)
        self.assert_refusal_json(
            raw,
            "capture_eye_regions",
            {
                "eye": "right",
                "region": "top",
                "expected": "green",
                "matching": 3191,
                "required": 3192,
            },
        )

    def test_unrelated_refusal_json_keeps_its_shape(self) -> None:
        self.assert_refusal_json(
            console(screenshot=png("transparent")), "capture_transparency"
        )
        self.assert_refusal_json(
            b"FRICO_VISIBLE_ERROR=/private/raw-data\n" + console(), "guest_failure"
        )

    def test_wrong_spatial_pattern_and_transparency(self) -> None:
        for tag, reason in (
            ("swapped", "capture_eye_colors"),
            ("impostor", "capture_eye_regions"),
            ("neutral", "capture_eye_colors"),
            ("transparent", "capture_transparency"),
        ):
            with self.subTest(tag=tag), self.assertRaisesRegex(SmokeError, reason):
                capture(png(tag), baseline=False)
        with self.assertRaisesRegex(SmokeError, "baseline_not_neutral"):
            capture(png("stereo"), baseline=True)

    def test_damaged_and_replayed_png(self) -> None:
        data = bytearray(png("stereo"))
        data[data.index(b"IDAT") + 10] ^= 1
        with self.assertRaisesRegex(SmokeError, "capture_png"):
            capture(bytes(data), baseline=False)
        with self.assertRaisesRegex(SmokeError, "capture_png"):
            capture(png("stereo") + png("stereo")[-12:], baseline=False)
        replayed = console().replace(
            packet("CAPTURE", png("stereo")), packet("CAPTURE", png("neutral"))
        )
        with self.assertRaisesRegex(SmokeError, "capture_eye_colors"):
            qualify(0, replayed, self.stereo)

    def test_progress_cannot_be_missing_forged_or_weaker(self) -> None:
        for progress, reason in (
            (b"", "guest_protocol"),
            (b"FRICO_VISIBLE_PROGRESS 43 43 44\n", "capture_progress"),
            (b"FRICO_VISIBLE_PROGRESS 35 63 65\n", "capture_progress"),
            (b"FRICO_VISIBLE_PROGRESS 43 42 65\n", "capture_progress"),
            (b"FRICO_VISIBLE_PROGRESS 43 65 65\n", "capture_progress"),
            (b"FRICO_VISIBLE_PROGRESS 43 65 64\n", "capture_progress"),
            (b"FRICO_VISIBLE_PROGRESS 43 63 67\n", "client_progress"),
        ):
            with (
                self.subTest(progress=progress),
                self.assertRaisesRegex(SmokeError, reason),
            ):
                qualify(0, console(progress=progress), self.stereo)
        self.stereo.evaluate_stereo_frame_outcome.return_value = (
            False,
            ["wrong source pixels"],
            {},
        )
        with self.assertRaisesRegex(SmokeError, "client_stereo"):
            qualify(0, console(), self.stereo)

    def test_contradiction_bad_shutdown_and_digest(self) -> None:
        raw = console()
        with self.assertRaisesRegex(SmokeError, "guest_protocol"):
            qualify(
                0,
                raw.replace(
                    b"FRICO_VISIBLE_XCB verified\n", b"FRICO_VISIBLE_XCB verified\n" * 2
                ),
                self.stereo,
            )
        with self.assertRaisesRegex(SmokeError, "guest_lifecycle"):
            qualify(
                0,
                raw.replace(b"reboot: Power down", b"reboot: Restarting system"),
                self.stereo,
            )
        with self.assertRaisesRegex(SmokeError, "qemu_exit"):
            qualify(1, raw, self.stereo)
        with self.assertRaisesRegex(SmokeError, "capture_digest"):
            qualify(
                0,
                raw.replace(
                    hashlib.sha256(png("stereo")).hexdigest().encode(), b"0" * 64
                ),
                self.stereo,
            )

    def test_receipt_rejects_unexpected_gamescope_exit(self) -> None:
        raw = console()
        term = raw.replace(b"gamescope 0", b"gamescope 143")
        self.assertEqual(qualify(0, term, self.stereo)["gamescope_exit_status"], 143)
        for code in (b"1", b"137", b"139"):
            with (
                self.subTest(code=code),
                self.assertRaisesRegex(SmokeError, "guest_lifecycle"),
            ):
                qualify(
                    0, raw.replace(b"gamescope 0", b"gamescope " + code), self.stereo
                )


class VisibleOfflineTests(unittest.TestCase):
    def test_legacy_visible_shell_scripts_are_retired(self) -> None:
        for suffix in ("init.sh", "gamescope.sh", "display.sh", "monado.sh", "wire.sh"):
            self.assertFalse((visible.SCRIPTS / f"guest_xr_visible_{suffix}").exists())
        self.assertTrue((visible.SCRIPTS / "guest_xr_visible_x11.py").is_file())
        self.assertTrue((visible.SUPERVISOR_CRATE / "Cargo.toml").is_file())
        self.assertTrue((visible.SUPERVISOR_CRATE / "Cargo.lock").is_file())

    def test_supervisor_elf_validation_accepts_static_and_refuses_dynamic_or_bad_entry(
        self,
    ) -> None:
        valid = synthetic_static_aarch64_elf()
        visible.validate_supervisor_elf(valid)
        for label, bad in (
            ("pt_dynamic", synthetic_static_aarch64_elf(extra_phdr_type=2)),
            ("pt_interp", synthetic_static_aarch64_elf(extra_phdr_type=3)),
            ("unmapped_entry", synthetic_static_aarch64_elf(entry=0x500000)),
            ("unaligned_entry", synthetic_static_aarch64_elf(entry=0x400081)),
            ("shell_script", b"#!/bin/sh\necho fake\n"),
            ("truncated", valid[:32]),
        ):
            with (
                self.subTest(label=label),
                self.assertRaisesRegex(SmokeError, "^supervisor_not_static_aarch64$"),
            ):
                visible.validate_supervisor_elf(bad)

    def test_supervisor_build_enforces_isolation_bounds_and_fixed_errors(self) -> None:
        valid_elf = synthetic_static_aarch64_elf()
        recorded: dict[str, object] = {}

        class FakeProc:
            def __init__(
                self,
                cmd: list[str],
                *,
                env: dict[str, str],
                rc: int = 0,
                artifact: bytes | None = None,
                link: bool = False,
            ) -> None:
                recorded["cmd"] = cmd
                recorded["env"] = env
                self._rc = rc
                target_idx = cmd.index("--target-dir") + 1
                out_dir = Path(cmd[target_idx]) / visible.SUPERVISOR_TARGET / "release"
                out_dir.mkdir(parents=True, exist_ok=True)
                out_path = out_dir / "guest-xr-visible"
                if link:
                    real = out_dir / "real-elf"
                    real.write_bytes(valid_elf)
                    out_path.symlink_to(real)
                elif artifact is not None:
                    out_path.write_bytes(artifact)

            def __enter__(self) -> object:
                return self

            def __exit__(self, *_args: object) -> None:
                return None

            def wait(self, timeout: float | None = None) -> int:
                return self._rc

        with tempfile.TemporaryDirectory() as tmp:
            scratch = Path(tmp)
            fake_home = scratch / "home"
            (fake_home / ".cargo/registry").mkdir(parents=True)
            pw = SimpleNamespace(pw_dir=str(fake_home))

            real_popen = visible.subprocess.Popen

            def cargo_or_popen(
                cmd: Sequence[str],
                *,
                rc: int = 0,
                artifact: bytes | None = valid_elf,
                link: bool = False,
                **options: object,
            ) -> object:
                if cmd and cmd[0] == "/usr/bin/cargo":
                    env = options["env"]
                    assert isinstance(cmd, list) and isinstance(env, dict)
                    return FakeProc(cmd, env=env, rc=rc, artifact=artifact, link=link)
                return DEFAULT

            with (
                patch.object(
                    visible,
                    "_system_rust_tool",
                    side_effect=lambda name: f"/usr/bin/{name}",
                ),
                patch.object(visible.pwd, "getpwuid", return_value=pw),
                patch.object(
                    visible.subprocess,
                    "Popen",
                    wraps=real_popen,
                    side_effect=cargo_or_popen,
                ),
            ):
                built = visible.supervisor_bytes(scratch)
                self.assertEqual(built, valid_elf)
            cmd = recorded["cmd"]
            env = recorded["env"]
            assert isinstance(cmd, list) and isinstance(env, dict)
            self.assertEqual(cmd[0], "/usr/bin/cargo")
            self.assertEqual(env["RUSTC"], "/usr/bin/rustc")
            self.assertIn("--locked", cmd)
            self.assertIn("--offline", cmd)
            self.assertEqual(env["RUSTUP_AUTO_INSTALL"], "0")
            self.assertEqual(env["CARGO_NET_OFFLINE"], "true")
            self.assertEqual(env["RUSTC_WRAPPER"], "")
            self.assertIn("-Ctarget-feature=+crt-static", env["RUSTFLAGS"])
            self.assertIn("--remap-path-prefix=", env["RUSTFLAGS"])

            for label, rc_val, art_val, link_val, expected_reason in (
                ("nonzero_exit", 1, None, False, "compile_supervisor"),
                ("symlink_output", 0, None, True, "compile_supervisor"),
                (
                    "oversize",
                    0,
                    b"x" * (visible.MAX_SUPERVISOR_BYTES + 1),
                    False,
                    "supervisor_size",
                ),
                (
                    "not_static",
                    0,
                    synthetic_static_aarch64_elf(extra_phdr_type=3),
                    False,
                    "supervisor_not_static_aarch64",
                ),
            ):
                with (
                    self.subTest(label=label),
                    patch.object(
                        visible,
                        "_system_rust_tool",
                        side_effect=lambda name: f"/usr/bin/{name}",
                    ),
                    patch.object(visible.pwd, "getpwuid", return_value=pw),
                    patch.object(
                        visible.subprocess,
                        "Popen",
                        wraps=real_popen,
                        side_effect=partial(
                            cargo_or_popen, rc=rc_val, artifact=art_val, link=link_val
                        ),
                    ),
                    self.assertRaisesRegex(SmokeError, f"^{expected_reason}$"),
                ):
                    visible.supervisor_bytes(scratch)

    def test_xr_payload_stages_static_supervisor_without_shell_scripts(self) -> None:
        supervisor = synthetic_static_aarch64_elf()
        client = b"\x7fELF\x02\x01" + bytes(12) + b"\xb7\x00"
        stereo = Mock()
        stereo.compile_stereo_frame_client.side_effect = lambda out, **_kw: (
            out.write_bytes(client)
        )
        lvp_entry = SimpleNamespace(
            path="payload/lib/libvulkan_lvp.so", data=b"lvp-bytes"
        )
        icd_entry = SimpleNamespace(
            path="payload/lvp_icd.aarch64.json",
            data=json.dumps(
                {"ICD": {"library_path": "/usr/lib/libvulkan_lvp.so"}}
            ).encode(),
        )
        stock_target = {
            "usr/bin/monado-service": b"monado",
            "usr/lib/libopenxr_monado.so": b"monado-so",
            "usr/share/openxr/1/openxr_monado.json": b"{}",
        }
        with tempfile.TemporaryDirectory() as tmp:
            scratch = Path(tmp)
            stream = io.BytesIO()
            layer = visible.gfx.Initrd(stream)
            with patch.object(
                visible.guest_xr,
                "_lavapipe_payload",
                return_value=([lvp_entry, icd_entry], []),
            ):
                visible.add_xr_payload(layer, scratch, stock_target, stereo, supervisor)
            self.assertIn("target/opt/xr-run", layer.entries)
            self.assertEqual(layer.entries["target/opt/xr-run"], stat.S_IFREG | 0o755)
            self.assertIn("target/opt/xr-inspect.py", layer.entries)
            self.assertIn("target/opt/xr-sha256", layer.entries)
            self.assertNotIn("target/opt/busybox", layer.entries)
            self.assertNotIn("wire", layer.entries)
            self.assertNotIn("guest-display", layer.entries)
            raw_cpio = stream.getvalue()
            self.assertIn(
                f"{visible.gfx.sha256(supervisor)}  /opt/xr-run\n".encode(), raw_cpio
            )
            self.assertIn(
                f"{visible.gfx.sha256(client)}  /opt/xr-client\n".encode(), raw_cpio
            )

    def test_visible_client_uses_only_fixed_rust_capture_build(self) -> None:
        elf = b"\x7fELF\x02\x01" + bytes(12) + b"\xb7\x00"
        stereo = Mock()

        def build(output: Path, **_kwargs: object) -> None:
            output.write_bytes(elf)

        stereo.compile_stereo_frame_client.side_effect = build
        with tempfile.TemporaryDirectory() as tmp:
            scratch = Path(tmp)
            self.assertEqual(visible.client_bytes(scratch, stereo), elf)
            stereo.compile_stereo_frame_client.assert_called_once_with(
                scratch / "stereo-client",
                work_dir=scratch,
                timeout_seconds=90,
                visible_capture=True,
            )

    def test_visible_client_refuses_compiler_failure_and_oversize(self) -> None:
        stereo = Mock()
        stereo.compile_stereo_frame_client.side_effect = RuntimeError(
            "private compiler diagnostic"
        )
        with tempfile.TemporaryDirectory() as tmp:
            scratch = Path(tmp)
            with self.assertRaisesRegex(SmokeError, "^compile_client$"):
                visible.client_bytes(scratch, stereo)

            def build_oversize(output: Path, **_kwargs: object) -> None:
                with output.open("wb") as stream:
                    stream.truncate(2 * visible.MIB + 1)

            stereo.compile_stereo_frame_client.side_effect = build_oversize
            with self.assertRaisesRegex(SmokeError, "^client_size$"):
                visible.client_bytes(scratch, stereo)

    def test_holo_tar_receives_only_trusted_bounded_decompression(self) -> None:
        path = Path("/synthetic/pinned.pkg.tar.zst")
        payload = io.BytesIO()
        with tarfile.open(fileobj=payload, mode="w") as archive:
            member = tarfile.TarInfo("usr/lib/required.so")
            member.size = 3
            archive.addfile(member, io.BytesIO(b"elf"))
        allowed = {"usr/lib/required.so": 3}
        with (
            patch.object(
                visible.gfx, "trusted_tool", return_value="/usr/bin/zstd"
            ) as trusted,
            patch.object(
                visible.gfx, "run_bounded", return_value=(0, payload.getvalue())
            ) as bounded,
            patch.object(
                visible.guest_xr, "_decompress_package_tar", side_effect=AssertionError
            ),
        ):
            result = visible.guest_xr._extract_pinned_members(
                path, allowed, decompress=visible.decompress_holo
            )
            self.assertEqual(result, {"usr/lib/required.so": b"elf"})
        trusted.assert_called_once_with("zstd")
        bounded.assert_called_once_with(
            ["/usr/bin/zstd", "-dc", "--", str(path)],
            timeout=15,
            limit=visible.MAX_DECOMPRESSED_TAR_BYTES,
            label="package",
        )
        with (
            patch.object(visible.gfx, "trusted_tool", return_value="/usr/bin/zstd"),
            patch.object(
                visible.gfx,
                "run_bounded",
                side_effect=SmokeError("package_output_limit"),
            ),
            patch.object(visible.guest_xr.tarfile, "open") as tar_open,
        ):
            with self.assertRaisesRegex(SmokeError, "package_output_limit"):
                visible.guest_xr._extract_pinned_members(
                    path, allowed, decompress=visible.decompress_holo
                )
            tar_open.assert_not_called()

    def test_missing_pillow_fails_before_inputs(self) -> None:
        try:
            with (
                patch.dict("sys.modules", {"PIL": None}),
                patch.object(visible, "run") as launch,
            ):
                captured = io.StringIO()
                with redirect_stdout(captured):
                    self.assertEqual(visible.main(OPTIONS), 1)
                launch.assert_not_called()
            self.assertEqual(
                json.loads(captured.getvalue())["reason"], "missing_pillow"
            )
            self.assertNotIn(PRIVATE_PATH, captured.getvalue())
        except ImportError as exc:
            self.fail(str(exc))

    def test_forged_base_or_altered_private_copy_refused(self) -> None:
        path = {
            "path": "usr/bin/loader",
            "mode": "0755",
            "kind": "file",
            "size_bytes": 1,
            "sha256": "a" * 64,
        }
        with self.assertRaisesRegex(SmokeError, "assembled_base_differs"):
            visible.compare_private_base([path], [{**path, "sha256": "b" * 64}])

    def test_target_tree_pin_matches_curated_default_and_refuses_mismatch(self) -> None:
        from frico_vm.curated_boot_fixture import CuratedBootWitness

        expected = CuratedBootWitness().target_tree_sha256
        self.assertEqual(visible.TARGET_TREE, expected)
        verifier = Mock()
        verifier.verify_staged_target.return_value = {"verified": False}
        with (
            patch.object(visible, "project_module", return_value=verifier) as loader,
            self.assertRaisesRegex(SmokeError, "^target_provenance$"),
        ):
            visible.pinned_target(Path("/synthetic/mismatched-target"))
        loader.assert_called_once_with("frico_target.verifier", "target/src")
        verifier.verify_staged_target.assert_called_once_with(
            Path("/synthetic/mismatched-target"),
            expected_tree_sha256=expected,
            validate_xr=False,
        )


if __name__ == "__main__":
    unittest.main()
