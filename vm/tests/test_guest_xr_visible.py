# SPDX-License-Identifier: MIT
import base64
import hashlib
import io
import json
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest.mock import Mock, patch

from frico_vm import guest_xr_visible as visible
from frico_vm.guest_xr_visible_evidence import SmokeError, capture, qualify

try:
    from PIL import Image, ImageDraw
except ImportError:
    Image = None


def png(kind):
    image = Image.new("RGBA", (640, 240), (32, 32, 32, 255))
    if kind != "neutral":
        draw = ImageDraw.Draw(image)
        colors = [("red", "blue"), ("lime", "yellow")]
        if kind == "swapped":
            colors.reverse()
        for index, (bg, middle) in enumerate(colors):
            x = 320 * index
            draw.rectangle((x, 0, x + 319, 239), fill=bg)
            # The shifted impostor has the correct four color areas in the
            # correct halves, but moves both center quadrants off center.
            y = 0 if kind == "impostor" else 56
            draw.rectangle((x + 80, y, x + 239, y + 119), fill=middle)
        if kind == "transparent":
            image.putpixel((0, 0), (255, 0, 0, 0))
    buffer = io.BytesIO()
    image.save(buffer, format="PNG")
    return buffer.getvalue()


def packet(tag, value):
    sha = hashlib.sha256(value).hexdigest()
    return f"FRICO_VISIBLE_{tag} {len(value)} {sha}\n".encode() + base64.encodebytes(value) + b"FRICO_VISIBLE_END\n"


def console(*, progress=b"FRICO_VISIBLE_PROGRESS 43 63 65\n", frames=66):
    report = {"rendered_frames_submitted": frames, "recommended_view_size": [896, 1007],
              "frames": [{"left_eye": {"width": 896, "height": 1007},
                          "right_eye": {"width": 896, "height": 1007}}] * frames}
    return (b"FRICO_VISIBLE_IDENTITY 12345 992 0 0660\n" + packet("BASELINE", png("neutral"))
            + b"FRICO_VISIBLE_XCB verified\nFRICO_VISIBLE_FRONT 36\n" + packet("CAPTURE", png("stereo"))
            + progress + packet("CLIENT", json.dumps(report).encode())
            + b"FRICO_VISIBLE_CLEAN monado 0 gamescope 0\nFRICO_VISIBLE_SHUTDOWN poweroff\n"
              b"[   30.196557] reboot: Power down\n")


@unittest.skipIf(Image is None, "Pillow unavailable")
class VisibleEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.stereo = Mock()
        self.stereo.evaluate_stereo_frame_outcome.return_value = (True, [], {})

    def test_real_protocol_and_region_shape(self):
        receipt = qualify(0, console(), self.stereo)
        self.assertEqual(receipt["capture_between_submissions"], [43, 65])
        self.assertEqual(receipt["image_complete_submission"], 63)
        self.assertEqual(receipt["post_image_submission"], 65)
        self.assertEqual(receipt["source_eye_size"], [896, 1007])
        self.stereo.evaluate_stereo_frame_outcome.assert_called_once()

    def test_wrong_spatial_pattern_and_transparency(self):
        for tag, reason in (("swapped", "capture_eye_colors"), ("impostor", "capture_eye_regions"),
                            ("neutral", "capture_eye_colors"), ("transparent", "capture_transparency")):
            with self.subTest(tag=tag), self.assertRaisesRegex(SmokeError, reason):
                capture(png(tag), baseline=False)
        with self.assertRaisesRegex(SmokeError, "baseline_not_neutral"):
            capture(png("stereo"), baseline=True)

    def test_damaged_and_replayed_png(self):
        data = bytearray(png("stereo"))
        data[data.index(b"IDAT")+10] ^= 1
        with self.assertRaisesRegex(SmokeError, "capture_png"):
            capture(bytes(data), baseline=False)
        with self.assertRaisesRegex(SmokeError, "capture_png"):
            capture(png("stereo") + png("stereo")[-12:], baseline=False)
        data = console().replace(packet("CAPTURE", png("stereo")), packet("CAPTURE", png("neutral")))
        with self.assertRaisesRegex(SmokeError, "capture_eye_colors"):
            qualify(0, data, self.stereo)

    def test_progress_cannot_be_missing_forged_or_weaker(self):
        for progress, reason in (
            (b"", "guest_protocol"),
            (b"FRICO_VISIBLE_PROGRESS 43 43 44\n", "capture_progress"),
            (b"FRICO_VISIBLE_PROGRESS 35 63 65\n", "capture_progress"),
            (b"FRICO_VISIBLE_PROGRESS 43 42 65\n", "capture_progress"),
            (b"FRICO_VISIBLE_PROGRESS 43 65 65\n", "capture_progress"),
            (b"FRICO_VISIBLE_PROGRESS 43 65 64\n", "capture_progress"),
            (b"FRICO_VISIBLE_PROGRESS 43 63 67\n", "client_progress"),
        ):
            with self.subTest(progress=progress), self.assertRaisesRegex(SmokeError, reason):
                qualify(0, console(progress=progress), self.stereo)
        self.stereo.evaluate_stereo_frame_outcome.return_value = (False, ["wrong source pixels"], {})
        with self.assertRaisesRegex(SmokeError, "client_stereo"):
            qualify(0, console(), self.stereo)

    def test_contradiction_bad_shutdown_and_digest(self):
        raw = console()
        with self.assertRaisesRegex(SmokeError, "guest_protocol"):
            qualify(0, raw.replace(b"FRICO_VISIBLE_XCB verified\n", b"FRICO_VISIBLE_XCB verified\n" * 2), self.stereo)
        with self.assertRaisesRegex(SmokeError, "guest_lifecycle"):
            qualify(0, raw.replace(b"reboot: Power down", b"reboot: Restarting system"), self.stereo)
        with self.assertRaisesRegex(SmokeError, "qemu_exit"):
            qualify(1, raw, self.stereo)
        with self.assertRaisesRegex(SmokeError, "capture_digest"):
            qualify(0, raw.replace(hashlib.sha256(png("stereo")).hexdigest().encode(), b"0" * 64), self.stereo)

    def test_receipt_rejects_unexpected_gamescope_exit(self):
        raw = console()
        term = raw.replace(b"gamescope 0", b"gamescope 143")
        self.assertEqual(qualify(0, term, self.stereo)["gamescope_exit_status"], 143)
        for code in (b"1", b"137", b"139"):
            with self.subTest(code=code), self.assertRaisesRegex(SmokeError, "guest_lifecycle"):
                qualify(0, raw.replace(b"gamescope 0", b"gamescope " + code), self.stereo)


class VisibleOfflineTests(unittest.TestCase):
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
                scratch / "stereo-client", work_dir=scratch, timeout_seconds=90, visible_capture=True,
            )

    def test_visible_client_refuses_compiler_failure_and_oversize(self) -> None:
        stereo = Mock()
        stereo.compile_stereo_frame_client.side_effect = RuntimeError("private compiler diagnostic")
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

    def test_holo_tar_receives_only_trusted_bounded_decompression(self):
        path = Path("/synthetic/pinned.pkg.tar.zst")
        payload = io.BytesIO()
        with tarfile.open(fileobj=payload, mode="w") as archive:
            member = tarfile.TarInfo("usr/lib/required.so")
            member.size = 3
            archive.addfile(member, io.BytesIO(b"elf"))
        allowed = {"usr/lib/required.so": 3}
        with patch.object(visible.gfx, "trusted_tool", return_value="/usr/bin/zstd") as trusted, \
             patch.object(visible.gfx, "run_bounded", return_value=(0, payload.getvalue())) as bounded, \
             patch.object(visible.guest_xr, "_decompress_package_tar", side_effect=AssertionError):
            result = visible.guest_xr._extract_pinned_members(path, allowed, decompress=visible.decompress_holo)
            self.assertEqual(result, {"usr/lib/required.so": b"elf"})
        trusted.assert_called_once_with("zstd")
        bounded.assert_called_once_with(
            ["/usr/bin/zstd", "-dc", "--", str(path)], timeout=15,
            limit=visible.MAX_DECOMPRESSED_TAR_BYTES, label="package",
        )
        with patch.object(visible.gfx, "trusted_tool", return_value="/usr/bin/zstd"), \
             patch.object(visible.gfx, "run_bounded", side_effect=SmokeError("package_output_limit")), \
             patch.object(visible.guest_xr.tarfile, "open") as tar_open:
            with self.assertRaisesRegex(SmokeError, "package_output_limit"):
                visible.guest_xr._extract_pinned_members(path, allowed, decompress=visible.decompress_holo)
            tar_open.assert_not_called()

    def test_guest_waits_for_post_image_submission_even_at_final_poll(self):
        script = r'''
. "$1"
file=$2
next=$3
printf '63\n' >"$file"
calls=0
fixture_tool() {
    if [ "$1" = cat ]; then
        /usr/bin/cat "$2"
    else
        calls=$((calls + 1))
        if [ "$calls" = 25 ]; then printf '%s\n' "$next" >"$file"; fi
    fi
}
B=fixture_tool
continued_submission "$$" 43 63 "$file"
'''
        with tempfile.TemporaryDirectory() as tmp:
            for supposed_new, status in (("63", 1), ("64", 0)):
                with self.subTest(supposed_new=supposed_new):
                    completed = subprocess.run(
                        ["/usr/bin/sh", "-c", script, "test", str(visible.SCRIPTS / "guest_xr_visible_wire.sh"),
                         str(Path(tmp) / "count"), supposed_new], capture_output=True, text=True, timeout=5,
                    )
                    self.assertEqual(completed.returncode, status, completed.stderr)
                    self.assertEqual(completed.stdout, "64\n" if status == 0 else "")

    def test_guest_reaps_gamescope_with_real_wait_status(self):
        script = r'''
. "$1"
fixture_tool() { /usr/bin/sleep "$2"; }
B=fixture_tool
if [ "$2" = term ]; then
    /usr/bin/sleep 10 &
    child=$!
else
    (exit "$2") &
    child=$!
    for i in 1 2 3 4 5 6 7 8 9 10; do
        kill -0 "$child" 2>/dev/null || break
        /usr/bin/sleep .01
    done
fi
wrapper=0
reap_gamescope "$child" || wrapper=$?
printf '%s\n' "$gamescope_status"
exit "$wrapper"
'''
        for child_status, accepted in (("0", True), ("term", True), ("1", False),
                                       ("137", False), ("139", False), ("143", False)):
            with self.subTest(child_status=child_status):
                completed = subprocess.run(
                    ["/usr/bin/sh", "-c", script, "test", str(visible.SCRIPTS / "guest_xr_visible_wire.sh"),
                     child_status], capture_output=True, text=True, timeout=5,
                )
                self.assertEqual(completed.returncode, 0 if accepted else 1, completed.stderr)
                self.assertEqual(completed.stdout.strip(), "143" if child_status == "term" else child_status)

    def test_missing_pillow_fails_before_inputs(self):
        options = [v for flag in ("base", "target", "gamescope-inputs", "holo-inputs", "boot-inputs", "work-dir")
                   for v in ("--" + flag, "unused-private-path")]
        try:
            with patch.dict("sys.modules", {"PIL": None}), patch.object(visible, "run") as launch:
                captured = io.StringIO()
                with redirect_stdout(captured):
                    self.assertEqual(visible.main(options), 1)
                launch.assert_not_called()
            self.assertEqual(json.loads(captured.getvalue())["reason"], "missing_pillow")
            self.assertNotIn("unused-private-path", captured.getvalue())
        except ImportError as exc:
            self.fail(str(exc))

    def test_forged_base_or_altered_private_copy_refused(self):
        path = {"path": "usr/bin/loader", "mode": "0755", "kind": "file", "size_bytes": 1, "sha256": "a"*64}
        with self.assertRaisesRegex(SmokeError, "assembled_base_differs"):
            visible.compare_private_base([path], [{**path, "sha256": "b"*64}])


if __name__ == "__main__":
    unittest.main()
