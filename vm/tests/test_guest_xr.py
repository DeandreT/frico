# SPDX-License-Identifier: MIT
"""Offline checks of #24's disk/payload integrity and guest evidence contract."""

import hashlib
import io
import json
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

from frico_vm import guest_xr


def _archive(path, entries):
    with tarfile.open(path, "w") as archive:
        for entry in entries:
            member = tarfile.TarInfo("usr/lib/only.so")
            if entry is None:
                member.type = tarfile.SYMTYPE
                member.linkname = "another.so"
                archive.addfile(member)
            else:
                member.size = len(entry)
                archive.addfile(member, io.BytesIO(entry))


def _console(reports, *, overloaded_case=False):
    parts = [
        "FRICO_GUEST_XR_DISK_AND_RAM_OK",
        "FRICO_GUEST_XR_UNPRIVILEGED 62621 700",
        "FRICO_GUEST_XR_MAPPED_RUNTIME_OK",
    ]
    for case, report in reports:
        no_service = case == "stereo_negative_no_service"
        ready = int(not no_service)
        rc = int(case != "stereo_vulkan_render")
        parts.extend((
            f"FRICO_GUEST_XR_BEGIN {case} {ready} {rc}",
            json.dumps(report) if not overloaded_case else "{",
            "FRICO_GUEST_XR_STDERR",
            "Vulkan: could not load ICD",
            "FRICO_GUEST_XR_SERVICE",
            "FRICO_GUEST_XR_END",
        ))
    parts.extend(("FRICO_GUEST_XR_DONE", "[ 10.0] reboot: Power down", ""))
    return "\r\n".join(parts).encode()


class GuestXREvidenceTests(unittest.TestCase):
    def setUp(self):
        self.reports = [(case, {"rendered_frames_submitted": 2}) for case in guest_xr.CASES]

    def test_accepts_one_ordered_complete_matrix(self):
        with patch.object(guest_xr._stereo_helpers(), "evaluate_stereo_frame_outcome",
                          return_value=(True, [], {})) as evaluate:
            cases, errors = guest_xr.evaluate_console(_console(self.reports), 0, False, guest_xr._stereo_helpers())
        self.assertEqual(errors, [])
        self.assertEqual(tuple(cases), guest_xr.CASES)
        self.assertEqual(evaluate.call_args_list[1].args[1], 1)
        self.assertIs(evaluate.call_args_list[1].args[5], False)
        self.assertIn("could not load ICD", evaluate.call_args_list[2].args[3])

    def test_duplicate_reordered_or_missing_case_is_not_a_pass(self):
        stereo = guest_xr._stereo_helpers()
        for cases in (self.reports + self.reports[:1], self.reports[::-1], self.reports[:-1]):
            with self.subTest(cases=cases):
                self.assertIn("Missing, duplicated, or out-of-order stereo case evidence",
                              guest_xr.evaluate_console(_console(cases), 0, False, stereo)[1])

    def test_bad_json_and_failed_runtime_evidence_are_rejected(self):
        stereo = guest_xr._stereo_helpers()
        _, errors = guest_xr.evaluate_console(_console(self.reports, overloaded_case=True), 0, False, stereo)
        self.assertEqual(sum("invalid stereo client JSON" in error for error in errors), 4)
        self.assertTrue(guest_xr.evaluate_console(_console(self.reports), 0, False, stereo)[1])

    def test_positive_must_be_exactly_two_frames_and_clean_shutdown(self):
        self.reports[0][1]["rendered_frames_submitted"] = 3
        stereo = guest_xr._stereo_helpers()
        with patch.object(stereo, "evaluate_stereo_frame_outcome", return_value=(True, [], {})):
            _, errors = guest_xr.evaluate_console(_console(self.reports), None, True, stereo)
        self.assertTrue(any("exactly two" in error for error in errors))
        self.assertTrue(any("did not shut down" in error for error in errors))

    def test_qemu_wrapper_bounds_output_and_timeout(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            with patch.object(guest_xr, "MAX_CONSOLE_BYTES", 32):
                with self.assertRaisesRegex(guest_xr.GuestXRError, "console exceeded"):
                    guest_xr._run_qemu([sys.executable, "-c", "print('x' * 64)"], work)
            with patch.object(guest_xr, "GUEST_TIMEOUT_SECONDS", 0.05):
                rc, timed_out, _ = guest_xr._run_qemu(
                    [sys.executable, "-c", "import time; time.sleep(10)"], work,
                )
            self.assertIsNone(rc)
            self.assertTrue(timed_out)


class GuestXRIntegrityTests(unittest.TestCase):
    def test_requires_pinned_native_member_and_systemd_digest(self):
        pins = {path.lstrip("/"): digest for path, digest in guest_xr.DISK_RUNTIME.items()}
        pins["usr/lib/systemd/systemd"] = "1" * 64
        self.assertIn("/usr/bin/monado-service", guest_xr._verifier_digests(pins))
        pins["usr/bin/monado-service"] = "2" * 64
        with self.assertRaisesRegex(guest_xr.GuestXRError, "pinned runtime member"):
            guest_xr._verifier_digests(pins)

    def test_exact_size_and_archive_digest(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "package.tar"
            _archive(path, [b"xyz"])
            contents = path.read_bytes()
            guest_xr._verify_archive(path, len(contents), hashlib.sha256(contents).hexdigest())
            self.assertEqual(guest_xr._extract_pinned_members(path, {"usr/lib/only.so": 3}),
                             {"usr/lib/only.so": b"xyz"})
            with self.assertRaisesRegex(guest_xr.GuestXRError, "SHA-256 mismatch"):
                guest_xr._verify_archive(path, len(contents), "0" * 64)
            for members in ([b"xy"], [None], [b"xyz", b"xyz"], []):
                with self.subTest(members=members):
                    _archive(path, members)
                    with self.assertRaises(guest_xr.GuestXRError):
                        guest_xr._extract_pinned_members(path, {"usr/lib/only.so": 3})

    def test_same_size_disk_mutation_fails_integrity_check(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "root.ext4"
            data = bytearray(4096)
            data[1080:1082] = b"\x53\xef"
            path.write_bytes(data)
            original = len(data), hashlib.sha256(data).hexdigest()
            self.assertEqual(guest_xr._unchanged_disk(path, original), original[1])
            data[2048] = 1
            path.write_bytes(data)
            with self.assertRaisesRegex(guest_xr.GuestXRError, "size or SHA-256 changed"):
                guest_xr._unchanged_disk(path, original)


if __name__ == "__main__":
    unittest.main()
