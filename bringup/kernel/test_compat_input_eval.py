# SPDX-License-Identifier: MIT
"""Offline unit tests for candidate-only QEMU guest lifecycle parsing and kernel spec."""

from __future__ import annotations

from dataclasses import replace
import sys
import unittest
from unittest.mock import patch

import compat_input_candidate as candidate
import compat_input_eval as evaluator
from frico_vm.manifest import load_manifest

with patch.object(sys, "path", [str(evaluator.HERE.parents[1]), *sys.path]):
    from vm.tests import test_compat_input as abi_fixture


def _sample_console(nonce: str, *, overrides: dict[str, int] | None = None) -> str:
    summary = dict(evaluator._LIFECYCLE_REQUIRED_SUMMARY)
    if overrides:
        summary.update(overrides)
    kv = " ".join(f"{k}={v}" for k, v in summary.items())
    return (
        f"FRICO_COMPAT_LIFECYCLE {nonce} key_native 1000000000000 0 0 0 0\n"
        f"FRICO_COMPAT_LIFECYCLE {nonce} key_compat 1000000000000 0 0 0 0\n"
        f"FRICO_COMPAT_LIFECYCLE {nonce} fork_child get=1\n"
        f"FRICO_COMPAT_LIFECYCLE {nonce} post_exec get=0\n"
        f"FRICO_COMPAT_LIFECYCLE {nonce} summary {kv}\n"
        f"FRICO_COMPAT_LIFECYCLE {nonce} shutdown\n"
        "[    1.234567] reboot: Power down\n"
    )


class ProfileTests(unittest.TestCase):
    def test_candidate_binding_keeps_stock_parser_and_verdict_intact(self) -> None:
        stock = load_manifest().select_kernel("phoenix-7.2-15")
        spec = replace(
            stock,
            id=candidate.PROFILE,
            expected_uname_r_prefix=candidate.KERNEL_RELEASE,
            sha256="a" * 64,
            decompressed_sha256="b" * 64,
        )

        def parse(kernel: evaluator.KernelSpec) -> evaluator.CompatInputReport:
            console = abi_fixture._sample_console(
                [
                    abi_fixture._phase_line(
                        "disabled_initial", set_ret="skip", get_ret=0
                    ),
                    abi_fixture._phase_line("enabled", set_ret="0", get_ret=1),
                    abi_fixture._phase_line(
                        "disabled_restored", set_ret="0", get_ret=0
                    ),
                ],
                verdict="accepted_noop",
                release=kernel.expected_uname_r_prefix,
            )
            return evaluator.parse_console_report(
                console,
                nonce=abi_fixture._NONCE,
                kernel_spec=kernel,
                qemu_exit_code=0,
                timed_out=False,
                truncated=False,
            )

        parsed = parse(spec)
        bound = evaluator._bind_candidate_report(parsed, spec)
        self.assertEqual(bound.to_dict()["kernel_profile"], "pico4-compat-input")
        self.assertEqual(bound.verdict, "accepted_noop")
        self.assertEqual(parse(stock).to_dict()["kernel_profile"], "phoenix-7.2-15")
        for wrong in (
            replace(parsed, kernel_release=candidate.KERNEL_RELEASE + "-other"),
            replace(parsed, kernel_image_sha256=stock.decompressed_sha256 or ""),
            replace(parsed, kernel_gzip_sha256=stock.sha256),
        ):
            with self.assertRaises(evaluator.CandidateEvalError):
                evaluator._bind_candidate_report(wrong, spec)
        with self.assertRaises(evaluator.CandidateEvalError):
            evaluator._bind_candidate_report(parse(stock), stock)


class LifecycleParserTests(unittest.TestCase):
    def test_valid_lifecycle_output_passes(self) -> None:
        nonce = "0123456789abcdef0123456789abcdef"
        report = evaluator.parse_lifecycle_console(
            _sample_console(nonce),
            nonce=nonce,
            qemu_exit_code=0,
            timed_out=False,
            truncated=False,
            probe_elf_sha256="a" * 64,
            probe_elf_size=8192,
        )
        self.assertTrue(report.verified)
        self.assertEqual(report.fork_child_get, 1)
        self.assertEqual(report.post_exec_get, 0)
        self.assertEqual(report.summary["gbit_compat"], 4)
        self.assertEqual(report.summary["gbit_native"], 8)
        self.assertEqual(report.key_native, "1000000000000 0 0 0 0")
        self.assertEqual(report.key_compat, report.key_native)

    def test_requires_two_complete_native_btn_south_bitmaps(self) -> None:
        nonce = "a" * 32
        valid = _sample_console(nonce)
        bitmap = "1000000000000 0 0 0 0"
        native = f"FRICO_COMPAT_LIFECYCLE {nonce} key_native {bitmap}\n"
        for text in (
            valid.replace(native, ""),
            native + valid,
            valid.replace(bitmap, "3"),
            valid.replace(bitmap, "10000 0 0 0 0 0 0 0 0 0"),
            valid.replace(f"key_compat {bitmap}", "key_compat 1000000000000 0 0 0"),
            valid.replace(
                native, f"FRICO_COMPAT_LIFECYCLE {nonce} error=incomplete_key_bitmap\n"
            ),
        ):
            with (
                self.subTest(console=text),
                self.assertRaises(evaluator.CandidateEvalError),
            ):
                evaluator.parse_lifecycle_console(
                    text,
                    nonce=nonce,
                    qemu_exit_code=0,
                    timed_out=False,
                    truncated=False,
                    probe_elf_sha256="a" * 64,
                    probe_elf_size=8192,
                )

    def test_post_exec_not_reset_or_bad_gbit_marks_unverified(self) -> None:
        nonce = "fedcba9876543210fedcba9876543210"
        leaked = _sample_console(nonce).replace("post_exec get=0", "post_exec get=1")
        report = evaluator.parse_lifecycle_console(
            leaked,
            nonce=nonce,
            qemu_exit_code=0,
            timed_out=False,
            truncated=False,
            probe_elf_sha256="b" * 64,
            probe_elf_size=8192,
        )
        self.assertFalse(report.verified)

        bad_gbit = evaluator.parse_lifecycle_console(
            _sample_console(nonce, overrides={"gbit_compat": 8}),
            nonce=nonce,
            qemu_exit_code=0,
            timed_out=False,
            truncated=False,
            probe_elf_sha256="b" * 64,
            probe_elf_size=8192,
        )
        self.assertFalse(bad_gbit.verified)

    def test_rejects_timeout_bad_exit_missing_poweroff_or_guest_error(self) -> None:
        nonce = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        valid = _sample_console(nonce)
        with self.assertRaisesRegex(evaluator.CandidateEvalError, "timed out"):
            evaluator.parse_lifecycle_console(
                valid,
                nonce=nonce,
                qemu_exit_code=0,
                timed_out=True,
                truncated=False,
                probe_elf_sha256="c" * 64,
                probe_elf_size=4096,
            )
        with self.assertRaisesRegex(evaluator.CandidateEvalError, "exited"):
            evaluator.parse_lifecycle_console(
                valid,
                nonce=nonce,
                qemu_exit_code=1,
                timed_out=False,
                truncated=False,
                probe_elf_sha256="c" * 64,
                probe_elf_size=4096,
            )
        with self.assertRaisesRegex(evaluator.CandidateEvalError, "poweroff"):
            evaluator.parse_lifecycle_console(
                valid.replace("reboot: Power down", "still running"),
                nonce=nonce,
                qemu_exit_code=0,
                timed_out=False,
                truncated=False,
                probe_elf_sha256="c" * 64,
                probe_elf_size=4096,
            )
        with self.assertRaisesRegex(evaluator.CandidateEvalError, "not_qemu_virt"):
            evaluator.parse_lifecycle_console(
                f"FRICO_COMPAT_LIFECYCLE {nonce} error=not_qemu_virt\n" + valid,
                nonce=nonce,
                qemu_exit_code=0,
                timed_out=False,
                truncated=False,
                probe_elf_sha256="c" * 64,
                probe_elf_size=4096,
            )


if __name__ == "__main__":
    unittest.main()
