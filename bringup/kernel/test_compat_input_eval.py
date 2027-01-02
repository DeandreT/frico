# SPDX-License-Identifier: MIT
"""Offline unit tests for candidate-only QEMU guest lifecycle parsing and kernel spec."""

from __future__ import annotations

import unittest

import compat_input_eval as evaluator


def _sample_console(nonce: str, *, overrides: dict[str, int] | None = None) -> str:
    summary = dict(evaluator._LIFECYCLE_REQUIRED_SUMMARY)
    if overrides:
        summary.update(overrides)
    kv = " ".join(f"{k}={v}" for k, v in summary.items())
    return (
        f"FRICO_COMPAT_LIFECYCLE {nonce} fork_child get=1\n"
        f"FRICO_COMPAT_LIFECYCLE {nonce} post_exec get=0\n"
        f"FRICO_COMPAT_LIFECYCLE {nonce} summary {kv}\n"
        f"FRICO_COMPAT_LIFECYCLE {nonce} shutdown\n"
        "[    1.234567] reboot: Power down\n"
    )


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
