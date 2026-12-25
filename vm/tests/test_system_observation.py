# SPDX-License-Identifier: MIT
"""Receipts must bind to the requested read-only lower, even on a collision."""

from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest

from frico_vm import guest_compose_btrfs as compose
from frico_vm import guest_compose_btrfs_launcher as launcher
from frico_vm._session_binding import BindingRequest, SessionBinding
from frico_vm._system_observation import (
    PACKAGED_POLICY,
    POLICY,
    ObservationRequest,
    SystemObservation,
)
from frico_vm.guest_compose import ComposeError

from tests.test_guest_compose_btrfs import TARGET


class ObservationEvidenceTests(unittest.TestCase):
    def test_receipt_remains_separate_from_composition_and_binding(self) -> None:
        nonce = "a" * 32
        profile = SystemObservation(b"fabricated", "b" * 64, "c" * 64)
        request = profile.request(nonce, "d" * 64, 5, TARGET.index)
        statuses = (
            b"selected matches_launcher native_aarch64 native_aarch64 native_aarch64 "
            b"native_aarch64 direct_aarch64 missing"
        )
        digest = hashlib.sha256(request.context + statuses + b"\n").hexdigest().encode()
        marker = f"FRICO_COMPOSE_BTRFS {nonce} ".encode()
        line = (
            f"FRICO_SYSTEM_OBSERVATION {nonce} ".encode()
            + statuses
            + b" "
            + digest
            + b"\n"
        )
        shutdown = marker + b"shutdown\nreboot: Power down\n"
        success = marker + b"pass 5 1 1 0\n"
        collision = marker + b"fail leaf_overlap\n"

        def evidence(
            output: bytes,
            observation: ObservationRequest | None = request,
            binding: BindingRequest | None = None,
        ) -> compose._Evidence:
            return compose._evidence(
                output, nonce, 5, TARGET, False, binding, observation
            )

        receipt = evidence(line + collision + shutdown)
        self.assertTrue(receipt.shutdown)
        self.assertEqual(receipt.result, "leaf_overlap")
        assert receipt.observation is not None
        self.assertEqual(receipt.observation["client"], "direct_aarch64")
        self.assertIs(receipt.observation["runtime_verified"], False)
        self.assertEqual(evidence(line + success + shutdown).result, "pass")

        # Observation never satisfies an independently requested #146 receipt.
        binding = SessionBinding(
            b"fabricated", "1" * 64, profile.target_sha256
        ).request(nonce, "d" * 64, 5, TARGET.index)
        self.assertEqual(
            evidence(line + success + shutdown, binding=binding).result,
            "invalid_evidence",
        )
        self.assertEqual(
            evidence(line + collision + shutdown, None).result, "invalid_evidence"
        )
        for output in (
            success + shutdown,
            line + line + collision + shutdown,
            collision + line + shutdown,
            line.replace(b"direct_aarch64", b"native_unselected")
            + collision
            + shutdown,
        ):
            self.assertEqual(evidence(output).result, "invalid_evidence")
        for changed in (
            profile.request(nonce, "e" * 64, 5, TARGET.index),
            profile.request(nonce, "d" * 64, 256, TARGET.index),
            profile.request(nonce, "d" * 64, 5, b"another index"),
            replace(profile, target_sha256="f" * 64).request(
                nonce, "d" * 64, 5, TARGET.index
            ),
        ):
            self.assertEqual(
                evidence(line + collision + shutdown, changed).result,
                "invalid_evidence",
            )

    def test_packaged_profile_read_requires_exact_single_line_and_pin(self) -> None:
        target_pin = "c" * 64
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            valid_bytes = f"{PACKAGED_POLICY}\n".encode("ascii")
            valid_path = root / "packaged.profile"
            valid_path.write_bytes(valid_bytes)
            valid_sha = hashlib.sha256(valid_bytes).hexdigest()

            loaded = SystemObservation.read(valid_path, valid_sha, target_pin)
            self.assertEqual(loaded.policy, PACKAGED_POLICY)
            self.assertEqual(loaded.profile, valid_bytes)
            self.assertEqual(loaded.sha256, valid_sha)

            with self.assertRaisesRegex(ComposeError, "system_observation_profile"):
                SystemObservation.read(valid_path, "0" * 64, target_pin)

            for idx, bad_bytes in enumerate(
                (
                    PACKAGED_POLICY.encode("ascii"),
                    f"{PACKAGED_POLICY}\r\n".encode("ascii"),
                    f"{PACKAGED_POLICY} \n".encode("ascii"),
                    f"{PACKAGED_POLICY}\nextra\n".encode("ascii"),
                    b"unknown-policy-v1\n",
                )
            ):
                bad_path = root / f"bad-{idx}.profile"
                bad_path.write_bytes(bad_bytes)
                bad_sha = hashlib.sha256(bad_bytes).hexdigest()
                with self.assertRaisesRegex(ComposeError, "system_observation_profile"):
                    SystemObservation.read(bad_path, bad_sha, target_pin)

    def test_packaged_receipt_rejects_cross_policy_partial_and_conflicting_evidence(
        self,
    ) -> None:
        nonce = "a" * 32
        pkg_bytes = f"{PACKAGED_POLICY}\n".encode("ascii")
        pkg_profile = SystemObservation(
            pkg_bytes, hashlib.sha256(pkg_bytes).hexdigest(), "c" * 64, PACKAGED_POLICY
        )
        pkg_request = pkg_profile.request(nonce, "d" * 64, 5, TARGET.index)

        legacy_profile = SystemObservation(b"fabricated", "b" * 64, "c" * 64, POLICY)
        legacy_request = legacy_profile.request(nonce, "d" * 64, 5, TARGET.index)

        pkg_statuses = (
            b"matched matched matched matched matched matched matched matched "
            b"present present none override prefix"
        )
        pkg_digest = (
            hashlib.sha256(pkg_request.context + pkg_statuses + b"\n")
            .hexdigest()
            .encode()
        )
        pkg_line = (
            f"FRICO_SYSTEM_OBSERVATION {nonce} {PACKAGED_POLICY} ".encode()
            + pkg_statuses
            + b" "
            + pkg_digest
            + b"\n"
        )

        legacy_statuses = (
            b"selected matches_launcher native_aarch64 native_aarch64 native_aarch64 "
            b"native_aarch64 direct_aarch64 missing"
        )
        legacy_digest = (
            hashlib.sha256(legacy_request.context + legacy_statuses + b"\n")
            .hexdigest()
            .encode()
        )
        legacy_line = (
            f"FRICO_SYSTEM_OBSERVATION {nonce} ".encode()
            + legacy_statuses
            + b" "
            + legacy_digest
            + b"\n"
        )

        marker = f"FRICO_COMPOSE_BTRFS {nonce} ".encode()
        shutdown = marker + b"shutdown\nreboot: Power down\n"
        success = marker + b"pass 5 1 1 0\n"
        collision = marker + b"fail leaf_overlap\n"

        def evidence(
            output: bytes,
            observation: ObservationRequest | None = pkg_request,
            binding: BindingRequest | None = None,
        ) -> compose._Evidence:
            return compose._evidence(
                output, nonce, 5, TARGET, False, binding, observation
            )

        # Valid packaged receipt passes and preserves conflicts on target failure.
        passed = evidence(pkg_line + success + shutdown)
        self.assertEqual(passed.result, "pass")
        assert passed.observation is not None
        self.assertEqual(passed.observation["policy"], PACKAGED_POLICY)
        self.assertEqual(passed.observation["packaged_files"], "matched")
        self.assertEqual(passed.observation["sddm_vendor_configs"], "present")
        self.assertEqual(passed.observation["sddm_etc_configs"], "present")
        self.assertEqual(passed.observation["systemd_unit_overrides"], "override")
        self.assertEqual(passed.observation["systemd_broad_dropins"], "prefix")
        self.assertIs(passed.observation["inputs_executed"], False)
        self.assertIs(passed.observation["installed_system_verified"], False)
        self.assertIs(passed.observation["runtime_verified"], False)
        self.assertIs(passed.observation["config_resolution_inferred"], False)
        self.assertIs(passed.observation["installed_client_verified"], False)

        failed = evidence(pkg_line + collision + shutdown)
        self.assertEqual(failed.result, "leaf_overlap")
        self.assertTrue(failed.shutdown)
        self.assertEqual(failed.observation, passed.observation)

        # Cross-policy rejection in both directions, plus unrequested and #146 separation.
        self.assertEqual(
            evidence(legacy_line + success + shutdown, pkg_request).result,
            "invalid_evidence",
        )
        self.assertEqual(
            evidence(pkg_line + success + shutdown, legacy_request).result,
            "invalid_evidence",
        )
        self.assertEqual(
            evidence(pkg_line + success + shutdown, None).result,
            "invalid_evidence",
        )
        binding = SessionBinding(
            b"fabricated", "1" * 64, pkg_profile.target_sha256
        ).request(nonce, "d" * 64, 5, TARGET.index)
        self.assertEqual(
            evidence(pkg_line + success + shutdown, pkg_request, binding).result,
            "invalid_evidence",
        )

        # Internally conflicting summary vs member statuses must be rejected even if digest matches.
        contradicting_statuses = (
            b"matched missing matched matched matched matched matched matched "
            b"none none none none none"
        )
        contradicting_digest = (
            hashlib.sha256(pkg_request.context + contradicting_statuses + b"\n")
            .hexdigest()
            .encode()
        )
        contradicting_line = (
            f"FRICO_SYSTEM_OBSERVATION {nonce} {PACKAGED_POLICY} ".encode()
            + contradicting_statuses
            + b" "
            + contradicting_digest
            + b"\n"
        )
        truncated_statuses = b" ".join(pkg_statuses.split(b" ")[:-1])
        truncated_digest = (
            hashlib.sha256(pkg_request.context + truncated_statuses + b"\n")
            .hexdigest()
            .encode()
        )
        truncated_line = (
            f"FRICO_SYSTEM_OBSERVATION {nonce} {PACKAGED_POLICY} ".encode()
            + truncated_statuses
            + b" "
            + truncated_digest
            + b"\n"
        )
        wrong_policy_token = (
            f"FRICO_SYSTEM_OBSERVATION {nonce} {POLICY} ".encode()
            + pkg_statuses
            + b" "
            + pkg_digest
            + b"\n"
        )

        for bad_output in (
            success + shutdown,
            pkg_line + pkg_line + success + shutdown,
            pkg_line + legacy_line + success + shutdown,
            success + pkg_line + shutdown,
            contradicting_line + success + shutdown,
            truncated_line + success + shutdown,
            wrong_policy_token + success + shutdown,
            pkg_line.replace(b" prefix ", b" unknown_token ") + success + shutdown,
        ):
            self.assertEqual(evidence(bad_output).result, "invalid_evidence")

        # Stale / mismatched context fields must fail closed.
        for changed in (
            pkg_profile.request(nonce, "e" * 64, 5, TARGET.index),
            pkg_profile.request(nonce, "d" * 64, 256, TARGET.index),
            pkg_profile.request(nonce, "d" * 64, 5, b"different-index"),
            replace(pkg_profile, target_sha256="f" * 64).request(
                nonce, "d" * 64, 5, TARGET.index
            ),
            replace(pkg_profile, sha256="1" * 64).request(
                nonce, "d" * 64, 5, TARGET.index
            ),
            pkg_profile.request("b" * 32, "d" * 64, 5, TARGET.index),
        ):
            self.assertEqual(
                evidence(pkg_line + collision + shutdown, changed).result,
                "invalid_evidence",
            )

    def test_paired_cli_rejects_unpaired_and_bad_packaged_profile_without_leaking_paths(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp) / "private-work"
            work.mkdir(mode=0o700)
            dummy = Path(tmp) / "dummy"
            dummy.write_bytes(b"placeholder")
            bad_profile = Path(tmp) / "never-print-secret-profile"
            bad_profile.write_bytes(f"{PACKAGED_POLICY}\nextra\n".encode("ascii"))
            pin = "a" * 64
            base = [
                "--selector",
                str(dummy),
                "--selector-sha256",
                pin,
                "--image",
                str(dummy),
                "--image-sha256",
                pin,
                "--partition-name",
                "root",
                "--partition-offset-bytes",
                "1048576",
                "--volume-bytes",
                "134217728",
                "--volume-sha256",
                pin,
                "--subvolid",
                "5",
                "--kernel",
                str(dummy),
                "--init",
                str(dummy),
                "--init-sha256",
                pin,
                "--target-stage",
                str(work),
                "--target-manifest-sha256",
                pin,
                "--work-dir",
                str(work),
            ]
            for extra in (
                ["--system-observation-profile", str(bad_profile)],
                ["--system-observation-sha256", pin],
                [
                    "--system-observation-profile",
                    str(bad_profile),
                    "--system-observation-sha256",
                    hashlib.sha256(bad_profile.read_bytes()).hexdigest(),
                ],
            ):
                out, err = io.StringIO(), io.StringIO()
                with redirect_stdout(out), redirect_stderr(err):
                    rc = launcher.main(base + extra)
                self.assertEqual(rc, 2)
                self.assertEqual(err.getvalue(), "")
                self.assertNotIn("never-print-secret-profile", out.getvalue())
                report = json.loads(out.getvalue())
                self.assertEqual(report["error"], "system_observation_profile")
                self.assertFalse(report["qemu_started"])
