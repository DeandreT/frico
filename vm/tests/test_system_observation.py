# SPDX-License-Identifier: MIT
"""Receipts must bind to the requested read-only lower, even on a collision."""

from dataclasses import replace
import hashlib
import unittest

from frico_vm import guest_compose_btrfs as compose
from frico_vm._session_binding import BindingRequest, SessionBinding
from frico_vm._system_observation import ObservationRequest, SystemObservation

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
