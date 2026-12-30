# SPDX-License-Identifier: MIT
from collections.abc import Callable
import os
import unittest

import client


def exercise(fd: int, arm: Callable[[str], None], token: str, request: bytes) -> None:
    if os.environ.get("FRICO_TEST_UPDATER") == "true":
        arm(token)
        assert client.update_base(fd)["markers"] == ["download-failure"]
        os.write(fd, request)
        arm(token)
        result = client.updater(fd)
        assert result["bootstrap"]["markers"] == ["package-download"]
        assert result["atomupd"]["markers"] == ["metadata-fetch-failure"]
        assert result["rauc"]["scope"] == "empty"
        os.write(fd, request)
    else:
        os.write(fd, b"FRICO_OS_UPDATEBASE aaaaaaaaaaaaaaaa\n")
        os.write(fd, b"FRICO_OS_UPDATER aaaaaaaaaaaaaaaa\n")


class UpdateTests(unittest.TestCase):
    def test_status_only(self) -> None:
        result = client.observations.updater("changed empty/0/00000000 tail/0/10000000")
        self.assertEqual(result["rauc"]["markers"], ["boot-state-error"])

    def test_mixed(self) -> None:
        observation = client.observations
        self.assertEqual(observation.update_base("absent")["markers"], [])
        result = observation.updater(
            "appended/0/10100000 tail/1/00100100 tail/1/11101111"
        )
        self.assertEqual(
            result["bootstrap"]["markers"], ["updated", "download-failure"]
        )
        self.assertEqual(
            result["atomupd"]["markers"], ["metadata-fetch-failure", "install-failure"]
        )
        self.assertIn("installed", result["rauc"]["markers"])
        self.assertIn("install-failure", result["rauc"]["markers"])
        self.assertIn("boot-state-error", result["rauc"]["markers"])
        self.assertTrue(result["rauc"]["partial"])

    def test_strict(self) -> None:
        for text in (
            "existing/0/00000000 unavailable unavailable",
            "changed unavailable empty/0/00000000",
            "changed empty/0/00000001 empty/0/00000000",
            "changed tail/0/10000000 empty/0/00000000",
            "changed tail/0/00000000 empty/1/00000000",
            "absent/0/00000000 unavailable unavailable",
            "appended/0/0000012 unavailable unavailable",
            "changed unavailable unavailable private",
        ):
            with self.assertRaisesRegex(ValueError, "updater"):
                client.observations.updater(text)
        with self.assertRaises(ValueError):
            client.observations.update_base("appended/0/00000001")
