# SPDX-License-Identifier: MIT
import importlib.util
import os
from pathlib import Path
import unittest
from unittest.mock import patch

fixture = Path(__file__).parent / "reduced-fixture"
spec = importlib.util.spec_from_file_location(
    "proof", fixture / "usr/libexec/displayless-proof.py"
)
assert spec and spec.loader
proof = importlib.util.module_from_spec(spec)
spec.loader.exec_module(proof)


class Reduced(unittest.TestCase):
    def test_audit(self) -> None:
        good = {
            (proof.REJECT, "ActiveState"): "failed",
            (proof.REJECT, "Result"): "exit-code",
            (proof.REJECT, "ExecMainCode"): "1",
            (proof.REJECT, "ExecMainStatus"): "73",
            (proof.JOB, "ActiveState"): "inactive",
            (proof.JOB, "ExecMainStartTimestampMonotonic"): "0",
        }
        env = {"SERVICE_RESULT": "exit-code", "EXIT_CODE": "exited", "EXIT_STATUS": "1"}
        with (
            patch.dict(os.environ, env),
            patch.object(proof, "isolated", return_value=True),
        ):
            for key in (None, *good):
                values = good.copy()
                if key:
                    values[key] = "unexpected"
                with patch.object(
                    proof, "show", side_effect=lambda *args, data=values: data[args]
                ):
                    self.assertEqual(proof.audit(), key is None)
            with patch.dict(os.environ, {"SERVICE_RESULT": "timeout"}):
                self.assertFalse(proof.audit())

    def test_isolation(self) -> None:
        with (
            patch.object(proof, "query", return_value="a(susso) 0") as query,
            patch.object(proof, "show", return_value="inactive"),
            patch.object(Path, "glob", return_value=[]) as entries,
            patch.object(os.path, "lexists", return_value=False) as exists,
        ):
            self.assertTrue(proof.isolated())
            self.assertEqual(query.call_args.args[-1], "ListSessions")
            query.return_value = "a(susso) 1"
            self.assertFalse(proof.isolated())
            query.return_value = "a(susso) 0"
            entries.side_effect = [[], [Path("linger")]]
            self.assertFalse(proof.isolated())
            entries.side_effect = None
            for marker in ("/run/frico-displayless", "/run/displayless-unexpected"):
                exists.side_effect = marker.__eq__
                self.assertFalse(proof.isolated())
