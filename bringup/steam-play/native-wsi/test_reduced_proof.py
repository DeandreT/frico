# SPDX-License-Identifier: MIT
import importlib.util
import os
from pathlib import Path
import unittest
from unittest.mock import patch

import reduced_evidence as evidence

fixture = Path(__file__).parent / "reduced-fixture"
spec = importlib.util.spec_from_file_location(
    "proof", fixture / "usr/libexec/displayless-proof.py"
)
assert spec and spec.loader
proof = importlib.util.module_from_spec(spec)
spec.loader.exec_module(proof)


class Reduced(unittest.TestCase):
    def test_control_stop_commands(self) -> None:
        unit = Path("etc/systemd/system/displayless-control.service")
        full = fixture.parent / "boot-fixture" / unit
        audit = fixture / f"{unit}.d/90-audit.conf"
        commands: list[str] = []
        for path in (full, audit):
            for line in path.read_text().splitlines():
                if line.startswith("ExecStopPost="):
                    command = line.removeprefix("ExecStopPost=")
                    if command:
                        commands.append(command)
                    else:
                        commands.clear()
            if path == full:
                self.assertEqual(len(commands), 1)
                self.assertIn('print("CONTROL_END",', commands[0])
        self.assertEqual(
            commands, ["/usr/bin/python3 -IBu /usr/libexec/displayless-proof.py audit"]
        )

    def test_serial(self) -> None:
        lines: list[bytes] = list(evidence.EXPECTED)
        lines[-1] = b"[ 123.456] reboot: Restarting system"
        self.assertTrue(evidence.accepted(b"\r\n".join(lines)))
        for i in (1, 2, 3):
            prefixed = lines.copy()
            prefixed[i] = b"python3[120]: " + lines[i]
            self.assertFalse(evidence.accepted(b"\r\n".join(prefixed)))
        for i, line in enumerate(lines):
            for replacement in ([], [line, line], [line + b" extra"]):
                self.assertFalse(
                    evidence.accepted(
                        b"\n".join(lines[:i] + replacement + lines[i + 1 :])
                    )
                )
        for other in (
            b"CONTROL_END 790.0",
            b"CONTROL_RESERVE",
            b"CONTROL_ERROR",
            b"PROOF_ERROR",
            b"CONTROL_JOB success",
            b"PROOF_REJECT 2",
            b"RUNTIME_READY 0",
            b"UNEXPECTED_PLACEMENT",
            b"UNEXPECTED_OBSERVER",
            b"CONTROL_UNIT displayless.service active",
        ):
            self.assertFalse(
                evidence.accepted(b"\n".join([*lines[:-2], other, *lines[-2:]]))
            )
        for i in range(len(lines) - 1):
            wrong = lines.copy()
            wrong[i], wrong[i + 1] = wrong[i + 1], wrong[i]
            self.assertFalse(evidence.accepted(b"\n".join(wrong)))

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
