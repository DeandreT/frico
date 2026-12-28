# SPDX-License-Identifier: MIT
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

import route
import scanout


class Scanout(unittest.TestCase):
    def test_producer_identity(self) -> None:
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))

        def path(name: str) -> Path:
            return root / name.lstrip("/")

        events = path("/sys/class/input")
        events.mkdir(parents=True)
        for i, (name, ids, code) in enumerate(
            (
                ("pm8941_resin", (0, 0, 0, 0), 115),
                ("gpio-keys", (25, 1, 1, 256), 114),
            )
        ):
            node = path(f"/sys/devices/virtual/input/input{i}")
            (node / "id").mkdir(parents=True)
            (node / "capabilities").mkdir()
            (node / "name").write_text(name)
            for k, v in zip(
                ("bustype", "vendor", "product", "version"), ids, strict=True
            ):
                (node / "id" / k).write_text(f"{v:04x}\n")
            (node / "capabilities/key").write_text(f"{1 << (code - 64):x} 0\n")
            event = node / f"event{i + 8}"
            event.mkdir()
            (events / event.name).symlink_to(event)
        bound = route.Binding(Mock(), "input0", "input1", ())
        with patch.object(scanout, "Path", path):
            scanout.verify_keys(bound)
            down = path("/sys/devices/virtual/input/input1")
            for field, bad in (
                ("name", "pm8941_resin"),
                ("id/product", "0"),
                ("capabilities/key", "c000000000000 0"),
            ):
                p = down / field
                old = p.read_text()
                p.write_text(bad)
                with self.assertRaises(ValueError):
                    scanout.verify_keys(bound)
                p.write_text(old)

    def test_listeners(self) -> None:
        for display in (0, 1):
            rows = "\n".join(
                f"a: 2 0 00010000 0001 01 {i} {prefix}/tmp/.X11-unix/X{display}"
                for i, prefix in enumerate(("", "@"), 7)
            )
            scanout.listeners(rows, display, {7, 8})
            for bad in (
                rows.splitlines()[0],
                rows.replace("00010000", "00000000"),
                rows + "\n" + rows,
            ):
                with self.assertRaises(ValueError):
                    scanout.listeners(bad, display, {7, 8})
            with self.assertRaises(ValueError):
                scanout.listeners(rows, display, {7})

    def test_scanout(self) -> None:
        # Alternating horizontal bands, generated independently of the validator.
        band = 1024 * 192 * 3
        header = b"P6\n1024 768\n255\n"
        a = header + (b"\xff" * band + b"\0" * band) * 2
        b = header + (b"\0" * band + b"\xff" * band) * 2
        one, two = "KMS 4 5 6 7 8", "KMS 4 5 6 7 9"

        def run(images: list[bytes], states: list[str], window: int = 34) -> None:
            draws = iter(((0x0F0F, "DRAW 1 34"), (0xF0F0, f"DRAW 2 {window}")))

            def paint(mask: int) -> str:
                expected, ack = next(draws)
                self.assertEqual(mask, expected)
                return ack

            scanout.compare(
                34, 0x0F0F, paint, iter(states).__next__, iter(images).__next__
            )

        stable = [one, one, two, two]
        run([a, b], stable)
        for bad in (a, b[:-1], b[:-1] + b"\0", b.replace(b"1024", b"1023", 1)):
            with self.assertRaises(ValueError):
                run([a, bad], stable)
        for bad in (one, "KMS 4 5 6 7 0", "KMS 4 5 2 7 9", "KMS 4 5 6 1 9", "flip"):
            with self.assertRaises(ValueError):
                run([a, b], [one, one, bad, bad])
        with self.assertRaises(ValueError):
            run([a, b], [one, two, two, two])
        with self.assertRaises(ValueError):
            run([a, b], stable, 35)


if __name__ == "__main__":
    unittest.main()
