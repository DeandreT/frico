# SPDX-License-Identifier: MIT
import unittest

from overlay_records import validate


class Records(unittest.TestCase):
    def test_order_and_completeness(self) -> None:
        mount = "OVERLAY overlay /sysroot overlay rw,relatime,lowerdir=/private:/board/overlay:/system,upperdir=/ram/upper,workdir=/ram/work 0 0"
        lines = [
            "VERIFIED xino_auto=N",
            mount,
            "BEFORE shadow=1 lower-merged=00",
            "VIEW shadow legacy=01 pair=11 stat=1 bytes=AA",
            mount,
            "BEFORE shadow=0 lower-merged=01",
            "VIEW lower legacy=11 pair=11 stat=1 bytes=AA",
            "VIEW copy legacy=00 pair=10 stat=0 bytes=AA",
            "VIEW changed legacy=01 pair=11 stat=1 bytes=AB",
            "ORIGIN_OK",
        ]
        validate(["kernel message", *lines])
        for index, wrong in (
            (1, mount.replace("/system", "/other")),
            (8, lines[8].replace("AB", "AA")),
        ):
            with self.assertRaises(ValueError):
                validate(lines[:index] + [wrong] + lines[index + 1 :])
        for i in range(len(lines)):
            with self.assertRaises(ValueError):
                validate(lines[:i] + lines[i + 1 :])
            with self.assertRaises(ValueError):
                validate(lines[: i + 1] + lines[i:])
        for i in range(len(lines) - 1):
            swapped = lines.copy()
            swapped[i], swapped[i + 1] = swapped[i + 1], swapped[i]
            with self.assertRaises(ValueError):
                validate(swapped)


if __name__ == "__main__":
    unittest.main()
