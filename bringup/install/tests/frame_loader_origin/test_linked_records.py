# SPDX-License-Identifier: MIT
import unittest

from linked_records import validate_linked


class Linked(unittest.TestCase):
    def test_evidence(self) -> None:
        mount = "OVERLAY overlay /sysroot overlay rw,lowerdir=/private:/board/overlay:/system,upperdir=/ram/upper,workdir=/ram/work 0 0"
        owner = "owner=/run/host/usr/lib/demo.so:demo_value"
        a = f"{owner} visible=A rx=A return=17"
        lines = [
            "VERIFIED xino_auto=N",
            mount,
            "BEFORE shadow=1 lower-merged=00",
            f"DSO shadow {a}",
            mount,
            "BEFORE shadow=0 lower-merged=01",
            f"DSO lower {a}",
            f"DSO alias {a}",
            "DSO other owner=/run/host/usr/lib/next:demo_value visible=B rx=B return=29",
            f"DSO copy {a}",
            f"DSO replaced {owner} visible=B rx=A return=17",
            f"DSO fresh {owner} visible=B rx=B return=29",
            "ORIGIN_OK",
        ]
        validate_linked(lines)
        for i in range(len(lines)):
            with self.assertRaises(ValueError):
                validate_linked(lines[:i] + lines[i + 1 :])
            with self.assertRaises(ValueError):
                validate_linked(lines[: i + 1] + lines[i:])
        for field in ("demo_value", "demo.so", "visible=B", "rx=A", "return=17"):
            with self.assertRaises(ValueError):
                validate_linked(
                    lines[:10] + [lines[10].replace(field, "?")] + lines[11:]
                )
        with self.assertRaises(ValueError):
            validate_linked(lines[:10] + lines[10:12][::-1] + lines[12:])
        with self.assertRaises(ValueError):
            validate_linked(["FAIL unsupported ELF layout", *lines])


if __name__ == "__main__":
    unittest.main()
