# SPDX-License-Identifier: MIT
from pathlib import Path
import unittest

from functional import validate


class Functional(unittest.TestCase):
    def test_distinct_observations(self) -> None:
        path = Path("/fixture/vulkan/implicit_layer.d/layer.json")
        trace = f"Found manifest file {path} (file version 1.0.0)"
        lines = [
            "SELECTED libvulkan.so.1",
            "OWNER vkCreateInstance vkEnumerateInstanceLayerProperties",
            "LISTED 1",
            "VISIBLE pinned",
            "RX 39368 49368 50c98",
            "CLOSED",
        ]
        validate("frame", lines, trace, path, 0)
        for index in range(len(lines)):
            with self.assertRaises(ValueError):
                validate("frame", lines[:index] + lines[index + 1 :], trace, path, 0)
            with self.assertRaises(ValueError):
                validate("frame", lines[: index + 1] + lines[index:], trace, path, 0)
        for index, wrong in (
            (1, "OWNER vkCreateInstance"),
            (2, "LISTED 2"),
            (3, "VISIBLE unknown"),
            (4, "RX 0 0 8d744"),
            (4, "REFUSED layout"),
            (4, "REFUSED executable"),
        ):
            with self.assertRaises(ValueError):
                validate(
                    "frame",
                    [*lines[:index], wrong, *lines[index + 1 :]],
                    trace,
                    path,
                    0,
                )
        for log in (
            "",
            trace + "\n" + trace.replace("layer.json", "other.json"),
            trace + '\nInsert instance layer "VK_LAYER_FROG_gamescope_wsi_aarch64"',
        ):
            with self.assertRaises(ValueError):
                validate("frame", lines, log, path, 0)
        with self.assertRaises(ValueError):
            validate("frame", lines, trace, path, 1)


if __name__ == "__main__":
    unittest.main()
