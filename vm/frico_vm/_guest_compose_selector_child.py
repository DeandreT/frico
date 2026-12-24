# SPDX-License-Identifier: MIT
"""Private child-only FD mapping for the pinned system-volume executable."""

from __future__ import annotations

import os
import sys
from typing import NoReturn


def main() -> NoReturn:
    selector, descriptor, image, source_sha, name, offset, length = sys.argv[1:]
    descriptor = int(descriptor)
    if descriptor != 3:
        os.dup2(descriptor, 3, inheritable=True)
        os.close(descriptor)
    else:
        os.set_inheritable(3, True)
    os.execve(
        selector,
        [
            selector,
            "--image",
            image,
            "--image-sha256",
            source_sha,
            "--partition-name",
            name,
            "--partition-offset-bytes",
            offset,
            "--volume-bytes",
            length,
            "--filesystem",
            "btrfs",
        ],
        {"LC_ALL": "C"},
    )


if __name__ == "__main__":
    main()
