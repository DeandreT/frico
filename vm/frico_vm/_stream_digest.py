# SPDX-License-Identifier: MIT
"""Hash an already-open binary input without reopening its path."""

import hashlib
from typing import BinaryIO


def sha256_stream(stream: BinaryIO) -> str:
    digest = hashlib.sha256()
    while chunk := stream.read(256 * 1024):
        digest.update(chunk)
    return digest.hexdigest()
