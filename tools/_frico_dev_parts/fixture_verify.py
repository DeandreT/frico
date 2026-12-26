# SPDX-License-Identifier: MIT
"""Private child for checking offline ARM64 fixtures without executing them."""

from __future__ import annotations

import os
from pathlib import Path
import resource
import stat
import sys

_OUTPUT_LIMIT = 2 * 1024 * 1024
_LIBTEST_LIMIT = 32 * 1024 * 1024


def _read_libtest(source: Path) -> bytes:
    fd = os.open(source, os.O_PATH | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= _LIBTEST_LIMIT:
            raise ValueError("Invalid private libtest file.")
        with open(f"/proc/self/fd/{fd}", "rb") as handle:
            data = handle.read(_LIBTEST_LIMIT + 1)
        if len(data) != info.st_size:
            raise ValueError("Private libtest size changed.")
        return data
    finally:
        os.close(fd)


def _verify(role: str, source: Path) -> bytes:
    if role == "pair":
        from frico._engine import EngineUnavailable, require_engine

        try:
            require_engine()
        except EngineUnavailable as exc:
            raise ValueError(str(exc)) from None
        return b""
    if role in {"dsp-runtime", "standalone-test"}:
        from frico_target.dsp_helper_asset import (
            DspHelperAssetError,
            is_static_aarch64_dsp_elf,
            load_trusted_dsp_runtime_payload,
        )

        if role == "standalone-test":
            if not is_static_aarch64_dsp_elf(_read_libtest(source)):
                raise ValueError("Invalid private static ARM64 libtest.")
            return b""
        try:
            payload, _ = load_trusted_dsp_runtime_payload(source)
        except DspHelperAssetError as exc:
            raise ValueError(str(exc)) from None
    elif role in {"standalone-session", "identity"}:
        from frico_target.standalone_session import (
            StandaloneAssetError,
            load_identity_client,
            load_trusted_standalone_helper,
        )

        try:
            payload = (
                load_identity_client(source)
                if role == "identity"
                else load_trusted_standalone_helper(source)
            )
        except StandaloneAssetError as exc:
            message = (
                "Cannot read standalone helper."
                if isinstance(exc.__cause__, OSError)
                else str(exc)
            )
            raise ValueError(message) from None
    else:
        raise RuntimeError("Invalid fixture verifier role.")
    if not isinstance(payload, bytes):
        raise TypeError("Invalid fixture loader output.")
    return payload


def main() -> int:
    # Bound the private reply file even if the child exits while writing.
    resource.setrlimit(resource.RLIMIT_FSIZE, (_OUTPUT_LIMIT, _OUTPUT_LIMIT))
    role, source = sys.argv[1:]
    try:
        payload = _verify(role, Path(source))
    except ValueError as exc:
        message = str(exc)
        if len(message) <= 256 and message.isprintable():
            sys.stdout.buffer.write(message.encode("utf-8"))
            return 1
        return 2
    sys.stdout.buffer.write(payload)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
